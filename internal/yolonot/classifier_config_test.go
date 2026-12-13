package yolonot

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestClassifierConfigUnmarshalLegacyString locks in the load-time backward-
// compat invariant: every prior yolonot version wrote `classifier: "<impl>"`
// as a JSON string, and those configs must still parse without manual
// migration. If this test fails, existing user configs break on upgrade.
func TestClassifierConfigUnmarshalLegacyString(t *testing.T) {
	cases := []struct {
		input string
		want  ClassifierConfig
	}{
		{`"llm"`, ClassifierConfig{Impl: "llm"}},
		{`"heuristic"`, ClassifierConfig{Impl: "heuristic"}},
		{`""`, ClassifierConfig{}},
	}
	for _, tc := range cases {
		var got ClassifierConfig
		if err := json.Unmarshal([]byte(tc.input), &got); err != nil {
			t.Fatalf("unmarshal %q: %v", tc.input, err)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("unmarshal %q: got %+v, want %+v", tc.input, got, tc.want)
		}
	}
}

// TestClassifierConfigUnmarshalObject covers the new object form with
// hint slices and the $defaults sentinel.
func TestClassifierConfigUnmarshalObject(t *testing.T) {
	in := `{
		"impl": "llm",
		"context": ["$defaults", "trusted: *.example.com"],
		"allow_hints": ["kubectl get on prod-* is read-only"],
		"ask_hints": ["never touch billing schema"]
	}`
	var got ClassifierConfig
	if err := json.Unmarshal([]byte(in), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := ClassifierConfig{
		Impl:       "llm",
		Context:    []string{"$defaults", "trusted: *.example.com"},
		AllowHints: []string{"kubectl get on prod-* is read-only"},
		AskHints:   []string{"never touch billing schema"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// TestClassifierConfigUnmarshalNullAndMissing covers the two no-op shapes
// — explicit null and a parent object with no "classifier" key — and
// confirms the zero value works (no panic on Impl access).
func TestClassifierConfigUnmarshalNullAndMissing(t *testing.T) {
	var c ClassifierConfig
	if err := json.Unmarshal([]byte(`null`), &c); err != nil {
		t.Fatalf("null unmarshal: %v", err)
	}
	if c.Impl != "" || c.Context != nil || c.AllowHints != nil || c.AskHints != nil {
		t.Errorf("null produced non-zero: %+v", c)
	}

	var parent struct {
		Other      string           `json:"other"`
		Classifier ClassifierConfig `json:"classifier,omitempty"`
	}
	if err := json.Unmarshal([]byte(`{"other":"x"}`), &parent); err != nil {
		t.Fatalf("missing-key unmarshal: %v", err)
	}
	if parent.Classifier.Impl != "" {
		t.Errorf("missing key produced non-zero impl: %q", parent.Classifier.Impl)
	}
}

// TestClassifierConfigMarshalRoundTripLegacy locks in the save-time
// backward-compat invariant: a config that loaded as a legacy string
// re-serializes as a legacy string, so simply running yolonot once doesn't
// silently rewrite the user's config.json into the new shape.
func TestClassifierConfigMarshalRoundTripLegacy(t *testing.T) {
	in := `"llm"`
	var c ClassifierConfig
	if err := json.Unmarshal([]byte(in), &c); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	out, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(out) != `"llm"` {
		t.Errorf("legacy round-trip: got %s, want %q", out, `"llm"`)
	}
}

// TestClassifierConfigMarshalObjectShapeWithHints confirms that once a
// user adds any hints the marshaler switches to the object form rather
// than dropping the new fields.
func TestClassifierConfigMarshalObjectShapeWithHints(t *testing.T) {
	c := ClassifierConfig{Impl: "llm", Context: []string{"trusted: x"}}
	out, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(out), `"context"`) || !strings.Contains(string(out), `"impl":"llm"`) {
		t.Errorf("object-shape marshal missing fields: %s", out)
	}
}

// TestBuildSystemPromptFullOverrideReplacesBase confirms a
// classifier.system_prompt override swaps out the built-in const as the
// base while user hints still append on top (the chosen semantics:
// replace-base-but-still-append-hints).
func TestBuildSystemPromptFullOverrideReplacesBase(t *testing.T) {
	const override = `Custom classifier. Output ONLY JSON: {"decision":"allow|ask","risk":"safe|low"}`
	cfg := PromptConfig{
		SystemPrompt: override,
		AllowHints:   []string{"npm install is routine here"},
	}
	got := BuildSystemPrompt(cfg, WalkupHints{})
	if strings.Contains(got, SystemPrompt) {
		t.Error("built-in SystemPrompt const leaked into an overridden prompt")
	}
	if !strings.HasPrefix(got, override) {
		t.Error("override is not the base prefix of the assembled prompt")
	}
	if !strings.Contains(got, "Project allow hints") || !strings.Contains(got, "npm install is routine here") {
		t.Error("hints did not append after the override base")
	}
}

// TestBuildSystemPromptOverrideVerbatimNoHints confirms an override with no
// hints is returned byte-for-byte — the user owns 100% of the bytes.
func TestBuildSystemPromptOverrideVerbatimNoHints(t *testing.T) {
	const override = `Only JSON: {"decision":"allow|ask","risk":"safe"}`
	got := BuildSystemPrompt(PromptConfig{SystemPrompt: override}, WalkupHints{})
	if got != override {
		t.Errorf("override not returned verbatim:\n got: %q\nwant: %q", got, override)
	}
}

// TestBuildSystemPromptWalkupOverrideBeatsConfig locks in the precedence:
// a per-project .yolonot system-prompt directive is more specific than the
// per-user config.json override and must win.
func TestBuildSystemPromptWalkupOverrideBeatsConfig(t *testing.T) {
	cfg := PromptConfig{SystemPrompt: `CONFIG {"decision":"","risk":""}`}
	wu := WalkupHints{SystemPrompt: `WALKUP {"decision":"","risk":""}`}
	got := BuildSystemPrompt(cfg, wu)
	if !strings.HasPrefix(got, "WALKUP") {
		t.Errorf("walk-up override did not beat config override: %q", got)
	}
}

// TestClassifierConfigMarshalPreservesSystemPrompt guards the MarshalJSON
// footgun: a config whose ONLY customization is a system_prompt override
// must not collapse to the legacy string form, which would silently drop
// the override on the next Save.
func TestClassifierConfigMarshalPreservesSystemPrompt(t *testing.T) {
	c := ClassifierConfig{Impl: "llm", SystemPrompt: "custom base"}
	out, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(out), `"system_prompt":"custom base"`) {
		t.Fatalf("system_prompt dropped by marshal: %s", out)
	}
	var back ClassifierConfig
	if err := json.Unmarshal(out, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back.SystemPrompt != "custom base" {
		t.Errorf("round-trip lost system_prompt: %q", back.SystemPrompt)
	}
}

// TestSystemPromptHasContract covers the warn-but-allow guard's detector:
// both required keys → has contract; either missing → no contract.
func TestSystemPromptHasContract(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{`{"decision":"allow|ask","risk":"safe|low"}`, true},
		{`emit "decision" but forget the tier key`, false},
		{`only "risk":"high" here`, false},
		{"no json contract at all", false},
	}
	for _, tc := range cases {
		if got := systemPromptHasContract(tc.in); got != tc.want {
			t.Errorf("systemPromptHasContract(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// TestLoadHintsSystemPromptDirective covers the walk-up parser: the
// system-prompt directive is recognized, its \n escapes expand to real
// newlines (so a one-line directive can carry a multi-line prompt), and
// ordinary hints on other lines still parse alongside it.
func TestLoadHintsSystemPromptDirective(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".yolonot")
	body := "system-prompt \"line1\\nline2 with \\\"decision\\\" and \\\"risk\\\"\"\n" +
		"context \"trusted example\"\n"
	if err := os.WriteFile(path, []byte(body), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
	hints := loadHintsFromFile(path)
	var sp, ctx string
	for _, h := range hints {
		switch h.Type {
		case "system-prompt":
			sp = h.Text
		case "context":
			ctx = h.Text
		}
	}
	if !strings.Contains(sp, "\n") || !strings.HasPrefix(sp, "line1") {
		t.Errorf("system-prompt \\n not expanded: %q", sp)
	}
	if !strings.Contains(sp, `"decision"`) || !strings.Contains(sp, `"risk"`) {
		t.Errorf("system-prompt lost embedded quotes: %q", sp)
	}
	if ctx != "trusted example" {
		t.Errorf("sibling context hint not parsed: %q", ctx)
	}
}

// TestExpandDefaultsSentinel covers $defaults expansion, no-sentinel
// passthrough, and the surrounding-entries-preserved property.
func TestExpandDefaultsSentinel(t *testing.T) {
	builtin := []string{"BUILTIN-A", "BUILTIN-B"}
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"nil input → builtins by default", nil, builtin},
		{"explicit empty slice → nil (disabled)", []string{}, nil},
		{"sentinel only → builtins", []string{"$defaults"}, builtin},
		{"no sentinel → user list verbatim", []string{"u1", "u2"}, []string{"u1", "u2"}},
		{"sentinel preserves ordering",
			[]string{"u1", "$defaults", "u2"},
			[]string{"u1", "BUILTIN-A", "BUILTIN-B", "u2"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := expandDefaults(tc.in, builtin)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// TestBuildSystemPromptDefaultByteEqual checks that with all hint slices
// explicitly disabled ([]), BuildSystemPrompt returns the base SystemPrompt
// const byte-for-byte, while a zero PromptConfig (nil slices) expands
// $defaults on top of SystemPrompt by default.
func TestBuildSystemPromptDefaultByteEqual(t *testing.T) {
	bare := BuildSystemPrompt(PromptConfig{Context: []string{}, AllowHints: []string{}, AskHints: []string{}}, WalkupHints{})
	if bare != SystemPrompt {
		t.Fatalf("explicit empty-hints BuildSystemPrompt diverged from SystemPrompt const")
	}
	got := BuildSystemPrompt(PromptConfig{}, WalkupHints{})
	if !strings.HasPrefix(got, SystemPrompt) {
		t.Fatalf("default BuildSystemPrompt missing SystemPrompt prefix")
	}
	for _, want := range []string{
		builtinClassifierContext[0],
		builtinClassifierAllowHints[0],
		builtinClassifierAskHints[0],
	} {
		if !strings.Contains(got, want) {
			t.Errorf("default BuildSystemPrompt missing built-in $defaults entry %q", want)
		}
	}
}

// TestBuildSystemPromptIncludesUserHints checks the assembly: each user
// section is labeled, hints render as bullets, and the base prompt is
// preserved as a prefix so the model still gets the canonical instructions.
func TestBuildSystemPromptIncludesUserHints(t *testing.T) {
	cfg := PromptConfig{
		Context:    []string{"trusted: *.example.com"},
		AllowHints: []string{"kubectl get on prod-* is read-only"},
		AskHints:   []string{"never run schema migrations against billing"},
	}
	got := BuildSystemPrompt(cfg, WalkupHints{})
	if !strings.HasPrefix(got, SystemPrompt) {
		t.Errorf("base SystemPrompt is not a prefix of the assembled prompt")
	}
	for _, want := range []string{
		"Project context",
		"trusted: *.example.com",
		"Project allow hints",
		"kubectl get on prod-* is read-only",
		"Project ask hints",
		"never run schema migrations against billing",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("assembled prompt missing %q", want)
		}
	}
}

// TestBuildSystemPromptStripsDefaultsSentinel makes sure the literal
// "$defaults" token never reaches the model — only its expansion does.
func TestBuildSystemPromptStripsDefaultsSentinel(t *testing.T) {
	cfg := PromptConfig{
		Context: []string{DefaultsSentinel, "real entry"},
	}
	got := BuildSystemPrompt(cfg, WalkupHints{})
	if strings.Contains(got, DefaultsSentinel) {
		t.Errorf("$defaults sentinel leaked into prompt: %s", got)
	}
	if !strings.Contains(got, "real entry") {
		t.Errorf("user entry alongside sentinel was dropped")
	}
}

// TestBuiltinClassifierDefaultsPopulated locks in that yolonot ships
// non-empty default hints. If a future change accidentally empties one
// of these slices the user-visible behavior of $defaults silently
// degrades.
func TestBuiltinClassifierDefaultsPopulated(t *testing.T) {
	if len(builtinClassifierContext) == 0 {
		t.Error("builtinClassifierContext is empty; default $defaults expansion would be a no-op")
	}
	if len(builtinClassifierAllowHints) == 0 {
		t.Error("builtinClassifierAllowHints is empty")
	}
	if len(builtinClassifierAskHints) == 0 {
		t.Error("builtinClassifierAskHints is empty")
	}
}

// TestBuildSystemPromptDefaultsExpandToRealContent confirms that
// "$defaults" in a user hint list pulls the built-in entries into the
// final system prompt. Catches regressions where the sentinel parser
// works but the built-in slice was wired to the wrong variable.
func TestBuildSystemPromptDefaultsExpandToRealContent(t *testing.T) {
	cfg := PromptConfig{Context: []string{DefaultsSentinel}}
	got := BuildSystemPrompt(cfg, WalkupHints{})
	if !strings.Contains(got, builtinClassifierContext[0]) {
		t.Errorf("$defaults did not expand: first builtin entry not in prompt")
	}
}

// TestLabelsForReport locks in the label sets each eval mode uses for
// summary tables and confusion matrices. If risk-mode ever falls back
// to the decision label set, confusion matrices print zero everywhere
// (the bug we just fixed). Cheap regression guard.
func TestLabelsForReport(t *testing.T) {
	cases := []struct {
		suiteType string
		metric    string
		want      []string
	}{
		{"greenfield", "", []string{"allow", "deny", "ask"}},
		{"greenfield", "decision", []string{"allow", "deny", "ask"}},
		{"greenfield", "risk", []string{"safe", "low", "moderate", "high", "critical"}},
		{"brownfield", "", []string{"allow", "ask"}},
		{"brownfield", "risk", []string{"safe", "low", "moderate", "high", "critical"}},
	}
	for _, tc := range cases {
		got := labelsForReport(tc.suiteType, tc.metric)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("labelsForReport(%q,%q): got %v, want %v",
				tc.suiteType, tc.metric, got, tc.want)
		}
	}
}

// TestLoadConfigFoldsLegacyClassifier: a v0 "classifier" key loads into
// Prompt and is not written back; the file is rewritten in the v1 shape.
func TestLoadConfigFoldsLegacyClassifier(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	if err := os.MkdirAll(filepath.Join(tmp, ".yolonot"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	original := []byte(`{
  "provider": {"name": "openai", "url": "https://api.openai.com/v1/chat/completions", "model": "gpt-5.4-mini"},
  "classifier": {"impl": "llm", "context": ["trusted: example.com"]}
}
`)
	cfgPath := filepath.Join(tmp, ".yolonot", "config.json")
	if err := os.WriteFile(cfgPath, original, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	c := LoadConfig()
	if !c.Legacy || c.Classifier.Impl != "" || len(c.Prompt.Context) != 1 {
		t.Fatalf("legacy fold: legacy=%v classifier=%+v prompt=%+v", c.Legacy, c.Classifier, c.Prompt)
	}

	SaveConfig(c)
	written, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read after save: %v", err)
	}
	for _, bad := range []string{`"classifier"`, `"impl"`, `"provider"`} {
		if strings.Contains(string(written), bad) {
			t.Errorf("v0 key %s written back:\n%s", bad, written)
		}
	}
	if !strings.Contains(string(written), `"prompt"`) || !strings.Contains(string(written), `"trusted: example.com"`) {
		t.Errorf("prompt block missing:\n%s", written)
	}
}

// TestBuildSystemPromptMergesWalkupAfterConfig locks in the documented
// precedence: config entries appear before walk-up entries within each
// section, so per-user globals are listed before per-project additions.
func TestBuildSystemPromptMergesWalkupAfterConfig(t *testing.T) {
	cfg := PromptConfig{Context: []string{"FROM-CONFIG"}}
	walk := WalkupHints{Context: []string{"FROM-WALKUP"}}
	got := BuildSystemPrompt(cfg, walk)
	configIdx := strings.Index(got, "FROM-CONFIG")
	walkIdx := strings.Index(got, "FROM-WALKUP")
	if configIdx < 0 || walkIdx < 0 {
		t.Fatalf("missing entries in prompt: %q", got)
	}
	if configIdx > walkIdx {
		t.Errorf("config entry appeared after walkup entry; want config first")
	}
}

func TestPromptConfigEmptySliceDisablesDefaultsRoundTrip(t *testing.T) {
	cfg := Config{
		ConfigVersion: 1,
		Prompt:        PromptConfig{AskHints: []string{}},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"ask_hints":[]`) {
		t.Fatalf("expected explicit empty ask_hints array in JSON, got: %s", raw)
	}
	var decoded Config
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.Prompt.AskHints == nil || len(decoded.Prompt.AskHints) != 0 {
		t.Fatalf("expected non-nil empty AskHints slice after round-trip, got %#v", decoded.Prompt.AskHints)
	}
	if got := expandDefaults(decoded.Prompt.AskHints, builtinClassifierAskHints); len(got) != 0 {
		t.Fatalf("explicit empty slice must disable $defaults, got %v", got)
	}
	if got := expandDefaults(decoded.Prompt.Context, builtinClassifierContext); len(got) == 0 {
		t.Fatalf("unset (nil) slice must expand $defaults by default")
	}
}

// Only force pushes may be restricted by default; an ordinary push is routine.
func TestBuiltinGitPushRestrictionIsForceOnly(t *testing.T) {
	forceAsks := false
	for _, s := range append([]string{SystemPrompt}, builtinClassifierAskHints...) {
		if strings.Contains(s, "git push --force") && strings.Contains(s, "An ordinary push to a configured remote") {
			forceAsks = true
			s = strings.ReplaceAll(s, "git push --force", "")
		}
		lower := strings.ToLower(s)
		if strings.Contains(lower, "git push") || strings.Contains(lower, "force-push") {
			t.Errorf("unexpected built-in git push restriction in %q", s)
		}
	}
	if !forceAsks {
		t.Error("force push must ask by default: balanced allows moderate, so the hint is the only guard")
	}
}
