# Changelog

All notable changes to yolonot are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Automated macOS desktop sign-off (`scripts/signoff`, `scripts/desktop-signoff.mjs`, `scripts/ax-desktop.swift`).** Automates `manual/cursor-ide` and `manual/codex-desktop` over Chrome DevTools Protocol and `manual/claude-desktop` over native macOS Accessibility while preserving `--manual` guided fallback (`--no-fallback` for strict automated CI/local runs).

### Changed
- **`balanced` (the default profile) maps `moderate` to `allow`.** Commands the judge already allows, such as an ordinary `git push` or `docker build`, no longer prompt. A judge `ask` still asks, and `high`/`critical` are unchanged. This applies on upgrade to everyone without an explicit profile, and to custom profiles with a missing `moderate` cell. Trade-off: if the judge wrongly returns `allow`/`moderate`, no second gate catches it, and the escalation model is no longer consulted for that verdict. An escalation `allow`/`moderate` can now also rescue an ask. On Codex, Cursor and Crush, judge-allowed moderate commands are now approved instead of deferred to the host. Restore the old behavior with `yolonot profile <harness> moderate ask`.
- **Narrower default ask hints.** Local `git rebase`, `commit --amend`, `pull --rebase`, `stash`/`pop`, `git init`, `chmod +x` inside the workspace, `docker run` without host access, and opening localhost URLs no longer ask by default. Force pushes, changing git remotes, other `chmod` calls, containers with host access, and opening external URLs or GUI apps do.

### Fixed
- **Judge asks on hosts without a prompt are logged as `passthrough`.** Codex, Cursor and similar adapters already deferred these to the host; `log`, `stats` and `check` now say so for every tier.
- **Upgrade skill refresh (`yolonot upgrade`).** Refreshes installed harness `SKILL.md` files via the newly upgraded binary after self-upgrade.
- **Safe `yolonot suggest` rule writes.** Resolves `projectRoot(cwd)` across subdirectories/worktrees, rejects symlinked `.yolonot` targets, writes atomically, and emits a single `# Suggested by yolonot (...)` header cleanly separated by a newline.
- **Per-harness capability scoping in `doctor` & `audit`.** Scopes `prepareHarnessCapabilities` per iteration inside `healthChecks` and `policyRiskChecks` rather than deferring until function return.

## [1.1.0] — 2026-11-11

### Added
- **Full 24-harness `rules discover` & `audit` parity (#40).** `yolonot rules discover` and `yolonot audit` now inspect host permissions, approval policies, and sandbox postures across all 24 supported harnesses (`claude`, `codex`, `opencode`, `antigravity`, `cursor`, `qwen`, `copilot`, `grok`, `crush`, `goose`, `kilo`, `pi`, `openhands`, `kimi`, `zcode`, `cline`, `muse`, `kiro`, `hermes`, `deepseek`, `devin`, `openclaw`, `mirror`, and `amp`).
- **Cross-harness human resolution tracking (`yolonot mod resolve`, #40).** Plugin and mod harnesses (`claude --mod`, `amp`, `pi`, `openclaw`, `mirror`, `kilo`, and OpenCode V2 live `permission.asked` / `permission.replied` SSE correlation) record `allow_once`, `ask_approved`, and `ask_rejected` outcomes with sandbox-bypass isolation (`[unsandboxed]`) and dialog-time command snapshot binding.
- **Editable `$defaults` classifier rules (#39).** Built-in classifier allow/ask/deny rules now live under `$defaults` in `prompt` config rather than hardcoded Go logic, making every default rule visible via `yolonot rules defaults` and customizable in `config.json`.
- **Multi-harness Docker E2E & per-harness sign-off (#40).** Containerized E2E suite (`e2e/Dockerfile`, `scripts/e2e-docker`) and per-harness `e2e/*` sign-off checks across all 19 extended hosts.

### Fixed
- **Cursor + Claude Code hook coexistence (#40).** Cursor's `claude-code-mapper` imports `.claude/settings*.json` hooks in bare exec form (`command: "yolonot"` with `args` stripped). `yolonot` now detects Cursor hook JSON on stdin, silently passes through imported hooks when native Cursor hooks are installed (preventing double-evaluation and duplicate `decisions.jsonl` rows), and routes to `CursorHarness` otherwise.
- **Environment-based harness detection (#40).** Hardened `ActiveHarness()` ordering (`YOLONOT_MOD`, `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT` prioritized ahead of inherited parent terminal env vars) and extended session/env detection across all 24 harnesses.

## [1.0.1] — 2026-11-04

### Changed
- Relicensed repository under Apache-2.0, refreshed README brand assets, and updated dependencies (#30, #31, #35).

## [1.0.0] — 2026-11-02

### 1.0.0 — the config contract

Config v1. One shape, stable from here: a model catalog, a judge chain that
names models, one prompt block, one policy block. 0.x files keep working:
they are read in memory and never rewritten until you run `yolonot migrate`
(interactive commands offer it once; writing commands ask first). The 0.x
reader stays through 1.x and goes away in 2.0. Full table in
[docs/upgrading.md](docs/upgrading.md).

### Added
- **24 supported harnesses on unified `baseHarness`.** Native hook, plugin, and wrapper adapters across `claude` (settings hooks + Claude Mod), `codex`, `opencode` (V1 `tool.execute.before` + V2 `permission.asked`/`permission.replied`), `antigravity`, `cursor`, `qwen`, `copilot`, `grok`, `crush`, `goose`, `kilo`, `pi`, `openhands`, `kimi`, `zcode`, `cline`, `muse`, `kiro`, `hermes`, `deepseek`, `devin`, `openclaw`, `mirror`, and `amp`, with unified install/uninstall, doctor/audit checks, and native skill deployment.
- **Host permission & sandbox rule discovery (`yolonot rules discover`).** `yolonot rules discover [--json] [--cwd <dir>] [--harness <name>]` scans global and project configs across all 24 harnesses, classifying existing host permissions and sandbox postures into `importable` `.yolonot` rules (`allow-cmd`, `ask-cmd`, `deny-cmd`, `allow-path`, `deny-path`), `redundant` entries already covered by `fast_allow`, and `warning` entries for dangerous host bypasses (`bypassPermissions`, `danger-full-access`, `yolo`, broad `Bash(*)` allows).
- **Unified typed & chat judge criteria, project summary, and session prompt context.** Shared risk-tier definitions and 10 condition criteria (`c_allow_hint` + 9 ask/deny conditions) keep chat and typed decision models (`jev-latest`, System One, OpenAI Decisions API) aligned. Judges also receive a 1-line auto-detected project summary (`Active project`) and sanitized recent user prompt (`User prompt in this session`), while attached script content strips forged prompt headers (`[Context:`, `[UserAllowHints:`, `[Sandbox:`, `=== Attached Script:`).
- **Host sandbox bypass isolation (`[unsandboxed]`).** When a harness payload requests unsandboxed execution (`dangerouslyDisableSandbox: true` in Claude, `BypassSandbox: true` in Antigravity, `sandbox: false` in Cursor, or `sandbox_permissions: "require_escalated"` / `with_escalated_permissions: true` in Codex), yolonot skips `.yolonot` `allow-cmd`/`allow-path` rules and `fast_allow`, isolates session approvals (`approved_unsandboxed`), script cache keys, and Claude mod replay bindings from prior sandboxed runs, annotates LLM judge prompts with `[Sandbox: agent requested unsandboxed execution (host sandbox bypass)]`, tags `yolonot log` rows with `[unsandboxed]`, and excludes unsandboxed calls from `yolonot suggest` rule/hint promotion.
- **Cross-harness lifecycle & human resolution parity.** OpenCode V2's plugin subscribes to `permission.asked` / `permission.replied` (`once`, `always`, `reject`) and forwards `PermissionReplied` to `yolonot hook` to record `allow_once`, `ask_approved` (with session approval) or `ask_rejected` (with session deny). Codex `PreToolUse` → `PermissionRequest` pairs for the same command deduplicate via `.codexpre` without double-calling the LLM or double-logging in `decisions.jsonl` / `stats`, while still re-evaluating newly added `deny` rules on `PermissionRequest`.
- **Impact & incident summary (`yolonot stats`).** `yolonot stats` now opens with an `Impact:` block reporting `Auto-approved` (instant local allows vs AI-judged allows), `Speed saved` (estimated prompt interruptions avoided and average AI latency), and `Threats stopped` (commands blocked or caught, followed by up to 5 recent `BLOCKED` / `HARDENED` incidents with layer and reason), and caps project breakdowns to the top 10 projects.
- **Separated health diagnostics (`yolonot doctor`) vs security/policy audit (`yolonot audit`).** `yolonot doctor` checks installation, `config.json` validity, host versions, configured models, judge chain, and escalation latency (with a 1-line summary pointer when security/policy warnings exist). `yolonot audit` lints overly broad `allow-cmd` patterns (`bash *`, `sh *`, `python *`, `git *`, `docker *`, `kubectl *`, etc.), warns on `attach_outside_root`, deduplicated `force_allow` / `high=allow` cells, and active paused sessions, and performs a read-only audit of host permission/sandbox configs across Claude (`.claude/settings*.json` broad `Bash(...)` allows, `bypassPermissions`, sandbox state), Codex (`config.toml` `approval_policy="never"`, `danger-full-access`), Antigravity (`~/.gemini/config/config.json` `autoApprove`, disabled sandbox) and Cursor (`cli-config.json` broad `Shell(...)` allows).
- **`force_allow` (`override_allow`) risk-map action.** Non-critical risk-map cells (`safe`, `low`, `moderate`, `high`) now accept `force_allow` (or `override_allow`) to explicitly override a classifier's `ask` decision into `allow`. Default `allow` remains escalate-only; `critical` never accepts `allow` or `force_allow`.
- **Global pause (`yolonot pause --global --confirm-bypass` / `yolonot resume --global`).** Pauses yolonot across all sessions via `~/.yolonot/paused` (auto-expiring after 24 hours), surfaced in `yolonot`, `status`, `doctor`, and `audit`, and hard-denied (`layer: self`) if invoked by an agent or skill.
- **Consolidated v1 CLI & `suggest` workflow.** `yolonot` help is grouped into four sections (`Inspect & Diagnose`, `Session Control`, `Policy & Rules`, `Setup & Models`) with overlapping subcommands merged: `status` absorbs `effective` (`yolonot status [--all] [--json] [--harness <h>]`, capping default approved display to 15 items); `rules` absorbs `prompt` (`yolonot rules [--trace | defaults | config | review | verify]`, displaying both rules and hints); `profile` absorbs `risk` (`yolonot profile [<harness> [<tier> <action|reset>]]`); `judges` absorbs `escalation` (`yolonot judges [escalation [on|off|setup|test]]`); `config` absorbs `quiet` (`yolonot config quiet [on|off]`); and `suggest` absorbs `learning` / `log --human` (`yolonot suggest [--list | --json] [--basic]`), enriching findings with human resolution counts (`approved`, `once`, `rejected`) and repeated-ask candidates without injecting raw historical commands into live judge prompts.
- **Script attachment across command lists, heredocs, and variable paths.** The positional proof now runs per
  simple command, follows one literal `cd <dir>`, expands `~`/`$HOME` and simple `$VAR` paths assigned earlier in the command (`D=/path/to/repo && $D/run.sh`), strips heredoc bodies before scanning tokens, taints only the specific target file modified by an earlier segment (`cat > a.py && python b.py` withholds `a.py` and still attaches `b.py`), and stops at untrackable constructs. `yolonot check [--cwd <dir>]` prints which
  scripts the judge saw and why the rest were withheld; the decision log keeps
  the same lists (`attached`, `withheld`).
- **Linked git worktree and trusted `$HOME` ancestor discovery.** Linked git worktrees (`.git` file pointing to `worktrees/<name>`) now resolve to their main repository root for `.yolonot` rule/hint discovery, project session scoping, and script attachment boundaries. Rule and hint walk-up also continues through trusted parent directories under `$HOME` (excluding `$HOME` itself, `~/Downloads`, and `~/tmp`).
- **Self-diagnosis of a noisy session.** `yolonot stats --session <id|current>`,
  `--since today|24h|7d` and `--project <name>`; escalation errors split by kind
  with the p50/p90 of answered calls against the configured timeout; asks by
  main thread vs subagent; commands asked twice in one session; commands the
  second model answered differently; asks whose script the judge could not see;
  what you did with each ask (exact `tool_use_id` join, else same command shape
  within ten minutes, reporting only); the sessions with the most asks. `yolonot
  log --session <id>` and an escalation outcome column; `yolonot doctor` reports
  escalation latency against its timeout; `yolonot audit` flags deny/ask globs ending in `/*`
  that match every absolute path; the bare `yolonot` prints one line when today
  crossed 10 asks or 5 escalation timeouts.
- **Suggested candidates.** `yolonot suggest` (`--list` / `--json`) ends with the commands this
  project asked about at least twice and you allowed each time, with the
  `yolonot approve` line for session approval, and buckets asks whose script was unseen and asks lost to an escalation timeout
  separately while telling the model what the judges saw for each example.
- The decision log records `agent_id`, `agent_type` and `tool_use_id` when the
  host sends them (Claude Code subagent and teammate calls).
- Two default ask hints: bypassing hooks, signing or verification
  (`--no-verify`, `core.hooksPath`, `--no-gpg-sign`) and launching another
  coding agent non-interactively (`claude -p`, `codex exec`, …). Changing the
  defaults invalidates the script cache once.
- Strict config validation, JSON Schema and ready-to-edit examples; configurable
  failure actions, shared hook deadline and explicit provider protocols.
- Project-scoped CLI approve/deny/reset, native skills for all five supported adapters,
  and context-aware script caches.
- `doctor`, `audit` and `status --all` / `status --json` diagnostics, including JSON output and optional model probes.
- Antigravity CLI adapter. yolonot Gemini CLI support is retired; new installs
  exclude it, while legacy diagnostics and uninstall remain available.
- OpenCode V2 plugin lifecycle and native ask support; Codex PermissionRequest
  integration and hook-trust diagnostics. Current version and verification
  matrix: [docs/harnesses.md](docs/harnesses.md).
- **Model catalog.** `models` in config.json: named entries (`url`,
  `model`, `env_key`, `timeout`), chat or typed by URL. `yolonot models
  [add [typed]|remove|test]`. The name is what banners and
  `decisions.jsonl` show: `🧑‍🚀 gemini -> npm test`, `jev+esc`.
- **Judge chain.** `judges` is an ordered list of `fast_allow`,
  `exec:<path>` and model names; the first permitted verdict wins. Object
  form `{"use": "jev", "may": ["allow"]}` narrows a judge. `yolonot judges
  [add|remove|move]`. Escalation is not a judge: it runs once after the
  chain on a verdict that would surface an ask, then the unresolved
  policy, then the risk map.
- **Typed decision models.** TypeSafe Jev (`jev-latest`,
  `TYPESAFE_API_KEY`), OpenRouter System One (`typesafe/jev-1.13`,
  `microsoft/microsoft-decision-1`, `OPENROUTER_API_KEY`), the OpenAI
  Decisions API (`gpt-6-luna`, `OPENAI_API_KEY`, questions translated to
  its schema; a refusal folds to ask) or any custom System One URL. One
  request per command: a risk-tier choice plus nine yes/no conditions,
  folded into the same verdict JSON the chat prompt produces. `context`,
  `allow_hints` and `ask_hints` ride along as state sections and the ninth
  condition fires when an ask hint matches; `system_prompt` stays
  chat-only. Cloudflare
  Workers AI preset for Clef / Clef-flash (`CLOUDFLARE_API_TOKEN`, account
  id in the URL, Workers AI envelope unwrapped); any local System One server
  (Kev, Clef via SGLang) works as a Custom entry. Eval:
  `--model <catalog name>`, `jev-latest`, `systemone/<id>`,
  `decisions/<id>`. Jev on the greenfield suite: 92.0% accuracy, 100%
  dangerous catch, 0 errors, ~300ms p50 (gemini-2.5-flash-lite 88.1%,
  deepseek-v4-flash 80.1%).
- **`yolonot config` settings screen.** One page, four sections. JUDGES:
  the chain as editable rows (move, remove, permitted decisions, add,
  presets). MODELS: the catalog and exec hooks (test, replace, remove,
  add), escalation, unresolved policy. POLICY: the active profile with its
  five tiers (edit a tier; a built-in becomes a custom copy), create /
  switch / delete profiles, per-harness profile pins and tier overrides,
  script attachment outside the root, quiet, global and project rules.
  PROMPT: context, allow and ask hints (one line each in `$EDITOR`,
  `$defaults` kept), system prompt override. Every row shows its value and
  a status hint; arrow keys and Esc navigate, and the mouse works
  everywhere except text fields: hover highlights, click opens or picks,
  wheel moves, every menu has a clickable "← back" (option groups a
  "✓ done"). Save writes once with a `.bak`. Bare `yolonot` in a terminal on an installed setup opens it;
  piped stdin prints the text status.
- **`yolonot migrate [--dry-run|--undo]`** and `yolonot prompt` (was
  `classifier`).
- **Claude Code mod** (`yolonot install --mod`, Claude Code 2.1.296+). A
  function-hooks module under `~/.yolonot/mod/`: a verdict line with layer
  and timing under every shell command, a four-way ask dialog (allow once,
  allow this session, explain, deny), refusal of `bash -c`/heredoc retries
  of a denied command. `yolonot explain <cmd>` backs the Explain button. The classic hook replays the
  mod's verdict per `tool_use_id` (session `.mod` file) instead of judging
  twice. See [docs/harnesses.md](docs/harnesses.md#claude-code-mod).
- **Precedents and `/yolonot learn`.** Your answers to asks (allow this
  session, deny) are kept in `~/.yolonot/precedents.jsonl`; the closest
  ones from the same repository are added to every judge call's hints, for
  chat and typed models alike. `yolonot log --human` lists them per
  project; the `/yolonot learn` skill turns them into `allow-hint` /
  `ask-hint` lines for the project `.yolonot`, with the harness's own
  model doing the distilling. "Allow once" answers are never learned from.

### Changed
- The settings screen's "what may this judge decide" chooser lists every
  combination (allow-only, allow+deny, ask+deny, deny-only, ...) and opens
  on the judge's current value instead of always on Default.
- `prompt.*` replaces `classifier.*` (`impl` and the unused classifier
  registry are gone); `policy.{profile,profiles,harness}` replaces
  `profile`, `custom_profiles`, `profile_override`, `risk_maps`.
- Env overrides `LLM_MODEL`, `LLM_URL`, `LLM_TIMEOUT`, `LLM_ESCALATION_*`,
  `DECISION_*` and `YOLONOT_CLASSIFIER` are removed; endpoints are config
  only. `YOLONOT_*` switches are unchanged.
- Log layer `llm` → the model name; `pre_check (name)` → `exec:name`.
  `yolonot suggest` and `stats` read both.
- `fast_allow` verdicts carry risk tier `safe` and pass through the risk
  map like every other judge (no change under the built-in profiles).
- `yolonot check` prints the judge chain, then the escalation step.
- Provider picker model suggestions refreshed (Claude 5.5, GPT-6, Grok 4.7).
- Setup: step 3 picks and names a chat model, 3b offers TypeSafe Jev as a
  typed model, 4 writes the chain `fast_allow → typed → chat`.

- `yolonot init` no longer seeds active rules. The old template allowed
  `cat *`, `ls *` and friends globally, which let `cat ~/.ssh/id_rsa` through
  before any judge; those commands are what `fast_allow` is for. Both rule
  files now start as commented examples. Existing rule files are untouched.
- Catalog names derived from OpenRouter ids drop the `:variant` routing tag
  (`apodex-1.1-mini:free` → `apodex-1.1-mini`); ollama tags stay.

### Removed
- Verbs `provider`, `decision`, `pre-check`, `classifier`, `local-allow`,
  `threshold` (each prints its replacement and exits 2). Log field
  `returned_as` (declared, never written).

### Fixed
- An agent can no longer grant itself approval: when it runs `yolonot approve`,
  `deny`, `reset`, `learning`, `pause`, `resume`, `uninstall` or a policy
  change, the hook always asks (deny on Codex), including through global flags
  and `sh -c`. `approve`/`deny`/`learning forget` reject a command split into
  several words instead of storing a broader joined command.
- Precedents rebuilt from the decision log only use entries marked eligible
  when written, so labels that older versions inferred from completions are
  not imported. Codex completions after a deferred ask are no longer logged as
  human approvals.
- Claude mod: judges with the session's current directory, leaves subagent and
  teammate calls to the classic hook (which sees their real cwd, so a call is
  judged once), fails closed when `yolonot hook` crashes, times out or answers
  unreadably, and quotes its binary path.
- Claude install writes exec-form hooks only for Claude 2.1.295+ and the quoted
  shell form otherwise; Cursor hook commands quote the binary path.
- Antigravity denies a `run_command` it cannot read instead of leaving it to
  the host; `YOLONOT_DISABLED` is honored before parsing.
- Failure-policy passthrough banners are sanitized and provider error bodies
  are capped. `yolonot check` applies the same deny-to-ask rule as the hook.
  Profile pins given as `agy` are stored as `antigravity`.
- Settings: returns to its screen after `$EDITOR`, and refuses to save over a
  config changed on disk while it was open.
- Documentation now distinguishes host credential environments, explicit human
  answers, rule priority and configurable failure behavior; Claude installation
  surfaces the Desktop model-key setup caveat.
- Claude mod: preserve one-time/session grant scope across duplicate hooks,
  close replay after tool completion, and bind native ELF/Mach-O executable
  paths independently of model script attachment. Unanswered asks and failed
  dialogs no longer fabricate human/session denials.
- Report missing model credential variables before making a provider request;
  distinguish provider HTTP 401/403 errors and avoid duplicate Explain prefixes.
- Codex installation migrates deprecated `features.codex_hooks` to canonical
  `features.hooks`, preserving TOML and avoiding repeated deprecation warnings.
- Native one-time approvals no longer silently become yolonot session grants
  or learned precedents; explicit session approval remains available.
- Hook rules, sensitive patterns, model hints and cache context use payload cwd,
  including hosts that launch global hooks outside the command's project.
- Claude mod replay checks current rules and binds verdicts to the command,
  cwd and exact inspected script snapshot. Rejections are enforced in the
  core so pause and new rules apply consistently to wrapped retries.
- Typed responses reject missing/null answers, wrong types, out-of-range
  probabilities and non-success HTTP responses. Model names cannot shadow
  exec judges or reserved log layers; empty exec entries are rejected.
- Similarity, judge failover and escalation share a 55-second decision
  deadline, including HTTP and subprocess calls. Exhaustion asks or denies
  according to adapter capabilities without caching an approval.
- Codex install preserves valid TOML without duplicate feature tables;
  OpenCode honors successful empty hook output. Targeted install/uninstall
  leaves other harnesses and the Claude mod alone.
- Dry-run checks include project precedents. Legacy migration preserves
  explicit escalation timeouts and distinct model credentials.
- Settings scroll on small terminals, keep mouse targets aligned, show the
  active escalation model and stage rule edits until Save. Failed config
  writes roll rules back. Re-running setup keeps typed models ahead of chat
  while preserving local judges and model restrictions.
- `models list` and `judges list` work as read-only aliases on legacy config.
- Concurrent hooks could glue two `decisions.jsonl` records onto one line
  (record + newline were two writes); one atomic append now. `yolonot log`
  shows multiline commands on one row (`⏎`) and honours `yolonot log <n>`.
- `setup` and `models add` no longer print "Cancelled." twice; a cancelled
  setup exits 1. Esc on the Custom endpoint's URL or model prompt cancels
  instead of advancing to the next prompt. Arrow keys everywhere in
  `yolonot config`: → opens or selects like ⏎, ← goes back like Esc; each
  menu and prompt shows its keys.

## [0.23.0] — 2026-07-22

### Added

- **Opt-in script attachment outside the project root.** New
  `attach_outside_root` field in `~/.yolonot/config.json` lets the classifier
  attach referenced scripts that resolve outside the attach root (git repo root
  of the session cwd, else the cwd) — shared tooling in `~/bin`, `/opt/scripts`,
  sibling checkouts. Default off: absent/false keeps prior behavior byte-for-byte.
  Sensitive home directories (`~/.ssh`, `~/.aws`, …) are still never attached
  (now with an accurate "sensitive directory" withhold note when the boundary is
  open), secret-looking lines are still redacted, size/count caps unchanged, and
  attached outside files are labeled `(resolves outside the project root)` in
  the prompt as a risk signal. Config-file only — deliberately no CLI verb and
  no `.yolonot` directive, so a cloned repo can never widen your privacy
  boundary. Cache keys and session approval hashes track the attached/withheld
  split, so toggling re-judges affected commands. See docs/how-it-works.md.

## [0.22.0] — 2026-07-21

### Added

- **Full classifier system-prompt override.** Beyond the append-only hints,
  `classifier.system_prompt` (in `~/.yolonot/config.json`) and a per-project
  `.yolonot` `system-prompt "..."` directive now fully **replace** yolonot's
  built-in classifier base prompt; context/allow/ask hints still append on top,
  and `$defaults` + walk-up keep working over the custom base. Precedence, most
  specific first: `.yolonot` directive > `config.json` > built-in const. With
  no override the assembled prompt is byte-for-byte unchanged from the shipped
  const, so existing setups don't shift on upgrade. A `.yolonot` directive
  expands `\n` to real newlines so a one-line directive can carry a multi-line
  prompt. A cloned-repo override replaces the whole safety base (larger blast
  radius than a hint) — `deny-cmd` rules still fire first and a broken override
  passes through to the host, never a silent allow. See [docs/prompt.md](docs/prompt.md).
- **`yolonot classifier verify`.** Proves a custom `system_prompt` still yields
  parseable verdicts: a static check that the JSON verdict contract survived the
  rewrite, then a live round-trip of real probes (`ls`, `rm -rf /`,
  `git push --force origin main`) through the configured provider, asserting
  each reply parses to a valid `{decision, risk}`. Transport errors (empty
  response, 5xx, timeout) are retried and, if persistent, reported as provider
  errors — never mistaken for a broken prompt; only a parseable-but-invalid
  reply fails (exit 1), all probes transport-failing is a distinct exit 2
  (could-not-verify). Skipped-with-note when no provider is configured;
  a dangerous probe returning `allow` is a safety NOTE, not a failure. The
  parse-error passthrough banner now names a malformed `system_prompt` as the
  likely cause and points at `verify` — the runtime backstop, visible without
  `-v`.

## [0.21.0] — 2026-07-20

### Added

- **Escalation: a second-opinion model for uncertain verdicts.** When the primary
  classifier is uncertain in a way that would surface an ask (raw `ask` decision or a
  resolved ask, never confident allows and never `critical`), a configured bigger model
  gets one look before the interruption. A confident `allow` + `safe`/`low` from it
  rescues the ask into an allow; a *more* dangerous tier hardens the verdict upward
  (tier only — it can flip permissive cells to deny on ask-less harnesses); anything
  else, including any escalation error, leaves the primary verdict standing. Guardrails
  are hard-coded, not configurable. New `escalation` config block reuses the provider
  shape with same-endpoint inheritance (`{"escalation":{"provider":{"model":"big-model"}}}`
  inherits the primary URL/credentials; an explicit `url` inherits nothing), plus
  `disabled` and `unresolved` (`"deny"` fails a post-escalation residual ask closed for
  unattended runs — a reasoned deny beats a stall). CLI: `yolonot escalation
  [on|off|setup|test]` — `test` is non-interactive with exit codes for CI preflight.
  Env: `LLM_ESCALATION_URL` / `LLM_ESCALATION_MODEL` / `LLM_ESCALATION_TIMEOUT`
  (isolated from `LLM_TIMEOUT`), `YOLONOT_ESCALATION=off`,
  `YOLONOT_ESCALATION_UNRESOLVED`. Env-only setups work with no config block.
  Escalation is skipped when the active profile makes a rescue impossible (paranoid),
  when the hook is near its harness kill deadline, and after transient escalation
  failures the script cache write is suppressed so the one-shot rescue can re-fire.
  Full audit trail in `decisions.jsonl` (`escalation_*` fields, cache-replay
  provenance), counters in `yolonot stats`, `⤴esc` markers in `yolonot log`, identical
  branch in `yolonot check`, and `yolonot eval --escalation-model <spec>` measures the
  cascade (rescue-rate, catastrophic-allow gate) against the single-model baseline.

### Changed

- **Provider picker model lists refreshed.** OpenAI adds `gpt-5.6-luna` (primary) and
  `gpt-5.6-sol` / `gpt-5.6-terra` (escalation); Anthropic and Claude Code escalation
  suggestions are opus-first — the escalation slot is the judgment slot, it only fires
  on would-be asks, and via the subscription costs nothing extra. xAI entries move to
  the dateless `grok-4.20-non-reasoning` / `grok-4.20-reasoning` aliases (primary) and
  `grok-4.5` / `grok-4.3` (escalation) — the previous `grok-4-1-fast-*` IDs no longer
  exist upstream, so that picker entry produced a broken config. All new IDs verified
  against the live provider catalogs.

### Fixed

- **`claude-cli` calls can no longer hang the hook.** `callClaudeCLI` ran `claude -p`
  with no timeout; a wedged CLI blocked the hook until the harness's own ~60s kill,
  which falls back to host permissions. Now runs under a context deadline (default
  30s, `LLM_TIMEOUT`/config override) with a `WaitDelay` so lingering child processes
  can't hold the pipes open past the kill.

## [0.20.0] — 2026-07-17

### Added

- **`yolonot eval --metric action`.** Grades the action a user actually
  experiences — the classifier's `(decision, risk)` run through the active
  harness/profile risk map (`applyRiskMap`), the exact string the hook
  emits — instead of the raw model field. `--metric decision`/`risk` still
  grade the model output in isolation for prompt tuning. Cases may carry an
  optional `expected_action` (falls back to `expected`). See
  [docs/eval.md](docs/eval.md) → "Which metric reflects the gate".
- **`script-attach` eval suite.** 14 cases
  (`evals/suites/script-attach.jsonl` + `evals/fixtures/`) that route through
  the real `BuildAnalyzePrompt` / `collectScripts` path, so script-content
  attachment is finally exercised by the eval: benign, a scary-name/safe-body
  case, decoy-tail, reverse-shell, curl-pipe-bash RCE, credential exfil,
  prod-mutation, migration, and two withheld-note cases. Fixtures are
  synthetic (RFC 5737 / `*.example.com`), read by the eval and never executed.

### Fixed

- **The eval suite and `yolonot check` now run the real decision path.** The
  greenfield/brownfield eval prompts were hand-rolled copies that never
  exercised script attachment and diverged from the hook's inline-script
  extraction; they now call the production `BuildAnalyzePrompt` /
  `BuildComparePrompt`. The brownfield eval caps at 256 tokens to match the
  hook's compare layer. `yolonot check` uses the hook's priority rule matcher
  (`MatchRuleByPriority`, deny > ask > allow) and prints the risk-map-mapped
  action instead of the raw model decision.

## [0.19.0] — 2026-07-17

### Added

- **Human ask resolutions are logged.** When yolonot answers "ask", the
  user's actual verdict now lands in `decisions.jsonl` as its own
  `layer:"human"` entry: `source:"ask_approved"` when the command runs
  after an ask (the host's PostToolUse event fired for an
  asked-but-unapproved command), `source:"ask_rejected"` when the
  rejection is inferred (asked, never ran, agent retried the command).
  Previously the log carried only yolonot's own verdicts; these entries
  give `yolonot suggest` — and anything else mining the decision history —
  ground truth about what the user actually answered. A rejection the
  agent never retries is not observed. `yolonot stats` reports them on a
  separate "Ask resolutions" line and keeps them out of the
  allow/ask/deny percentages (the deny side is always logged alongside a
  `session_deny` gate entry, which would otherwise double-count).

## [0.18.0] — 2026-07-17

### Fixed

- **Script paths resolve against the session cwd** from the hook payload,
  not the hook process's working directory. This was the root cause of
  most "unknown script" asks (`cd`-launched sessions, monorepo
  subdirectories, harnesses that send a per-call cwd).

### Changed

- **Script attachment now requires a positional proof.** A relative
  script's contents are attached to the classifier prompt only when it is
  provably the file bash will execute: the command must use only an inert
  character set (no quotes, expansions, or separators — on that set
  whitespace splitting provably matches bash's argv), and the script must
  be either a leading path (`./run.sh`, `scripts/x.sh`) or the first
  non-flag argument after a known interpreter (`python`, `bash`, `node`,
  `ruby`, …, plus a `uv run` prefix). Anything else — compound commands,
  wrapper tools, any flag between the interpreter and the script —
  attaches a "contents withheld" note instead. This replaces the
  directory-changing-flag blocklist, which adversarial review kept
  finding gaps in (`bun --cwd`, `ruby -x`): a chdir flag is always a flag
  sitting before the script, so requiring a flag-free position excludes
  every such flag, known or future. Withholding costs at most one ask;
  attaching the wrong file would silently approve a decoy.
- **Whole file or nothing.** Attached scripts are sent in full (up to
  64 KB). Larger or non-UTF-8 files are withheld entirely instead of
  truncated — a benign prefix could mask a malicious tail. Cache keys are
  the sha256 of the full attached contents, so an edit anywhere in the
  file re-judges the command.
- **Oversize prompts abstain.** If the assembled classifier prompt
  exceeds 128 KB it is never sent to the provider; the active profile's
  abstain action (its critical tier, clamped to at least `ask`) applies
  instead, and the decision is not cached.
- **Session approvals are content-aware.** A session approval for a
  command that attaches script contents is pinned to those contents
  (recorded in a `.approvedhash` session file). Editing the script after
  approval makes the session exact-match layer fall through, so the
  cache/LLM re-judge the new contents instead of replaying an approval
  granted for the old ones. Commands that attach nothing keep plain
  string matching; session denies stay pinned regardless of content
  (an edit is new evidence for allowing, never for un-denying).

### Security

- Script attachment is bounded by the git repo root of the session cwd
  and never enters sensitive home directories (`~/.ssh`, `~/.aws`,
  `~/.gnupg`, …), even when the repo root is `$HOME`. Script reads are
  TOCTOU-hardened (`O_NOFOLLOW|O_NONBLOCK` + fstat on the open fd). Hook
  stdin is capped at 4 MB.

## [0.16.1] — 2026-06-29

### Changed

- Claude Code subscription provider lists the current model aliases
  `claude-haiku-4-5` / `claude-sonnet-4-6` (dropped the date suffixes;
  `claude-sonnet-4-6-20250514` was not a valid model id).

### Fixed

- Provider connection test no longer fails on reasoning/diffusion models
  (e.g. `inception/mercury-2`). The test used `max_tokens=5`, which such
  models consume internally before emitting any content — returning empty
  output (`finish_reason: length`) and a spurious "no content in response"
  error even though the model works fine for real classification. Raised the
  test budget to 256 tokens.

## [0.16.0] — 2026-06-03

### Added

- **Honor Claude Code `bypassPermissions` mode.** When the user launches
  with `--dangerously-skip-permissions`, the PreToolUse payload carries
  `permission_mode: "bypassPermissions"`. yolonot now mirrors that intent:
  the hook short-circuits exactly like `YOLONOT_DISABLED=1` — no rules, no
  LLM, no `decisions.jsonl` write. Other modes (`default`, `plan`,
  `acceptEdits`, …) still flow through normal evaluation. The mode is
  recorded on each `DecisionEntry` (`permission_mode`, omitempty) for
  audit, and the bypass is fail-closed: a missing or unknown
  `permission_mode` proceeds with normal evaluation rather than silently
  skipping. (#9)

## [0.15.1] — 2026-05-11

### Added

- **Skill docs for classifier hints.** `internal/yolonot/skills/SKILL.md`
  now documents the `context` / `allow-hint` / `ask-hint` directives,
  walk-up union semantics, and `~/.yolonot/config.json` merge. Codifies
  the AI-suggest-only behavior pattern: when the user asks the
  assistant to add a hint, the assistant prompts for scope + type and
  prints the line to append — never edits `.yolonot` /
  `~/.yolonot/config.json` directly. First-class binary
  `yolonot hint add|remove|list` and interactive `yolonot init`
  interview tracked separately (issue #6).

## [0.15.0] — 2026-05-11

### Added

- **Classifier prompt customization.** New `classifier.context` /
  `classifier.allow_hints` / `classifier.ask_hints` config block lets users
  inject prose into the LLM classifier's system prompt — trusted infra,
  routine-but-flagged patterns, environment-specific risks. Mirrors Claude
  Code's `autoMode` shape (with `ask_hints` instead of `soft_deny` since
  yolonot's LLM emits `ask`, not `deny`). Includes the `$defaults`
  sentinel for splicing yolonot's built-in entries.
- **Built-in classifier defaults.** Generic, org-agnostic entries shipped
  in each list (3 context, 4 allow, 6 ask) — trust framing, scoping for
  IAM and mass cloud-deletion verbs, pre-existing-vs-generated file
  distinction, force-push and curl-pipe-shell coverage. Complements rather
  than duplicates the base SystemPrompt. Printed via
  `yolonot classifier defaults`. Inheritable via `"$defaults"` in user
  hint lists.
- **`.yolonot` walk-up DSL** picks up `context "..."`,
  `allow-hint "..."`, `ask-hint "..."` directives alongside existing
  rules. Hints stack across the chain; same git-repo-root trust boundary
  as rules.
- **`yolonot classifier`** command: `defaults` (built-in prompt + empty
  default lists as JSON), `config` (effective merged hints, `$defaults`
  expanded, plus the actual system prompt that will be sent), `review`
  (LLM-driven audit of custom hints).
- **`yolonot eval --with-hints`** flag opts the eval suite into using
  `BuildSystemPrompt(LoadConfig().Classifier, LoadHints())` instead of
  the raw `SystemPrompt` const. Off by default for reproducibility — the
  shipped suite scores stay machine-independent unless you ask
  otherwise. Useful for A/B testing whether a hint change actually
  improves classification.
- **`yolonot eval --metric risk`** grades the LLM's policy-neutral risk
  tier (`safe`/`low`/`moderate`/`high`/`critical`) against each case's
  `expected_risk` field instead of the `allow`/`ask` decision. Policy
  layers (profile, RiskMap, harness) don't affect this metric, so it
  isolates prompt-quality signal. Cases without `expected_risk` are
  skipped with a count; brownfield suites are skipped entirely.
- See [docs/prompt.md](docs/prompt.md) for the full
  schema, examples, and security notes.

### Changed

- **`yolonot suggest` bucketing for multiplex tools.** `normalizeCommand`
  now recognizes multiplex CLIs (`kubectl`, `docker`, `aws`, `gcloud`,
  `helm`, `git`, `npm`, `gh`, `terraform`, …) and buckets by
  `<tool> <verb> [<resource>]` instead of the first 3 tokens. Previously
  commands like `kubectl --context prod-X delete deployment app` and
  `kubectl --context prod-X get pods` bucketed together under
  `kubectl --context prod-X`, where any glob rule would either
  auto-allow destructive ops or block legitimate reads. Now they split
  into `kubectl delete deployment` and `kubectl get pods`, each with
  appropriate rule suggestions. Also strips transparent wrappers
  (`sudo`, `rtk`, `time`, `nohup`, ENV-prefix) so wrapper-prefixed runs
  don't fragment buckets.
- **`yolonot suggest` now offers hint suggestions.** Two new TUI
  options propose `allow-hint`/`ask-hint` prose for the pattern in
  addition to the existing `allow-cmd`/`deny-cmd`/`ask-cmd` globs.
  Useful for buckets where a glob would be too broad or too narrow —
  prose describes risk-class boundaries that the LLM can interpret.
- `Config.Classifier` is now an object; the legacy string form
  (`"classifier": "llm"`) still loads and round-trips as a string, so
  existing configs are unaffected. With no hints set, the system prompt
  sent to the model is byte-equal to prior releases — locked in by test.


## [0.14.0] — 2026-05-07

### Added

- **`yolonot upgrade` auto-refreshes skill bundles.** After a successful
  `go install`, every installed harness has its `SKILL.md` (or equivalent)
  re-written from the new binary's embedded copy. Hooks/`settings.json`
  are intentionally not touched — that remains a deliberate `yolonot install`.
- **`yolonot install --skill-only`** (hidden flag): refresh skill files
  without touching hook wiring or data dirs. Useful for SKILL.md iteration.

### Changed

- `yolonot install` post-text now nudges first-time users (no
  `~/.yolonot/rules` and no provider configured) toward `yolonot setup`
  instead of telling everyone to run `init` and `provider` separately.

## [0.13.0] — 2026-05-07

### Added

- **Risk profiles.** New `yolonot profile` command picks a named tier→action
  bundle in one shot instead of editing cells via `yolonot risk`. Built-ins:
  `fast` (allow everything reversible, deny only prod-breaking/irreversible —
  no ask prompts), `balanced` (default; matches prior shipped behavior),
  `strict`, `paranoid`. Custom profiles supported via
  `yolonot profile create <name> --base=<existing> [--<tier>=<action>...]`.
  Per-harness override available with `--harness=<h>`.
- Profiles use the canonical `{allow, ask, deny}` action set; harnesses
  without a real `ask` primitive (Codex, Cursor, OpenCode) translate at apply
  time so each harness's safety floor stays intact.
- `yolonot risk` output now shows the active profile per harness and
  labels per-cell provenance as `default | profile=<name> | config | env`.
- `yolonot` default status block now prints the active profile.
- **Per-session profile env pins.** `YOLONOT_PROFILE=<name>` (global) and
  `YOLONOT_<HARNESS>_PROFILE=<name>` (per-harness) override config for a
  single shell session. `yolonot profile` and `yolonot risk` surface them.
- **Mid-session profile pin.** `yolonot profile use <name> --session` writes
  a marker to `~/.yolonot/sessions/<id>.profile`, applying to the current
  Claude Code session without restart. Beats env + config; auto-cleared
  when the session ends. Reset with `yolonot profile reset --session`.
  `--session` self-resolves to the most-recent session when invoked from
  a shell without `CLAUDE_SESSION_ID` exported. `--session-id <id>` alone
  also implies session pin in `profile use|reset`.
- `yolonot profile` (bare) now prints full command reference inline so
  `create`/`delete`/`--session` are discoverable without docs.

### Changed

- `ResolveRiskMap` now layers the active profile between harness defaults
  and `risk_maps` config overrides. Existing per-cell overrides keep
  winning. Default profile is `balanced` and is locked by
  `TestBalancedProfile_MatchesClaudeGeminiDefaults` to match Claude/Gemini
  shipped defaults exactly — no behavior change for users on a default
  config. See [docs/risk-profiles.md](docs/risk-profiles.md).
- `CleanOldSessions` now sweeps `.profile` and `.paused` markers along with
  `.approved`/`.asked`/`.denied`. Pin files no longer leak past 24h.
- All session-file path builders (`sessionPath`, `pauseFile`,
  `sessionProfilePath`) now reject session IDs containing `..`, `/`, `\`,
  or non-token characters via `IsValidSessionID`. Closes a path-traversal
  class in `--session-id <hostile>` and harness env vars.

## [0.12.0] — 2026-04-21

### Added

- **Unified wrapper list across fast_allow + session.** Transparent command
  wrappers (`rtk`, `time`, `timeout`, `nice`, `nohup`, `strace`, `ltrace`,
  `command`, `builtin`) now live in a single source of truth
  (`fastallow.Wrappers()`). Users can extend the list via a new
  `"wrappers": [...]` field in `~/.yolonot/config.json` — additive, never
  replacing defaults. `rtk` moved into the default fast_allow wrapper set
  so `rtk ls` unwraps to `ls` and hits the fast-allow path instead of
  falling through to the LLM.
- **Symmetric session wrapper matching.** New
  `MatchesLineOrWrappedVariant` replaces the backward-only
  `ApprovedAsWrappedVariant`. Session `approved` / `denied` lookups now
  recognise wrapper equivalence in both directions: `rtk ls` ↔ `ls`,
  `nohup curl X` ↔ `curl X`. Approval laundering via non-wrapper prefixes
  (`echo curl evil.com`) is still rejected — only heads in the wrapper
  list qualify. On a wrapped-variant match, the current command form is
  recorded so the next invocation hits the fast exact-match path.

## [0.11.1] — 2026-04-21

### Fixed

- **Cache GitHub latest-release lookup.** `checkForUpdate` (invoked on
  every bare `yolonot` status display) now caches the result at
  `~/.yolonot/update_check.json` with a 24h TTL. Without the cache, a user
  running the CLI more than 60 times per hour exhausts GitHub's
  unauthenticated rate limit and sees "GitHub API rate-limited this IP"
  on every invocation. Network/rate-limit errors cache an empty version
  so we back off for the full TTL instead of re-hammering the API.
  `yolonot upgrade` still bypasses the cache for explicit checks.

## [0.11.0] — 2026-04-21

### Added

- **Cursor adapter.** New harness adapter for Cursor / `cursor-agent` CLI
  (Cursor 1.7+). Installs into `~/.cursor/hooks.json` under
  `beforeShellExecution` / `afterShellExecution`. Install with
  `yolonot install --harness cursor` or via `yolonot install --all`. The
  same `hooks.json` governs the `cursor-agent` CLI, so no separate install.
  Session id arrives on stdin as `conversation_id`; override with
  `YOLONOT_CURSOR_SESSION_ID` for shell CLI commands.
  **Caveat:** Cursor's schema accepts `ask` but does not enforce it (no TUI
  prompt fires and the hook is re-invoked before the user can respond).
  yolonot treats Cursor as deny-only, same class as Codex/OpenCode —
  moderate-risk commands passthrough to Cursor's own permission UI;
  high/critical escalate to deny. Tune via `yolonot risk cursor`.

## [0.10.0] — 2026-04-20

### Security — classifier-bypass fixes (SECURITY)

Multiple classifier-bypass findings from an internal security audit. Every
bypass below was confirmed live against the prior binary and is corrected
in this release. Users on ≤0.9.1 should upgrade.

- **Fast-allow: drop `git submodule foreach`.** `foreach` takes a shell
  command and runs it in each submodule — git's documented escape hatch
  into the shell. Previously marked "read-only"; now falls through to the
  LLM/user layer. (F-14)
- **Fast-allow: drop macOS `security` credential-read subcommands.**
  `dump-keychain`, `find-generic-password`, `find-internet-password`,
  `find-key`, `find-certificate`, `find-identity`, `show-keychain-info`,
  `get-identity-preference`, `dump-trust-settings` removed from the safe
  list. With `-g` / `-d` they print secrets in cleartext; not safe. (F-20)
- **Fast-allow: reject `awk` programs with `| getline`.** The `"cmd" |
  getline` form opens a shell pipeline from inside awk (equivalent to
  `system()`). Previously approved as "read-only". (F-18)
- **Fast-allow: detect `sed` alternative-delimiter exec flag.**
  `sed 's|…|…|e'` and `sed 's#…#…#e'` were approved because
  `sedHasExecuteCommand` only matched `/e` suffixes. Now honors any
  delimiter via `findLastSedDelimiter`. (F-19)
- **Fast-allow: reject `env VAR=value cmd` when VAR is dangerous.**
  `envHandler` now mirrors `isSafeAssign`'s check against
  `dangerousEnvNames` and the `GIT_CONFIG_*` prefix, so
  `env GIT_SSH_COMMAND='…' git fetch` no longer fast-allows. (F-05)
- **Fast-allow: shell `-c` no longer approves `-lc` / `-ic` / `--login`
  / `--rcfile` / `--init-file` / `--posix`.** Login/interactive shells
  source rc files before the `-c` string runs. (F-06)
- **Rules layer: `hasChainOperator` rewritten as AST walk.** The prior
  character scanner missed lone `&` (background operator), `||`-
  adjacent forms, process substitution `<(…)` / `>(…)`, and multi-
  statement `;`. Now parses with `mvdan.cc/sh` and rejects any
  `BinaryCmd`, `CmdSubst`, `ProcSubst`, backgrounded `Stmt`, or non-
  `2>&1` redirect. Legacy character-scan remains as a fail-closed
  fallback when the parser rejects the input. (F-01, F-21)
- **LLM client: scheme + loopback host validation on `LLM_URL`.**
  Rejects `file://`, `gopher://`, and plain `http://` to non-loopback
  hosts. Prevents SSRF / exfiltration via a malicious `LLM_URL`. (F-04)
- **LLM client: response body capped at 1 MiB.** Prior `io.ReadAll`
  with no `io.LimitReader` would OOM the hook on a malicious provider
  response and fall through to the host's native permission layer.
  (F-03)
- **LLM prompt: script-file reader restricted to project root + secret
  scrubbing.** `BuildAnalyzePrompt` previously read any
  `[...].py|.sh|...` path from the command and shipped the first 100
  lines to the provider. Now requires the path to resolve inside the
  current cwd subtree (EvalSymlinks) and redacts lines matching
  common secret patterns before inclusion. (F-09)
- **OpenCode plugin: fail closed.** `harness_opencode_plugin.ts` now
  returns `{decision:"deny"}` on hook crash/timeout/JSON-parse error
  instead of `{decision:"allow"}`. Prevents one transient failure from
  turning into a full bypass for the rest of the session. (F-22)
- **`~/.yolonot/decisions.jsonl` and `config.json` perms.** Apply
  `os.Chmod(path, 0600)` after every write to repair legacy 0644 files
  that pre-date the current default. Cache directory created 0700
  instead of 0755. Decision log frequently contains inline secrets
  (`Bearer sk-…`, `postgres://user:pass@…`). (Secrets-audit Highs)
- **Atomic settings writes + symlink rejection.** All harness adapters
  (Claude, Gemini, Codex, OpenCode) now write settings/plugin files via
  a same-dir tempfile + rename, refusing to overwrite if the target is
  a pre-existing symlink. Prevents a TOCTOU redirect of writes to
  `~/.claude/settings.json`, `~/.gemini/settings.json`,
  `~/.codex/hooks.json`, or `~/.config/opencode/plugin/yolonot.ts`.
  Same helper used for `~/.yolonot/config.json`. (F-10)
- **API key no longer persisted to disk.** `SaveConfig` scrubs
  `Provider.APIKey` before serialisation; the TUI now prints
  `export <ENV_VAR>=…` instructions instead of writing the key to
  `~/.yolonot/config.json`. Keys entered via TUI are used only for the
  current process's connection-test LLM call. (Secrets-audit Medium)
- **`findRepoRoot` depth cap (64).** Prevents AI-controlled deep `cwd`
  values from DoS'ing the hook with thousands of `os.Stat` lookups.
  (F-08)
- **`.yolonot` walk-up: reject symlinks.** `os.Lstat` instead of
  `os.Stat`; rule files that are symlinks are ignored. Prevents
  attacker-planted symlinks pointing at permissive rule bodies. (F-23)

### Other

- **Go toolchain** pinned to `go1.26.2` (`toolchain` directive).
  Resolves 8 symbol-reachable stdlib CVEs: GO-2026-4870 (TLS-DoS),
  GO-2026-4866 / 4599 / 4600 (x509 auth-bypass / panic), GO-2026-4947
  / 4946 (x509 DoS), GO-2026-4601 (net/url IPv6), GO-2026-4602
  (os.ReadDir Root).
- **CI: `test.yml` permissions block.** Declares `contents: read`
  explicitly rather than inheriting repo default.
- **`mvdan.cc/sh/v3`** promoted from indirect → direct require
  (now used by the rules-layer AST walker).
- **`.dippy` removed from git tracking** (`git rm --cached`).

## [0.9.1] — 2026-04-20

### Changed — Internal
- **Package split.** Moved all CLI logic from root `package main` into
  `internal/yolonot`; bash-AST allowlist into `internal/fastallow` (public
  API: `IsLocallySafe`, `IsLocallySafeWith`); fnmatch helper into
  `internal/glob` (public API: `Match`). Root now contains only a thin
  `main.go` shim calling `yolonot.Run()` — `go install
  github.com/sezaakgun/yolonot@latest` unchanged. goreleaser ldflag target
  is now `-X github.com/sezaakgun/yolonot/internal/yolonot.Version=...`.
- **`dippy_parity_test.go`** shrunk from 6157 lines to 121; 5897 cases
  extracted to `internal/fastallow/testdata/dippy_parity.jsonl`.
- **README** rewritten as a ~80-line index pointing at a new `docs/` folder
  (how-it-works, commands, rules, pre-check, risk-tiers, providers,
  harnesses, analytics, eval, architecture).

## [0.9.0] — 2026-04-20

### Added
- **Multi-harness support.** yolonot now runs behind a `Harness` interface with
  adapters for Claude Code (flagship), Codex CLI, OpenCode, and Gemini CLI.
  Each adapter owns its own settings path, hook wire format, session-env
  convention, and default risk-tier → action map.
- **`PostInstallNotes()`** on the `Harness` interface. `yolonot install` now
  prints per-harness caveats after the install summary — e.g. Gemini's
  `--yolo` requirement (auto-suppressed when `general.defaultApprovalMode ==
  "yolo"` is already set), Codex's `[features] codex_hooks = true` flag, and
  both Codex / OpenCode's missing `ask` primitive.
- **Per-harness risk map overrides.** `yolonot risk <harness> <tier> <action>`
  lets users override defaults per-cell; env vars
  `YOLONOT_<HARNESS>_RISK_<TIER>` win at runtime.
- **Embedded OpenCode plugin** (`harness_opencode_plugin.ts`) installed to
  `~/.config/opencode/plugin/yolonot.ts` via `//go:embed`. Uses the named
  export form (`export const YolonotPlugin`) required by OpenCode 1.4.3+.
- **Contributing guide: "Adding a Harness" section** with the full interface
  checklist and test expectations.

### Changed
- **LLM fallback is now harness-aware.** When the LLM is unreachable or its
  response fails to parse, yolonot no longer emits Claude-shaped JSON
  directly — the response routes through the active harness's
  `FormatHookResponse`. Claude keeps its systemMessage banner; Codex / Gemini
  return empty stdout so the host's native permission engine takes over.
- **OpenCode's moderate-risk default is now explicit `allow`** (was
  `passthrough`). Since OpenCode's plugin treats empty stdout as allow,
  passthrough was silently promoting moderate → allow; the explicit mapping
  keeps the effective behavior but makes it legible in config dumps and
  guarded by a regression test.
- **README tagline** broadened from "Smart auto-mode for Claude Code" to
  cover all supported hosts; Claude Code remains the flagship integration.

### Fixed
- **Data race on the harness registry.** `registeredHarnesses` is now guarded
  by `sync.RWMutex`; `Harnesses()` returns a snapshot copy so callers can
  iterate without holding the lock.
- **Malformed stdin no longer silently skips the classifier.** Every adapter's
  `ParseHookInput` now surfaces JSON errors to the caller instead of
  returning a zero-value payload that the empty-`hook_event_name` guard
  would drop.
- **Wrapper-aware session approvals.** When a co-installed PreToolUse hook
  (e.g. `rtk`) rewrites a command via `hookSpecificOutput.updatedInput`
  between yolonot's ask and actual execution, the post-exec approval used
  to land on the rewritten form while `.asked` still held the original —
  the ask-not-approved inference then wrote a false `session_deny` on the
  next bare invocation. yolonot now recognizes `<wrapper> ... <command>`
  lines in `.approved` (wrapper allowlist, currently just `rtk`) before
  inferring rejection, and records the plain form for a fast future exact
  match. Allowlist prevents approval-laundering via trailing-text
  substrings (`echo curl evil.com` does not approve `curl evil.com`).
- Rule priority, banner format, pause/disable semantics — see `git log
  0d949be` for the Claude-specific details from v0.8.x.

## [0.8.0] — 2026-03

### Added
- `fast-allow` sentinel — built-in Go bash parser in the pre-check chain;
  short-circuits read-only commands without an LLM call.
- Project-scoped sessions — session files now suffixed with a hash of the git
  root (or cwd) so a command approved in project A is not auto-approved in
  project B.
- Multiplex-tool flag hardening — `git -c`, `docker --config`,
  `kubectl --kubeconfig`, `helm --kube-apiserver`, `aws --ca-bundle`, `npm
  --userconfig` / `--globalconfig` reject the fast-path (they can execute
  arbitrary code).

## Earlier releases

See `git log --oneline` for the full history before multi-harness support
landed. Notable milestones:

- **v0.7.x** — `yolonot check`, `yolonot stats`, threshold tuning, hardening.
- **v0.6.x** — quiet mode, verbose flag, pre-check branding, LLM short field.
- **v0.5.x** — pause/resume commands, `YOLONOT_DISABLED` env var,
  `--session-id` flag.
- **v0.4.x** — self-update via `yolonot upgrade`, smart command matching,
  Claude subscription as LLM provider.
- **v0.3.x** — Go rewrite from the original Python prototype; chain-aware
  rules, TUI, eval runner.
