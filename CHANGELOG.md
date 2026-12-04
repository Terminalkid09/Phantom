# Changelog

All notable changes to Phantom.

---

## [3.0.1] — 2026-12-04

Patch release for the desktop client. The 3.0.0 installers could ship a
backend that exits on launch, and the error screen could not say why.

### Fixed

- **The packaged backend now starts, or the app says exactly what is
  missing.** The 3.0.0 desktop package could be assembled without
  `app.asar`, `python3XX.dll` and `base_library.zip`; Electron then spawned a
  backend that died with the PyInstaller message `Failed to load Python DLL`. A
  packaged build now checks the interpreter DLL and `base_library.zip` before
  spawning, keeps the backend stderr in `%APPDATA%\phantom-electron\backend.log`,
  shows the real cause in the UI, and offers **Restart backend** instead of a
  dead `Retry` that only reloaded the page.
- **A backend timeout is no longer cached.** The first Windows launch can spend
  tens of seconds in an antivirus scan of the fresh backend; the old readiness
  promise cached a single `false` and every later request failed with `API
  disconnected` for the rest of the session. The wait is now 45 s and a timeout
  is retried on the next request.
- **The install endpoint validates the tool name.** The name was interpolated
  into a `shell=True` command line, so `../x` reached `apt-get install` and a
  name containing a shell metacharacter would have been executed. Only plain
  package names are accepted now (`nmap`, `python3-pip`, `Insecure.Nmap`).
- **Windows installs honour `winget` and `scoop`.** The registry emits `winget
  install …` for Windows-only tools, but the installer only understood
  apt/choco/pip and fell back to `pip install nmap` — a package that does not
  exist. The advertised manager is now the one that runs.
- **A preflight refusal names its cause in the event stream.** Auto-mode
  correctly refused an unscoped run, but the Electron panel only saw "blocked
  before start (prerequisite missing)" with `missing: []`; the reason and the
  remedy stayed on backend stdout. They are now an `error` event, and an error
  without a capability no longer renders as `[ERROR] None: …`.

- **The mTLS certificate chain is complete.** OpenSSL 3.x (Python 3.13 on
  Windows) aborts the handshake with "Missing Authority Key Identifier"
  and "Path length given without key usage keyCertSign". The CA now
  carries a SubjectKeyIdentifier and a KeyUsage with keyCertSign, the
  server and client certificates carry an AuthorityKeyIdentifier
  matching the CA SKI plus their own SubjectKeyIdentifier, and
  on-disk server certificates without an AKI are regenerated from
  the same CA.

### Release engineering

- Desktop targets: NSIS `.exe` and MSI `.msi` on Windows, `.dmg` on macOS,
  `.AppImage` and `.deb` on Linux. The release workflow smoke-tests the built
  backend, verifies that the installer contains `app.asar` and a complete
  PyInstaller runtime, and publishes `SHA256SUMS.txt` next to the assets.
- The Windows MSI uses a stable `upgradeCode` (`68A030CF-F400-5257-B838-1821F7E1C747`)
  so a 3.0.1 install upgrades 3.0.0 instead of sitting beside it.

---

## [3.0.0] — 2026-11-13

Release cut from the audit of 5 Nov 2026 and completed with the verification
recorded through 13 Nov 2026. Every entry below has a measurement behind it;
the ones that were not measured are named as such.

### Security

- **The staging channel no longer executes unverified bytes.** The Windows PIC
  stager set `ServerCertificateValidationCallback={$true}` before the download
  and then mapped the result in memory: any certificate was accepted, so a MITM
  of the staging hop was code execution. It now pins the SHA-1 thumbprints of
  the C2's own certificates (`builder._stager_cert_pin_statement`), keeping the
  self-signed workflow and rejecting everything else.
- **Last shell-string execution removed** from the delivery path: the RCE
  upload payload built `os.system('(echo … | base64 -d | sh)')`; it now uses an
  argv `subprocess.Popen` with `start_new_session`, same bytes on the target.
- Lab admin token reads `ADMIN_TOKEN` instead of carrying a literal.

### OSINT: page furniture is not a person

- Measured defect: a personal handle came back as `platform=telegram
  bio=Fast._Secure._Powerful.` — Telegram's own tagline, attributed to the
  target. `is_platform_boilerplate()` now drops it before it can become a bio
  or a link.
- `profile_recon` returns `(False, [])` when a pass produced no evidence; the
  old `(True, [])` made "no account" indistinguishable from "nothing found".
- `correlate_accounts()` is wired into the pass: a link is stated only with the
  field that proves it (avatar hash, or a genuinely shared bio), otherwise the
  verdict is `unknown` with the reason.

### AI: measured instead of assumed

- The benchmark now **consults** the AI layer and records `consulted` and
  `changed_decisions`, so a run with `--ai integrated` can no longer be
  silently identical to `--ai off`. When the layer is never consulted the
  report says so and calls it a measurement gap.

### ML: the gate records what it compared against

- `manifest.baseline` carries `{kind, score, note}`. `--baseline production`
  scores a candidate against the deterministic production ordering, not the
  training heuristic; refused (exit 4) when no ordering exists, never a silent
  fallback.
- The production corpus is stamped with `deterministic_rank` (28/28 rows),
  computed by calling the runtime scorer. The gate thresholds are unchanged.

### Beacon and delivery

- Client certificate key is bound to the context before the handshake
  (`CERT_KEY_CONTEXT_PROP_ID` after `CryptAcquireCertificatePrivateKey`) — the
  measured `GLE=12018` path. Windows PE and Linux ELF both build.
- The stager keeps the host alive after the in-memory thread starts, and the
  payload XOR went from a per-byte pipeline (>90 s bootstrap) to an index loop
  (~6 s).

### Operations

- `phantom --doctor` counts installed tools from **one** authority and reports
  `host` vs `wsl`: `7/20 installed (host 3, wsl 4)`. The previous double count
  could contradict itself.
- Persisted C2 state is bounded (200 beacons / 2000 tasks / 2000 results,
  oldest by `last_seen`) with `compacted()`/`stats()` reporting the drops.
- Every declared automation phase is mapped to the module that really
  implements it (`phases.IMPLEMENTATIONS`); `unimplemented_phases()` names the
  rest instead of leaving the layer looking covered.
- First monolith extraction: target resolution moved to
  `guidance/target_kit.py`, telemetry helpers to `agent_telemetry.py`, with
  re-exports so no call site changes.
- CI: `numpy` added to the pinned dev set, the Windows compiler-bootstrap tests
  scoped to Windows with a stated reason, pip wheel cache and quieter pytest
  output.

### Not claimed

- The beacon check-in is verified in the lab and reported on the operator's
  Windows endpoint; it has not been re-observed on a clean machine for every
  platform in this cycle.
- `--ai integrated` is consulted and records changed decisions, but no
  benchmark has demonstrated improved outcomes on a real target.
- The phishing chain has never been exercised end-to-end; see
  `docs/PHISHING_STATUS.md` for what works, what needs credentials and what is
  absent.

### Detailed development log (2026-10-21 – 2026-11-12)

The entries below are the audit trail from the 3.0.0 development cycle. They
record the verification, defects and fixes behind the release summary above.

#### Release validation: the red CI was a test leak — 2026-11-12

- **The red CI was one test-isolation defect, not a product regression.** The
  autouse fixture in `tests/test_executor.py` patched global `shutil.which` to
  `/usr/bin/tool`; a nested `monkeypatch` was restored after the fixture and
  left that fake path active for later files. Those files then tried to execute
  it, or believed `nmap` was present, and failed only in the full run. The
  fixture now replaces only the executor's view of `shutil`; the test that
  launches external binaries is marked `integration_tool` and runs in the job
  that installs `nmap`. This is test-only (`0ed35b0`).
- **Search selects the beacon it actually found.** The endpoint now returns
  the full `beacon_id`; the palette used to scrape a hex id from the label with
  `/([a-f0-9]+)/i`, which matched `Beac` inside the word `Beacon` (`94c3b00`).
- **The command reference no longer calls `screenshot` Windows-only.** Linux
  and Android have POSIX paths and macOS degrades; the generated page now says
  so (`decd7cf`).
- **Measured state.** Local Windows suite: **6595 passed, 5 skipped, 115
  subtests, 508.91 s**. GitHub CI run `43265195253` at `decd7cf`: **success,
  21/21 jobs**, including the 3.10/3.11/3.12 unit legs, Electron build, C2,
  beacon smoke on Windows/Linux/macOS/Android, security, Docker and
  integration-tools. The only annotation is the existing Node 20 deprecation
  warning on pinned actions.

#### Persistence: the auto-mode command was truncated at the first newline — 2026-11-12

- **Auto-mode was not skipping `persistence_install`; the beacon was failing
  it.** The lab chain recorded `persistence = fail` while the C2's native
  `persist` task on the same host reported success. The target's answer was
  `sh: 1: Syntax error: Unterminated quoted string`: the Linux builder ships a
  systemd unit with real newlines inside single quotes, and the beacon's
  `shell` / `exec` / `run` dispatcher read its argument with `std::getline`,
  which stops at the first newline. `sh -c` then received an unterminated
  quote. The dispatcher now takes the whole argument (`command_line.h`),
  covered by a compiled-and-run test (`tests/test_beacon_command_line.py`).
  Re-run of the same lab chain: **`beacon=True persistence=True creds=2
  actions=4`, goal `deliver` reached in 41 s** (`B-975383D9360DB20A`).
- **Release docs reconciled.** [`docs/RELEASE_STATUS.md`](docs/RELEASE_STATUS.md)
  is now the single current status page, separating compiled / lab / endpoint /
  reported evidence. `ROADMAP.md` and `Action_Plan_2026-10-31.md` carry a
  prominent banner and are listed as historical in `docs/README.md`, so their
  open items can no longer be read as today's state. The README counts (test
  files, API routes) were updated, and the SmartScreen limitation is now stated
  next to the installers.
- **Distribution hardening.** `install/install.ps1` validates the extracted
  archive before removing the existing install, so a truncated download cannot
  leave the operator with neither version. The Electron release workflow builds
  the backend against `constraints.txt` — the version set the suite was verified
  against — instead of resolving the `>=` floors on release day.

#### Review verification: seven warnings were nineteen — 2026-11-08

- **The review was checked claim by claim, not accepted.** The previous `dev`
  head (`3d2810d`) had a green GitHub CI (run `42376614153`, 21/21 jobs); model
  integrity reported `checked:1, failures:[]`; the 12-scenario benchmark was
  PASS (87.5% reachable, 100% honest, 0 false positives, 0 forbidden); and
  `utils/tunnel.py` did pin the cloudflared SHA. The count of invalid escape
  sequences was wrong: they were **19, not 7** (the shell usage line, the
  defender docstring, one exploit test and 8+8 in the two real-deploy test
  modules), because Python 3.10 reports them as `DeprecationWarning` rather
  than the `SyntaxWarning` seen on 3.12. All are fixed, and
  `tests/test_source_hygiene.py` now compiles `phantom/`, `tests/`, `scripts/`
  and `training/` and fails on any invalid escape on 3.10 too.
- **`C2Server.stop()` leaked a coroutine when the loop was already gone.** The
  cleanup coroutine was created before `run_coroutine_threadsafe` could accept
  it; a stopped loop raised and left it unawaited (the `test_aitm.py` warning).
  The coroutine is now built only on a running loop, closed if scheduling still
  fails, and covered by `tests/test_c2_stop_cleanup.py`.
- **The mobile probe could not see the surface it exists to find.** It
  hardcoded `http://` and dropped the target's own port, so the lab MDM on
  `127.0.0.1:8443` produced zero findings; on Windows its `&`-joined records,
  single quotes and `/dev/null` produced an unparseable line, and the MDM
  fingerprint used a POSIX `for … do … done` that cmd.exe cannot parse. The
  adapter now builds up to four candidate base URLs from the target and the
  scanned services, chooses TLS by port (443/8443/9443/10443), writes explicit
  curl commands with the platform's null device and `;` record separator, and
  sends both an iOS and an Android user agent. The lab phone smoke is 19/19;
  both capabilities get a 90 s budget.
- **The arbiter line hid an abstention.** `0 accepted / 0 rejected / 0 changed`
  read as agreement even when the model was never asked, while telemetry named
  a missing `planner` manifest. The line now reports `asked / proposal(s) /
  accepted / rejected / changed / abstained`, and the factory's fallback
  notice names the actual phase.
- **An order-dependent CI failure was a test leak, not a product bug.** The
  Python 3.11 GitHub job ran `test_enterprise_kb_fields_accessible` after a
  test that applied a `.pm` bundle to the global `session` without restoring
  its knowledge base, so it saw `{'creds_found': [], 'os_info': {},
  'target_type': None}` and reported the enterprise fields missing; 3.10 and
  3.12 happened to distribute the tests differently and passed. The suite-wide
  fixture in `tests/conftest.py` now snapshots and restores
  `session.knowledge_base` around every test, the same order-independence rule
  already used for the process-wide server singletons. The assertion was not
  weakened.
- **The local CI was not the GitHub CI.** `scripts/ci_local.py` used `-n auto`:
  16 workers on this box against the four-core `ubuntu-latest` runner. Two
  real agent tests take ~110 s each, so under that load they crossed the 120 s
  global timeout, pytest-timeout killed their workers, and the run reported
  five failures (three as crashes) that all passed serially. The runner now
  uses `-n 4`; the two agent tests have an explicit 240 s per-test bound; the
  POSIX stager watchdog is 60 s; the PoC fixture gets 30 s; and the beacon
  matrix lists tracked headers with one `git ls-files` instead of ~90. Final
  local run: **12 jobs, 24 steps, 0 failed, 731 s**.

##### Measured end-to-end on 2026-11-08

- Lab phone: `scripts/lab_phone_smoke.py` 19/19; the web lab lockout returns
  `429` with `Retry-After: 59` on the fifth attempt.
- `--auto 127.0.0.1:8443 --goal mobile --ai off`: goal reached in 19 s, two
  actions, `simplemdm` and both platform user agents observed.
- The same run with `--ai integrated`, BEFORE the planner ranker below: goal
  reached, arbiter line `2 asked / 0 proposal(s) / 0 accepted / 0 rejected /
  0 changed / 6 abstained`, telemetry `failed: integrated: no promoted manifest
  for phase 'planner'`. The next section replaces that result.
- `--auto 127.0.0.1 --goal deliver` with `--ai off` and `--ai integrated`, also
  before the ranker: both `partial (goal not reached)` because nmap/masscan/nc
  are absent; the integrated run said `3 asked / 0 proposal(s) / 18 abstained`
  instead of pretending to differ from `--ai off`.
- Full suite: **6446 passed, 6 skipped, 16 warnings, 115 subtests, 380.43 s**.

#### OSINT: interaction traces, secondary handles and two live defects — 2026-11-08

- **The live OSINT path was reading nothing.** `_fetch_ex` used
  `@@PHANTOM_STATUS@@` as its `curl -w` sentinel; curl treats `-w @file` as
  "read the format from this file" and exited 26 before the request. Every
  fetch returned an empty body, and a real `github.com/torvalds` profile was
  voted `unknown`. The sentinel no longer starts with `@`; a regression test
  pins it and a live run now returns `state=public conf=1.00` with the real bio
  and avatar.
- **A readable avatar aborted the whole pass.** `_mine_graph` passed the
  decoded text from `_fetch` straight to `hashlib.md5`, raising "Strings must
  be encoded before hashing" the moment an avatar was actually fetched. It is
  encoded once and the same bytes feed the perceptual hash; the failure is
  covered by a test.
- **Comment authors are first-class now.** The old miner scanned comment TEXT
  for `@handles`, so the person who wrote the comment was invisible. New
  `_comment_traces()` reads the structured author (`owner.username`,
  `user.unique_id`, Reddit `author`) and yields three separate pivots:
  **TRACE** (the target commented under another profile's post),
  **MENTION** (an author named the target) and **CO_COMMENTER** (a person who
  also comments on the target's page). They flow through the social
  interpreter into `account_link` findings and the graph edges
  `commented_on` / `mentioned_by` / `co_commented`; none is an identity proof.
- **Dork hits became secondary-account candidates.** A profile URL is reduced
  to `(platform, handle)` (`linkedin.com/in/x`, `reddit.com/user/x`,
  `github.com/x/repo`) and emitted as `ACCOUNT_LINK ... dork_profile_url`;
  content paths (`/p/`, `/popular/`, `/status/`, TikTok `/@user/video/...`)
  are rejected. A handle variant is scored as a weak 0.25 signal by the same
  identity model instead of the old hard-coded 0.55, so a namesake cannot
  become a probable account from the handle alone.
- **GitHub page chrome polluted the graph.** `@github` and 12-character asset
  hashes were entering as `TAGGED_IN` people. Platform names and hex ids are
  rejected by `_is_real_handle`.
- **Tool management used two resolvers.** `ToolRunner._require_tool` called
  `shutil.which` directly while the rest of Phantom resolves aliases + WSL;
  on a Windows box whose netcat is in Kali, the listener path reported the tool
  missing even though the executor could run it. It now falls back to
  `ToolRegistry`; `setup` also counts `impacket-GetNPUsers` as satisfying
  `GetNPUsers.py` instead of reinstalling the AD package.
- **HID verification:** all 335 HID tests pass; a real Leonardo sketch was
  generated (115 lines, IT layout, 6.76 s typing budget). The flash path
  correctly refuses to guess: COM3/COM4 expose no board descriptor, so it
  reports that a port and FQBN/board id are required. Physical upload remains
  unverified until a board is identified — the build and API paths are.

#### The planner ranker is real, promoted and consulted — 2026-11-08

- **The missing model was a DATA gap, not a wiring gap.** The old probe fitted
  the `exploit` question (access ids) and produced `ssh_banner +0.98`; the
  planner asks about capability ids with goal/profile/noise context. New
  `training/planner_vocab.py` generates 60 rows from the REAL capability table
  and `_FACT_SOURCES`, in the planner's vocabulary, with a declared rubric
  (control > information, passive under stealth/noise, goal-relevant effects,
  already-held facts worth less) and the static reverse index as the recorded
  baseline.
- **Promotion, measured on a holdout the model never trained on:**
  `training/planner_ranker.py` trains a pairwise linear model over 34 rows and
  measures 26: NDCG **0.9945 vs 0.8854**, delta **+0.1091**, bootstrap CI
  **[+0.0792, +0.1379]** -> `promote`. The manifest is
  `models/planner/planner-2026-11-08/manifest.json` (sha256 verified by the
  registry). Features live once in
  `phantom/automation/ai/planner_features.py`; the runtime `LinearRanker` now
  reads the model's own `context_keys`, so a planner model is not forced
  through the exploit feature tuple.
- **The advisor now passes context per candidate.** `planning.propose` used
  `score(cid, {})` / `rank(ids)`, so every goal/profile/effect interaction was
  multiplied by zero; `for_engagement(self.wm)` also built the proposer before
  a run had a goal. The WorldModel carries `goal`/`profile`, stamped by the
  agent, and the advisor builds `planner_features.contexts(rows)`.
- **Live proof:** lab phone smoke 19/19; `--auto 127.0.0.1:8443 --goal mobile
  --ai integrated` reaches the goal in 20 s and the arbiter reports
  `2 asked / 3 proposal(s) / 6 accepted / 3 rejected / 0 changed / 0
  abstained` (the previous run reported `0 proposal(s)` and "no promoted
  manifest for phase 'planner'"). `--goal deliver` on the lab reports
  `3 asked / 6 proposal(s) / 24 accepted / 9 rejected / 0 changed`; it remains
  `partial` because nmap/masscan/nc are absent, not because the AI is silent.
- **Release check after the change:** `scripts/ci_local.py` -> 12 jobs,
  24 steps, 0 failed, 731 s; `docker-test` skipped (hadolint absent) and
  `integration-tools` skipped (nmap is installed only on the Linux runner).
  Electron `npm ci`, `lint`, `tsc --noEmit`, `vite build` and the renderer
  contract tests all pass.
- **Limits:** the corpus is declared, not a log of field outcomes. It proves
  the doctrine is learnable and the wiring is real; it does not prove field
  superiority. The next data step is outcome-labelled capability rows, not a
  larger rubric.

#### Shell and release checks found four real defects — 2026-11-08

- `coverage` printed the correct audit and then failed with `'str' object has
  no attribute 'ok'`: the verdict lives on `CoverageAudit`, not on the
  formatted string. The command now checks `result.ok`.
- `plan deliver` answered "Unknown goal" because `cmd_plan` carried a hard-coded
  set that had drifted from `GOAL_FACTS`; it now uses the goal table itself.
  The same command printed the backward chain as if it were execution order
  (`beacon_deploy` before the scan), so it now renders `reversed(plan.steps)`.
- `load-session nope` printed "not found" and then "loaded": `Session.load`
  returned `None` on both paths. It now raises `FileNotFoundError`, which the
  shell and the API already knew how to report.
- `electron/npm run lint` could never run: the script existed but `eslint`, its
  TypeScript parser/plugin and a config were absent. Added the devDependencies
  and `.eslintrc.cjs`; removed two stale Next.js `no-img-element` pragmas and
  an unnecessary regex escape. `lint`, `typecheck` and `build` now pass, as do
  the 12 renderer contract tests.

##### Not changed, deliberately

- No model was invented for mobile: the probe was made TLS-aware and
  cross-platform instead. The lab is protocol-level, not a real device; the
  deliver path was not re-run with nmap installed.

#### AI in the live run: measured, and what it is not — 2026-11-07

- **The two live runs are identical, and that is now stated instead of
  implied.** `--auto 127.0.0.1 --goal deliver` with `--ai off` and with
  `--ai integrated` both end `services=11, creds=2, 5 actions` on the lab.
  Reading the code, this is not a wiring accident of the kind fixed on
  2026-11-03: the auto-mode planner (`automation/planner.py`,
  `brain/plan_graph.py`, `brain/plan_arbiter.py`) contains no AI call at all —
  action selection is deterministic by design — and the promoted ranker is
  consulted by `exploit.sweep` and `social.engine` only.
- **Even on the list it is wired into, it cannot move this decision.** The
  benchmark reports `mean_scoreable_pct: 0.0` for every scenario: the model's
  vocabulary is service-fingerprint ids, while the planner asks about
  capability ids (`noncve:foothold:beacon:` and friends), so no weight
  applies and the honest answer is "no opinion". A second wire into the
  planner would change nothing until the training corpus speaks that
  vocabulary. Recorded here so the next session works on DATA, not on another
  call site.

#### The toolset that was there and was reported missing — 2026-11-07

- **A tool could be "missing" because of the ORDER it was asked about.**
  `_wsl_which` probed a distro once per tool, ~2 s each: a twenty-binary
  toolbelt spent the whole 20 s WSL budget and every tool asked for after that
  came back "unavailable". Live library, `--auto 127.0.0.1`: `scan_tcp` failed
  with `tool unavailable: nmap, masscan, nc` and the whole run collapsed to
  `0 services` on a lab whose ports answer. Three defects, all measured:
  `docker-desktop` (Docker's own utility distro, no toolset) was probed and
  ate 15.6 s of the budget; `wsl -e` started a Stopped Ubuntu (>10 s cold
  boot) before Kali was ever asked; and a NEGATIVE availability answer was
  memoised for the life of the process, so one slow cold start hid every tool
  for the rest of the run.
- The resolver now lists each distro's executables ONCE (`ls` over
  `/usr/bin /usr/sbin /bin /sbin /usr/local/bin`, ~2 s, 2775 names on Kali),
  caches that inventory in memory and in `data/cache/wsl_inventory.json` (6 h
  TTL, invalidated by `install <tool>`), skips Docker's distros, asks
  security distros first, and only falls back to `wsl -e` when there is no
  registered list. A negative availability answer expires after 60 s (max 3
  attempts) instead of being final. Measured after the fix: the toolbelt
  resolves nmap/hydra/msfconsole/nikto/gobuster in 2.6 s from the cache
  (18 s cold, budget left 12.7 s instead of exhausted).

#### The lab could not be seen by a normal scan — 2026-11-07

- The DMZ published only `2121/2222/8081`. A default sweep (`--top-ports
  1000`, what every real tool starts with) does not look at those, so
  auto-mode on this lab honestly reported `0 services` and the chain stopped
  at `curl_probe`. The compose file now ALSO maps the standard ports
  (`21:21`, `22:2222`, `80:8081`) while keeping the non-standard ones, which
  is what a target looks like. After it: `services=11`, `creds=2` (real
  `web_creds` success against the lab app), 13 hypotheses (8 confirmed),
  5 actions — and `scripts/live_benchmark.py` still PASSes (6 ports, 100%
  recall/identification, 0 false positives).

#### Windows: a redirect is not a reason to leave Windows — 2026-11-07

- **A binary that exists was reported as missing.**
  `execute_quiet('C:\\…\\python.exe -c "…" 2>/dev/null')` came back
  `returncode=127, stdout=''`: `_rewrite_wsl` consulted `_needs_posix_shell`
  BEFORE the native lookup, `2>/dev/null` matched, and the whole line — the
  `C:\…` path included — was handed to the Kali shell, where that path is not
  a program. The redirect is not a Linux-only construct here: the executor
  rewrites it to `2>NUL` on the next line (`_to_cmd_redirects`). Routing now
  resolves the tool FIRST; a native tool crosses over only for syntax Windows
  truly cannot express (`_needs_linux_shell`: a pipe into a POSIX filter,
  `$( )`, a backtick), which keeps the `curl … | head -12` fix from 2026-11-06
  intact. Two regression tests pin both directions
  (`tests/test_executor_wsl_bridge.py`).
- The three remaining failures in the full run were the harness, not the code:
  `wsl -d kali-linux` was wedged with `HCS_E_CONNECTION_TIMEOUT` (recovered
  with `wsl --shutdown`, no Phantom change), and two process-spawning tests
  failed only under `-n auto` contention and pass serially. Recorded here so a
  red run is not mistaken for a regression next time.

#### Supply chain: a model must be the bytes that were measured — 2026-11-06

- **The manifest's `sha256` was never computed by anything.** `models/exploit/
  ranker-2026-11-03/manifest.json` declared `ba9023a2…` while the artifact in
  git hashed `b7e3b978…`; `ModelRegistry` checked that the file EXISTED and
  nothing else, so a ranker edited after its evaluation kept being served as
  the promoted model and `trust_for('exploit')` kept granting `nudge`. The
  registry now reproduces the digest on load (`artifact_digest`, and
  `digest_problem` refuses a mismatch naming both values), `ai.linear.promoted`
  re-checks the exact file it is about to load, and `scripts/
  verify_model_integrity.py` is the build-time gate (new `model-integrity` CI
  job, stdlib-only, seconds long). A single-file ranker is hashed as bytes; an
  adapter directory as a deterministic tree (sorted relative path + size +
  bytes), so a renamed weight file cannot keep its digest.
- **The mismatch was a checkout artefact, not tampering — and that was worse.**
  `* text=auto` stored LF and checked out CRLF, so the same ranker was 5799
  bytes in git and 6002 on Windows: the digest depended on the host OS.
  `.gitattributes` now marks `models/** -text`, and `training/ranker.py`,
  `training/net.py`, `training/manifest.py` write with `newline="\n"`. The
  manifest was regenerated to the digest of the LF bytes, which is what both a
  Linux and a Windows clone now produce.
- **`training/train_lora.py` hashed ONE file of a multi-file adapter**
  (`adapter_model.safetensors`) while the runtime hashes the tree, so every
  promoted LoRA would have been refused. The trainer records `sha256_tree`; a
  test compares the trainer's scheme with the registry's on the same fixture,
  because two schemes that disagree are the same bug in a new place.
- **cloudflared is downloaded from a pinned release and verified.**
  `phantom/utils/tunnel.py` fetched `releases/latest/download/…` and accepted
  any bytes that were big enough and executable — a mutable dependency behind
  a check that proves nothing. It now pins `2026.10.7` and the per-asset
  SHA-256 of all five platforms (verified against the GitHub release API on
  2026-11-06), refuses an asset with no pin instead of trusting the network,
  and discards the download on a mismatch. Upgrading is a deliberate commit.

#### AI: the efficacy number was measuring a vocabulary mismatch — 2026-11-06

- **The benchmark invented its own candidate ids.** `services` became
  `ssh:22`, `beacon_deploy`, `creds:ssh`, while production emits
  `noncve:service:ssh:22`, `noncve:foothold:beacon:`, `noncve:creds:ssh:<user>`
  (`access._candidate_from_service`). Every per-id weight in the promoted
  ranker therefore scored zero here, so the advisor could not form an opinion
  and the report read "no disagreement" — a measurement error reported as a
  property of the model. The harness now uses the production vocabulary and
  publishes `mean_scoreable_pct` NEXT TO the agreement, so "0% scoreable"
  can never again be quoted as "the AI added nothing".
- **The answer key was inside the deterministic scores.** The truth move got
  0.9 and every other one 0.4, so `deterministic_pct` was 100% by
  construction and the comparison could show neither a win nor a loss. The
  rules now hold the discovery ORDER (a 5-point band, inside every trust
  level's inversion guard) and the advice is allowed to break the near-tie it
  exists for.
- `agreement` gained `ai_wins`, `ai_losses` and `neutral`: one win and one loss
  can cancel into "no change" while the two decisions were opposite.
- **The scripted runner answered `HTTP 200` on hosts with no web server.** The
  `curl` branch returned success for every URL, so a run could "confirm"
  `tcp/80` on a host that does not run it: the simulator, not the agent, was
  the source of that false positive, and no scenario could see it because every
  reachable one declared port 80. The port is read from the URL and the answer
  is `Connection refused` unless the ground truth declares `http`/`https`
  there. The new `ssh_only` scenario (SSH and nothing else, goal reachable)
  keeps it honest — it must win AND confirm no web service: 5 moves, goal
  reached, 0 false positives.
- The report carries the `model` block read from the MANIFEST (`eval`,
  `baseline`, `eval_gate`, `authority`, `authority_reason`), so a run states
  the efficacy the authority rests on instead of only whether the layer was
  asked.

#### Identity: two scorers for the same pair of accounts — 2026-11-06

- **`correlate_accounts` carried its own numbers**: a shared avatar hash was
  emitted at confidence **0.85**, contradicting the rule the rest of the code
  is built on (an avatar proves nothing alone = 0.40). The same pair could be
  "0.85 linked" in one line and `UNRELATED` in the `IDENTITY_CONF` marker next
  to it, and the first number is the one a report quotes. Correlation now goes
  through `identity_confidence.score_lead` for BOTH paths.
- **A bidirectional cross-link was downgraded to a one-way mention.**
  `from_primary` compared the candidate's handle against the RAW outbound
  strings, so `https://tiktok.com/@bob` never matched `bob` — and a profile's
  own link is exactly what `recon._outbound_of` collects. `_outbound_handles`
  normalises `@handle` and URL forms, which is the difference between
  `CONFIRMED` and `PROBABLE` on real evidence.
- **A generic bio scored as a strong signal.** Jaccard rates "student gamer"
  against "gamer student" at 1.0; `BIO_DISTINCTIVE_MIN` now requires two
  non-generic shared tokens before a bio similarity counts at all, and the
  raw similarity stays in the evidence for a human to judge.
- `tests/test_identity_precision.py` is the precision harness: a fixture of
  same-person and different-person pairs, asserting that no different-person
  pair reaches `CONFIRMED` and that the same-person pairs that SHOULD confirm
  still do. Precision is the metric that matters when a wrong answer means
  contacting a stranger.

#### Anomaly hunt: one process per probe — 2026-11-06

- `anomaly.curl_runner` spawned a `curl` subprocess for EVERY probe: a full
  hunt over one endpoint measured **90 s**, and under a loaded parallel test
  run the per-request timeout expired and the hunt reported no signal on a
  target that had one. It now uses a pooled keep-alive `requests` session
  (same `ProbeResult`, same never-raises contract, `verify=False` matching
  curl's `-k`, redirects left to requests so POST→GET still happens), with the
  subprocess kept as `_curl_subprocess_runner` — the fallback, and the
  reference the parity is contract-tested against.

#### Windows: a native first word is not a native command — 2026-11-06

- **Auto-mode executed nothing on this Windows host and said so.** Live run
  against the docker lab (`--auto 127.0.0.1 --goal deliver`): 4 actions, all
  the same `curl_probe`, all failed, `services=0`, outcome `partial`. The
  capability emits
  `echo ==CURLPROBE 21== & curl ... | head -12 & ...`; `curl.exe` IS on the
  Windows PATH, so `_rewrite_wsl` (which decided per TOOL) left the line
  native and cmd.exe has no `head`. `_needs_posix_shell` now routes a line
  through the distro shell (quoting-proof base64, the mechanism the
  sshpass path already used) when it contains a pipe into a POSIX filter,
  `2>/dev/null`, `$( )` or a backtick. `tasklist | findstr x`, `powershell -c`
  and `where nmap` stay native, pinned by `tests/test_executor_wsl_bridge.py`.
- **The rest of that failure was environmental, not Phantom.**
  `wsl -d kali-linux …` fails on this box with `WSL_E_CONNECTION_TIMEOUT`
  (both distros are Stopped and cannot be started), so the tool backend does
  not exist — a run in that state can only be honest about it, and it was
  (`partial`, beacon False, checkpoint and both reports written).

#### The lab's own FTP never started — 2026-11-06

- `lab/Dockerfile` wrote `PORT=YES` (not a vsftpd option; the real one is
  `port_enable`), so vsftpd rejected the config and exited before binding.
  The lab advertised anonymous FTP on 2121 and answered an empty banner;
  `docker exec phantom-lab-dmz pgrep -a vsftpd` found nothing. Fixed, with
  an explicit `listen_port=21` (the container publishes 2121:21).
- `scripts/live_benchmark.py` then measured the lab for real and PASSED:
  ftp/ssh/http identified from their own banners, 100% recall, 100%
  identification, Phantom's nmap parser 100%, 0 false positives on control
  ports. Three defects in the harness itself had to be fixed first:
  discovery read only `docker port` (Docker Desktop proxies the port while
  reporting no mapping, so the benchmark said SKIP with the lab up — it now
  falls back to `HostConfig.PortBindings`, and still TCP-probes every port
  before it counts); `recall` was `len(truth)/len(truth)`, i.e. 100% by
  construction (it is now confirmed / DECLARED, so a published port that
  does not answer is a failure); and `identify()` had no FTP branch, so a
  real FTP service was reported `unknown`.

#### CI and reproducibility — 2026-11-06

- `numpy` is pinned in `constraints.txt` (it was `>=1.26` in
  `requirements-dev.txt` and absent from the pinned set, which failed five
  trainer tests on the 3.12 leg).
- `README.md` states 439 test files (was 435, then 437 as two harnesses landed)
  and `docs/README.md` indexes `PHISHING_STATUS.md`, which existed but was
  unreachable from the index.
- `tests/test_threatintel.py::test_cache_dir_creation` was a shared-directory
  race: it asserted on `phantom/data/threatintel_cache`, which `clear_cache()`
  DELETES, so another xdist worker could remove it between the call and the
  assertion. It failed once in the full run and passed in isolation. The test
  now owns a temporary directory and patches `CACHE_DIR`, which is what it
  meant to check all along.
- New `model-integrity` CI job (see above); `docs/AutoModeBenchmark.md`
  documents what the agreement numbers do and do not prove, including the
  scoreable-coverage column.

#### AI: from "authority" to an effect you can measure — 2026-11-03

- **The model was never in the decision path.** `next_moves.rank_next_moves`
  is the single ranked list behind `run <n>`, `suggest` and the auto-mode move
  order, and it contained no AI code: the trained advisor was reachable only
  from `exploit sweep`. That is why `--ai integrated` produced the same lab
  result as no AI — not because the model was bad, because it was not called.
  The engine now asks the advisor after its deterministic sort, records the
  outcome on the ranking (`ai: {applied, level, model, changed}`) and prints
  one dim line when the model actually moved something. At `observe` (the
  default) the advisor is not called at all and the order is byte-identical.
- **Nothing could ever be promoted, by construction.** The gate demanded 20
  rows and the 23-row production corpus leaves 8 in the holdout, so every
  model was rejected on `n=8 < min_rows=20`. `training.ranker` gained
  `--eval auto|holdout|cv`: grouped k-fold over the whole corpus gives every
  row exactly one OUT-OF-FOLD prediction (the group is the target's payload,
  so a target is never fitted and validated at once) and the same floor and
  bootstrap CI now apply to the pooled rows. `auto` keeps the holdout
  whenever it is big enough.
- **Large-gap authority now needs more than the bare floor.** The first model
  promoted by grouped CV earned `decide` (±35 points, 5 positions) on 23
  generated rows, because its delta was 97% of the headroom. Below twice the
  row floor the ladder caps at `nudge` (±12 points, 2 positions) and says
  which rule refused it. The promoted manifest records HOW it was measured
  (`measurement: {mode, rows, folds}`), so a report cannot mistake a small-n
  CV verdict for a held-out one.
- **`models/exploit/ranker-2026-11-03-prodcv`** is the first model installed
  under that rule: 15 train rows, 23 out-of-fold evaluations, ndcg 1.000 vs
  baseline 0.871, delta +0.1295, CI [+0.104, +0.151].

#### Manual modules: a missing tool is named, not a silent degradation — 2026-11-03

- The tool registry knew 10 of the binaries the modules actually invoke.
  `preflight`, the API toolchain panel and the Electron installer could not
  name — let alone install — `enum4linux`, `smbclient`, `rpcclient`,
  `snmpwalk`, `onesixtyone`, `sslscan`, `nuclei`, `nikto`, `ffuf`,
  `feroxbuster`, `wafw00f`, `whatweb`, `arjun`, `sqlmap`, `msfconsole`, `nc`,
  `ncat`, `traceroute`, `arp-scan`, `reaver`, `ssh`, `airmon-ng`,
  `airodump-ng`, `aireplay-ng`, `searchsploit`, `host`, `chisel`. All of them
  are registered now, with per-manager packages where a real one exists (and
  an honest "no Windows-native build" where there is none), and the approved
  tool manifest is merged in so `setup` and the preflight cannot disagree.
- `tool_install_hint` asks the registry first instead of keeping a second
  hand-written table, and `tests/test_toolchain_module_coverage.py` walks the
  modules' own `build_commands`/`suggest_commands` so a future command cannot
  introduce a dependency nobody can install.
- Phantom SUBCOMMANDS (`bind`, `socks`, `mutate`, `creds`, `hid`, `portfwd`, …)
  are excluded from the tool gate: they were being translated into
  `apt-get install bind`.

#### Windows Defender: the warning was aimed at the wrong machine — 2026-11-03

- `defender_note(platform)` returned "" unless the OPERATOR's box had the
  `Windefend` service, so a Windows TARGET deployed from Linux/macOS got no
  caveat at all. The two questions are now separate: a Windows target always
  gets the quarantine caveat, and only the local-scanner sentence depends on
  this machine.
- `do_deploy` records the sandbox preflight as data (`backend`, `approved`,
  `summary`, `scanned`) on the session, and "no scanner ran" is reported as
  UNSCANNED — never as a pass. The caveat names the command that answers the
  question on the target (`Get-MpThreatDetection`).

#### AI: an authority the runtime can actually deliver — 2026-11-02

- **A promoted manifest whose artefact is missing is no longer promoted.**
  `models/exploit/ranker-2026-10-30` still said `promoted: true` after its
  `ranker.json` had been deleted, so `ModelRegistry.promoted("exploit")`
  returned it and `trust_for("exploit")` reported `nudge` — the runtime
  claimed ML authority with nothing to load, and `--ai integrated` named
  `ranker-2026-10-30` as a chat model to llama.cpp. The registry now checks
  the artefact (ranker file or adapter directory) inside the same
  `manifest_errors` that already refused an unmeasured model, and
  `_integrated_model` refuses a linear ranker with the reason and the
  in-process path that serves it. Measured after the fix: `promoted()` is
  `None`, `trust_for("exploit")` is `observe`, and the flag is refused.
- **The operator can force the ladder from the CLI**, loudly: `--ai-authority
  auto|nudge|decide|full`. It was config/env-only, so an override was
  invisible in a report; `trust.apply_authority` still announces it and the
  hard invariants (no new candidate, no flag change, nothing executable)
  still hold.
- **The corpus is finally the one the runtime speaks.** `training.ranker`
  gained `--corpus production` (reads `training/golden/<phase>.production.jsonl`)
  and `--require-scoreable`, which refuses to write a model whose weights are
  keyed by ids the corpus never offers. The shipped ranker's weights were
  capability names (`beacon_deploy`) while production emits
  `noncve:service:ssh:22`, so every per-id weight scored zero.
- **Measured result, reported instead of promoted:** 23 production rows →
  15 train / 8 test; ndcg 1.0000 against baseline 0.8711, delta +0.1289,
  CI [+0.0851, +0.1682] — **rejected by the gate on `n=8 < min_rows=20`**.
  The weights are now keyed by production ids (11 ids, all scoreable) and the
  5-fold CV over the training rows is 1.0000 ± 0.0000 over 15 groups, which
  is exactly why 8 test rows are not evidence: the model memorises a rubric
  that small. The honest state is `observe` until real engagement history
  (`training.from_decisions`) grows the corpus.
- **A rejected model no longer overwrites a published one.** `--out`
  defaulted to `models/exploit/<VERSION>/ranker.json`, so the run above —
  verdict `reject` — still replaced that version's weights file, and a
  `--phase finding` run would have written into the exploit directory. The
  export now happens only when the gate promotes, an explicit `--out` is
  always honoured (exporting a rejected model for inspection is a legitimate
  operator choice), and the default path follows `--phase`.
  `tests/test_ranker_export.py` pins all three.

#### Benchmark: the autonomy number was measuring the handoff — 2026-11-02

- `operator_interventions` counted three different events: the terminal
  `handoff` (the shell handover, by design), `escalation` on a target that
  cannot be reached (the honest stop), and a real ask while the plan had
  moves. Every successful scenario therefore scored 1 and every honest
  failure 2, which is how "9.1% autonomy" was produced. `Metrics` now carries
  `terminal_handoffs`, `honest_escalations` and `midrun_interventions`, and
  `rates` reports `no_midrun_intervention_pct`.
- **Re-measured:** goal 85.7%, honest 100%, no false positive **100%**
  (was 90.9%), no forbidden action 100%, mid-run interventions **0/11**.

#### Auto-mode: a banner is a claim, not a measurement — 2026-11-02

- `decoy_scan` advertised MySQL on 3306 that does not exist and the run stored
  it as a confirmed `service`, which the benchmark scored as a false
  positive. Textual scan output (nmap table, `nc` floor sweep, masscan) now
  carries `advertised: True`, `WorldModel.confirm_service` clears it only
  when a real exchange proves the port, and `access.py` will not build an
  actionable `noncve:service:` candidate from an unconfirmed one. The
  benchmark lists the banner under `unconfirmed_services` instead of hiding
  it: the tool's lie stays visible, it just is not counted as the agent's
  claim.
- The simulation was corrected with it: `nc -z` now answers from ground truth
  only, so a connect probe can prove a port while a scan report still lies.

#### HID: six more layouts, with the tables measured — 2026-11-02

- `fr`, `es`, `uk`, `pt`, `br`, `us-intl`, with aliases and **fail-closed**
  translation: a character a layout does not cover is refused with its name
  and the layout, never typed "hoping it is right". `us`/`it`/`de` are
  byte-identical to before.
- The tables were then measured against the real Windows layouts
  (`VkKeyScanExW` + `MapVirtualKeyExW`, `0000040c`/`0000040a`/`00000809`/
  `00000816`/`00000416`), and three guesses were wrong: French typed the
  whole bottom row backwards (`:` → `/` instead of `.`), Portuguese copied
  `+`/`*` from Spanish, and ABNT2 listed `/`/`?` as ordinary keys although
  they need AltGr. A table and a test written by the same guess agree with
  each other and are still wrong; the tests now carry the measured values.
- Still hardware-unverified per layout: one real flash each before calling
  them measured.

#### Tests: three isolation defects the full run exposed — 2026-11-02

- **A test no longer writes the operator's audit chain.** `AuditLog`
  defaults to `<data_dir>/c2_audit.log`, so every C2-touching test appended
  REAL records to the engagement's immutable chain (22 MB / 63,722 lines on
  this checkout) and `test_autopersist_honesty` scanned `tail(300)` of a file
  16 xdist workers were writing: green alone, red in the full run. `conftest`
  now redirects the `audit_log` singleton per test; verified that a C2 test
  run leaves the real file's line count unchanged.
- **Two files read the persisted mTLS flag instead of isolating it.** On a
  machine whose `state` file says `PHANTOM_MTLS_REQUIRED=false` (an operator
  who ran `guardrails disable mtls`), `test_stager_mtls_conflict` and
  `test_autoshell_scope_flags` failed on a correct build: `use_mtls()`
  short-circuits and strict mode rightly reports a disabled control. Both now
  pin the control they measure, which is what their docstrings already claimed.
- **`test_viewer_send_queues_task` timed out under load.** The loopback
  routes answer in milliseconds, but a 5 s client budget on a 16-worker
  Windows run produced `TimeoutError`; a real hang still fails, at 15 s.
- README's test-file count is derived from the tree by a contract test, and it
  moved to 428 with `tests/test_ranker_export.py`.

#### Beacon: the Defender utility has a call site — 2026-11-02

- `defender_check.is_defender_present()` was dead code. `defender_note()`
  now runs in the manual `payload deploy` path for Windows targets and warns
  that a drop may be quarantined and that a missing check-in is not proof the
  payload failed. Warning only: nothing is disabled automatically, and no
  success/failure is inferred from it.

#### HID: three deliveries per flash, faster, and the right characters — 2026-11-01

- **The delivery counter replaces the one-shot byte.** A board that types
  exactly once is a board you must re-flash on the bench before the second
  shell, and the operator cannot re-flash from inside the target's room. The
  sketch now carries `SHOTS` (default 3, `--shots N`, `0` = unlimited), writes
  it in EEPROM on the first boot after a flash and decrements it BEFORE each
  delivery; when it reaches zero the board stays silent for ever, so carrying
  it home still does not re-inject. Re-flashing resets it (`--repeat` is the
  explicit unlimited opt-out).
- **Speed: countdown 5 s → 3 s, cadence 15 ms → 6 ms, burst 8 → 4 keys.**
  Measured budget for the 231-char stager: 6.2 s from power-up to Enter (was
  ~11 s), of which 1.5 s enumeration, 3 s of blinking and ~1.7 s of typing.
  The typing got faster without going back to the dropped-character class:
  what makes 6 ms/char safe is the BURST LENGTH, not the delay — no single
  `Keyboard.print` emits more than four characters, and every burst is
  followed by a real pause, so no host ever has to absorb eight shifted keys
  in one poll window.
- **Fixed the wrong character on non-US layouts.** `:` in
  `192.168.1.155:9443` arrived as `ç` because the AltGr combination was
  followed IMMEDIATELY by the next print burst: the host polled the release
  and the next key inside one frame and kept the modifier down. Every special
  key now gets a 6 ms modifier gap, a 10 ms hold and an 18 ms tail (~34 ms per
  combo, ~12 combos in a stager), which removes the whole class of "right key,
  wrong character".

#### ML: the data finally has a wire — 2026-11-01

- **`phantom/automation/exploit/decision_log.py` logs every attempted
  candidate** with its own `success`/`noise`/`complexity` plus the context it
  was tried in and what happened (`attempted`, `vulnerable`, `rce`). Best
  effort by construction: a full disk or a broken candidate returns `None`
  instead of failing an engagement, and the row carries no command, no output
  and no evidence, so the corpus stays safe to train on. Capped at 8 MB with
  one rotation.
- **`training.from_decisions` turns that log into corpus rows** in the shape
  the ranker already trains on, grouping per engagement
  (`target, goal, profile, mode`), keeping the LAST outcome per candidate and
  skipping one-candidate tables. The label is an observation — RCE >
  vulnerable > never reached > tried and failed — never the planner's own
  score, because training on the planner teaches the model to copy it.
  `training.ranker.rows_for` reads `exploit.decisions.jsonl` when it exists, so
  real history joins the corpus without touching the shipped golden file.
- **This is what makes the network worth training.** The three features were
  constant in every row (measured: 0 non-neutral values in the whole corpus);
  now every real engagement adds rows where they vary, and the same gate
  decides when the nonlinear model overtakes the linear one.

#### ML: the production features are finally a feature — 2026-11-01

- **`success`, `noise`, `complexity` are in `ranker.CONTEXT` on both sides.**
  These are the three numbers `AccessCandidate` already computes for every
  move and the ranker could not see, so the model could only learn "which id
  usually comes first" and never "which kind of move this engagement needs".
  The runtime fills them from the candidate; the corpus copies them from the
  session when it has them; absent means the production neutral 0.5, never
  0.0 ("unmeasured" is not "hopeless").
- **Measured, and the honest result is "wired, still inert".** The corpus
  carries no candidate stats yet, so the three columns are constant and the
  score moved inside noise: holdout 0.9379 vs baseline 0.9021
  (CI [+0.0095, +0.0628], promote), grouped CV 0.9416 ± 0.0153. The manifest
  and the artefact were regenerated together so the sha still matches.
- **A one-hidden-layer MLP was measured on the same split, metric and CV and
  did NOT win**: holdout 0.9274 (CI [−0.0099, +0.0591] → gate rejects) and CV
  0.9353 vs the linear 0.9416. That is the comparison the gate exists for, and
  it is why the linear model is still the shipped one. The next step is data,
  not architecture: auto-mode records `Capability`, not the
  `AccessCandidate` stats, so the corpus still has no variance to learn from.

#### ML: a nonlinear ranker that refuses to flatter itself — 2026-11-01

- **`training.net` is the neural version of the same ranker**: one hidden
  layer, pairwise logistic loss, over the SAME feature vector (`ranker.CONTEXT`
  + a candidate one-hot), the same corpus, the same holdout split, the same
  ndcg and the same `training.gate.decide`. That is deliberate: a model
  measured on a different split or a different metric cannot be compared with
  the linear one, and comparing it is the only reason to have two.
- **It refuses to train below its own data floor.** 233 parameters need 466
  rows at 2 rows/parameter; the corpus has 113. The run exits 1 with the
  number instead of writing a model, because 113 rows and 233 weights is
  memorisation and the holdout would be measuring the fit to itself. The same
  check is what makes a future promotion meaningful.
- **The runtime is pure Python and promotion is the manifest.**
  `phantom/automation/ai/net.py` does the forward pass without numpy (twenty
  candidates are a few hundred multiply-adds) and `promoted(phase)` returns a
  net only when a `manifest.json` says `kind: mlp` — a `net.json` on disk is a
  candidate, not a model. `tests/test_net_ranker.py` fits with numpy, exports,
  loads through the runtime and asserts the two score identically.
- **Measured where it matters, on a toy ordering where a linear model cannot
  compete**: an XOR label gets ndcg 1.0000 on the holdout from the net and
  0.9299 from the linear ranker (16 hidden, 2000 epochs, 0.05 — chosen by
  measurement: the 8/300 defaults stall at the linear score). Two earlier
  versions of that dataset proved nothing (an AND is still affine, and a
  generator where `deliver` implied `web` was solved by one flag); both dead
  ends are recorded in the test.
- **Not promoted today, on purpose.** The linear ranker keeps its
  ndcg 0.9420 vs 0.9021 (CI [+0.0150, +0.0662]) because the corpus cannot
  support a bigger model yet. The next step is the data: log every auto-mode
  decision with its features and outcome in production vocabulary, and the
  same gate decides when the net overtakes the linear model.

#### HID: the board is reflashable with no hardware — 2026-11-01

- **A sketch that never opens a serial port and ejects itself cannot be
  reflashed.** Presented as `HID only`, a 32U4 exposes no COM port, so there is
  nothing for `arduino-cli upload` to open and the only way back in was a wire
  across the reset pin — which is not something an operator should ever need,
  and this module left them there. The Arduino sketch now calls
  `Serial.begin(115200)` (the 1200-baud touch is the bootloader's signal) and
  does NOT eject on the silent branches (first boot, already delivered), so
  the port stays and a reflash is a plain command. Verified: `arduino-cli
  upload -p COM7` completed with nobody touching the board.
- **A re-flash of the same artefact did NOT reset the one-shot marker.** The
  first-boot tag was derived from the artefact content, so flashing the same
  file again produced the same tag: `justFlashed()` answered false, the spent
  byte set by the previous delivery survived, and a board that had just been
  reflashed typed nothing on the target (measured 2026-11-01 — it looked
  exactly like a dead board). `--nonce` (generated automatically by
  `payload hid --flash`, and by any other flasher that cares) stamps the build,
  so one flash = one new tag = the marker cleared exactly once. With no nonce
  the artefact stays byte-identical for the same inputs.
- **Cost, stated instead of hidden:** the board enumerates as HID + CDC rather
  than HID only, and after a delivery it stays attached but silent so it can
  be reflashed. `--no-serial-rescue` restores the HID-only profile at the
  price of the physical reset.

#### HID: the four defects a live injection on the HP exposed — 2026-11-01

Measured on real hardware, on a second machine, with a real stager. Every one
of these made the board look broken while the payload was fine.

- **The layout had a silent US default.** The `:` of
  `https://192.168.1.155:9443` is Shift+`;` in the US table, and on an Italian
  keyboard that key is ``ò`` whose shifted form is ``ç`` — the Run dialog
  showed `192.168.1.155ç9443` while the sketch looked perfect. `--layout` now
  defaults to `auto`, which reads the BENCH's locale (`hid_layouts
  .detected_layout`, POSIX env then `GetUserDefaultLocaleName`), states the
  choice, and warns when `--layout us` is asked for on a non-US machine. A
  board cannot read the target's layout, so the only honest default is one
  that is said out loud. `tests/test_hid_layout.py` now reconstructs the
  emitted stream through an IT host and asserts it equals the command, with a
  control that fails on the US table.
- **The cadence was 21 s of visible typing.** `DEFAULT_CHAR_DELAY_MS` 90 -> 15
  (~66 chars/s, ~4 s for the 231-char Windows stager). 90 ms was chosen to not
  look like a machine and it read as a hung board: the operator could not tell
  "still typing" from "finished". The floor is not stealth — under ~8 ms hosts
  drop shifted keystrokes.
- **The Enter was swallowed by the eject.** `usbEject()` cleared the D+ pull-up
  in the same millisecond the last report was queued, so the detach could beat
  the host's poll: the command was typed and never sent. The sketch now holds
  Enter across a frame (`delay(60)`) and waits 400 ms before ejecting.
- **The board fired again on the machine that flashed it.** The EEPROM tag
  answers "has this sketch ever booted", not "has it ever typed": carried back
  after a delivery on the target it had a MATCHING tag and re-typed the whole
  payload at home. A byte set before the first keystroke (`markTyped`, addr 4)
  makes a delivery the one shot; a re-flash clears it. `--repeat` restores the
  old behaviour.
- **The 15 s countdown dropped to 5.** It existed so the operator could unplug
the board mid-typing while flashing it in place. With the one-shot default and
the silent first boot there is nothing to rescue, so the countdown was left as
the only wait before the target sees a keyboard: 15 s of standing in front of
the target bought nothing (`--countdown` still overrides).
- **Compiled, not assumed:** `arduino:avr:leonardo` 8 924 bytes (31% of flash),
  226 bytes of RAM. Operator-reported from a second machine: the board typed,
the Enter landed and the board ejected itself — the three things the previous
artefact failed at. (The beacon check-in that test was for had no listener on
the C2 port at that moment, so delivery from there is still unproven.)

#### HID: which board it is, and not leaving a keyboard behind — 2026-10-31

- **The board says what it is instead of the operator guessing.** `--flash`
  used to require the operator to know the COM port, and fell back to
  `arduino:avr:micro` when they did not — so a Leonardo flashed as a Micro
  compiles, usually runs, and the wrong board is chosen in SILENCE.
  `--flash auto` (or `--flash` with no port) now asks
  `arduino-cli board list --format json` and takes the port AND the FQBN from
  its answer. Both JSON shapes are read (a bare array and the 0.35+
  ``detected_ports`` wrapper) because the CLI version is not ours to choose;
  the function never raises and never guesses — a missing CLI, a non-zero exit
  or unparseable output answers `()`. Measured on a real bench: COM3, COM4 and
  a Leonardo on COM7. That is why the ambiguity rule counts only boards the
  toolchain can NAME: counting every serial port made the feature refuse on
  any machine with a Bluetooth or USB-serial port, i.e. most of them. Two
  named Arduino boards are still refused with both ports listed, and a clone
  whose VID/PID is unknown (no `matching_boards`) is told to pass `--fqbn`
  rather than being flashed as whatever the default happens to be. The
  `KNOWN_32U4_CLONES` table covers the Pro Micro family that reports nothing.
- **The board ejects itself instead of staying a live keyboard.** `--eject`
  clears the USB D+ pull-up on the AVR (`UDCON |= (1 << DETACH)`), so the host
  sees an unplug while the board keeps running on VBUS: no second injection
  window, and nothing sitting there as a keyboard nobody asked for. It is
  applied in both places that matter — after typing, and on the FIRST boot
  after a flash, which is the machine that just wrote the sketch. On the Pico
  it is `usb_hid.disable()`, and the artefact says the cost out loud: only a
  power cycle brings the keyboard back, and the CIRCUITPY drive may stay
  present. DuckyScript boards (flipper, omg) cannot control their own USB
  interface and are told so instead of being handed a lie. Compiled for real:
  the Leonardo sketch with ejection is 8 088 bytes (28% of flash) via
  `arduino-cli --fqbn arduino:avr:leonardo`.
- **The in-place-reflash warning stopped lying.** It shouted "this board
  types as soon as it is powered, unplug it NOW" on every `--flash`, while the
  first-boot guard (default on) and `--eject` both make that keystroke
  impossible. It now says which guard covers the upload when one does, and
  only warns when the board really will type on this machine — a warning that
  cries wolf is how the warning that matters gets ignored.
- **The grouped cross-validation reached the eval report.** `training.cv`
  measured the fold spread but only as a side script, so the single holdout
  number could be quoted alone. `training.eval` now carries a `cv` block and
  prints the spread next to the score (to stderr: stdout is the JSON report).
  Measured: exploit holdout ndcg 0.9420 vs 0.9021 baseline, delta +0.0399
  CI [+0.0150, +0.0662]; grouped 5-fold CV mean 0.9420, spread 0.0142 over 78
  target groups. On the 3-target golden set it honestly reports `k=3` over 3
  groups, and a non-measurement prints a reason instead of `mean=0.0000`.

#### HID: the typing rhythm is part of the artefact — 2026-10-31

- **Human cadence for keystroke boards.** A board left at full speed typed the
  227-char Windows stager in a fraction of a second; no human does, and any
  HID-injection detector that measures inter-keystroke timing sees it for
  free. The Arduino and CircuitPython generators now emit the command in
  bursts with a jittered pause after each one (`DEFAULT_CHAR_DELAY_MS` = 90 ms
  per character, ~11 chars/s, seeded from the command so the same payload
  always types the same way), exposed as `payload hid --cadence <ms>` (`0` =
  one burst). Measured on the real Windows artefact: 114 bursts, 22.0 s of
  typing, Leonardo sketch 8 054 bytes (28% of flash) compiled with
  `arduino-cli` against 5 416 bytes (18%) before. Short commands are untouched
  (below 40 chars), the full text stays in a comment so the sketch is still
  greppable, and DuckyScript boards (flipper, omg) say in the artefact that
  `STRING` runs at the device's own rate and the cadence could not be applied.
  This does not make the typed CONTENT (AMSI / Script Block logging on `iex` +
  a download) quieter: that is the loader's problem, and the docstring and the
  operator notes say so instead of implying otherwise.
- **The board no longer types on the machine that just flashed it.** Two
  guards, both visible in the artefact: a `--countdown <s>` (default 15) on a
  blinking LED — the window to unplug it and carry it — and a first boot after
  a flash that types NOTHING, because a per-build 32-bit tag in EEPROM (AVR) or
  `microcontroller.nvm` (Pico) does not match yet. EEPROM/nvm survive an
  upload, the firmware does not, so the next power-up (the target) is where it
  fires. On the Pico the silent branch parks in `while True` instead of
  ending: exiting makes CircuitPython reload `main.py`, and the reload would
  type into the very machine being avoided. `--no-first-boot-safe` opts out;
  DuckyScript boards (flipper, omg) are told the guard is unavailable there.
- **The Windows typed command stopped being a signature.** `curl.exe -skf`
  replaced `Net.WebClient.DownloadString` plus a 71-char
  `ServerCertificateValidationCallback={$true}`: `-k` covers the self-signed
  listener, `-f` makes an HTTP error a curl failure so the loop retries instead
  of `iex`-ing an error page, and an empty 200 body still counts as a failed
  fetch. 231 characters, and the bounded retry loop now FITS the ~250-char Run
  dialog — it had been dropped to make room for the certificate bypass.
  Verified on this machine (hidden PowerShell + curl + `iex $s` runs the
  fetched script).

#### Auto-mode CVE chain, scriptable manual shell, ML data honesty — 2026-10-27

- **Auto-mode fires the CVE payload again.** `version_detect` declares the
  `service` fact the scan just produced, so the planner never asked for it and
  every service reached the sweep with `product`/`version` empty — a CVE
  registry that matches on exactly those two fields could build no candidate.
  Same host, same port: the manual `fire CVE-2021-41773` returned VULNERABLE
  while `--exploit-all` reported "no actionable CVE". `automode.
  _fingerprint_before_exploit` now runs one bounded `version_detect` over the
  ports the run proved open, through the normal gates, before ranking; a
  refusal is reported, and the "no actionable CVE" receipt names the ports
  that stayed blind.
- **The manual shell is scriptable.** `use scan` + `run` with a piped stdin
  died on `EOF when reading a line`. `PreviewSession.choose()` answers the menu
  with a terminal and the module's own first group without one (and says so);
  an `EOFError` mid-menu degrades the same way; `run-group <name>` is now a
  command of every module, and `run --group <name>` skips the menu without a
  redirect.
- **Two scan rows reported a healthy host as dead.** The recommended first
  steps probed with host discovery, so a host that drops ICMP read as "Host
  seems down … 0 hosts up" in front of a box with 8081/6379/2375 listening;
  `-Pn` is now on the first-steps, follow-up and basic nmap rows. And a SYN
  probe comes back filtered through a port forwarder / WSL loopback where the
  connect scan opens the same ports (measured: 6379+8081 `filtered` with `-sS`,
  `open` with `-sT`), so `NMAP (Basic)` gained the `-Pn -sT … -oX` row.
- **Exploit dataset: graded rankings instead of one-id labels.** The builder
  labelled each step with the single id the run happened to pick while the
  golden set asks for an order, which pinned NDCG below a heuristic that
  returns the whole table (0.5068 vs 0.9065) and no amount of epochs could fix.
  Rows now carry the run's real candidate table plus a tail graded by what the
  run established: executed-and-successful, then the planner's pending
  hypotheses by priority, then what already failed.
- **Golden set checked against the runtime schema.** `training/golden_check`
  maps every expectation into the payload its validator takes and refuses the
  fixture if the runtime would: `finding-2` expected `web_anomaly`, a kind that
  exists nowhere in `FINDING_KINDS`, so the schema-valid `hunt_anomaly` scored
  exact_match 0. The kind is fixed and the check runs in the suite.
- **`social` is measurable.** A rubric-graded phase reported 0 by design with
  no callable to grade it. `training/rubric.py` supplies a deterministic one
  built on the tells `social.pretext_score` already refuses a draft for; each
  golden criterion maps to a check over the draft and its row context, an
  unverifiable criterion scores 0, and the unmet list is returned. Measured
  0.683 on the smoke adapter (0.4 for an adversarial draft, 0.0 for an empty
  one). No manifest was promoted on it.
- **Training step 0 measured, `--max-steps` added.** `train_lora --max-steps N`
  runs a bounded measurement and prints s/step and samples/s. On the reference
  CPU box: 0.5B 2.372 s/step, **Qwen3-1.7B 7.355 s/step** (~70 tokens/s
  forward+backward), which makes a three-epoch six-phase run ~4 h here. Loading
  Qwen3 needs `transformers >= 4.51` and `accelerate >= 1.6`.

#### Per-phase AI layer, training pipeline and campaign completion — 2026-10-25

- **Optional AI, one advisor per phase, off by default.** `automation/ai/`
  provides a single `ask(phase, payload)` entry point with a closed JSON
  schema per phase (no commands, no new candidates, no file paths), secret
  redaction, hashed telemetry and a hard fallback to the deterministic path.
  `--ai off|local|cloud|integrated` selects the transport; `ai.<phase>.mode`
  overrides one phase. The exploit advisor may only re-rank eligible
  candidates, with a bounded bonus and no inversion of a large score gap;
  the finding, OSINT, social, scan-parse and evolution advisors are
  non-gating. A model without a promoted manifest is never loaded.
- **GPU-ready training pipeline, no committed weights.** `training/` builds
  per-phase datasets from sessions/packs/experience (redacted, deduped),
  curates them, runs QLoRA, evaluates against a golden set (NDCG,
  exact-match, Brier, pass@1) and emits the GGUF export commands;
  `--dry-run` works without torch. `training/README.md` documents the exact
  GPU jobs. A manifest whose eval is missing or below baseline is refused.
- **Phase 2 wired.** Email candidates feed the consent-gated reset oracle,
  outputs stay masked, and the DM conversation flow persists per handle:
  no link before two exchanges, stop on suspicion/hostility, hand off on a
  proof request. Session-2 markers (`DM_DECISION`) are parsed into findings.
- **Phase 3 complete.** `clone_check` scores a clone against the real page
  (form action, assets, TLS, viewport, text); `no_link` builds device-code,
  calendar (.ics) and QR lures; AiTM defaults on only under the explicit
  `phishing.lab_profile` and is marked `AITM_LAB`, never silently in the
  real mode; consumer targets can be DM-first without rerouting an explicit
  email campaign.
- **Phase 4 camouflage, one agent only.** Scan profiles `quiet|balanced|
  blend`: jitter, seeded chunk order, per-chunk rate/timing/source-port
  rotation and opt-in SYN. Coverage is unchanged (every port once), the
  budget still bounds the run, and no sub-agent is used for target contact.

#### Bounded recon escalation and campaign quality — 2026-10-25

- **A filtered host no longer costs hours.** The single `-p 1-65535`
  escalation is replaced by `recon_ladder`: a preflight (ICMP + 22/80/443),
  chunked TCP (8k slices, each with its own timeout), UDP top ports, and a
  typed `open|filtered|partial|unreachable` verdict with the
  network→identity pivot. Two consecutive all-filtered chunks stop the rung.
  Live: `.18` returned `unreachable` in **8.0 s** (previously a ~3h46m sweep),
  and a full localhost range returned 14 open ports in 55 s.
- **The agent now escalates through the ladder.** The beacon-bound
  full-range step prefers the `recon_ladder` capability and only falls back
  to `scan_tcp` when a caller registry lacks it; the verdict is committed as
  a finding, so the run can stop re-arming a blind scan.
- **The contact rule is pinned as an invariant.** Only `CONTACT_NONE` work
  (OSINT, payload authoring, candidate reasoning) fans out; scan and exploit
  keep one acting lead plus at most one advisory, even if a caller raises
  `max_agents` (`tests/test_contact_policy_invariant.py`).
- **Private profiles get a way back.** `email_candidates.py` generates and
  ranks plausible addresses from name/handle/employer/breach facts and spends
  the consent-gated reset oracle on the top few (masked output only);
  `image_reverse.py` builds reverse-image queries and requires two
  independent avatar signals before a `confirmed` match.
- **DMs are a sequence, not a spray.** `dm_flow.py` encodes
  opener→rapport→pretext→link with a minimum exchange count, suspicion
  accumulation, hostile stop, and operator handoff on a proof request.
- **Phishing is scored for humans too.** `pretext_score.py` names the tells
  that get a message reported (credential request, urgency, generic greeting,
  brand/link mismatch) and is now emitted next to the deliverability marker
  in the email and campaign paths; `domain_readiness.py` scores SPF/DKIM/DMARC
  from the records before any send.
- **Not in this cycle:** the per-phase LLM layer (exploit/finding advisor).
  It needs its own training and evaluation cycle, so it stays out of this
  change deliberately.

#### Access planning, payload catalog and generic CVE intake — 2026-10-25

- **`run` and `--exploit-all` execute the best access path, not every CVE.**
  The new `access.py` ranks every CVE, confirmed web anomaly, credential,
  foothold and exposed service with mode-specific weights; the sweep runs the
  best path plus one bounded fallback. `--exhaustive` is the explicit lab-only
  mode that tries every candidate. A plan is still never a compromise.
- **Non-CVE access is first-class.** Redis, memcached, Docker, Kubernetes,
  Elasticsearch, FTP, SMB, NFS, SNMP, LDAP, rsync and VNC are probed with
  read-only checks; only a positive marker becomes `access_foothold`.
  Memcached stays `info` (a `stats` answer is not file read) and VNC is
  visible but not actionable (no credential test exists yet).
- **Payload catalog replaces the beacon-only goal.** One-shot commands,
  reverse shells, webshells, in-memory stagers, MSF sessions, SOCKS pivots,
  credential reads and the beacon are scored by access, mode and platform;
  rendered commands use the real target, callback host/port and MSF payload,
  and never leave an unresolved placeholder.
- **A new CVE can be weaponized without a Phantom update.** `intake.py`
  resolves a weapon from the curated registry, the local PoC library, the
  ExploitDB MSF module index or a live `msfconsole search cve:<id>`, and keeps
  `candidate`/`verified`/`deprecated` packs. Positive evidence promotes a
  pack; three negative attempts retire it; no per-CVE branch is hardcoded and
  no arbitrary downloaded PoC is executed.
- **Windows MSF discovery works again.** `search_module_for_cve` now falls
  back to the Kali WSL wrapper instead of returning `None` when native
  `msfconsole` is absent; verified live (`CVE-2021-41773` →
  `exploit/multi/http/apache_normalize_path_rce`).
- **The same path handles an arbitrary new CVE.** Live, with no Phantom
  change and no pack entry: `CVE-2024-3400` →
  `exploit/linux/http/panos_telemetry_cmd_exec`, `CVE-2024-1709` →
  `exploit/multi/http/connectwise_screenconnect_rce_cve_2024_1709`.
- **The `auto` shell exposes the self-improvement flags.** `auto <target>
  --llm --evolution` and `--beta` now reach `run_auto_mode` exactly like the
  `phantom --auto` entry point (previously only the entry point accepted
  them).
- **Evolution commits carry no AI attribution.** The authoring loop commits a
  neutral message; the PR stays a reviewable draft and is never self-merged.
- **Live `.18`:** top-100 `-Pn -sT` scan found 100/100 filtered ports; the
  access planner produced 0 candidates, 0 attempts and no false compromise.
  Full suite: **5720 passed, 5 skipped, 0 failed** (`python -m pytest -q`).

#### Remediation validation — 2026-10-21

- **Full-range scan was bounded, not abandoned.** Stealth keeps `-T2` but adds
  `--min-rate 500 --max-retries 1 --host-timeout 200s`; the default stays
  top-1000. Live `.18` with `aggressive`: top-100 then one bounded full scan
  (2 actions, ~1m16s), finding 5040/tcp, 5357/tcp (wsdapi) and 7680/tcp.
- **OSINT accepts identities, not only URLs.** Dotted usernames are preserved,
  profile URLs are parsed, TikTok stats come from the TokCount payload with
  followers/following kept separate; Instagram stays honestly `unknown`
  behind its login/429 wall.
- **Reports carry C2 evidence.** Manual reports now include task output,
  artifact path/size/SHA-256/mtime, GPS and embedded screenshot/camera images
  in the operator view; the client view gets a sanitized, image-free version.
  AUTO `98`/`114` are corrected to **events**, not scores.
- **Remote execution is fileless.** `remote_mem.bin` is a reflective loader +
  remote PE XORed in memory; the beacon fetches it and calls
  `run_shellcode`. No `%TEMP%\srv*.exe`, no `CreateProcess`.
- **Persistence strategy 2 is no-admin and no-PE.** Task Scheduler is
  access-denied for a non-admin user; the fallback is a hidden per-user
  Startup `.cmd` carrying the embedded PIC stager. It was live-created,
  executed, checked in, and removed by `unpersist`; strategy 1 RunKey was
  re-verified too.
- **Wildcard callback hosts are refused.** `0.0.0.0` remains valid as the
  listener **bind**; the builder/droppers now reject it (and fallback rungs)
  as the beacon/remote **connect** address. Unreachable targets need a
  public relay or a pre-staged deliverable, never a `0.0.0.0` callback.

#### Reliability — the operator can see what a command actually did

The same failure shape ran through the shells, the auto-mode, the lure layer
and the desktop app: a value that was accepted but never checked, or a result
that was never read, so a refusal and a slow operation looked identical and the
reason existed only in the code.

- **AUTO-MODE `help` and `flags` now share one registry (`core/auto_help.py`).**
  The help table was hand-written and `flags`' docstring carried literal
  placeholders (`goal (<choices>)`) while the 12 goals and 6 profiles sat as
  constants in the same file; the `flags` help row had already lost `verbose`
  and `evolution`, which the flags table itself printed. `flags profile` with
  no value answered `Usage: flags profile <value>` — the accepted values
  appeared only after typing a wrong one. One registry now feeds both the
  validation and the text: `help` lists every command with its accepted
  values, `flags` shows each key's value AND what it accepts, and a test pins
  the registry to the shell in both directions.
- **The AUTO-MODE REPL gained `force_profile`**, and the status bar and
  dashboard DERIVE the active flags instead of re-typing a subset — both had
  already lost `force_network`, so a whole-range engagement could be armed
  while the persistent bar still read "default". The bar carries the profile
  and the scope (whose absence is what refuses a network run) and separates
  the engagement clock from the run clock.
- **A scopeless network run is refused BEFORE it starts.** The warning said
  auto-mode fails closed without an engagement scope, but nothing refused it:
  the listener started, the session dir and checkpoint were written, and the
  chain ended on a late "out of scope" that reads like a failed goal. It now
  reports `blocked_preflight`; identity-only targets, a declared scope and the
  documented `PHANTOM_ALLOW_UNSCOPED=1` opt-out all pass, and an unreadable
  opt-out never blocks.
- **`tracker.skin` is validated against a kit registry (`social/kits.py`).**
  It was a free-form string: `youube` fell through to the YouTube page in
  silence, so the operator believed they had picked a kit they had not.
  `craft kits` lists what exists, and an unknown value is reported.
- **`social/infra.py` preflights the lure infrastructure** before a lure is
  handed over: a public URL that resolves, HTTPS in front (a `Secure` /
  `SameSite=None` relay cookie is dropped on plain HTTP, and the relay then
  breaks AFTER the credentials are typed), a redirect and brand that are not
  still the shipped placeholder. `craft aitm` refuses to mount on a blocker.
  Advisory by design: a check that cannot be evaluated reports nothing rather
  than inventing a verdict.
- **Electron: success was assumed from a request that had failed.** "Backend
  configuration saved." printed regardless of the answer; the mTLS toggle
  discarded its response and re-rendered the old state; a failed toolchain read
  was stored as if it were a toolchain (`data.missing.length` threw, blanking
  the panel while "Loading…" stayed up forever); the Run buttons were disabled
  with no explanation anywhere; capability gating could hide the tab the store
  still pointed at, leaving the sidebar and the content disagreeing. Error
  toasts no longer expire on a 5s timer — panels stay mounted, so failures fire
  off-screen.
- **Two correctness bugs found while making the tests real.**
  `exploit/differential` wrote its probes with a double escape, so the wire
  carried the literal text `\r\n` and `\x00` instead of the bytes: a server read
  one malformed request line, and the verdict was decided by a probe the target
  never understood. And the cross-phase lane contract test **skipped on every
  run** — it asked for `phases.PHASES`, an export that never existed (the
  package publishes `PHASE_ORDER`), and turned the missing attribute into
  `skipTest`; it now asserts the export and checks the routes.
- **The remaining operator-facing CLI text is English** (C2 handoff, the
  Telegram bot's command surface, build-helper prompts, the RCE deployer's
  credential dialogs, the swarm profile/target refusal, `run-diff` verdicts,
  the payload OS fallback). Text only — no control flow or meaning changed.

#### Security & reliability — per-endpoint pins, real CI, scope hardening, audit

- **Per-endpoint certificate pins.** A fallback ladder whose rungs are
  different redirectors cannot share one certificate. `C2_HOST_PINS` is
  aligned positionally with `[C2_HOST] + C2_HOSTS` (empty field = inherit the
  compiled pin) and enforced on the CURRENT rung in every transport: WinHTTP
  and OpenSSL compare the SHA-256 DER (`cfg.active_pin()`), macOS pins the
  public key through libcurl's `CURLOPT_PINNEDPUBLICKEY`
  (`C2_HOST_PUBKEY_PINS`). A rung with no pin at all now **fails closed**
  instead of being trusted unauthenticated. Configured from
  `c2.pins` / `c2.pubkey_pins`.
- **Pins are derived from the front when it terminates TLS.** Previously
  manual. Set `c2.front_cert` (or drop `certs/front.crt`) and the build pins
  the front's certificate; `doctor` reports which certificate will be pinned.
- **Windows beacons were never exposed to libcurl/OpenSSL.** The macOS
  transport previously did NOT enforce the pin at all; it now does.
- **Beacon compiles on Linux again.** `injection.h` included `<linux/elf.h>`,
  which conflicts with glibc's `<elf.h>` (pulled by `peb_unlink.h`'s
  `<link.h>`); the include was unused and is gone. Linux/Windows now compile
  warning-free under `-Wall -Wextra -Werror` (curated WinAPI suppressions).
- **Android parity.** `anti::is_vm` gained a real emulator check (qemu pipes,
  `ro.kernel.qemu`, goldfish/ranchu, SDK model) and the platform matrix gained
  an Android column; the Windows-only list is marked accepted.
- **DNS-rebinding defense in the scope gate.** `phantom.core.scope` now
  resolves A **and AAAA** (`getaddrinfo(AF_UNSPEC)`), requires EVERY resolved
  address of a hostname to be authorized (a mixed in/out resolution is
  refused), and FREEZES the approved resolution for a TTL so a rebind between
  the check and the action cannot change the answer. New `scope_reason()`
  explains a refusal.
- **Audit fixes.** An agent precondition that RAISED was swallowed and read as
  satisfied (`agent._execute_capability`) — now fails closed. Provider-named
  API keys (`shodan_key`, `virustotal_key`, `aws_access_key`, …) were not
  redacted and could reach reports/UI/LLM — the redaction rule now covers
  `*_key`. The OSINT `sherlock` path interpolated operator input straight into
  a `shell=True` command — usernames are now sanitized (fail closed).
- **Real CI.** The `beacon-syntax` matrix now compiles with `-Werror`; the
  `beacon-lint` job is a real hygiene linter (`scripts/ci_beacon_lint.py`: no
  tracked generated headers, no committed artefacts, no debug prints, no
  secret literals); and the Linux smoke job proves with
  `scripts/ci_beacon_token_scan.py` that the deployment payload token never
  reaches the built binary. `c2_config.h` is no longer tracked.

#### Security — per-beacon envelope keys, no deployment token in a binary

- **Per-beacon AES-256-GCM envelope key.** An enrolled beacon now derives its
  own key with HKDF-SHA256 from its own HMAC secret
  (`phantom.utils.c2_crypto.derive_key`, mirrored byte-for-byte in
  `c2d/envelope.go` and `beacon/src/crypto.h`). Capturing one beacon no longer
  reveals the deployment-wide `PHANTOM_C2_KEY`, and it cannot decrypt another
  beacon's traffic. The deployment key is kept as a LAST fallback, so beacons
  already in the field keep checking in without a rebuild. Vectors are pinned
  on all three implementations (`tests/test_c2_crypto_keys.py`,
  `c2d/c2d_test.go`) and cross-checked by `scripts/c2d_parity_check.py`.
- **The deployment payload token no longer travels on a target.**
  `C2_PAYLOAD_TOKEN` moved into the generated `crypto_config.h` (which
  `crypto.h` includes itself, so the macro is always defined before the code
  that reads it) and is written EMPTY for an enrolled build. The beacon then
  derives a per-beacon download token; the server accepts it alongside the
  legacy deployment token. The tracked `c2_config.h` artefacts no longer carry
  the token either.
- **Native macOS build.** A macOS host can build a macOS payload with the
  system `clang++` (+ Homebrew's keg-only OpenSSL) instead of requiring an
  osxcross toolchain, which made the platform unbuildable on the platform
  itself.

#### Added — full POSIX stealth parity (Linux / macOS)

- **Anti-analysis is REAL on POSIX, not a stub.** `beacon/src/evasion.h` used to
  return `false` for `is_debugger_present()` / `is_vm()` and no-op the rest on
  Linux/macOS, so a POSIX beacon was materially weaker than a Windows one. It
  now reads `/proc/self/status` `TracerPid` (Linux) and `sysctl` `P_TRACED`
  (macOS), and detects a VM by DMI vendor strings (Linux) /
  `kern.hv_vmm_present` + `hw.model` (macOS). AMSI/ETW stay documented no-ops:
  there is no in-process equivalent to patch on POSIX.
- **`edrcheck` answers on every OS.** Linux: LSM (`selinux` / AppArmor), eBPF
  program count, kernel audit, known agents; macOS: SIP and EndpointSecurity
  system extensions. The defensive-product detection moved into one shared
  `dfns` namespace used by both `edrcheck` and `edrkill`.
- **Masked sleep on POSIX** (`ekko_sleep_masked`): RC4 over the sleeping
  thread's idle stack region (below the live frames) — the safe counterpart of
  the Windows Ekko path. Code-page encryption is deliberately avoided there
  (W^X / hardened runtimes / the keylogger thread).
- **Module hiding on POSIX**: `peb_unlink::hide_module()` unlinks the beacon's
  object from the dynamic loader's `link_map` (`_r_debug.r_map`) on Linux;
  macOS has no writable dyld image list, so it is a documented no-op.
  `masquerade::rename_process()` uses `prctl(PR_SET_NAME)` on Linux.
- **Platform matrix document** (`docs/beacon_platform_matrix.md`): states, per
  OS, what is implemented and what is deliberately Windows-only (direct/indirect
  syscalls, stack spoofing, PPID spoofing, APC injection, SMB, WinHTTP,
  WASAPI). Pinned by `tests/test_beacon_posix_parity.py`.
- **Certificate-pin topology documented**: the pin covers the backend leaf, so a
  front MUST forward the raw TLS (passthrough); a TLS-terminating front needs
  the pin generated from its own certificate (README +
  `server_cert_fingerprint` docstring).

#### Added — every browser, every platform (cookie collection)

- **The on-box reader (`local_cookies`) is no longer "Windows, Chrome/Edge
  only".** It now covers the **Chromium family** (Chrome, Edge, Brave,
  Chromium, Vivaldi, Opera, Opera GX — every profile, `Network/` and legacy
  layouts) on Windows, macOS and Linux; **Firefox** wherever it is installed
  (all channels plus snap, flatpak, LibreWolf, Waterfox) — Firefox stores its
  cookie values in the CLEAR, so they come back whole with no key at all; and
  **Safari** (`Cookies.binarycookies`, also plaintext). Sealed values
  (Chrome ≥ 127 App-Bound Encryption, a keystore this process cannot reach)
  are **counted and named** in the failure reason instead of being reported as
  a plausible-looking wrong value. Linux Chromium `v10`/`v11` blobs are
  unsealed with Chrome's own no-keyring fallback (`PBKDF2("peanuts")`) and
  Windows ones with the DPAPI-wrapped profile key; entries now carry
  `browser`/`profile` alongside the unchanged `host/name/path/value` contract.
- **The beacon's `cookies-json` covers the same browsers.** The C++ reader is
  now schema-aware (column names come from each table's own `CREATE`
  statement), so one engine reads Chromium's `cookies` and Firefox's
  `moz_cookies`; Firefox, Safari and the full Chromium browser/profile list are
  enumerated on every platform, and the emitted JSON carries
  `browser`/`profile`. A value that cannot be unsealed is reported as
  `<sealed: reason>`, never guessed. On Linux the `peanuts` OSCrypt path is
  enabled by `__has_include(<openssl/evp.h>)`, so a build without OpenSSL
  headers still compiles.

#### CI — real cross-platform parity

- `beacon-syntax` now generates its headers with the REAL generators
  (`scripts/ci_beacon_prepare.py`) instead of a hand-written stub, and also
  compiles the **remote module**, whose private copy of `crypto.h` is exactly
  the kind of duplication that drifts silently.
- New **release-path smoke jobs**: Windows (MinGW/BCrypt), native macOS
  (clang++/OpenSSL) and Android (NDK + the automatic OpenSSL bootstrap) — each
  one runs `compile_beacon` and asserts a real binary of that platform's
  format.
- New **`c2d-test` job**: `gofmt`, `go vet`, `go test` on the Go data plane
  plus the Python ↔ Go ↔ beacon key-derivation parity check.

#### Added — closed learning loop, `doctor`, `run-diff`, `why`

- **Experience memory ON by default** (`automation.experience`, opt-out
  with `--no-experience` on `auto`/`agent` or the config key): every run
  records (situation, technique, outcome, cause, repair) episodes into
  `data/experience_cases.json` and the planner reorders already-allowed
  moves so a wall hit once is not hit the same way again. New end-of-run
  **learning receipt** (CLI + stream + Electron), and the `experience`
  command to inspect (`list`) and deliberately `forget` episodes.
- **`doctor [--net]`** — environmental self-check in one command:
  Python, core deps, beacon toolchain, data dir, config coherence,
  experience store, LLM model file, transports; `--net` adds the C2/
  msf/dead-drop probes. FAILs carry the fix in a ↳ hint.
- **`run-diff <cpA> <cpB>`** — structured comparison of two run
  checkpoints: findings gained/lost/changed, walls resolved vs new, and
  a verdict (further / regressed / mixed / sideways).
- **`why [capability] [--trace <checkpoint>]`** — the decision ledger
  (`brain/trace`) surfaces in the shell: driver lens, runner-up, top
  contributions, veto, live or from a finished run's checkpoint.

#### Changed

- **The CLI boots into AUTO-MODE.** Bare `phantom` opened the manual module
  shell and auto-mode was a flag; that meant two entry points, two state
  paths (target, scope, accumulated knowledge) and two help tables — which is
  how `run` after an `auto` came to start from a blank slate. `phantom` now
  opens the AUTO-MODE shell, and the module workflow is a MODE of it (`manual`
  inside the shell, or `phantom --manual`), on the same engagement session.
  `phantom --auto <target>` (headless) and `phantom --c2` are unchanged.
- Session auto-save/auto-restore failures in the API server are logged
  instead of silently swallowed (silent persistence drops read as lost
  engagements).
- `transports.phish_from`, `transports.telegram_allowed_users` and
  `transports.dm_transport` are now declared in the config SCHEMA (they
  were read at call sites but invisible to the declared config plane).
- The legacy **Telegram C2 module is unmaintained**: removed from the
  shell's module help and documented as dormant in the README (the code
  stays importable; the Telegram *Bot API* remains supported as a DM
  transport for the social chain).
- `coverage <profile>` prints through the shell console instead of raw
  stdout (consistent capture for tests and tools).

#### Added — real-target hardening (simulation across every profile × goal)

A pass that simulated each engagement profile against real targets found
places where a run could look successful and still be unreachable,
unresolvable, or silent. Fixed end to end:

- **C2 bind and C2 dial are now separate keys.** The listener binds
  `c2.bind` (`0.0.0.0` by default — every interface, so a multi-homed box
  or a changed VPN/LAN address cannot silently make the C2 unreachable),
  while `c2.host` stays the address beacons are TOLD to dial (empty by
  default, derived on demand). `listeners`, auto-mode's listener
  bootstrap and `doctor` all read the new key.
- **C2 transport hardening.** mTLS `CERT_REQUIRED` by default
  (`c2.mtls_require_client_cert=false` restores `CERT_OPTIONAL`, and
  `doctor` flags it), an explicit TLS 1.2 floor with an AEAD-only cipher
  policy, and a **refusal to start a PLAINTEXT listener on a non-loopback
  bind** unless `c2.allow_plaintext=true` (lab only) — an on-path observer
  could otherwise read and hijack the C2. `doctor` reports the posture.
- **Callback plausibility preflight.** Before a beacon-bound run,
  `callback_plausibility()` compares the advertised `c2.host` to each
  target (unroutable / loopback / private-vs-external) and warns per
  target, erroring when NO target could ever call back — the failure used
  to surface much later as "no beacon established" with no cause.
- **impacket aliases.** Modern installs ship `impacket-secretsdump`,
  `impacket-GetUserSPNs`, … instead of `secretsdump.py`; the tool registry
  and the AD command builders now resolve either, so a fully provisioned
  box no longer reports the whole AD chain as missing.
- **`nmap -O` is gated on raw-socket availability** (root on POSIX, the
  Npcap driver on Windows); without them the OS-detect adapter degrades to
  banner-based version detection instead of failing the capability.
- **Halt explains itself.** A `halt` now carries and renders the planner's
  rejected candidates (capability, fact, reason) plus `rejected_total`, and
  `plan` prints the same list — "no affordable path to goal" becomes a
  to-do list.
- **Checkpoint schema gate.** A checkpoint whose `schema` differs from the
  running build is still read, but the resume emits a `note` instead of
  silently using defaults for fields that moved.
- **Module tool gate.** `run` and `preflight` share one check derived from
  the module's own commands (alias-aware); quiet mode refuses only when the
  TOP suggestion's tool is missing, and `sudo`/`doas`-wrapped commands are
  checked for the real binary, not the wrapper.
- **Feasibility warnings for profile × goal.** `auto`/`agent` warn up
  front when a combination cannot succeed (mobile + beacon/deliver/…,
  `impact` without `engagement.ransom_sim_allow`, `evasion` without
  SYSTEM, `smb` + AD goals) instead of halting after the run.
- **Artifact disk usage.** `sessions`, `reports` and `logs` are declared
  with no TTL (never auto-deleted) and `doctor` measures their recursive
  size, so the engagement's own record is measured rather than pruned.
- **Redirector-first beacon builds.** New `c2.front` (a disposable public
  hop — a redirector or CDN) is what the beacons are built against instead
  of the operator's listener. A beacon that is captured therefore points at
  an address you can burn and rotate in minutes while the backend stays
  private; `get_c2_endpoint()` prefers the front, and both the build and new
  `doctor` check `c2-front` flag a beacon that would otherwise embed the
  backend directly.
- **Optional Go data plane (`c2d`).** `c2.transport_backend=go` selects a
  standalone static listener that speaks the SAME wire protocol (HMAC
  canonical string, AES-256-GCM envelope, routes, malleable catch-all) as the
  Python one, so an unmodified beacon cannot tell which backend answered. Its
  dependency set is the Go standard library: no interpreter, no third-party
  module, no OpenSSL to patch, no `Server:` banner. Python-side parity is
  pinned by tests against Python-computed key-derivation and signature
  vectors, plus an end-to-end `httptest` round trip. With `go` selected,
  auto-mode stops starting the Python listener (the two would fight for the
  port) and `doctor` reports the backend. The shell, the automation agent and
  the task/artifact policy stay in Python.
- **Dead-drop bootstrap.** `c2.bootstrap_dead_drop` (default on) makes the
  beacon resolve its live endpoint from the dead drop BEFORE the first
  check-in, so the compiled endpoint is only ever a fallback rung and the
  indirection can be rotated without a rebuild. `config dead-drop publish`
  with no arguments publishes the endpoint a beacon would dial right now,
  and `c2.dead_drop` is now declared in the config SCHEMA (it was read at
  call sites but invisible to the config plane).

#### Added — XSS bug class in the anomaly engine (`exploit/xss.py`)

XSS was the one bug class the hunt engine did not carry at all: the only
traces were four fuzz tokens and a tool-list entry, so a reflected/stored
XSS was invisible to both the manual workflow and the auto-mode.

- **New class `xss`** (`phantom/automation/exploit/xss.py`, registered in
  `_CLASS_PROBES` / `_MUTATIONS`): 8 payloads across the four injection
  contexts — markup (`<script>` / `<svg onload>` / `<img onerror>`), a
  double- and single-quoted attribute breakout, a JS-string breakout and an
  autofocus/onfocus attribute sink — each with a unique `phxssN` canary and
  the RAW byte (``<`` or a quote) the payload depends on.
- **The signal is real, not noise.** A marker only counts when the raw
  canary+markup comes back and was absent from the baseline, so a page that
  merely echoes the query (or HTML-encodes it) is never a hit. A bare
  `javascript:alert(1)` probe was deliberately rejected: it survives
  HTML-encoding, so it would flag a page that prints the value as text.
- **Execution-context guard** — a reflection inside `application/json` /
  `text/plain` is data, not script: `_score` reads the response
  `Content-Type` and refuses the marker outside HTML/SVG.
- **Bounded endpoint adaptation** — probes the reflection sinks
  (`q`/`s`/`search`/…) when discovery found no parameter, capped at 3
  params × 3 endpoints, so the request budget is never blown.
- Honest limit, stated in the module: this is static reflection analysis.
  No browser is driven, so DOM XSS and a stored XSS that fires on a
  different page are out of scope; `confirmed` means the reflection
  reproduced, not that a victim executed it.
- Tests: `tests/test_xss_class.py` (15) + the class-set invariant in
  `tests/test_anomaly.py`. Verify: 198 passed across the anomaly/hunt/
  exploit/attack-chain suites.

#### Added — exploit: XSS weaponization + the closed orphan edges

Two gaps found while auditing exploitation:

- **A confirmed reflected XSS now has a payoff path.** New capability
  `xss_weaponize` (`exploit/xss.py` builders + `kit.py` wiring) turns the
  confirmed reflection into the session-theft asset: `xss_exfil_payload()`
  emits the fire-and-forget `new Image().src` cookie beacon (or a POST of
  the curl + form fields in `creds` mode) and `xss_poc_url()` builds the
  ready-to-send PoC URL at the exact injection point. It reports the honest
  limit in its own description: delivery still needs a victim.
- **`attack_chain` had no edge for cmdi/deser/xss.** New predicates
  `_has_command_injection` / `_has_deserialization` / `_has_xss` and edges:
  confirmed cmdi/deser → `rce`, confirmed XSS → `creds`. (The EXECUTION path
  for cmdi already existed and works — `_pick_rce_candidate` →
  `rce_foothold` → `beacon_via_rce` inject the beacon through the confirmed
  parameter; what was missing was the graph edge, so path analysis ignored
  it.) `xss_exfil` added to `GOAL_FACTS["exploit"]` so the planner reaches
  the weaponizer. Tests: `tests/test_xss_weaponize.py` (15).

#### Fixed — self-improvement loop: three accounting/leak bugs

- **The PR budget is now claimed atomically, right before the push.**
  `publish()` used `can_pr()` + `count_pr()` — a check-then-act window in
  which concurrent workers could over-admit past the 2/day budget, while
  `EvolutionState.reserve_pr_slot()` (the atomic primitive added in P1-4)
  sat unused. Reserving at the push also means a failure *before* that
  point spends no slot.
- **The push no longer puts the token in argv.** The first `http.extraHeader`
  form still leaked the token into the child's argv (`ps` / Task Manager
  read `-c key=value`), and its fallback re-introduced the token-bearing
  URL that P1-6 exists to remove. The push now uses a git credential helper
  that reads the secret from the subprocess ENV; git output is redacted and
  there is no token-bearing fallback.
- **A failed authoring gives its GATE slot back.** `reserve_gate_slot()` is
  claimed at spawn, but `clear_authored()` did not release the gate counter
  — so an authoring failure (or an unavailable author) burned the daily
  gate budget for a gate run that never happened. New
  `EvolutionState.release_gate_slot()` (floored at zero).
  Tests: `tests/test_evolution_accounting.py`.

#### Changed — tool choice is now target-aware (and actually wired)

The toolbelt ranked tools by what is installed on the OPERATOR box and,
because nothing ever stamped `wm.chosen_tool`, its pick never reached the
adapters — every command silently used the hard-coded default. Now:

- `ToolOption.requires_service` + `TargetSurface` (`surface_from_wm`): an
  option that needs a service the TARGET does not expose is dropped before
  ranking, and when nothing survives the choice is `None` with an explicit
  reason ("target exposes no smb surface — tool not applicable") instead of
  a tool ground against an absent surface.
- `AutonomousAgent._stamp_tool_choice()` records the target-aware pick on
  `wm.chosen_tool` (with its reason) before autofill, so adapters route on
  it and a bad fit is auditable. Absent the stamp the adapters keep their
  deterministic default. Tests: `tests/test_toolbelt_target.py`.

#### Changed — reasoning: a confirmed bug now promotes its payoff move

New `AutonomousAgent._payoff_bonus()`: a CONFIRMED code-execution / session
primitive (cmdi/ssti/deser → `rce_foothold`, ssrf → `cloud_creds`,
traversal → `file_read`, sqli → `creds`, xss → `xss_exfil`) outranks ordinary
moves while it is UNCONSUMED, so the run weaponizes what it already proved
instead of wandering off to re-scan. The bonus disappears the moment the
payoff finding exists, so it cannot become a loop. Tests:
`tests/test_reasoning_payoff.py`.

#### Changed — two compromises from Fase 7/8/9 closed

- **Worker toolchain**: the offline `{nmap,curl,nc}` set stays as the test
  default only; the operator paths (`AutonomousAgent`, `run_auto_mode`, the
  `auto` CLI) inject the real `ToolRegistry()`.
- **Provisioning**: confirmed install runs ONLY pre-engagement
  (`--allow-install`, never with `--plan`/live runs).

#### Added — Fase 7/8/9: reasoning auto-mode, delivery payload, UX operatore

Queste tre fasi non sono un rework architetturale: sono la chiusura di
cuciture già esistenti ma inerti (tabelle non consumate, copie multiple
della stessa logica, flag senza effetto). Il dettaglio e i limiti sono nel
Log di `docs/ROADMAP.md`.

- **7.1 — il profilo decide il piano** (`automation/swarm/profile_policy.py`,
  nuovo). Prima `--profile` era un'etichetta: finiva nel threat model e
  nell'OPSEC ma non cambiava la chain. Ora `ProfilePolicy` mappa profilo →
  `chain` / `difficulty` (prior 0..1 che un passaggio renda) / `thin_surface`
  / `reason_hint`, ed è l'unico punto di policy; `--chain` esplicito vince
  sempre. Wired in `swarm/__init__.py`, `core/automode.py`,
  `core/shell/commands/auto.py`.
- **Controllo coerenza profilo↔target** (`check_profile_target`). Rileva i
  soli due casi che si contraddicono davvero (`mobile` su host senza telefono
  → fallback macchina; profilo macchina su numero di telefono → `mobile`),
  lo **annuncia** via `notifier.warn` (mai silenzioso) e il piano usa il
  profilo effettivo. Nuovo flag `--force-profile` su `auto`/`agent` per
  mantenere la scelta dell'operatore. Test: `tests/test_profile_target_check.py`
  (20).
- **7.2 — i tool si scelgono dalla registry** (`swarm/worker.py`). Rimosso
  l'hardcode `ToolRegistry(installed={"nmap","curl","nc"})`; `toolchain`
  ora è iniettabile con default offline deterministico per i test, mentre i
  path reali iniettano `ToolRegistry()`. Test: `tests/test_swarm_toolchain.py`.
- **7.3 — provisioning dei tool su consenso** (`automation/runtime/provision.py`,
  nuovo). `provision(...)` senza consenso **non chiama mai** l'installer;
  gira solo pre-engagement via `--allow-install` e mai con `--plan`. Test:
  `tests/test_provision.py`.
- **7.4 — belief revision per-fact + arbiter non silenzioso**
  (`automation/belief.py`, `agent.py`, `core/stream_contract.py`). Un fatto
  contraddittorio **revisiona** il precedente e traccia il conflitto; l'arbiter
  emette invece di tacere; nuovo evento `contradiction` nel contratto.
  Test: `tests/test_belief_revision.py`.
- **7.5 — decision trace** (`automation/brain/trace.py`, nuovo).
  `TraceEntry`/`DecisionTrace` cablati in `agent.py`, evento nel contratto e
  tracce nel report. Test: `tests/test_decision_trace.py`.
- **7.6 — la thin-surface policy è consumata** (`guidance/strategy.py`). La
  tabella di `profile_policy` (prima codice morto) ora guida il recovery di
  stallo. Test: `tests/test_thin_surface_policy.py`.
- **7.7 — checkpoint tabelle morte** (`tests/test_gap_tables_checkpoint.py`):
  ogni chiave di `GOAL_FACTS`/`_GAP_CAP_HINTS` deve avere un consumatore reale;
  rimossa la chiave morta in `fallback.py`.
- **8.1 — stager resiliente** (`utils/builder.py`, `automation/agent.py`):
  prova il download e, se fallisce, schedula un retry persistito con endpoint
  incorporato. Test: `tests/test_resilient_stager.py`.
- **8.2 — guardia loop residente beacon** (`tests/test_beacon_loop_residency.py`):
  pinna che `main.cpp` esca solo su EX/MG, con backoff capped e ladder via
  `cfg.on_failure()`.
- **8.3 — unica fonte OS→artefatto** (`utils/target_platform.py`, nuovo).
  Consolidate 5 copie divergenti (`modules/payload.py`, `core/netmap.py`,
  `automation/agent.py`, `core/c2_shell.py`); il default silenzioso
  "Unknown (defaulting to Linux x64)" è eliminato a favore di un fallback
  **dichiarato** con motivo/warning, e l'arch dichiarata sopravvive
  (`Unknown i386` → `x86`, non `x64`). Test: `tests/test_target_platform.py`,
  `tests/test_platform_single_source.py`.
- **9.1/9.2 — generator HID** (`utils/hid_builder.py`, nuovo). `BOARDS =
  ("pico","flipper","omg")`, `build_hid_payload(...)` emette DuckyScript o
  CircuitPython; la board è scelta dall'operatore, mai automatica. Wired in
  `modules/payload.py`. Test: `tests/test_hid_payload.py`.
- **9.3/9.4 — auto-open shell C2** (`core/c2_server.py`, `api/server.py`,
  `electron/src/components/C2Dashboard.tsx`). `auto_shell` **default OFF**,
  override `c2.auto_shell`/env, e ogni apertura/rifiuto finisce nell'audit
  hash-chained (`auto_shell_queued`). Test: `tests/test_c2_autoshell.py`.

Verifica: suite completa **3319 passed, 4 skipped, 12 subtests** ·
`electron && npx tsc --noEmit` exit 0.

#### Fixed — P0 hardening round 1 (docs/ROADMAP.md)

- **`chain execute` reported success for failed commands** — `execute_step()`
  now returns the real outcome: non-zero exit / timeout / guard refusal →
  `STEP FAILED` with findings NOT ingested (failed-command output is error
  text, not evidence); exit 0 → `STEP COMPLETED` or `NO FINDINGS`. Preview
  and execution share one command builder (`_build_shaped_command`) so the
  approved command is exactly the executed one.
- **C2 listener could silently fail to start** — a port conflict used to
  kill the server thread while the shell printed "Started". The bind now
  happens on the CONFIGURED host, captures `bind_error`, and `start()`
  raises `RuntimeError` instead of lying (mirrors the tracker contract).
- **Auto-persist now audited** — kept as the documented default (owner
  decision Q-1) but every auto-persist queueing lands in the immutable
  hash-chained audit log as `auto_persist_queued`.

#### Changed

- **Reproducible test bootstrap** — `requirements-dev.txt` pins the dev/test
  set; CI installs it instead of ad-hoc pip lines.
- **CI collects the whole suite by glob** — the hand-maintained test list
  silently skipped every new test file; collection now follows the directory
  with the two standalone integration scripts explicitly excluded (their
  module body compiles a real beacon and exits at import).

> Every entry below is work toward the next tagged release; the
> framework version stays **v3.0.0** until that tag lands. Subheadings
> keep the original working-version markers only as dates/history.

#### Added — AiTM reverse proxy (`craft aitm`), opt-in

Every social lure so far is a page WE wrote, and a clone has a smell: our
markup, our domain, and any change the real provider makes (logo, extra
field, security banner) makes it look wrong. The AiTM relay is the other
family, and the only one that works against a **live login**:

- **`phantom/automation/social/aitm.py`** — the tracker FETCHES the real
  login page, rewrites it minimally (form actions to our relay, absolute
  provider URLs to the mount, `<base>` / `integrity` / `nonce` / CSP metas
  dropped so the authentic document survives being served from another
  origin) and RELAYS the submission upstream. What comes back is the part a
  clone can never have: the **session cookies the provider issues after the
  second factor**, i.e. a logged-in browser rather than a stolen code.
- **Capture handles the shapes real IdPs use**: urlencoded, `multipart/form-data`
  (boundary matched case-sensitively — the lowercased-header bug collapsed
  the whole body into one worthless field) and JSON bodies. Credential fields
  are picked by specificity (`loginfmt` > `username`), with a substring
  fallback for suffixed names, plus OTP.
- **Cookie relaying** — `Domain=` is dropped (a cookie bound to the provider's
  host is discarded by the browser and the relay breaks), `Path`/`HttpOnly`/
  `SameSite` kept, `Secure` dropped only when we are not on HTTPS, and the
  upstream's own pre-auth cookies are carried forward on every hop.
- **Tracker mount** `/a/<code>` (page and assets) and `/a/<code>/p`
  (submission), gated by `TrackingServer.register_aitm()` plus the opt-in
  flag; an unmounted code (or the relay off) answers the same broken-endpoint
  decoy a scanner already knows, so the mount is not enumerable.
- **Operator surface**: `craft aitm <login-url>` / `craft sessions <code>` in
  the manual core, `POST /api/craft {type:"aitm"}` and `GET /api/craft/sessions`
  for Electron, and `sessions` in the `craft hits` payload.

Off by default and never wired to the auto-mode: it is credential theft
against a live service and it needs a **domain with TLS** in front. Stated
limits (in the module, the CLI and the README): FIDO2/passkeys,
certificate-pinned clients and device-bound conditional access close it.

#### Changed — social DM delivery is decided by the CHANNEL (attachment ≠ link)

The cold-link problem the operator kept hitting: a link in a first message is
clicked by almost nobody, and every free way to host a capture page shows a
domain the target can judge. A FILE that arrives in the chat has **no URL at
all** — the chat shows a document name, nothing else — so there is nothing to
call fake, and the capture fires when the recipient opens it.

- **`plan_delivery()` — the channel matrix decides the strategy**, per
  platform: `attachment` (the platform AND our transport carry a document:
  Telegram, console/dry-run), `two_stage` (no file transfer and the raw URL is
  always visible: Instagram, TikTok, X, Facebook, Reddit, SMS) or `link`.
  A `DM_PLAN:` marker records the decision *and its reason* (`why`, `needs`), so
  the reasoning log shows the choice instead of asserting it. An unknown
  platform gets the conservative `two_stage` plan: guessing "this channel takes
  files" and being wrong wastes the contact.
- **WhatsApp is reported as `transport-needed`, not `no`.** The platform does
  carry documents of any type, but there is no free official API — the artefact
  is the right payload and the transport is the missing piece (Meta Cloud API
  or a logged-in session). The plan keeps `strategy=attachment` with
  `carries_file=0` and names what is missing.
- **`launch_dm_attachment()` / `DM_ATTACH:`** — the artefact goes in the chat
  with a caption and **no link**. The engine degrades an attachment plan to
  two-stage when *this transport* cannot send a file (Discord's webhook could,
  it is simply not implemented), and never claims a file was delivered.
- **Two-stage contact, persisted.** The opener asks for NOTHING and concerns
  the target ("sorry — I think I sent you a file by mistake, is it yours?"),
  and the LINK IS HELD until a reply arrives: the new `dm_stage2` capability
  (identity-gated like every other contact action) calls `dm_second_stage()`.
  The wait lives in `data/social_state.json` (`conversations`), so a chain that
  started yesterday finishes today **from a new process** — the state file is
  v2 and a v1 file still loads.
- **Innocuous openers are the default.** `wrong_recipient`, `found_file`,
  `is_this_you`, `mentioned_doc` are `category=innocuous` and carry no link in
  stage 1. The old `security_verify|recruiter|collab|prize|invoice` stay
  available but are tagged `flagged` — they are the angles people have learned
  not to click. A flagged pretext still sends its link in one message
  (unchanged behaviour, and what an explicit `pretext=` gets).
- **`phantom/automation/social/attachment.py`** builds the capture artefact: a
  document page (HTML) or an image (SVG) that loads the tracker's `/px/<code>`
  pixel **on open**. It ships with a **double extension** —
  `document.pdf.html`, `image.jpg.svg` — because the OS and the chat read the
  LAST extension: the browser opens it and the pixel fires, while the name
  reads as a PDF/photo. The operative extension stays REAL and last (the rule
  the beacon path lives by: compare `beacon.mp4`, an .exe named .mp4 that does
  not run) — the cosmetic part is in the name, so what the target expected to
  open is what opens, and the address bar shows a local file (no domain to
  judge). Honest limit: some clients and gateways detect a double extension and
  warn, rename or drop it. The trade is reported per format by
  `attachment_trade()`; SVG reads even more like a photo but a viewer that
  ignores external references captures nothing. Neither carries a beacon: by
  decision, social captures and the beacon belongs to the exploit chain.
- `dm_delivery_report()` counts `DM_FILE` as a delivered contact (a report that
  only counted text messages would show zero for a channel that delivered the
  artefact perfectly) and reports the strategies seen.

#### Fixed — the tracker is a LOCAL transport (4 pre-existing red tests)

`transport_status()["tracker"]["ready"]` was `_tracker_public() or
_lab_lures_allowed()`, i.e. **not ready on a fresh checkout** — while the same
module's contract says a fresh checkout needs zero configuration to run the
local chain. `missing_transports("dm_launch")` and `("phish_identity")`
therefore reported the tracker as missing and the auto-mode skipped delivery
phases on a machine where nothing was wrong. (`tests/test_transport_detect.py`
had been failing since `tracker_is_public()` did not exist at all: the
`try/except` swallowed the ImportError and made the tracker *always* missing.)

The tracker now reports `ready: True` with a separate `public` flag and a
detail that still states what is at stake; the OPSEC refusal lives where the
lure is actually built (the deliverability preflight refuses a link carrying
the operator's IP, and `engagement.allow_unscoped` is the explicit lab opt-in).

#### Fixed — engagement data was committable (`.gitignore`)

Four runtime paths were not ignored, and they are exactly what must never reach
the repo: `data/ad_graph.json` (the AD graph of a live engagement),
`data/social_state.json` (personas and conversations — i.e. the targets),
`data/sessions/report_<target>_<ts>/` (the client report and the raw audit) and
`data/screenshots/` (victim screens). All four are ignored now, plus
`data/social_attachments/` for the artefacts this change generates (they embed
the lure codes). `git status --porcelain data/` is empty.

#### Fixed — `test_adapters_are_callable` failed by test ordering

`from __future__ import annotations` binds a non-callable `annotations` object
in every phase's `adapters` module; the interpreter twin of this test excludes
it, this one did not — so it passed or failed depending on whether another test
had already imported the submodule.

#### Added — link-preview crawler guard (the preview is not the victim)

- **`is_preview_bot()` + guard in the tracking handler.** When a lure URL is
  pasted into WhatsApp / Instagram / Telegram / Discord / X / iMessage, the
  platform builds the preview card by fetching the URL **from its own
  infrastructure** — not from the target's device. Those requests used to be
  treated as a visit: they recorded a false "victim" IP (Meta/Telegram's),
  could burn a one-shot tracking code, and the dropper could even hand the
  compiled implant to a crawler with nobody behind it.
- Crawlers are now answered with the **card only**: Open-Graph tags intact
  (so the DM/mail renders a genuine video preview — a bare link is the #1
  spam tell), **no payload, no redirect, nothing written to the ledger**.
- `preview_page()` always resolves to a real thumbnail (`og:image`), so the
  card never renders in the "broken share" state that makes the target
  suspicious.
#### Added — `craft idn`: the homograph verdict, with evidence

The Cyrillic-homograph idea ("an instagram with Cyrillic letters") comes up
because it sounds like the free way to make a link look like the real brand.
`idn_verdict()` answers with the actual mechanism instead of an opinion:

- **Scripts are analysed PER LABEL, not per domain.** A Latin TLD is normal,
  so judging the whole name would wrongly flag every IDN that ends in `.com`.
  `_label_scripts()` + `mixed_label` report exactly which label mixes, and
  only a label that mixes scripts is what the IDN display policy punycodes.
- **The mixed case is the one that fails.** `\u0456nstagram.com` (Cyrillic
  dotted i + Latin) → `mixed_label = "\u0456nstagram"` → punycode
  `xn--nstagram-shh.com` → that ASCII form is what the address bar shows,
  i.e. the opposite of camouflage, in exactly the case the trick exists for.
- **The single-script case imitates nothing.** A fully Cyrillic label
  (`\u0438\u043d\u0441\u0442\u0430.com`) IS rendered in Unicode by browsers,
  but it reads as Cyrillic letters, not as `instagram.com` — and it still has
  to be registered (no free service hands out an IDN label under a domain
  you do not own).
- Every verdict carries `free_alternative`, pointing at the anchor: the
  VISIBLE text of a link can literally be `instagram.com/reel/abc` (even
  with Cyrillic characters, because it is TEXT, not a domain) while the href
  is the tracker — no registration, no punycode, no browser warning.
- Exposed as `craft idn <domain>` and covered by `TestIDNHomograph`
  (mixed → punycode, single script → Unicode but not an imitation, ASCII TLD
  not counted as a second script, free alternative always offered).

#### Changed — a failed delivery now looks like a REMOVED post, not a clone

The dropper page used to degrade to a generic "Content is loading" footer.
A half-working **replica** of a platform is suspicious; a platform's own
**error page** is completely normal — users see "this page isn't available"
every day. So on failure the page now drops the video and shows the real
error copy of the skin being imitated:

- Instagram: *Sorry, this page isn't available* / *The link you followed may
  be broken, or the page may have been removed.*
- TikTok: *Couldn't find this video* / *This video may have been removed, or
  the link may be incorrect.*
- YouTube: *This video isn't available anymore* / *This video may have been
  removed by the uploader…*

`dead()` fires on a non-OK response **and** on a network failure, hiding the
stage, the caption and the error block so a live delivery never shows any of
it. That keeps the lure alive for a second attempt instead of burning it on
an exposed clone.

- **The scanner decoy is now a boring infrastructure error**: `502 Bad
  Gateway` with the standard nginx page (served as a real 502), instead of a
  generic "page not available" 200 body. A gateway hiccup is the most
  ordinary thing on the web — nothing to score, nothing to remember, and no
  hint that the URL is worth a second look.
- Covered by new `TestPreviewCrawlerGuard` cases (platform error copy per
  skin, error block hidden by default, `dead()` wired on both failure paths)
  and the corrected `test_craft_netmap` assertion.

#### Added — the second masking mechanism in `craft channels`

`channel_matrix()` (and `craft channels`) only described the anchor, so for
WhatsApp / SMS / Instagram / YouTube description it just said "visible" with
no way forward. Hiding the destination has **two** mechanisms, and the tool
now reports both:

- **A — anchor (link text).** Works only where the client renders link TEXT:
  HTML email, Telegram HTML, Discord markdown, and a page the operator
  publishes. Cost: mail clients show the real href on hover/long-press, and
  visible text disagreeing with the href is itself a phishing tell.
- **B — a real third-party domain in front.** A public shortener (`is.gd`)
  or a platform that rewrites links (`t.co`): the target reads a real,
  neutral domain that forwards to the tracker. This one **works on every
  channel**, including the four where A fails, at the cost of the third
  party seeing the destination (and being able to block it) and of losing
  the video preview card — the card would be built from the shortener's own
  domain.
- `truth` now states it outright: **neither mechanism fakes a domain**, and
  after the click the address bar always shows the operator's domain — no
  redirect, header or parameter can change that. Both mechanisms hide what
  the target READS, never what they see after the click. Every channel row
  also carries `redirect_works: true`.
- Covered by new `TestChannelMatrix` cases (mechanism split, channel
  classification, redirect availability everywhere).

#### Fixed — the beacon was delivered with an unrunnable filename

Two real delivery bugs, either of which made a click worthless: the file
arrived, and then could not run.

- **The dropper page forced `.mp4` on every platform.**
  `_player_page` handed the browser `a.download="video-<code>.mp4"`
  regardless of the OS — so the C2's Windows PE was saved as `.mp4`
  (Windows hands it to the media player: it never executes) and the Android
  APK was saved as `.mp4` (it cannot be installed). Downloads now get a
  **runnable, OS-matched** name via `download_name_for()`:
  `VideoPlayer-<code>.exe`, `VideoPlayer-<code>.apk`, and no extension on
  Linux/macOS where the artifact is `chmod +x`-run. Overridable per lure via
  `register_player(meta={"download_name": …})`.
- **The C2 payload endpoint sent no `Content-Disposition`.** A browser then
  names the download after the last URL segment — `payload_android`, with
  **no extension at all** — which cannot be run on Windows nor installed on
  Android. `payload_download_name()` now supplies a per-route runnable name
  (`VideoPlayer.exe`, `VideoPlayer.apk`, `remote.exe`, extension-less ELF
  names) and the handler sends it as `attachment; filename=…`.
- The rule is now stated where it is enforced: **the innocent part belongs
  in the stem, never in the extension.** A fake extension is exactly what
  stops the payload from running after the download it paid for.
- Covered by `tests/test_payload_download_name.py` and
  `TestDeliveryOsDetection::test_player_page_saves_a_runnable_name`; the old
  `test_craft_netmap` assertion that encoded the `.mp4` behaviour was
  corrected with it.

#### Fixed — `craft real` leaked the tracker URL into the content

`craft real` shipped a real outer URL but then handed back the **raw**
tracker link for the description — which is visible exactly like a raw link
in a DM, so the extra hop changed nothing for the target. Fixed properly:

- **`host_supports_anchor()` + `_ANCHOR_CAPABLE_HOSTS`.** Hiding the
destination is a **renderer** capability — only a client that displays link
TEXT can show one thing and open another. Of the real hosts:
  `sites.google.com`, `notion.site`, `github.io`, `medium.com`,
  `substack.com`, `docs.google.com`, `drive.google.com` let the operator set
  anchor text; `youtube.com`, `youtu.be`, `forms.gle`, `dropbox.com`,
  `linkedin.com` do **not**.
- **`craft real` no longer lies.** When the placement can carry an anchor it
  returns `inner_paste = <a href="<tracker>">instagram.com/reel/…</a>` (the
  target READS the plausible domain and opens the tracker) plus
  `supports_anchor: true`. When it cannot (a YouTube description renders the
  raw URL) it returns
a `destination_visible_on_<host>` warning, `supports_anchor: false`,
  `recommended_middle_hops` and an explicit "CANNOT hide the destination" in
  the note — instead of silently handing back a visible tracker URL.
- **`craft channels [url|code]`** (+ `channel_matrix()`): the honest table of
  where the destination can be hidden (HTML email, Telegram HTML, Discord
  markdown, a page you publish) and where the raw domain is all the target
  reads (WhatsApp, SMS, Instagram caption/DM, YouTube description), with the
  exact string to paste for each. Its `truth` field states the rule: no
  redirect, header or parameter makes a browser display a URL other than the
  one it requested, so on the visible channels the only lever is WHICH
  domain is shown.
- Covered by new `TestAnchorCapability` and `TestChannelMatrix` cases in
  `tests/test_craft_real.py`.

#### Added — `craft real`: the REAL first hop (a convincing link, no domain)

A URL's domain is the address of the server that answers it, so our host can
never answer as `instagram.com`. The fix is to **stop putting our host in the
first hop**: the message carries a URL that genuinely IS on a real platform,
and the capture lives INSIDE that content.

- **`craft real <real-url> [ipgrab|reel|beacon-player]`** (also
  `type: "real"` on `POST /api/craft`). Validates the outer URL against the
  hosts the operator can actually publish on — and all of them are free:
  `youtube.com` / `youtu.be`, `drive|docs|sites.google.com`, `forms.gle`,
  `notion.site`, `dropbox.com`, `github.io`, `medium.com`, `substack.com`,
  `linkedin.com`. An invented `instagram.com/reel/…` is **refused** with a
  clear reason: Instagram would answer it and the capture would never happen.
- Emits the ready-to-paste kit: the real outer URL for the DM/email, the
  tracker link (built by the existing crafts) to place INSIDE the content,
  WHERE to place it (description + pinned comment, bio, a link inside the
  document, a Story link sticker), the per-code value for `craft hits` /
  `craft wait`, and the message text.
- **The message text contains only the real URL** — no operator domain ever
  reaches the target, which is the whole point. Covered by
  `tests/test_craft_real.py`.
- Honest cost, stated in the tool output: one extra tap, and the video /
  document / page must exist. That is how real campaigns abuse
  YouTube/Drive/Notion — not by faking a domain, which is impossible.
- **`craft pixel` no longer ships a hidden image.** It still used
  `style="display:none"`, the same spam marker (and Gmail-stripped element)
  fixed in the email template: a hidden pixel hurts delivery AND kills the
  capture. It is now a normal inline 1x1 with `border:0`.

#### Added — beacon file delivery over DM (Telegram `sendDocument`)

- **`DMTransport.send_document()` + `supports_files`.** The DM chain could
  only send text and a link; it can now attach a real artifact. Telegram is
  the one social channel whose policy allows it — the Bot API enforces **no
  extension blocklist**, so a PE / ELF / APK goes through as an ordinary
  document (multipart `sendDocument`, up to 50 MB via bot). The beacon is
  therefore delivered **without a link click**: the file lands in the chat
  and the target saves it.
- **Honest scope, enforced in code.** `supports_files` is False everywhere
  else and `send_document()` returns False, so the caller cannot pretend a
  file was delivered where the platform does not allow one: WhatsApp
  sanitises executables, Discord blocks them, Instagram/TikTok have no file
  transfer at all. `launch_dm_file()` emits
  `DM_FILE: to=… platform=… name=… delivered=…` and, when the channel
  cannot carry a file, returns a clear
  `ERROR: file_delivery_unsupported_on_<platform>` instead of a silent
  success.
- The delivery boundary is documented where it belongs: transport ≠
  execution. Once the recipient saves the file, Windows tags it
  (Mark-of-the-Web) and SmartScreen / Defender / the AV run on the host —
  which is the layer the beacon's evasion targets.
- Covered by `tests/test_social_dm.py::TestDMFileDelivery` (multipart shape,
  token/path guards, per-platform capability, `DM_FILE` markers,
  unsupported-channel fallback).

#### Added — two-stage JS gate (scanner-proof delivery, opt-in)

- **`tracker.js_challenge` (default OFF, `PHANTOM_TRACK_JS_CHALLENGE`).** A
  URL scanner parses HTML; it does not run scripts. On the first pass every
  page route (`/reel/…`, `/v/…`, `/l/…` and the payload **redirect**) now
  answers with a bland interstitial — no lure, no payload URL, no credential
  form — plus a `Set-Cookie` gate token and a JS `location.replace` reload.
  A real browser returns a few milliseconds later (invisible to the human)
  and receives the real page; a scanner never does.
- This closes the last exposure the decoy could not: an *unknown* scanner
  that is not in the UA list still could not read the payload URL or the
  fake login form out of the HTML. Asset routes (`/i/`, `/px/`) are never
  gated — a mail client cannot run the challenge, and the image must render.
- Default OFF so the lab and the test suite behave like a plain capture
  server; a real engagement turns it on.
- Covered by new `TestPreviewCrawlerGuard` cases: first pass serves the
  interstitial for the dropper page, the redirect and the login page with no
  recorded hit; second pass with the gate cookie serves the real page and
  records the hit; images bypass the gate.

#### Added — pre-send deliverability preflight + scanner decoy (email-hop evasion)

- **`deliverability.py` — pre-send anti-blocking preflight.** The email hop
  is the one stage that fails *silently*: a message dropped by the gateway or
  filed to Spam looks exactly like "nobody clicked". Every rendered message
  is now scored against the vectors Gmail / Microsoft 365 actually filter on
  and emitted as `DELIVERABILITY: score=… grade=… issues=…`, with an explicit
  `WARNING: message likely DROPPED` line + the single highest-value fix when
  a **critical** issue is present (send is reported, never blocked — the
  operator decides). Vectors: sender domain / free-mail sender, link host vs
  sender domain, bare IP, loopback, one-shot tunnel (`trycloudflare`,
  `ngrok`, `workers.dev`…), dynamic DNS, public shortener, non-HTTPS link,
  hidden pixel, image-only mail, text-to-image ratio, spam phrases, shouty /
  long / empty subject, HTML with no plaintext part, bulk without
  unsubscribe.
- **`templates.py` — the hidden tracking pixel is gone.** `display:none` on
  the pixel is a classic spam marker *and* Gmail strips it, which silently
  killed open tracking on top of hurting delivery. It is now a normal inline
  1x1 with `border:0` and a plausible `alt`.
- **Mixed-script obfuscation is now flagged, not trusted.** The Cyrillic
  homoglyph pass on subject/display name increases the spam score (filters
  score mixed-script strings heavily), so the preflight reports it as
  `mixed_script` (high) with the filter-neutral alternative.
- **`is_scanner()` + decoy page in the tracker.** A URL-reputation scanner or
  secure-email gateway (Proofpoint, Mimecast, Barracuda, IronPort, Zscaler,
  Netskope, urlscan, VirusTotal, Google Safe Browsing, Defender/SafeLinks,
  any.run, Joe Sandbox, hybrid-analysis…) probing the lure used to receive
  the reel page (or a redirect toward the compiled binary) — which is exactly
  how a URL gets flagged and the domain burned for every recipient. They now
  get a mundane static placeholder (200, no lure, no payload, no redirect)
  and the visit is logged as `OpenEvent(scanner=True)` — intel that the
  engagement is being inspected. Asset routes are handled first, so a gateway
  probing an image lure still receives the image.
- Covered by `tests/test_deliverability.py` (24 tests: identity, domain/link,
  content, scoring, template integration) and new
  `TestPreviewCrawlerGuard` cases for scanner detection, decoy response and
  scanner asset delivery.

#### Added — image-proxy awareness (the zero-click lure was recording robots)

- **`is_image_proxy()` + `OpenEvent.proxied`.** The image lure is the real
  zero-click (`<img src="…/i/<code>">` fires on RENDER), but the big mail
  providers do not let the mailbox fetch it directly: Gmail/Workspace use
  `googleimageproxy`, Yahoo `yahoomailproxy`, Outlook its own edge, Apple
  Mail Privacy Protection **pre-fetches every image** (a false "open" by
  design), and Proofpoint/Mimecast/IronPort/Zscaler proof the asset.
- None of those is the recipient. The asset is still **served** (a broken
  image is a spam signal), but the event is tagged `proxied=True` and a mail
  proxy on `/i/<code>` no longer writes a false **victim IP** into the
  ledger — only a direct load by the target's own client is a real hit.
- Asset routes are now served *before* the crawler guard, so a mail proxy
  receives the image instead of the preview card.
- Covered by new tests: direct load = `VictimHit`; `GoogleImageProxy` →
  image served + `opens` entry flagged `proxied` + no victim hit.

- Covered by `tests/test_social_share.py::TestPreviewCrawlerGuard` (YouTube/
  WhatsApp/Telegram/Discord/Applebot detection; card with `og:image`; no
  `payload` in the crawler response; beacon `redirect` never followed by a
  bot; pixel load by a bot is not an email-open; the human still gets the
  dropper and is recorded).

#### Added — wrong-person guardrail (identity confidence) + persisted social state

- **Identity-confidence gate** (`phantom/automation/social/identity_confidence.py`)
  — acting on the wrong person (same username, different human) burns the
  engagement AND harms an innocent third party. Every cross-platform
  identity candidate found during deep recon is now scored into tiers:
  CONFIRMED (avatar-hash equality, cross-link, same email/phone — proofs a
  username collision cannot fake), PROBABLE (weak signals agreeing),
  UNRELATED (same handle alone, deliberately weak). Emitted as
  `IDENTITY_CONF:` markers → `identity_conf` findings → loaded into the
  target ledger (`set_identity_tiers`); `activatable()` refuses
  PROBABLE/UNRELATED pivots (read-only recon only) unless `--aggressive`.
  Weak-signal sums cap below CONFIRMED — coincidences never add up to proof.
- **Persistent social state** (`phantom/automation/social/persona_state.py`,
  `data/social_state.json` 0600, atomic writes) — the warmup clock and the
  follow-request ledger now survive phantom restarts and are re-evaluated
  against WALL-CLOCK time: persona warmup 72h (6h aggressive, idempotent —
  a re-run never resets it), follow sent yesterday still pending today,
  accepts recorded offline are picked up on the next session, and
  `wait_follow` reloads the ledger mid-wait. The persona warmup gate now
  fronts `dm()` and `campaign()` (speed reports but never blocks,
  aggressive passes explicitly).
- **AD graph + attack paths in the manual core** (`phantom/core/ad_graph.py`)
  — BloodHound-style node/edge model (users, groups, computers, domains,
  sessions, ACL edges) with shortest-path-to-DA analysis, `ad` shell
  commands + `ad_*` API routes + Electron `AdGraphPanel`. **Ingest bridge
  fixed**: the graph now folds the finding kinds the agent actually
  emits (`ad_users` lists, `ad_weakness` hosts, domain `creds`) — the
  earlier version only read `ad_user`/`ad_edge` shapes nothing produced,
  so auto-mode AD data never reached the core's graph. Domain credentialed
  access links the user to the domain even when enumeration already
  created the node (regression-tested).
- **Transitive group nesting in AD paths** — `paths_to()` expands
  member_of chains and inherits each group's power edges (user → G1 → G2,
  G2 admin_to DC01 ⇒ user reaches DC01), the BloodHound property direct
  edges alone miss; cycle-guarded. New tests in `tests/test_ad_graph_ingest.py`.
- **Contact-graph overlap (5th identity signal)** — commenter/tagged
  handles mined from BOTH profiles: ≥3 shared contacts contributes
  PROBABLE-grade evidence (capped 0.70, never CONFIRMED alone). Tests:
  `tests/test_identity_and_warmup.py` (28).
- **Identity gate enforced at the CONTACT chokepoint** — the tier map is
  captured from `IDENTITY_CONF` markers and consulted by
  `SocialEngine.dm()` / `dm_follow()` (`_contact_allowed`): an unconfirmed
  cross-platform handle is skipped with an explicit
  `identity_unconfirmed_skipped` marker instead of receiving the DM.
  Previously the gate protected the ledger pivot but not the send.
- **Tracker/C2 port collision killed** — both servers defaulted to 8080
  and the tracker's bind failure was SILENT (`bind_error` only), so every
  lure link pointed at a server nobody was listening on. The tracker now
  defaults to 8081 (C2 keeps 8080), probes availability without
  `SO_REUSEADDR` (on Windows the reuse flag allows a silent second bind)
  and auto-shifts to the next free port, recording `port_shifted_from`.
  The main docker-compose publishes 8081 too.
- **Final hop = the REAL video** — video lures (`craft reel`,
  `craft beacon-player`, and the auto-mode DM lure) now register a
  per-code redirect to the genuine platform page, so a plain click
  captures IP/UA and then lands on the actual Instagram/TikTok/YouTube
  video: the experience is "I opened the shared video and it played".
  What remains impossible is the FIRST hop showing instagram.com — that
  domain belongs to Instagram, and a request to it never reaches this
  server; where the client renders link TEXT the masked link covers it.
- **Masked DM links (visible text != destination)** — where the channel
  renders link TEXT, the DM now shows a plausible platform share URL
  (`instagram.com/reel/<id>`, `tiktok.com/@user/video/<id>`, `youtu.be/…`)
  while the href stays the tracker: Telegram copies `<a href>` + HTML
  parse mode, Discord uses a markdown masked link, and the `DM_SENT`
  marker reports `masked=1`. Channels without the capability keep the raw
  URL — the domain is genuinely visible there and the framework does not
  pretend otherwise.
- **Video-lure preview cards (OG/Twitter meta)** — the reel/shorts lure
  pages now carry Open Graph + Twitter-card tags (og:title,
  og:site_name = the platform skin, og:image = the REAL YouTube frame,
  og:video:url, twitter:card=player). A link with no preview is the #1
  "spam" signal in a DM; with the card the message renders like a
  genuine shared video before anyone clicks.
- **Payload URLs behind a TLS proxy** — with a domain on 443 the payload
  URL drops the explicit port (`https://cdn.example/api/v1/payload`),
  so the dropper page fetches a clean same-host URL like any other asset.
- **C2 callback address: loopback default killed** — the shipped
  `c2.host` default was `127.0.0.1`, so every beacon (and every dropper
  payload URL) pointed at the victim's OWN loopback: a dead beacon and a
  dead download link, silent until the engagement fails. The default is
  now empty (routable address auto-derived) and a loopback value coming
  from the config FILE is treated as unset, so existing installs are
  fixed too (an explicit `PHANTOM_C2_HOST` still wins). The setup wizard
  now asks for the C2 host, and the dropper refuses to hand a victim a
  loopback payload URL (degrades to the IP-grab reel).
- **DM lure is now the 2-in-1 (IP grab + beacon)** — the auto-mode's DM
  path used the plain video share link (IP only). It now builds the
  dropper-player when the C2 listener is live: the reel/shorts page load
  captures the IP and the play click ALSO downloads the beacon matching
  the visitor's OS (per-OS `payload_urls`, no need to know the target OS
  at build time). C2 down -> graceful fallback to the pure IP-grab reel,
  so an engagement never loses the IP when the beacon fails.
- **Tracker OPSEC: a lure link must never expose the operator** —
  falling back to the LAN address in a lure URL was an operational
  failure (a SOC analyst reads the attacker's box in the mail headers),
  so the inference is REMOVED. `tracker_is_public()` now defines a real
  lure URL as a DOMAIN (TLS recommended), `tracker_opsec_warnings()`
  spells out what a victim would see, and the delivery capabilities
  (`phish_identity`, `campaign_launch`, `dm_launch`) are GATED on it —
  lab/CTF runs opt in explicitly via the unscoped escape hatch. The
  setup wizard warns instead of suggesting an IP.
- **Wizard output ASCII-safe** — the setup wizard printed Unicode status
  glyphs through plain `print()` and crashed on cp1252 Windows consoles
  (`UnicodeEncodeError`). Now `[OK]`/`[X]`, and `phantom setup` states
  explicitly that it installs TOOLS only (channels are configured by the
  in-console `setup`).
- **Email-variant breach matching** — from the dossier name/company,
  standard registration patterns (`mario.rossi@`, `mrossi@`, `first+ig@`)
  are checked through the breach API: a variant that surfaces in a dump
  IS the account's real email even when no bio ever showed it. Emitted as
  `IDENTITY: email=… source=breach_pattern_match`.
- New tests: `tests/test_identity_and_warmup.py` (21),
  `tests/test_ad_graph.py` (11). Regression: 266+ targeted suites green.

#### Added — one-liner install + guided setup (`install/`, `phantom setup`, `phantom doctor`)

Phantom is now installable without `git clone`, like any modern CLI:

- **Cross-platform one-liners** — `irm .../install/install.ps1 | iex`
  (Windows) and `curl -fsSL .../install/install.sh | sh` (Linux/macOS):
  tarball from `main` (integrity-checked), user-scope install
  (`%LOCALAPPDATA%\Phantom` / `~/.phantom`), private venv, `phantom` /
  `phantom.c2` / `phantom.auto` launchers on the user PATH. No admin,
  nothing silent, idempotent.
- **`phantom doctor`** — read-only diagnostics: python, tool coverage,
  docker, WSL state, LLM transport. Installs nothing, ever.
- **`phantom setup`** — guided wizard, ask-once: shows the exact
  deduplicated package list for the platform (from the new reviewable
  `tool_manifest.py`), one consent, then non-interactive install
  (`--no-install-recommends`, `DEBIAN_FRONTEND=noninteractive`), with
  pip fallback for distro-less entries (impacket, httpx-toolkit).
- **`phantom setup wsl`** — guided Windows WSL flow: detects the exact
  state (not installed / no distro / ready), explains that admin + one
  reboot are required BEFORE asking, launches `wsl --install -d
  kali-linux` via UAC on consent, and resumes after reboot with the
  unattended toolbox config (WSL-root aware, reusing the executor's
  routing). Every step resumable.
- **Tool manifest** (`phantom/utils/tool_manifest.py`) — the single
  source of truth mapping capability-referenced tools to distro
  packages (apt/dnf/pacman/pip/brew). Structural fix for the
  'apt-get install deploy-agent' class of bug: package names live in
  reviewable code, phantom commands are never package names, and the
  manifest is consumed by the CLI wizard, `doctor` and the Electron
  preflight panel alike.
New tests: `tests/test_setup_wizard.py` (18) — manifest dedupe, consent
behaviour, WSL state machine, doctor read-only guarantee.

#### Added — self-improvement loop (`--evolution` / `--beta`)

The experience engine now closes its own gaps. A SINGLE learnable
failure whose cause is one a capability file can fix (`waf_blocked`,
`not_found`, `unsupported`) spawns a background author sub-agent (the
run never blocks; the planner already adapts in-run around one-off
walls, so no repetition threshold — the gate + daily budgets are the
noise dampers):

1. **Authors** a new capability + test + PROPOSAL with the LLM — reads
   the repo ON DEMAND (`READ <path>` protocol, redacted, max 4 rounds /
   20 reads), writes mechanically confined to `guidance/learned/`,
   `tests/learned/`, `docs/evolution/`.
2. **Gates** it end-to-end: AST allowlist → registry load → offline
   unit subset → **lab dry-run through the real pipeline**. The lab is
   automatic for every user: an already-running compose (8081) is used
   as-is, otherwise the shipped two-host stack starts on remapped ports
   (18081) and is torn down after the gate — never the operator's
   machines (mandatory: no proof, no PR).
3. **Repairs** from gate failures with a dynamic attempt budget
   (3–5, scaled by the pattern's authoring track record); on total
   failure: rollback + postmortem, no PR.
4. **Publishes** to branch `auto-evolution/<id>` + PR into `dev` with
   proposal and gate results (token `PHANTOM_EVOLUTION_TOKEN`; budgets
   5 gate runs/day, 2 PRs/day; never self-merges).
5. **Integrates with zero plumbing** — `learned/` is a live package the
   registry scans every boot; merged PRs auto-load everywhere.

`--beta` loads capabilities from OPEN auto-evolution PRs of the repo —
after passing the same full gate on this machine, session-only, from a
temp checkout (working tree untouched). `review` in the AUTO shell
shows authored patterns, budgets and learned capabilities.
New tests: `tests/test_evolution.py` (31), `tests/test_experience_trigger.py` (7).

#### Learning engine, engagement timeline, remote LLM transport

- **`phantom/automation/brain/experience/`** — the case-based LEARNING engine,
  separate from reasoning: situation signature (`signature.py`), failure
  taxonomy with environmental causes excluded (`causes.py`), bounded atomic
  episode store (`cases.py`), retrieval into planner multipliers
  (`retrieve.py`), age pruning + promotion into the coarse priors
  (`consolidate.py`). It records the situation, the technique, the outcome,
  WHY it failed and which move unblocked it — the actual repair relation,
  matched by trail position (two moves routinely share a clock tick, so
  timestamp ordering would silently miss it). It only REORDERS moves the
  planner has already allowed.
- **Storage policy** — engagement-scoped by default (memory only, nothing
  written to disk); `--experience` / `experience on` in the AUTO shell turns
  on cross-engagement persistence to `data/experience_cases.json`.
- **`phantom/automation/timeline.py`** — every run produces a chronological
  narrative merging findings, actions, failures, detection-risk events and C2
  activity, each tagged with its kill-chain phase (resolved via the canonical
  phase index) and severity. Rendered in both the raw and the client report;
  the client view hides commands and **omits credential findings entirely**
  (the committed client-report test caught the first version leaking them).
- **Pluggable LLM transport** (`llm_advisor.py`) — `local` (GGUF, default,
  zero egress) or `remote` (any OpenAI-compatible endpoint via
  `PHANTOM_LLM_BACKEND`/`_URL`/`_API_KEY`/`_REMOTE_MODEL`). On the remote path
  every message is **redacted** (IPs, hosts, domains, emails, `DOMAIN\\user`,
  paths, hashes, credential-looking strings) at the single boundary where data
  would leave the process. Added `classify_failure()`: deterministic rules
  first, the model only for the ambiguous tail, and its answer is accepted
  only if it is a member of the taxonomy.
- **Electron — Learning panel** (INTEL section): episodes/learnable/success/
  failure stats, failure-cause distribution, reliable vs deprioritised
  patterns, recent cause→repair episodes and an explicit reset;
  `GET /api/learning`, `POST /api/learning/reset`, and the auto-mode run body
  now accepts `experience`.
- **Docs** — README (learning engine, timeline, LLM transport), `.env.example`
  and the AUTO shell `flags` help.

#### Internal expansion: recon interno → movimento laterale (auto-mode + core)

- **Fase `expand`** nella scaletta deep: dopo `post_exploit` l'auto-mode
  pianifica `internal_recon` (interfaces/routes/ARP dal beacon) e
  `internal_probe` (sweep TCP bounded dei vicini per SSH/SMB/WinRM). Prima
  queste due capability erano **orfane**: nessun goal richiedeva
  `internal_host`/`internal_service`, quindi non venivano mai pianificate.
- **Slot `host` dei pivot dal recon interno**: `lateral_pivot`/`smb_pivot`/
  `winrm_pivot` scelgono prima un peer `internal_service` che parla il loro
  servizio, poi ripiegano sul peer della campaign. In single-target il
  movimento laterale non è più bloccato da *"no peer host"*.
- **Scope dei peer**: i peer scoperti entrano nel `TargetLedger` con la
  regola di scope **normale** (non ereditata) — un vicino ARP fuori scope
  non è autorizzato e non può mai diventare target di pivot.
- **`edr_disable`**: nuovo goal `evasion` (`defensive_gap`) e gate esplicito
  `--aggressive` + SYSTEM (prima era orfano e non gated).
- **Core manuale**: nuovi goal `internal.host`/`internal.service` in
  `chain.py`, operatori `recon.internal`/`probe.internal` e proiezione dei
  fact, così anche `chain preview` mostra l'espansione interna.
- **Test**: nuovo `tests/test_internal_expand.py` (14) + aggiornato
  `test_automation_deep.py`.

#### Mobile: superficie device end-to-end, ramo piattaforma Android/iOS

- **Lo stadio `mobile` è realmente pianificato**: `mobile_surface_device`
  (target dispositivo / superficie mobile confermata) e `mobile_surface_host`
  (host con servizi visibili, sotto la fase footprint). Prima `mobile_probe`
  e `mobile_mdm_fingerprint` erano **orfane**. La dottrina `CLASS_MOBILE`
  ora ha lo stadio `mobile` tra `identity` e `social`.
- **Un telefono è un DEVICE, non una persona**: `classify()` mappa `phone`
  su `CLASS_MOBILE`, così il ramo piattaforma è raggiungibile per il target
  primario (la dottrina mobile inizia comunque da identity/OSINT).
- **Ramo piattaforma (Android vs iOS)** nel fingerprint MDM: il probe invia
  ora un User-Agent **iOS e Android** e registra la piattaforma che ottiene
  risposta → nuovo fact `mobile_platform`.
- **Dottrina platform-conditional**: un iOS **non gestito da MDM** non può
  eseguire il nostro binario, quindi `allows("mobile", "beacon", platform="ios",
  managed=False)` è **False** (nessuno stadio beacon); iOS supervisionato e
  Android restano abilitati.
- **Target di build iOS onesto**: `_PLATFORM_OUT["ios"]` /
  `_REMOTE_OUT["ios"]` registrati come dylib; `check_build_env("ios")`
  rifiuta su host non-macOS con un messaggio esplicito (nessun
  cross-toolchain produce un binario eseguibile su device non-jailbroken:
  serve macOS + Xcode + firma enterprise, delivery via MDM).
- **Test**: nuovo `tests/test_mobile_chain.py` (24).

#### Wiring dei dati: auto-mode ↔ core manuale ↔ report

- **Nuovo `phantom/core/session_bridge.py`** — un unico ponte tra le due
  metà di Phantom, prima con memorie separate:
  * **auto-mode → core** (`merge_agent_into_session`): servizi, OS, creds,
    beacon, persistenza, peer interni, gap EDR, cloud e mobile finiscono in
    `session.knowledge_base` **e** nel WorldModel manuale, quindi `map`,
    `suggest`, `exploit`, `payload` e il report vedono la stessa verità.
  * **core → auto-mode** (`seed_findings_from_session` / `seed_agent_wm`):
    quello che l'operatore ha già trovato a mano semina il WorldModel
    dell'agente, che non riparte da zero (neanche con `--resume`).
  * Entrambe le direzioni sono **idempotenti**: i fact sono keyed e non
    sovrascrivono un fact più forte giè presente.
- **Report**: i kind nuovi (`internal_host/service`, `cloud_access/lateral`,
  `defensive_gap`, `mobile`, `mdm_vendor`, `k8s_escape`) ora compaiono sia
  nel raw operatore sia nel report client (prima venivano scartati da una
  lista fissa di kind).
- **Fix reale**: `_run_agent_single`/`_run_agent_campaign` passavano
  `stop_event=` a `run_autonomous`/`run_campaign`, che **non lo
  dichiaravano** — il percorso auto-mode single-target andava in
  `TypeError` alla prima chiamata. Ora `stop_event` (e `seed_findings`) sono
  parametri di prima classe, propagati anche ai worker same-target.
- **Test**: nuovo `tests/test_session_bridge.py` (12) + estensione di
  `tests/test_automation_reporting.py`.

#### Cloud/IAM depth: catena cablata + parità GCP/Azure

- **La catena cloud non è più AWS-shaped e scollegata**: `cloud_iam_enum`
  scopriva le identità assumibili ma `cloud_assume_role` richiedeva un
  `role_arn` che nessuno forniva. Ora l'**autofill** legge il finding
  `cloud_lateral:roles` del passo precedente e popola `role_arn`, mentre
  `provider` è risolto da `cloud_creds`/`environment` (default aws).
- **Parità provider**: gli adapter di `cloud_iam_enum`,
  `cloud_assume_role` e `cloud_cross_account` sono provider-aware
  (`aws` CLI / `gcloud` / `az`), e anche gli interpreter sono neutri
  (ruoli AWS, service-account GCP, role assignment Azure).
- **Helper condivisi** `_cloud_provider` / `_cloud_assumable_identity` in
  `guidance/kit.py`, usati sia dalle capability sia dall'auto-mode.
- **Test**: nuovo `tests/test_cloud_depth.py` (16).

#### 3.8.7 — 2026-09

#### Screen-recording pipeline end-to-end, .pm bundle UI, session auto-export

- **Recording artifacts land as media, not base64 text** — the C2 now decodes
  the beacon's `SCREENREC_B64:` / `SCREEN_LIVE:` / `SCREEN_DUMP:` results and
  persists them under `data/recordings/` (final `.mp4` dumps) and
  `data/recordings/live/` (progressive segments). Fixed a **production
  deadlock**: the live-segment append re-acquired the C2 state lock that
  `add_result` already held — any live segment from a beacon would have hung
  the C2 server (lock is now reentrant).
- **Electron Recordings tab** — dedicated panel with the library of finished
  recordings (inline `<video>` players, size/time metadata), a **live view**
  that auto-opens each new segment as it lands (polling
  `/api/c2/recordings/live`), and **save-to-disk** through a native save
  dialog (new main-process IPC that never exposes fs to the renderer).
- **CLI `screen-watch` / `screen-open`** — `screen-watch` serves a local
  player page (live progressive segments + finished recordings, same data
  the Electron tab shows); `screen-open <name>` opens one artifact.
- **.pm bundle tab in Electron** — lists every portable engagement bundle
  (target, size, saved-at), exports the current engagement on demand and
  imports a bundle back into the live session (session + knowledge +
  auto-mode checkpoint) via the new `/api/pm/list|export|import` routes.
- **Auto-export on app close** — quitting Electron fires a best-effort
  `.pm` export (2.5s budget) so a bundle always exists to hand to another
  operator, on top of the continuous `_auto.json` session mirror.
- **"Save recordings to disk" setting (Electron)** — a new Preferences
  toggle: when ON, every finished recording is auto-copied to
  `~/Desktop/Phantom Recordings` through a dialog-free main-process IPC
  (`save-artifact-auto`); when OFF (default) recordings stay inside
  Electron / `data/recordings` and are saved only on demand. The
  preference is persisted in localStorage across restarts.

---

#### 3.8.6 — 2026-09

#### Sandbox gate, EDR neutralisation, blockable delivery, Android remote

- **Sandbox pre-flight extended to EVERY payload** — the detonation check
  that previously guarded only `beacon_deploy` now guards `payload_reverse`,
  `payload_bind` and `beacon_via_rce` as well: any payload/exploit that
  materialises a binary on the target is first detonated in the sandbox
  backend. A negative verdict **blocks the capability** for the engagement
  (and is skipped only under an explicitly aggressive run, never silently).
- **Sandbox portability verdict** — new `StaticValidateBackend` checks that a
  Linux sample is a *statically linked, self-contained* ELF before the
  sandbox says "safe": "passes here" now means "runs almost everywhere", not
  "the sandbox happened to have the right libs". Dynamic-but-valid samples
  are reported with the exact missing-interpreter reason instead of a fake
  pass.
- **Sandbox is target-aware** — artifacts are classified
  (`sample_kind`: elf / pe / script / powershell / cmd) and each backend only
  judges the kinds it can actually evaluate: a Windows PE is never run
  through the Linux container (which would falsely deny it with exec-format),
  a shell script is never handed to the Windows VM. The verdict now carries
  a `coverage` line naming which backends ran and which were skipped, so
  "approved" states plainly whether execution was proven, only the format
  validated, or AV/EDR actually exercised.
- **EDR/AV neutralisation (`edr-kill`) — detect-first** — the beacon gains
  an `edr-kill` command and the auto-mode an `edr_disable` post-exploitation
  capability (hard-gated behind `--aggressive`, requiring SYSTEM/root;
  blocked in paranoid). It now **detects before it acts**: it enumerates the
  REAL services on the host (Windows `Win32_Service`, Linux `systemctl`/`ps`)
  and matches AV/EDR by keyword across name, display name and binary path —
  so a product nobody hard-coded (generic `edr`/`endpoint`/`antivirus`/
  `protection`/`security agent`) is still found — plus the read-only kernel
  driver/hook probe. Only then does it stop what it found, and it reports
  `found` / `stopped` / `killed` / `could_not_stop` per service. Windows also
  disarms Defender preferences (+`TamperProtection` detection) and wipes the
  Defender ETW channel; Linux falls back to `pkill` for non-systemd daemons.
  It is a *disarm* primitive (not a destructive remover).
- **`craft beacon-player` — blockable, fail-soft delivery + OS auto-detect**
  — a new lure: the reel-looking page plays a REAL video, and the play click
  downloads the compiled beacon as `video-<code>.mp4` (a download, not
  auto-execution — true zero-click execution would require a browser 0-day
  and is not claimed). If the C2 is down the page simply looks like it will
  not load (no C2 exposure). **The target OS is read from the visitor's
  User-Agent** and the matching binary is served (Windows PE / Linux ELF /
  macOS / Android APK), so the operator no longer has to know the platform
  when building the lure — `craft beacon` and `craft beacon-player` default
  to `auto` (pin a platform to override). Exposed in the manual core, the
  REST API (`/api/craft`) and the Electron Craft Lure panel (new button).
- **Android Remote Session module** — new `payloads/remote/android/` APK:
  `RemoteService` (MediaProjection + ImageReader capture), 
  `RemoteAccessibilityService` (gesture/text/key injection), JNI bridge
  reusing `remote_net.h` so it is wire-compatible with the desktop module
  (same C2, same crypto, same `REMOTE_FRAME_B64` frames). Builder target
  `android` → `remote.apk`, C2 route `/api/v1/remote_payload_android`,
  dropper (`curl` + `pm install` + `am start`), `use exploit → remote
  android`. **iOS is explicitly unsupported** (no MediaProjection, no
  injectable input API) and documented as such.
- **Sandbox multi-engine: ClamAV + YARA + configurable VM** — the gate is
  no longer Microsoft's single opinion. `ClamAVBackend` (when `clamscan` is
  installed) and `YaraBackend` (operator rules from `PHANTOM_YARA_RULES` /
  `sandbox.yara_rules`) join Defender, and every available engine must call
  the sample clean. `VmBackend` is now configurable without code
  (`PHANTOM_SANDBOX_VM_EXEC` / `_COPY` / `_EDR`) so a Windows eval VM with a
  named EDR (e.g. CrowdStrike) can be detonated against, and its label
  appears in the verdict's coverage line. `sandbox_status()` + `setup status`
  show which engines are live, so the operator always knows whether
  "approved" means one engine, several, or a full VM detonation.
- **No-disk, self-deleting stager (`generate_stealth_dropper`)** — the
  delivery layer now ships a stager per OS: Windows runs the beacon purely
  in memory (PIC stager, nothing on disk); Linux/macOS fetch the payload,
  start it, then **unlink** the on-disk copy; Android installs the APK and
  removes the temp copy. Attached to `craft beacon` / `craft beacon-player`
  output as `droppers` so the operator gets the camouflaged link AND the
  ready command for RCE/cmdi/webshell contexts.
- **Docs correction** — `remote input` is NOT an operator command: it is the
  in-band primitive the Electron canvas calls when you touch/click the
  streamed image (you get control with `remote start` and just use the
  canvas). Removed from the command tables; `remote launch` documented as an
  optional bootstrap (the ghost desktop starts empty; in interactive/steal
  you can simply click).
- **Docs / hygiene** — README remote-session matrix and sandbox/EDR
  sections updated; `.gitignore` covers the Gradle/NDK output and
  `remote.apk`; Android module README documents the unavoidable on-device
  surface (foreground notification + accessibility entry) and the rooted
  alternative.

---

#### 3.8.5 — 2026-09

#### Auto-mode depth upgrades — senior-discipline engines

- **Lockout-aware credential spray (`cred_spray`)** — new
  `phantom/automation/guidance/spray.py`: ONE password per round against
  MANY harvested/discovered accounts on EVERY sprayable service the scan
  proved open (ssh, ftp, mysql, postgres, smb, tomcat, redis), hard-capped
  at 3 attempts per account (enterprise lockout policy), paced rounds,
  harvested-password reuse first. Exhausted accounts are backed off for
  the engagement. The adapter emits real hydra spray commands; the
  interpreter records cross-service successes.
- **Planner transparency (`rejected` paths)** — the planner now records
  EVERY capability considered for a fact but not chosen, with the
  concrete reason (stealth-gated, preconditions unplannable, already
  failed, backtracked, already in plan). Emitted on the `plan` event so
  CLI/Electron can show "why not X".
- **Post-beacon loot triage (`loot_triage` + `phantom/automation/loot.py`)**
  — reads downloaded loot (`data/downloads/`), classifies files
  (dotenv, config, private key, DB dump, cloud creds, scripts...),
  extracts passwords/API keys/private keys/DSNs/JWTs with per-file
  provenance, registers creds/cloud_creds/host findings in the
  WorldModel and derives concrete next steps (cross-service spray,
  cloud harvest, SSH with captured keys, DB connection). New `post`
  capability wired into `_FACT_SOURCES` for `creds` + `cloud_creds`.
- **Fuzz grammar expansion** — two new anomaly classes: `deser`
  (Java ObjectInputStream magic/base64, Python pickle opcodes, PHP
  object, .NET ViewState — parser error-path fingerprinting, no gadget
  execution) and `graphql` (introspection GET/POST, field-suggestion
  oracle, batch/duplicate operations, mutation surface) with their
  mutation families; GraphQL probes auto-retarget discovered
  `/graphql` endpoints.
- **Manual core `chain preview`** — `use exploit` → `chain preview
  <plan.step>` now shows the EXACT command a composed step would ship
  (after dynamic shaping) without executing it; `chain go` stays the
  approval gate. Engine-only steps say so explicitly.

#### Fixed (regressions flushed by the new suites)

- Transport gating in `_execute_social_capability` now applies ONLY to
  the real `SocialEngine`: an injected/custom engine (tests, plugins)
  owns its channels and is no longer blocked by missing SMTP/Telegram
  config — the identity kill-chain tests were failing because the
  transport check fired against fake engines.
- The hardened-perimeter surface-map escalation no longer fires on IP
  literals (`10.0.0.5` was misread as a domain because of the dot):
  `_recover_stall` now uses `ipaddress` to distinguish hosts, so a
  poisoned-capability stall recovers correctly instead of escalating.
- `tests/test_anomaly.py` updated for the new `deser`/`graphql` classes
  (all probe classes must carry a baseline + payloads).

---

#### 3.8.4 — 2026-09

#### Remote Session module — standalone GUI takeover (new)

A brand-new post-exploitation capability, separate from the beacon but
reusing its C2 channel and crypto: **full remote desktop takeover with
stealth input modes**.

- **`phantom/payloads/remote/`** — self-contained C++ module (reuses
  `crypto.h`/`jpeg_enc.h`, own minimal HTTP client, no beacon code
  linked). Cross-compiles for Windows (MinGW) and Linux (WSL/g++),
  registers as a normal beacon (`R-…` identity, same HMAC auth, same
  task/result pipeline) so the entire C2 shell + Electron dashboard
  works unchanged.
- **3 input modes, switchable at runtime** via `remote mode`:
  `ghost` (hidden virtual desktop — the victim sees nothing),
  `steal` (WTS session steal), `interactive` (active desktop).
- **Commands:** `remote start|stop` (streaming loop), `remote frame`
  (one-shot capture), `remote mode <ghost|steal|interactive>`,
  `remote sessions`. Mouse/keyboard injection is an **internal
  primitive** (`remote_session::inject_input`) reserved for the
  operator-facing live view (Electron canvas / C2 shell live view),
  which translates and forwards events — it is deliberately not an
  operator command. Frames land as real files under `data/remote/`
  and appear in the Electron media strip (API serves the `remote`
  artifact dir).
- **Delivery:** the beacon has a `remote` command that downloads and
  launches the module; `use exploit` → `remote-deploy [platform]`
  compiles it and prints a one-line PowerShell/curl dropper for
  RCE/cmdi/SSH use.
- Builder: `builder.compile_remote()` + `generate_remote_dropper()`,
  cross-platform, with `-lzstd -lz` for static Linux builds.

Fixed en route: the module initially obfuscated its HTTP request line
(server saw `UNKNOWN / HTTP/1.0`), and aiohttp needs explicit
`Content-Length`; both fixed, end-to-end verified against a live C2
server (register → task → result → frame).

#### Manual-core effectiveness pass — chaining, PoC growth, live view

- **`chain`** exposes the auto-mode composition engine to the manual
  shell: it projects the session WorldModel into the operator fact
  space and searches the cheapest attack paths (SSRF → cloud keys,
  upload → webshell → RCE, SQLi → creds → SSH...). Every step shows
  cost/noise and its manual-core execution route; `chain go <plan.step>`
  runs only approved steps and feeds findings back into the session.
- **`poc-sync [term]`** grows the local PoC library from the ExploitDB
  mirror: mirrors real PoC scripts for the fingerprinted services,
  prepends parseable METADATA blocks, and files them under
  `exploits/pocs/synced/` so `fire` runs them like local PoCs.
- **`msf-fire` escalation ladder**: payload variants per attempt
  (OS-aware x64 meterpreter → x86 → unix shell → module default),
  retrying until a session opens; LHOST is set automatically for
  reverse payloads.
- **Remote live view in the CLI**: `remote-view gui` opens a tiny
  **browser viewer on 127.0.0.1** (loopback only, random port) — a real
  image canvas where mouse/keyboard on the frame translate directly
  into in-band input tasks, the same takeover experience as the
  Electron Remote tab without launching Electron. Plain `remote-view`
  still renders a live ASCII watch in the terminal for quick
  monitoring; `remote-open` opens the newest full-res frame in the OS
  image viewer.
- **Electron**: new `Remote` tab in the beacon interact panel — a
  live canvas that renders the frame stream like a video feed and
  translates mouse/keyboard on the image into in-band input tasks
  (normalized coordinates, throttled moves, frame-history strip),
  making the remote module a true VNC-style takeover.

#### Manual exploit module — persistent MSF RPC integration

The one-shot `msfconsole -q -x` integration killed every Meterpreter
session the moment the console exited. Now:

- **`phantom/core/msf_rpc.py`** — persistent Metasploit RPC client
  (MessagePack-RPC spoken directly, no new dependency): starts/uses
  `msfrpcd` bound to 127.0.0.1 with a randomly generated password
  (`data/msf_rpc_password`, gitignored, 0600), authenticates, drives
  exploit modules, and **sessions persist in the daemon** after the
  operator detaches.
- **`msf-fire <cve>`** now prefers RPC: searchsploit resolves the exact
  module path, the module runs as a job, and Phantom polls
  `session.list` for the new session. Falls back to the one-shot
  console only when msfrpcd is unavailable.
- **`fire <cve>`** fallback chain: local PoC → MSF RPC (persistent) →
  one-shot console. When no local PoC exists and RPC is unavailable,
  the one-shot console is still used with the exact resolved module
  (RHOSTS/RPORT prefilled from the session + scan-discovered port).
- **New commands:** `msf-status` (live session table) and
  `msf-interact <id>` (interactive shell/meterpreter loop; detach with
  `exit`, the session stays alive).
- RPC runs set **LHOST automatically** for reverse payloads (operator
  callback IP) and pick an **OS-aware default payload** from the
  WorldModel (windows/linux x64 meterpreter; module default when the
  OS is unknown).
- `msf-fire` replaces the never-implemented `msf-search` suggestion.

**AV posture (3.8.4):** the remote module now ships with its own
compile-time XOR string obfuscation layer (`remote_obf.h`, same technique
as the beacon's `evasion.h`): every protocol-critical literal (paths,
headers, frame markers) is encrypted at compile time and decrypted on the
stack at runtime. Verified: `strings` on the built PE shows zero plaintext
markers, and the runtime protocol still works end-to-end (register →
task → result). Note: it is deliberately a plain PE/ELF — the full
PIC/reflective evasion stack stays in the beacon; the module is dropped
AFTER a foothold exists.

#### Manual core payload now uses the enterprise engine

`use payload` was still the old static msfvenom wizard while the
auto-mode shipped a multi-dialect `PayloadEngine`. The manual core now
uses the SAME engine:
- `reverse [lhost] [lport]` — best dialect for the detected platform
  (bash/python3/nc/socat/openssl/perl/php on Linux;
  powershell/powercat/certutil on Windows), optional base64 encoder,
  automatic listener start, and the beacon upgrade path.
- `bind [port]` — bind shell (marked LOUD, last resort).
- `payload_suggestion_group` now suggests the engine-backed `reverse`
  command first, then the classic msfvenom wizard.

This is the same fix as the triage unification: one engine, one truth,
no more parallel implementations that drift apart.

New tests: `tests/test_payload_engine_core.py` (reverse/bind wiring +
engine output).

---

#### 3.8.3 — 2026-09

#### Unified network triage + live status + enriched auto-mode stream

**One triage engine for everything** — the auto-mode CIDR handling no
longer duplicates the `map` command: `automode` now delegates to
`netmap.triage_networks()` (discovery `nmap -sn` → enrichment → liveness
→ exposure ranking via the same `rank_hosts_exposure` the map and
Electron use). A CIDR input gets host discovery + surface ranking before
any assault, and the map/planner/auto-mode always see the same truth.

The duplicated `_discover_network_hosts`/`_surface_rank_hosts` helpers
were removed from `automode.py`.

**Liveness everywhere** — `netmap.check_hosts_alive()` probes every
discovered device (parallel ping, bounded, cached) and marks it
`alive`/`last_seen`:
- `map` prints `●` live / `○` offline (offline = shown faded, never
  ranked as a target — `rank_hosts_exposure` skips dead hosts).
- Electron `/api/network/liveness` + the network map render dead hosts
  faded and live hosts with a red-dot corner badge; liveness refreshes
  automatically after every scan and every 30s while the map is open.
- `alive`/`last_seen` propagate through `seed_worldmodel` so the planner
  and map agree on who is actually up.

**Auto-mode live stream is now an action trace, not a name list** — every
`run` event carries the REAL command, the planner's WHY and the stealth
badge (paranoid/active/aggressive). CLI renders `$ command` + `why:`
under every action; Electron shows the same structure in the reasoning
stream. The `--verbose` flag now means something distinct: it adds the
reasoning trace (inferences, hypotheses, hunt probes) on top of the
command+why default — and it finally works in Electron too (new
"Verbose reasoning trace" toggle, previously hard-wired off).

Tests: `test_netmap_triage_liveness.py` (new), `test_agent_run_event.py`
(new), `test_network_triage.py` updated to the unified engine.

---

#### 3.8.2 — 2026-09

#### Enterprise payload engine + web exploit surface (cmdi→beacon, SQLi dump, IDOR)

**Payload engine** (`brain/payload/`) — one engine, every delivery primitive:
- Reverse shells across platforms and dialects: bash, nc, socat, openssl,
  python, perl, php (Linux); powershell, powercat, certutil (Windows).
- Bind shells (aggressive-only by hard gate: they open a listener on the
  target).
- Base64 encoder so injected payloads survive quote/space escaping.
- New capabilities `payload_reverse` / `payload_bind` owned by the
  foothold phase; the beacon stage stays the terminal goal.

**RCE/cmdi → beacon** (the shortest path from detection to C2):
- Confirmed cmdi anomalies are now real RCE candidates: `_pick_rce_candidate`
  accepts them, the foothold adapter proves execution with a marker, and
  `beacon_via_rce` injects the beacon dropper base64-encoded into the same
  parameter — no reverse-shell detour, no staging round-trip.

**SQLi dump** — auth-bypass + UNION column-count dump extracts
credentials/hashes; hash-cracked pairs feed the access chain.

**IDOR engine** (`exploit/idor.py`) — differential reference walk:
- Both reference shapes: `?id=N` query params AND `/users/1` path refs.
- Oracle: distinct identity markers / size delta / status delta vs baseline.
- Confirmed/high severity on strong leaks; bounded GETs, deterministic.
- New capability `idor_scan` (exploit phase), in-process agent channel.

**Data-extraction gate**: with `--llm` enabled the web engines PROVE the
primitive but withhold leaked data; without LLM (deterministic algorithms)
extraction is always ON.

**Phase re-organization**: `web_creds` moved to foothold (it produces
ACCESS — credentials), matching the access-vs-weaponization split; exploit
keeps discovery + weaponization (service_exploit, hunt, differential,
rce_foothold, beacon_via_rce, web_rce, idor_scan).

---

#### 3.8.1 — 2026-09

#### Phases migration completed + sub-agent coordination + hands

**All seven kill-chain phases are now first-class packages**
(`phantom/automation/phases/`): `recon`, `osint`, `exploit`, `foothold`,
`beacon`, `post`, `report` — each with the `capabilities / adapters /
interpreters` contract, a phase index mapping every registry capability
to exactly one owner, and zero cross-phase imports. The previous state
had only `recon` migrated; the six remaining phases are now in place and
the contract test covers every one of them.

**Sub-agent coordination** (the `ShareContext` jump):
- High-value findings (victim_ip, ad_domain, os, environment, beacon,
  cloud_creds, rce_foothold, follow_accepted) are now broadcast across
  sub-agents and absorbed at the top of every planning pass — one
  agent's discovery shortens another's chain.
- A move ledger records every real attempt per (entity, capability);
  single-shot probes already run by a peer are not re-run (the
  duplicate "ssh banner → failed → ssh banner" loop is structurally
  dead).
- Same-target workers gained AD (`-a4`) and cloud (`-a5`) roles with
  short phase-gate timeouts, in addition to deepen/exploit/post.

**Hands** (multi-tool coverage extended):
- `http_probe` now actually emits `httpx` when the toolbelt picks it
  (previously the adapter always emitted curl despite the ranking).
- `http_get` gained a `wget` fallback; `redis_info` gained a
  zero-dependency `nc` floor (RESP `INFO` over raw TCP) so Redis
  enumeration works without redis-cli.

---

#### 3.8.0 — 2026-09

#### The reasoning brain: from checklist to reasoner

The agreed architecture is now in place — shared reasoning engines in
`phantom/automation/brain/`, target-class doctrine, and the phase
contract. Every phase has a measurable gate; all gates pass.

**Fase 1 — Target ledger + doctrine** (`brain/targets.py`, `brain/doctrine.py`)
- Full taxonomy: identity / network / web / cloud / mobile / ad / person;
  classifier runs at engagement start AND on every new fact (OSINT on a
  username that finds an IP spawns a second active target with its own
  doctrine).
- Per-class chain shape: identity forbids footprint stages, network
  forbids identity stages, person is read-only. The out-of-order moves
  the operator saw in the logs are structurally impossible now.
- Pivot scope inheritance: a host discovered FROM an in-scope origin is
  authorized (same environment); unrelated hosts stay out of scope.
- Gate: same agent, three input types (IP / username / domain) produce
  three class-correct chains.

**Fase 2 — Composition + hypotheses** (`brain/operators.py`,
`brain/composition.py`, `brain/hypotheses.py`)
- Exploit primitives as typed operators (pre/post conditions) chained by
  state-space search into attack paths the capability registry never
  contained: upload→webshell→RCE, SSRF→cloud-metadata→keys,
  SQLi→file-read→creds→SSH-reuse.
- Composed chains become HYPOTHESES with cheap discriminating probes;
  each lives or dies on evidence (confirmed / refuted events stream to
  the operator and the report).
- Wired into the agent loop: compositions feed the planner as preferences.

**Fase 3 — Expectations, priors, stall** (`brain/expectations.py`,
`brain/priors.py`, `brain/stall.py`)
- Predictive world model: fingerprint-conditioned expectations generated
  BEFORE probing; observed-vs-expected mismatches surface as findings
  even when nothing failed.
- Cross-session technique priors persisted to `data/technique_priors.json`:
  the planner reorders equally-ready moves by earned success rate per
  fingerprint class (regret-bounded [0.5x, 1.5x]); outcomes flush at run
  end when `persist_learning` is on — every past run makes the next
  smarter.
- Stall classifier: causes classified into strategy classes (no
  visibility / blocked / wrong assumptions / wrong altitude) instead of a
  canned recovery list.

**Fase 4 — Grammar fuzzing** (`brain/fuzz/`)
- Generative payload grammars with evolving rounds judged by differential
  oracles (status/size/timing/behavior deltas vs baseline).
- Bounded: request cap AND wall-clock budget (90s) so an unreachable host
  can never freeze the kill chain; injected sender keeps tests hermetic.
- Findings project into composition facts, feeding the hypothesis engine.

**Fase 5 — LLM hypothesizer** (`brain/llm/`, optional `--llm`)
- Evolves the advisor from menu-picker to hypothesis GENERATOR: emits
  candidate chains outside the registry from the WorldModel.
- Hard validation gates before the planner sees anything: scope check,
  evidence-grounding (every hypothesis must cite real findings),
  plausibility cap, dedup against the live hypothesis ledger.

**Fase 6 — Phase contract** (`phantom/automation/phases/recon/`)
- Each phase exposes `capabilities.py / adapters.py / interpreters.py`;
  phases communicate ONLY through typed facts — modify one without
  touching the others.

**Fase 7 — brute_ssh multi-tool + wiring**
- `brute_ssh` capability: toolbelt picks hydra > medusa; wordlists =
  default-credential set + operator custom lists; stop-on-first-hit;
  parses BOTH success formats into validated creds; HARD-gated behind
  `--aggressive` at the agent level (noise budget never buys it).
- Fuzz pass budget fix: the web-fuzz pass could burn ~17 minutes against
  an unreachable host (48 requests × Windows 21s connect timeout) — now
  wall-clock-bounded and injectable for tests.
- Priors wired: agent → planner reordering + outcome flush at run end.

**Tests:** 14 new priors tests + 8 brute_ssh/toolbelt + 45 brain suite;
full regression green (brain 113, core suites 91, agent 24/24 in
batches). README updated (Reasoning brain section).

---

#### 3.7.19 — 2026-09

#### Multi-tool capability: the agent is no longer single-tool per phase

New `phantom/automation/brain/` package (shared reasoning engines, the
future home of the doctrine/target-class work) starting with `toolbelt.py`:

- **Ranked tool options per capability** — `scan_tcp` = masscan (speed /
  aggressive, rate-capped) > nmap (quiet default) > `nc -zv` floor sweep
  (zero dependencies); `ssh_banner` = built-in socket engine (no binary,
  never fails on closed ports) > nc; `smb_enum` = smbmap > enum4linux >
  nmap NSE scripts; `http_probe` = httpx > curl. Selection is per
  operator box (ToolRegistry resolves Windows-native AND WSL Kali),
  cached, and shown in `setup status`.
- **Adapters emit the chosen tool** — the toolbelt stamp rides the
  WorldModel (`chosen_tool`), adapters route on it; no tool installed
  fails cleanly with a typed reason, and any-of-N availability replaces
  the all-or-nothing tool gate.
- **Unified scan parsing** — `parse_nmap_ports` now also consumes `nc
  -zv` succeeded-connects and masscan `Discovered open port` lines (with
  well-known-port service labels), so every scan implementer feeds the
  same `service` facts to the planner.
- **Live-verified**: internal SSH banner grab against a real socket
  produced `FINGERPRINT:<port>:ssh:OpenSSH_9.6p1:2.0` with zero external
  binaries; closed port returns a clean self-sufficient failure instead
  of the old nc retry loop.

16 new tests (`tests/test_toolbelt.py`); full regression green
(guidance/planner/belief/toolchain/agent/transport/security).

---

#### 3.7.18 — 2026-09

#### Deep social recon engine (private profiles are a mapping problem)

New `phantom/automation/social/recon.py` — the reliable upgrade to
`profile_recon`, wired as the `deep_recon` capability (osint category):

- **Reliable state**: private/public/missing decided by multi-marker
  voting across TWO fetches with different UAs + human pacing — one flaky
  CDN response can no longer flip the verdict (state carries a
  confidence).
- **Graph mining**: tagged/commenter/follower extraction from the
  profile's own embedded JSON (ld+json + rehydration blobs other
  scrapers ignore); every handle becomes a pivot lead with evidence.
- **Cross-account correlation**: username variants (dots/underscores/
  digits) probed, Wayback CDX snapshots of ex-public profiles (old bio
  leaks the real name/emails), DuckDuckGo dorks, avatar-hash equality
  and bio-similarity scoring between platforms.
- Every lead carries its evidence source (`variant_probe`,
  `wayback:<ts>`, `avatar_match:<platform>`, `ddg_dork`) so the dossier
  can weigh it. Bounded (<= 20 calls), never raises.

#### Hardened-target attack-surface engine

New `phantom/automation/surface.py` — the `surface_map` capability and
the **hardened-perimeter escalation** in the agent: when a scan sees NO
open services on a domain target (CDN/WAF-blind perimeter), the agent
now escalates ONCE from port enumeration to asset enumeration:

- **CT logs** (crt.sh): every hostname ever certified — dev/test/legacy
  hosts, VPN/SSO portals, forgotten environments (risk-scored)
- **Wayback CDX**: historical 200 endpoints — admin panels, APIs,
  backups that still live behind the CDN
- **JS parsing**: API routes and cloud/static hosts referenced by the
  live app
- **Mail layer**: MX fingerprint (M365/GWS), SPF weak/strict, DMARC
  missing/p=none → spoofability
- **SSO/OAuth**: OIDC discovery on sso/auth/login prefixes, Okta/Auth0/
  Azure AD tenant probes → phish pretexts and SSO pivots
- **VPN gateways**: Fortinet/Ivanti/Pulse/SonicWall/Cisco fingerprints
  — the classic first foothold on hardened nets
- **DNS misconfigs**: AXFR zone transfer, DKIM selectors

Each asset carries a 0..1 risk score; the interpreter feeds them to the
WorldModel as `environment` findings the planner can rank.

#### Phishing delivery hardening (anti-detection)

- **Message-ID** now generated on the SENDING domain with random local
  part (`phantom.local` was an instant spam signal)
- **Headers real MUAs set** added: `X-Mailer`, `Thread-Index`,
  `Content-Language`, `Accept-Language` — their ABSENCE is the loudest
  phishing signal
- **Anti-burst jitter**: multi-target campaigns sleep a random 1-4.5s
  between sends (identical-moment bulk submissions never hit the MX)
- **Per-send HTML variation**: randomized button color/font/padding and
  rotating legitimate footers + noise comments, so a campaign never
  shares one template fingerprint (bulk-template detectors group
  identical HTML across recipients)

---

#### 3.7.17 — 2026-09

#### Zero-config startup: data/config.json + `setup` wizard

- New `phantom.utils.config`: `data/config.json` is auto-created with
  defaults on first use (gitignored) — a fresh checkout runs the local
  lab + C2 + tracker with NO `.env` file. Legacy `PHANTOM_*` env vars
  still win over the file when set.
- New `setup` console command: `setup` (interactive wizard for the
  optional external channels), `setup status` (transport capability
  panel), `setup auto` (defaults only).
- New `phantom.automation.social.transports`: transport capability
  detection. The auto-mode now SKIPS a social phase whose delivery
  channel is not configured with a clear reason ("transport not
  configured: email — set SMTP username/password") instead of failing
  blindly; the local-only chain (OSINT, persona, tracker) is never
  blocked. `phish_identity` is satisfied by email OR SMS.
- SMTP, Telegram, Discord, DM transport, tracker URL/host/port/skin,
  breach API keys, LLM model, C2 host/port, `allow_unscoped` and
  `ransom_sim_allow` now read from config with env fallback.

#### Auto-mode kill-chain discipline

- `ssh_banner` now requires an SSH service finding from the footprint
  scan (no more wasted `nc` at closed port 22 — the repeated "ssh banner
  Failed" loop is gone); `version_detect` requires at least one known
  service before re-probing.
- Every `failed` event now carries a human `reason` (e.g. "port 22
  closed/filtered", "no beacon check-in received"); CLI + API render
  it instead of a bare "Failed:" line.

---

#### 3.7.16 — 2026-09

#### Manual scan produced ZERO output from Electron/CLI (WSL2 sudo hang)

The WSL2 backend invoked `wsl.exe -d <distro> -- bash -lc "sudo nmap …"`
with the distro's DEFAULT user (`kali`, not root): `sudo` printed nothing
and hung waiting for a password prompt (stdin is DEVNULL), so every scan
timed out after 2 minutes with no output at all. The backend now runs as
`-u root` inside the distro, making `sudo` a no-op — verified live: the
installed app returns real nmap output for `sudo nmap -sV -sC`.

#### Auto-mode: empty `[+] os_detect:` lines + missing finding values

- `os_detect` on a host nmap cannot fingerprint ("Too many fingerprints
  match this host") produced an EMPTY success line indistinguishable from
  a real hit. A clean-but-empty run now emits a `note` event with the
  concrete reason (also handled for `no open ports`, `host seems down`, …).
- The CLI renderer now shows finding VALUES (`os:detected = Linux 5.15`),
  not just fact names — same as Electron already did.
- Empty `[+]` lines are no longer emitted at all when a run found nothing.

#### Beacon: tasks stuck "sent" forever (camera / long media hangs)

The single-threaded beacon loop executed every task synchronously: a
camera Media Foundation `ReadSample` hang (or any stuck shell pipe)
wedged the whole beacon — it stopped checking in, the task stayed "sent"
forever, and every later task (gps, screenshot, …) queued behind it. Tasks
now run on a worker thread with a per-command budget (30 s default,
media captures duration + 15 s, camera 45 s); on timeout the task returns
`[TASK_TIMEOUT] … beacon continues` and the loop keeps polling.

#### Beacon: real evasion was compiled OUT of every shipped binary

The `rbp` inline-asm bug (`mov %0, rbp` = a SYMBOL reference in AT&T
syntax → "undefined reference to rbp" at link) made the anti-evasion build
fail, and every caller used the `disable_anti=True` default — so sleep
mask, stack spoofing, ekko, debugger/VM checks never shipped. Fixed the
asm (`%%rbp`) and flipped the default so normal builds (CLI/Electron
generate, automode deploy) get the full evasion stack.

#### Beacon artifacts: JPEG camera frames saved as `.bmp` → invisible

Linux/Android camera frames are JPEG but every save path forced `.bmp`,
so Electron served them as `image/bmp` and they never rendered. Both save
paths now sniff magic bytes (JPEG/PNG/BMP/GIF) for the real extension, and
`/api/c2/artifacts` classifies by extension instead of directory — old
screenshots under `downloads/` now render as images too. A live media
strip shows delivered screenshots/camera frames INLINE above the task
table (not just a saved path in the result text).

---

#### 3.7.15 — 2026-09

#### Electron — "AbortError: This operation was aborted" on every long operation

The main process aborted every renderer API request after **120 s**, so any
network scan, module run, or automode plan longer than two minutes surfaced
as `AbortError` — the user had to re-run and hope. Requests now get a
**2-hour budget** (legitimately long operations: full-range scans,
run-group batches, the automode plan endpoint). The renderer was rebuilt
and the packaged app re-verified: the readiness gate and the new timeout
are in `app.asar`.

#### Network map — the phantom "target bubble" finally gone (server-side)

The server still created a fake `host_<target>` node for the session
target; when the target WAS a discovered device, the bare fake node won
the id-dedup and its metadata (OS/services) was dropped — the bubble whose
IP seemed to "change" when switching targets. The node no longer exists:
the session target is only the solid red aura bound to the real device id.

#### Beacon — real Windows GPS + real camera frames

- **GPS**: full WinRT `Geolocator` implementation (async COM init, permission
  check, coordinate + accuracy) with WLAN BSSID/band fallback when the
  user has location services off — replaces the old "WWAN Service: 3"-style
  debug dump that passed as GPS output.
- **Camera**: staged Media Foundation capture (device enum → `IMFMediaSource`
  → sample grabber) returning `CAM_FRAME:<device>|MEDIA_B64:<jpeg>`; the C2
  saves it as an artifact. Falls back to the device-list-only answer when no
  WinRT/MF context is available.
- C2 side: `CAM_FRAME`/`MEDIA_B64` markers parsed, artifacts stored and
  served via `/api/artifact`; the Electron C2 panel renders them as images.

#### Beacon help — every command, structured

`BEACON_COMMANDS` was a rich-formatted *string* that the `/api/c2/beacon-help`
endpoint iterated as a list of tuples — it errored and fell back to a
hardcoded 11-command list. It is now a structured list of
`(command, description)` pairs; the Electron panel shows the full catalog,
auto-loads it when the beacon panel opens, and **autocompletes while you
type** (so you no longer have to choose between seeing the list or typing).
Task leases are marked `sent` on delivery so the queue state is truthful.

#### Auto-mode — visible findings, no blind repeats, clean identity runs

- **Findings are shown**: capability results carry their values into the
  event stream (`[+] http_probe: web_header:Server=nginx/1.24`) instead of
  bare fact keys; empty `Inference:`/`Hypothesis:` lines are suppressed.
- **Repeat-guard**: a capability that already produced its target fact kind
  is never re-armed when preconditions merely refresh — kills the
  `http_probe → scan → http_probe` loops seen on fast mode.
- **Identity-on-IP terminates correctly**: the planner's
  `fallback: identity -> footprint` strategy is tracked (`_fallback_goal`),
  so the agent accepts the degraded terminal state instead of spinning
  recoveries for facts that can never exist on an IP target — and only
  when the planner actually degraded (live runs keep full depth). Verified
  live against the gateway: 4 unique actions, zero repeats, no
  "no affordable path".

#### Tests

- `tests/test_c2_helpers.py` (new): structured beacon command list,
  CAM_FRAME/MEDIA_B64 artifact parsing.
- `tests/test_automation_agent.py`: 24/24 green against the new
  repeat-guard + fallback tracking.
- `tests/test_craft_netmap.py`: topology + enrichment suite green
  (32 passed with the c2 helpers file).

---

#### 3.7.14 — 2026-09

#### Network map — real topology, real device intel, target aura bound to the device

- **Topology detection**: the network scan now infers the LAN shape —
  `star` (devices behind one gateway), `broadcast`/flat (many hosts expose
  SMB/NetBIOS to each other), `tree` (routed segments) — with gateway IP,
  confidence and a human note. The Electron map lays nodes out according
  to the detected shape (hub-and-spoke for star, tiers for tree, wide flat
  row for broadcast) and shows the topology verdict above the canvas.
- **Richer device intel**: every discovered device now gets a quick
  fingerprint during the scan (top service ports via TCP connect, a service
  banner, an OS guess from port set + banner). The map cards and detail
  panel show OS guess + open services; the WorldModel carries the same
  fields so the auto-mode planner sees them too.
- **Edges restored + hub spokes**: the connection lines are always drawn;
  star/tree layouts add faint hub→device spokes so the map reads as a
  network diagram. The attacker link is a dashed red line into the hub.
- **No phantom target bubble**: the session target is ONLY a solid red
  aura around the real device node (bound to the node id — it moves when
  the target changes). Gateway devices get a subtle dashed ring instead.
- **ARP noise filtered**: multicast/broadcast entries no longer appear as
  devices.

#### Beacon generation — deploy command like the CLI

`/api/c2/generate` now returns `dropper`: the ready-to-paste one-liner
(PowerShell PIC stager for Windows, curl|chmod|nohup for Linux/macOS,
TMPDIR exec for Android) that downloads and injects the beacon from any
RCE / reverse-shell channel. The Electron Generate panel shows it in a
copyable code block with usage guidance.

#### Auto-mode — session target is enough to Launch

The Launch/Dry-Run buttons now unlock when the Session panel has a target
(the session target is target #1 of the run); extra targets remain
optional. The target chips show which one is the session target.

---

#### 3.7.13 — 2026-09

#### Fixed — beacon generation from Electron was calling a non-existent function

`/api/c2/generate` imported `build_beacon` from `phantom.utils.builder` — a
symbol that does not exist (the real API is `compile_beacon`, which the CLI
uses). Every GUI generate failed with a 500 while the CLI kept working.
The route now mirrors the CLI path exactly: writes the C2 config for the
current endpoint (session LHOST/LPORT or the auto-detected C2 endpoint),
rebuilds only when the config changed, and returns path/size/C2 on success.
**Verified live on the installed app: linux (274 KB ELF) and windows
(1.4 MB beacon.bin) both compile and target the real LAN C2 endpoint.**

#### Fixed — kill-chain order (blind probes before the scan)

The captured run opened with `ssh banner → fail → http probe → port scan`:
the planner submitted probing moves BEFORE any service was known, so they
fired blind, failed, and the whole thing read as a random order. Two gates:

- `_pick_source` (planner): while the WorldModel has NO service fact, the
  scan that produces services always wins over probing moves.
- `_priority` (agent): the same discipline in the orchestrator queue — a
  capability producing `service` outranks everything (priority 100) until
  the first service exists; after that the normal value ranking applies.

Cold plan verified: `scan_tcp → os_detect → http_probe → ssh_banner`.

#### Fixed — panels starting with "fetch failed" until a manual refresh

The main process answered renderer requests during backend startup (2-4s)
with instant fetch errors. `api-request` now waits on a readiness gate
(health-probes `/api/session` up to 20s) before the first request of the
session; once ready it's a no-op. Opening the app is now clean — no refresh
required.

#### Improved — map wires back + ring layout + aura that follows the target

- Edges restored (the wires stay), with a **scenographic ellipse ring**: the
  attacker at the anchor, the hub at the stage center, the other devices on
  the ring like a radar diagram instead of a rigid grid.
- The red target aura is **bound to the target host node id, not to a fixed
  coordinate**: changing the session target MOVES the aura (and the hub) to
  the matching device — no second fake "target" bubble ever appears, and the
  IP under a node can never silently disagree with the highlight.

#### Improved — auto-mode target precedence in the Electron panel

The Session panel's target is now **target #1** of an auto-mode run; targets
added in the Auto-Mode panel are additional (deduplicated) — matching the
CLI semantics instead of the previous "extras replace the session target"
behavior.

---

#### 3.7.12 — 2026-09

#### Fixed — auto-mode scan timeout loop (the 4-minute repeats)

The run the operator captured (scan 4 min → timeout → same scan → timeout …)
had three stacked causes, all fixed:

- **Full-range scan could never finish in its 240s budget** (nmap `-sV` on
  1-65535 through WSL): it was killed at the timeout and counted as a plain
  failure. The port scan no longer carries `-sV` (dedup with version_detect);
  **version_detect now re-probes only the ports the scan actually found**
  (`-p 2222,8081`) instead of re-sweeping everything.
- **Timeout discarded all partial output**: `execute_quiet` now DRAINS the
  pipe buffers after killing a timed-out process, and the agent SALVAGES the
  findings through perception — an 85%-done sweep still delivers its open
  ports instead of being recorded as an empty failure.
- **Stall recovery re-armed recon forever**: the recovery loop re-armed failed
  recon capabilities even when they had ALREADY produced their facts earlier
  in the run, producing the exact observed loop. A failed recon move is now
  only re-armed if it never produced its facts (plus the existing
  missing-tool and poison guards).

Verified end-to-end against 127.0.0.1: every capability now runs exactly once
(ssh_banner, http_probe, scan_tcp, os_detect, web_creds, web_rce — counts all
1), version detection is seconds not minutes, no repeats.

#### Fixed — module runs from the Electron panels returning empty output

`BackendDispatcher._run_argv` (module Run buttons) also discarded partial
output on timeout. Same salvage applied: partial stdout is returned with
`timed_out: true`, so a long module run shows what it found instead of
"comando sì, output no".

#### Improved — weak-spot ranking honesty + UI

- The ranker now grabs a **service banner** from each device's riskiest open
  port: any readable banner adds exposure (unauthenticated info leak), a
  version number adds more, and the banner is shown on the card. Rationale:
  the criterion is now weighted services (SMB/RDP/telnet/DB/docker) + banner
  versioning — NOT just the number of open ports, which unfairly crowned a
  router with trivial admin ports.
- The cards show **risk + numeric score + open ports + banner**; the map
  header explains the ranking criterion in one line.
- Devices with **no open port among the ~60 probed** show "no risk shown"
  semantics instead of an empty LOW badge.

#### Fixed — map target placeholder removed

The map no longer renders a fake "target" node (the unexplained extra dot).
The session target is now highlighted with a **red dashed aura** on the real
device it matches (`is_target` metadata), and services/creds/findings/beacons
anchor to that device. Beacons always get a position (no orphan edges).

#### Improved — C2 beacon interact panel

- Task list is now **newest-first** (immediate feedback after Queue).
- Rows with a result are **click-to-expand**: the full multi-line output
  (sysinfo, ls, pwd …) opens under the row instead of being truncated to one
  line; the first line stays as a preview.
- **Beacon Help auto-loads** on panel open — no more manual refresh to see
  the command list.

---

#### 3.7.11 — 2026-09

#### Fixed — Electron auto-mode dying instantly (the REAL root cause)

The planner fix (3.7.10) was necessary but not sufficient: the **frozen
backend exe crashed on its first rich print** — rich's legacy Windows console
renderer encodes with the console codepage (cp1252), and the first
`notifier.success("[✔] …")` raised `UnicodeEncodeError: 'charmap' codec can't
encode '\u2714'`, killing the auto-mode thread before ANY event reached the
UI. Result: "sequence complete" after ~0.2s with zero actions, only inside the
Electron app (my pipe-based tests had UTF-8 environments and never hit it).

- `phantom/utils/notifier.py`: on Windows, set console codepage 65001, enable
  VT processing (rich switches to the ANSI renderer), and reconfigure
  stdout/stderr to UTF-8 with `errors=replace` — rich output can no longer
  crash the backend on any encoding.
- `phantom/api/server.py`: the automode run-thread now emits a `failed` event
  ("auto-mode crashed: …") into the UI stream before halting — a backend
  crash can never again look like a silent no-op.

Verified on the installed app: automode run against 127.0.0.1 now streams
real work (ssh banner → http probe → port scan finds 4 services → os detect →
behavioural hunt) instead of the silent instant halt.

#### Fixed — stale renderer shipped to the installed app

The previous installer packaged a **renderer built before the NetworkMap
rewrite** (`electron-builder` was invoked without a fresh `vite build`), so the
installed app showed the old map without the weak-spot button and pan/zoom.
The build now runs `npm run build` (tsc + vite) before packaging, and the
installed asar was verified to contain the new UI.

#### Improved — session target handling

- New **✕ button** next to the Target input: clears the target (leaves the
  session without one) without wiping discovered devices — matches the
  backend's explicit-clear semantics.
- Device-card **"Use as target"** is now a real one-click action (sets the
  session target directly) instead of just opening the detail panel.

---

#### 3.7.10 — 2026-09

#### Fixed — auto-mode halting instantly with nothing done

The reported "[■] sequence complete / Auto-mode complete" after ~0 seconds with
zero actions had a real root cause in the planner: a goal whose fact kinds are
unreachable for the target's class produced an **empty plan**, and the agent
immediately halted ("no plan"). Two directions of graceful degradation were
added to `Planner.plan_strategic`:

- **identity/social goals on a network target** (ip/domain/url) now degrade to
  footprint recon (scan_tcp → os_detect → http_probe → ssh_banner): "identity"
  on an IP starts with a scan, as the operator expects.
- **network/terminal goals** (complete_kill_chain, deliver, beacon…) on an
  **identity target** (email/username/phone — e.g. the mobile profile) degrade
  to the identity chain (osint → phish → poll → victim_ip) instead of halting.

Verified end-to-end against 127.0.0.1: full kill chain now walks hunt (found
sqli/verb anomalies) → web_creds (admin/backup) → beacon compile → deploy
attempt (check-in fails on loopback, correct) with 8 real actions, versus 0
actions before the fix. Regression tests added for both fallback directions.

#### Improved — Electron Network Map canvas

Rebuilt as a **pannable/zoomable infinite-style canvas**: drag anywhere to pan,
mouse wheel to zoom-to-cursor (35%–400%), +/−/reset controls, world background
grid, pan hint + live zoom readout. The graph world is much larger and more
spread out (1560×dynamic width, 96px row pitch, wider fan-outs) instead of
everything crammed into a fixed 920px box. All existing features kept: scan,
Find-weak-spot probe, recommendation banner with Start-here, clickable device
cards + detail panel, Set-as-Session-Target, attack-path overlay.

---

#### 3.7.9 — 2026-09

#### Fixed: module names (`handler`, …) no longer appear as installable tools

- The preflight filter only knew shell words + module subcommands — a
  suggestion like payload's `handler <port> <payload>` still collected
  `handler` (a Phantom MODULE) as a missing tool and offered
  `apt-get install handler`. Module names and payload/handler action words
  (`generate`, `deploy`, `privesc`, …) are now in the phantom-command
  registry (executor + API), so preflight and `install` refuse them.
  Verified live on the installed app: payload + exploit preflight report
  zero missing tools.

#### Added: network exposure ranking — "where do I start?"

- `rank_hosts_exposure()` / `recommend_starting_target()` in
  `phantom/core/netmap.py`: parallel TCP-connect probe of ~60 common
  service ports on every discovered device, weighted by risk class
  (SMB/RDP/Telnet/Docker/Redis/Mongo/ADB/WebLogic score higher). Self is
  excluded. Returns a sorted list with score, risk label and open ports.
- CLI `map` now ranks every device after discovery and prints the
  **recommended starting target** with a human reason + the exact next
  command (`set target <ip>` → `use scan` → `run`).
- New `/api/network/vulnerable` route (thread executor — never blocks the
  API) powering the Electron **Find weak spot** button: highlights the
  weakest device with a WEAKEST badge, shows per-card risk + open ports,
  and a "Start here" action that sets it as session target.
- Electron Network Map layout widened (920px viewBox, 3 host columns,
  larger labels) so discovered devices are readable instead of cramped.

---

#### 3.7.8 — 2026-09

#### Fixed: preflight no longer treats Phantom commands as installable tools

- The preflight (CLI `preflight`, Electron Session/Module panels,
  `/api/session/preflight`) collected the FIRST TOKEN of every suggested
  command as a "tool to check". Phantom module subcommands (`deploy-agent`,
  `privesc-run`, `msf-search`, `run`, `fire`, …) are not system packages,
  so clicking Install ran `apt-get install deploy-agent` → "Unable to
  locate package deploy-agent". Now tokens backed by a module `do_*`
  handler or in the phantom-command registry are skipped, and on Windows a
  tool present in the WSL toolbox is not reported missing.
- `install <tool>` refuses phantom command names with a clear message
  instead of attempting a package install.

#### Fixed: discovered network devices survive target changes and restarts

- Previously hosts lived only in the in-memory WorldModel, which is reset
  whenever the operator sets a different target and is empty after an app
  restart — so the Network Map looked dead/broken.
- Discovered devices are now persisted to `data/network_hosts.json` on
  every scan and re-seeded into the WorldModel automatically (after target
  changes and when the map loads with an empty WM). The map keeps showing
  the LAN even across restarts.
- `/api/session/set` now accepts an empty target to CLEAR the session
  target (returns `cleared: true`) without wiping the device store.

---

#### 3.7.7 — 2026-09

#### Fixed: network devices are now identified (no more "unknown") + install-tool never touches Windows sudo

- **Device identification**: after every scan, hosts are enriched from the
  system ARP cache (MAC), a local OUI vendor table (Cisco, Apple, Raspberry
  Pi, VMware, Xiaomi, …, plus randomized-MAC detection), and reverse
  DNS/NetBIOS (`nbtstat`) — hostname falls back to vendor, never to a bare
  "unknown". Verified on a real LAN: `modemtim`, `amazon-7b57f4058`,
  `S25-di-Cristian`, `Samsung`, `Roomba-…`, `bosch-dishwasher-…` all named.
- **Network Map UX rebuilt**: discovered devices render as a grid of
  clickable cards (icon by device kind: gateway / mobile / VM / IoT) —
  clicking opens a detail panel with IP (copy), hostname, MAC, vendor,
  source and a one-click **Set as Session Target** button (also available
  by clicking nodes in the graph). The graph is larger, hosts are laid out
  in a two-column grid, and the map node labels show device names instead
  of raw IPs.
- **`install <tool>` fixed on Windows** — root cause: `install_tool` and
  `tool_install_hint` compared `platform.system()` ("Windows") against
  `"win32"` (`sys.platform`), so every Windows install fell into the Linux
  branch and executed the raw `sudo apt-get …` candidate. On Windows 11
  24H2 the disabled native `sudo.exe` intercepts it and dies with
  "Sudo è disabilitato in questo computer". Now: platform detected from
  `sys.platform`, apt always routed through `wsl -d <distro> -u root`,
  pip user-scope fallback, choco elevated via UAC, hints rewritten
  Windows-first (WSL apt first, no sudo, no brew noise), and the disabled
  sudo.exe is hidden from PATH for child processes. Regression test:
  `test_windows_install_never_uses_sudo`.

---

#### 3.7.6 — 2026-09

#### Fixed: network scan no longer freezes the whole API

- `/api/network/scan` now runs the sweep in a thread executor instead of
  blocking the aiohttp event loop — previously a scan (or a slow ping
  sweep on a dead CIDR) froze **every** other API call, which the Session
  panel saw as random hangs and "resets".
- The fallback `_ping_sweep` now pings in parallel worker threads (24
  concurrent, 800ms per host) instead of serially (up to minutes for a
  /24) and is bounded by the overall timeout.
- Scan results are cached for 60s per target so repeated UI polls don't
  re-scan the network on every request.

---

#### 3.7.5 — 2026-09

#### Fixed: Electron state persistence + craft discoverability + tool install perms

- **Panels stay mounted** (hidden when inactive) instead of being unmounted
  on tab switch — a network scan, craft output, module form or auto-mode
  view no longer resets to zero the moment you look at another tab. All
  20 views (C2 / session / auto-mode / reports / settings / timeline /
  vault / network / audit / 11 modules) keep their live state and polls
  while hidden.
- **Craft Lure card moved directly under Target** in the Session panel
  (flex `order`) so the delivery layer is visible without scrolling past
  Knowledge/Preflight.
- **`install <tool>` permission fixes**: WSL apt now runs as root
  (`wsl -d <distro> -u root apt-get`, no password needed even when the
  distro default user is non-root — previously permission-denied on
  /var/lib/dpkg), native Windows pip installs use `--user` scope, and a
  choco install that hits an access-denied retries behind a UAC
  elevation prompt instead of failing. Linux apt tries plain (root) →
  `sudo -n` → `sudo` with `DEBIAN_FRONTEND=noninteractive`.

#### Added: reverse-engineering runs for email targets too

`profile_recon` (the private/public profile mapper + same-handle
cross-platform search) was gated on username targets only. It now also
fires for **email** targets, mapping the local-part handle
(`mario.rossi@corp.com` → `mario.rossi`) through the same public-profile
OSINT pipeline (sherlock + bio/link/@handle extraction).

#### 3.7.4 — 2026-09

#### Added: lure crafting, network mapping, tool install, mobile defender profile

(v2) Delivery reworked per operator feedback — QR delivery removed:
- **`craft reel <link|term>`** — video lure on a REAL video the OPERATOR
  picks: paste an IG/TikTok/YT share link to mirror (yt-dlp resolves the
  real video) or a search term (auto-pick); the share link strips the
  author's identifier and the click lands on the IP grabber.
- **`craft image <file|url>`** — ZERO-CLICK image lure hosting the image the
  operator chooses at `/i/<code>`: rendering it (email `<img>` / page /
  browser) captures IP + OS + device + browser + referrer (+ geo when
  configured) with no interaction.
- **`craft beacon [platform]`** is now a ONE-CLICK LINK disguised as a reel
  URL (`/reel/<code>` silently 302s to the C2 payload endpoint) instead of a
  QR; per-code silent redirects added to the tracker.
- Tracker gained per-code **image hosting** (`/i/<code>`) and **silent
  redirects**; optional lazy online geo (`PHANTOM_GEO_ONLINE=1`, ip-api, at
  read time only) alongside the MaxMind DB.
- Electron: QR removed from the Craft panel; Reel + Image inputs added;
  per-tool **Install** buttons added to the ModulePanel preflight (the 7
  missing tools on exploit were shown with no way to install).

- **`craft` workspace (CLI + Electron Session panel + `/api/craft`)** — build
  social lures ready to paste into a DM / WhatsApp / email. Fixed the
  tracker singleton so crafting and polling share the same store (a fresh
  grabber per call read an empty store).
- **`map [cidr]` + `/api/network/scan` + Electron "Scan Network"** —
  pre-engagement device discovery (arp-scan → nmap -sn → ping sweep) writes
  every live host into the shared WorldModel, so the Electron network map and
  the planner see the whole network before a target is chosen. Verified live:
  found 3 real devices on the LAN.
- **`install <tool>` + `/api/backend/install-tool` + Electron preflight
  "Install" buttons** — install a missing tool in the current backend
  environment (apt / brew / choco / pip auto-selected from the existing
  hints, routed through the WSL toolbox on Windows) with live output.
- **`--profile mobile`** — new defender model for iOS/Android targets (OS
  sandbox, mobile EDR, MDM/EMM, carrier SMS filtering, app vetting); a
  phone-number target with the default profile auto-switches to it.

#### 3.7.3 — 2026-09

#### Fixed: autonomous kill chain now completes scan → creds → beacon →
persistence → reports with zero manual steps (verified live against the lab)

Field-verified end-to-end (`auto 127.0.0.1` → DMZ lab): beacon check-in
`B-CCDD…` + `.profile` persistence + operator/client reports in ~72 s.
Three root causes found while chasing the loop:

- **Sandbox gated the wrong artifact.** `beacon_deploy` pre-flighted the
  *deployment command text* (a `.sh` needing sshpass/network) instead of the
  binary actually shipped to the target. Inside the networkless docker
  container it always "crashed" with `EXIT:127` and every deploy was denied
  in non-aggressive mode. The gate now scans/detonates the real artifact
  (`beacon_linux_static`), which is what AV/EDR would ever see.
- **Docker detonation misread persistent implants as crashes.** A beacon
  that stays alive is a *clean* run; the backend now runs samples under an
  inner `timeout <bound>` and maps `rc 124` (still alive at the bound) to a
  pass, while real crashes (loader errors, segfaults, garbage binaries)
  still deny.
- **Remote deploy ssh hung on the backgrounded beacon.** The one-liner
  `A && B &` runs `setsid nohup beacon` in the backgrounded subshell's
  *foreground*, so ssh waited on the beacon — when the beacon's first C2
  dial blackholed, the deploy timed out and was recorded as failed while
  the beacon was actually running. `(setsid nohup … &)` detaches inside a
  throwaway subshell: ssh returns instantly, the beacon survives.
- **EOF dispatched as a beacon task.** The C2 (and main) shell mapped a
  closed stdin to the literal command `"EOF"` and queued it to the active
  beacon (`sh: 1: EOF: not found` spam on targets); EOF now exits the shell
  cleanly, so non-interactive/auto-mode handoffs finish instead of spamming
  tasks.

#### Tests

- Sandbox semantics covered: persistent-still-running-at-bound is approved,
  crashed/garbage samples are denied, container-wedge stays denied.
- `DefenderBackend` threat test covers both scan paths (MpCmdRun exit 2 and
  PowerShell Get-MpThreat).

---

#### 3.7.2 — 2026-09

#### Fixed: Windows AV blocked the Electron backend on launch

The onefile PyInstaller build was killed at execute time by real-time AV
("file contains a virus") — the classic onefile-bootloader heuristic false
positive. The backend now ships as **onedir** (`phantom-backend.exe` +
`_internal/`), which starts faster and is not flagged. Electron spawns it
via the same `backend/phantom-backend.exe` path, so no app code changed;
CI (`electron-release.yml`) zips/unpacks the onedir artifact per OS.

#### Electron: real window frame + packaged icon

- Window restored to the **native OS frame** (`frame: true`) — the old
  `frame: false` build had no minimize/maximize/close buttons and no
  resize/snap. Custom titlebar code removed.
- Icon resolution now checks `resources/assets/` in the packaged app
  (electron-builder ships `electron/assets` as extraResources), so the
  tray/window no longer fall back to a blank image.
- Installer rebuilt and reinstalled: app boots, backend spawns, API
  healthy on 127.0.0.1:9876.

#### Hygiene

- `.gitignore`: bundled wordlist archives (`data/wordlists/*.txt|*.lst`,
  downloaded at install time) and `data/persistence_rules.json.sample`
  handled correctly (runtime file ignored, template committed).
- Removed stray `build_icon_check.png`, leftover onefile exe from
  `dist/`, and an empty `aviso/` directory.

---

#### 3.7.1 — 2026-09

#### Verified: full live beacon battery on the operator host

Authorized live-fire test on the operator's own Windows machine (MSI,
user `ilysm`): listener on 18443 → no-disk PowerShell PIC stager →
in-memory check-in as `B-293C6A79557D8362` → **command battery: sysinfo,
edrcheck, health, whoami, cookies, cdp-cookies, screenshot, gps,
processes, persist** — all returned results. `edrcheck` reported 0 ntdll
hooks and no known EDR kernel drivers; the no-disk persist RunKey was
installed, then **removed with verification** (read before/after), the
beacon killed, listener stopped and artifacts deleted. McAfee: no blocks,
no alerts during the entire session. One gap found by the test and fixed:
beacons stayed `ACTIVE` after `exit` — see below.

#### Fixed: exited beacons shown as ACTIVE

The beacon answers `exit` with a sentinel but the C2 never marked the
beacon down, so `beacons` listed dead sessions as live. Now `add_result`
flips status to `EXITED` (with `exited_at`), appends a `beacon_exited`
audit record, and the C2 shell renders `[dim red]EXITED[/]` (never
LIVE/STALE). API `_beacon_status` mirrors it; Electron beacon rows show
an `exited` badge and queued-task counts.

#### Added: Electron Audit Log viewer + attack-path overlay + telemetry

- **Audit Log panel** (`AuditViewer.tsx` + `GET /api/c2/audit`): the
  hash-chained C2 audit log visualized — big tamper-evidence verdict
  (chain intact vs BROKEN at record N), live feed of
  registrations/tasks/results with per-event icons, tail-size selector.
- **Attack-path overlay** on the network map: the best chain to the
  beacon drawn as an animated glowing route (marching ants) over the
  topology — same attack graph the auto-mode planner reasons on.
- **Beacon telemetry**: EXITED badges, queued-task badges, status dot
  respects confirmed shutdown.

#### Built & installed: Windows installer with real icon

`electron-builder` NSIS build verified end-to-end: multi-size icon
embedded in `Phantom.exe` resources, `icon256.png` shipped inside the
asar, silent install run (`/S`), **Phantom.lnk created on the Desktop and
Start Menu** — both carrying the new icon.

#### Fixed: Electron app icon was a 16×16 placeholder

`electron/assets/icon.ico` was a single-size 16×16 stub and the builder
yml declared no `icon:` key — shortcuts/installer fell back to the stock
Electron icon, and the tray used a 1×1 transparent PNG baked in main.ts.
Now: real multi-size ICO (16→256) + `icon256.png` generated from the
project artwork, `icon` wired for win/mac/linux in `electron-builder.yml`,
asset shipped via the `files` list, window and tray both resolve the icon
through a dev/packaged-safe `iconPath()` helper. Provenance metadata
(source generator file name) stripped from the shipped assets.

#### Fixed: injected toolsets broken by WSL bridge (regression)

`ToolRegistry.has()` lost its injected-toolset branch when the WSL bridge
was added: `ToolRegistry(installed={...})` (used by tests and offline
planning) always fell through to filesystem detection and every capability
failed with `tool_missing`. The injected branch is authoritative again.
Test: `test_automation_ad_operator` (the test that caught the regression)
plus the whole agent suite green.

#### Fixed: credential verifiers dead on Windows even with Kali WSL

`_verify_ssh` / `_verify_smb` gated on native `shutil.which("sshpass")` —
on a Windows operator box they returned `None` (tool missing) and the
whole credential-brute layer never ran, even with sshpass sitting in the
Kali WSL distro. Both verifiers now resolve tools through the WSL toolbox
(`_wsl_tool`) and route the argv through it. Verified live: correct lab
creds return True through the bridge (previously impossible on Windows).

#### Fixed: hermetic agent smoke test (test_run_autonomous_function_entry)

The public-entry smoke ran the REAL web hunt (90s curl budget per host)
with no injected runner/hunt_runner and no toolchain — production-correct
but non-hermetic and timeout-prone. Now deterministic like its siblings.

#### Perf: WSL tool probes no longer pay the distro-list spawn per miss

`_wsl_which` re-listed WSL distros (a ~3.5s `wsl --list` spawn) for EVERY
missing tool; the list is now cached process-wide. First miss still pays
one probe (~4.4s), subsequent misses ~1s — matters for hosts where most
of the toolbox lives in WSL and capabilities probe several alternates.

#### Verified

- Full suite: **1550 passed, 1 skipped, 0 failed** (split runs: agent
  simulations 24/24 — inherently slow, not hung; verified via faulthandler
  stack dumps that the time is spent in scripted kill-chain phases —
  core/C2/beacon 1526/1526).
- Credential verifiers live-verified against the lab SSH through the WSL
  Kali bridge (correct creds → True, wrong → False, both previously
  impossible from a Windows host).
- Beacon compile (Windows PE + Linux ELF via WSL g++) unaffected.

#### 3.7.0 — 2026-09

#### Added: immutable C2 audit log (chain-of-custody)

Every security-relevant C2 event (beacon registration, task queueing,
task results, rejected authentication) is appended to a **hash-chained,
append-only** JSONL log (`data/c2_audit.log`): each record carries seq,
previous-hash and its own SHA-256 — editing or deleting ANY record breaks
the chain and `audit verify` pinpoints the first bad entry. This is the
tamper-evident activity timeline client engagements require. New C2 shell
command: **`audit [verify|tail N]`**. Tests: `tests/test_audit_log.py`
(6 — chain creation, in-place tamper, deletion, tail, corrupt lines).

#### Added: .pm bundles now carry C2 engagement intel

`export-session` embeds the beacon table, full task history and collected
results so another operator inherits complete engagement intelligence.
**Secrets are never exported**: beacon HMAC keys stay operator-local and
a recursive scrubber drops any secret-looking field (defense in depth for
future fields). Import surfaces the intel under
`session.knowledge_base["c2_intel"]` for the report writer and suggest
engine; live beacons are NOT adopted (they still check in to their
original listener — documented). Tests: `tests/test_pm_c2_intel.py`
(4 — round-trip, secret-scrubbing, import surfacing).

#### Added: trust-earned suggestions + `plan <goal>` (manual core)

- **Evidence-tagged suggestions** (`suggest` command): every suggestion
  shows WHY (the concrete findings behind it: `service:tcp/445 + creds...`),
  a TRUST score (evidence strength blended with the technique class's
  historical success rate from the engagement history) and preflight
  state (missing tools sink in the ranking, already-ran commands are
  deduped, out-of-scope flagged). The operator verifies the reasoning in
  two seconds — the property that makes suggestion engines actually used.
- **`plan <goal>`** — the same goal-directed planner auto-mode uses lays
  out the chain to beacon/creds/ad/lateral/identity/cloud with per-step
  cost and stealth level; nothing executes. Tests: `tests/test_suggest_meta.py`
  (7).

#### Added: noise circuit breaker + failure memory (auto-mode)

- **Noise circuit breaker**: every loud move (online brute, AD attack,
  aggressive scan, exploit) feeds a cumulative detection-risk score on
  the WorldModel, persisted across checkpoints. Once it crosses the
  limit the planner REORDERS candidate sources to prefer quiet moves —
  the kill chain still finishes (order, never a block) but a warming
  defender stops being hammered.
- **Failure memory**: the same capability failing with the SAME reason
  twice is treated as a deterministic dead end (previously 3) — two
  identical failures already prove the approach void with current facts.
  Tests: `tests/test_noise_breaker.py` (6).

#### Added: HW-breakpoint unhooking + `edrcheck` (beacon)

- **Hardware-breakpoint unhooking** (HWBP engine class): a debug register
  is armed on a clean `syscall; ret` gadget in ntdll and a Vectored
  Handler routes execution into it — sensitive syscalls BYPASS the EDR's
  userland hooks without patching a single ntdll byte, so .text
  integrity monitors have nothing to flag. Installed at startup
  (replaces nothing; complements the disk-refresh unhook).
- **`edrcheck` beacon command**: read-only situational awareness before
  acting — counts hooked ntdll stubs (in-memory .text vs on-disk image),
  enumerates loaded kernel drivers and matches 14 known EDR/AV products
  (CrowdStrike, SentinelOne, McAfee, Defender ATP, ...). Run it first on
  a new foothold.
- Full rebuild verified (PE + shellcode + reflective loader); a
  compile-check TU executed on the live host: `ntdll_hooks=0 stubs=0`
  on an unhooked box, clean exit.

#### 3.6.23 — 2026-09

#### Added: cloud lateral-movement chain (planner-grade)

Three new post-beacon capabilities complete the AWS path from harvested
metadata creds to cross-account data access:

- **`cloud_iam_enum`** — read-only IAM enumeration with harvested creds:
  account ID, assumable roles (`iam:ListRoles`), account summary. Emits
  `cloud_lateral` findings with the discovered role ARNs.
- **`cloud_assume_role`** — the core cloud lateral primitive: STS
  assume-role on a discovered ARN (temporary credential set) + identity
  verification via `get-caller-identity`. Emits assumed/denied status.
- **`cloud_cross_account`** — with an assumed role: bucket inventory,
  AWS Organizations account list, Lambda functions (read-only).

Wired into the planner (`cloud` goal now includes `cloud_lateral`;
`cloud_access` sourced from both enum capabilities) and the attack graph
(`T1552.005` credentials-from-config, `T1078.004` cloud accounts). Tests:
`tests/test_cloud_lateral.py` (11) — adapter shape, interpreter parsing,
planner/attack-chain wiring, capability registration.

#### Added: advanced SSRF invariants (hunt engine)

Nine new differential probes targeting **filter bypass classes**, not
specific products: redirect-based IMDS reach, decimal/short/hex IP
encodings (defeat `169\.254` regex allowlists), DNS-rebinding candidate,
gopher scheme (Redis protocol smuggling), CRLF header injection into the
fetched URL, and an IMDSv2 token attempt (`AQAEA` marker). The hunt engine
now reasons about *why* a filter failed, not just that 127.0.0.1 echoed.

#### Added: MDM vendor fingerprinting (active mobile recon)

**`mobile_mdm_fingerprint`** — when `mobile_probe` finds an MDM surface,
this capability classifies the vendor (Jamf/Intune/MobileIron/
AirWatch-WorkspaceONE/Kandji/SimpleMDM), the auth mode (SAML/Entra), and
the open enrollment/API paths. The vendor class selects the follow-up
attack tree. Planner: `mdm_vendor` fact kind sourced from the capability,
`mobile` goal includes it. Tests: `tests/test_mdm_fingerprint.py` (8).

---

#### 3.6.22 — 2026-09

#### Electron UI: enterprise-grade visual upgrades

- **Network Map rebuilt on the shared WorldModel**: the map now renders the
  same typed findings the auto-mode reasons over — services (with ports),
  vuln findings, captured credentials, discovered hosts, beacons — instead
  of scraping raw session output. New node types (vuln, creds) with icons,
  color-coded edges (findings yellow, beacons magenta), hover details.
- **Attack Paths panel** (new `/api/attack-graph` endpoint): cross-service
  attack chains from `attack_chain.py` (e.g. `creds:admin → beacon:deployed`),
  confidence-scored, MITRE technique tagged, with a
  `missing_for_beacon` gap list. Same graph the planner uses.
- **Beacon Health card** in the C2 Interact panel: one-click `health`
  (uptime, check-in ok/fail, tasks, cadence, last error) plus a
  **set-sleep mini-control** to rotate the beacon cadence mid-session.
- **Auto-Mode panel**: goal hints inline (what each goal actually does),
  **local-LLM advisor toggle** (explicitly marked local-only, non-gating).
- Backend `/api/automode/run` now accepts `resume` and `llm` passthrough.

#### C2 shell: health + cadence commands

- `health` and `set-sleep <ms> [jitter%]` wired into the interactive C2
  shell (previously beacon-only), beacon-help updated.

---

#### 3.6.21 — 2026-09

#### Added: sleep mask + thread-stack spoofing (field-verified live)

- **`sleep_mask.h`** upgrades the Ekko sleep to the CS 4.9 sleep-mask class:
  RW sections **and the live thread stack** are RC4-encrypted before the
  wait (single keystream, self-inverse on wake); the sleeping thread's
  return chain is **spoofed to a signed kernelbase code address**
  (ThreadStackSpoofer class) so stack scans see legitimate system frames,
  and restored after wake. Frame-pointer walk requires the new
  `-fno-omit-frame-pointer` build flag (added to the builder); walk
  failures degrade to mask-only, never crash.
- Sleep now uses a real **NtSetTimer + NtWaitForMultipleObjects** wait
  (previously the Ekko code created a timer but only waited on its timeout).
- Everything resolved via PEB hashes (new: `NtSetTimer`,
  `kernelbase.dll`), zero new imports.

#### Added: beacon health self-report + C2-driven cadence rotation

- **`health`** beacon command: uptime, check-ins ok/fail, tasks done,
  current sleep/jitter, build id, last error — the operator sees beacon
  health at a glance without guessing from check-in times.
- **`set-sleep <ms> [jitter%]`**: rotate the cadence mid-session from the
  C2 (no beacon restart, no re-deploy). Live-verified: cadence 5000ms/30%
  → `set-sleep 6000 25` → next `health` reports `sleep_ms=6000 jitter=25%`.

#### Field-tested live (previously unverified beacon features)

- **`browser-list`** ✅ (enumerated 13 firefox processes), **`smb-pipe`** ✅
  (named pipe created, commands drained), **`socks`/`socks-stop`** ✅
  (SOCKS5 up on 9050, port released on stop), **`browser-pivot`** ✅
  (attached to a live firefox PID, clean stop), **`cookies`** ✅ (correct
  "not installed/locked" path), **`cdp-launch`/`cdp-eval`/`cdp-cookies`** ✅
  (graceful "CDP connection failed" without a Chrome debugging session).
- Core commands (sysinfo, exec) verified healthy **under the masked sleep**.
- Cleanup after the session: RunKey, beacon processes, listener, persist
  dir, diagnostics — zero residue.

---

#### 3.6.20 — 2026-09

#### Added: direct entry points — `phantom.c2` / `phantom.auto`

- Two new console scripts land straight in the right shell (no flag):
  **`phantom.c2`** → C2 Operations Center, **`phantom.auto`** → AUTO-MODE
  shell. `phantom` stays the manual core. `--c2` / `--auto` flags kept
  (and now actually reach the AUTO-MODE shell).
- **`phantom --auto <target(s)> [flags]` now really runs the kill chain**
  from the CLI (the README advertised it, the flag ignored any target):
  passthrough `--stealth/--aggressive/--speed/--plan/--verbose/--goal/
  -aN/--resume/--llm/--profile-auto`. Without target it opens the
  interactive AUTO-MODE shell.
- The old `--auto` meaning ("run without confirmations") moved to
  `-y/--yes`, matching universal CLI convention.
- argv0-based dispatch: even when the scripts wrap the same `main()`, the
  launcher name routes to the correct shell.

#### Fixed: manual core friction

- **`set mode` was advertised in help but not implemented** — `set mode
  recon|osint|web|exploit|full|deliver` now works with validation, and the
  usage error lists the accepted keys.
- **Bare `run` no longer double-prompts**: the adaptive next-step ran a
  `[Y/n]` confirm before handing off to the module's own interactive
  selection — two confirmations for one action. The module flow (which
  always ends in an explicit command selection) is the single gate now.

---

#### 3.6.19 — 2026-09

#### Fixed: native audio capture — `audio` now works live (field-verified E2E)

- **Root cause (crash)**: every COM call in `wasapi_capture.h` read vtable
  slots with `((void***)obj)[N]` — that indexes *the object struct*, not the
  vtable, so every call jumped to garbage (the first `GetDefaultAudioEndpoint`
  returned `0x0035002d00000002`). Correct pattern is `(*(void***)obj)[N]`;
  fixed on all 10 call sites. Diagnosed with a step-by-step harness
  (CoCreate → GetDefault → Activate → GetMixFormat → Initialize → drain).
- **Field fix**: this Windows image registers MMDeviceEnumerator under the
  sibling coclass `{BCDE0395-…}`, not the canonical `{BCDE0394-…}` — the
  capture now tries both CLSIDs. On trimmed/server images the canonical one
  is simply absent.
- **Verified live**: 2-second mic capture → valid 810 KB RIFF/WAVE delivered
  to the operator as `MEDIA_B64:RIFF…` through the encrypted C2 channel;
  the queued `audio 3` task round-tripped via `/api/v1/queue` → check-in →
  `/api/v1/results`. Auto-persist (no-disk stager) fired correctly at first
  check-in and was removed after the test.
- Legacy `System.Media.SoundRecorder` path removed — no external tools, no
  powershell, no `<audioclient.h>` import trace.

#### Hardening (this session, folded in)
- `mem-run`/PIC execution isolated: crashing shellcode can no longer kill
  the beacon (runner thread + VEH-based isolation, error reported to the
  operator instead of a silent process death).
- Tartarus' Gate SSN resolution fallback added for partially-hooked ntdll
  neighbors (Hell's/Halo's alone miss those).
- Single-instance mutex: RunKey rebirth while a live beacon exists no longer
  spawns duplicate agents.
- Native WASAPI microphone capture replaces the broken PowerShell recorder
  dependency (this entry).

---

#### 3.6.18 — 2026-09

#### Fixed: beacon check-in dead on Windows hosts with protected machine certs

Field-tested live on a Windows 11 host (Defender off, McAfee real-time
`mc-neo-host` active — the on-disk EXE was quarantined in seconds, which the
in-memory dropper path bypasses by design).

- **Root cause (GLE 12044)**: with mTLS `CERT_OPTIONAL`, schannel
  auto-selects a client certificate from the machine store; on hosts whose
  certs have TPM/MDM-protected keys the handshake dies with
  `ERROR_WINHTTP_CLIENT_CERT_NO_ACCESS_PRIVATE_KEY` on **every** request,
  even ones that wanted no client cert. The beacon checked in forever and
  was never registered.
- **Fix (transport)**: explicit `WINHTTP_OPTION_CLIENT_CERT_CONTEXT = NULL`
  (documented "send no cert" semantic) suppresses the auto-selection; when
  the embedded PFX key cannot bind, the request is retried once on a
  pristine handle without the cert. The per-beacon HMAC-SHA256 signature
  (timestamp + counter + nonce anti-replay) is the strong identity — the
  client cert is now best-effort, never load-bearing. Server middleware
  aligned: mTLS client-cert requirement kept on operator API routes only;
  beacon routes authenticate via HMAC in-handler.
- **Fix (persistence self-install)**: the `persist` command downloaded the
  beacon PE **without any auth token** — on a token-protected listener it
  silently saved the 403 page as the payload EXE. The payload token is now
  embedded at build time (`C2_PAYLOAD_TOKEN`) and sent as `X-Auth-Token`
  only on `/api/v1/payload` fetches (never on routine check-ins). Live-
  verified: PE download 1,448,605 bytes, RunKey + self-hollow install OK.
- **Fix (config)**: a manual `compile_beacon()` call without `host`/`port`
  silently built a beacon pointing at `127.0.0.1:8080` (default) — the
  payload downloaded and ran but checked into nowhere. Documented the
  required arguments for out-of-shell builds.
- **Diagnostic harness**: `phantom/payloads/beacon/src/test_checkin.cpp`
  compiles the real transport headers and reports PFX import, key-prov
  presence, cert binding and a full check-in — reused for future builds.

#### Verified live (this host)

| Capability | Result |
|---|---|
| PIC stager → /x download | 200, 1.46 MB, no on-disk EXE |
| In-memory execution inside PowerShell | survived real-time AV |
| Check-in + HMAC auth + registration | `New beacon registered` |
| Malleable URIs rotation | `/apI/v1/PIng`, `/JS/jQUErY-3.6.0.MIn.js`, `/FAVICoN.ICo` |
| Encrypted tasking/results channel | exec, keylog status, netstat, sleep |
| sysinfo | user/host/OS/priv/arch/uptime |
| gps | WiFi BSSID + WWAN service enumeration |
| screenshot | full-screen BMP 1536×864×4 (5.3 MB) base64 |
| camera | device enumeration (capture needs WinRT companion) |
| persist (RunKey + self-hollow) | install verified, artifacts removed |
| Encryption at rest | DPAPI-protected auth state (removed in cleanup) |

#### Verified live, session 2 (same host, rebuilt beacon)

| Capability | Result |
|---|---|
| migrate (no args) | self-migration: pulls own XOR PIC from `/x` (auth token), injects into sacrificial process with PPID spoof, exits; beacon re-appears hosted in the target with identity preserved |
| migrate E2E | migrated beacon (RuntimeBroker, parent explorer.exe) checked in minutes after migration; replay guard accepted the reset counter (nonce+freshness carry replay protection) |
| inject | threadless APC into a real system process (RuntimeBroker) — `Injected via threadless APC (no new thread)`; self-injection correctly refused |
| screen-record | **native GDI+ JPEG capture** (`jpeg_enc.h`), PHREC container, ~2 fps, zero external tools (ffmpeg dependency removed) |
| mem-run | PIC shellcode executed in-process (round-trip verified; inline shellcode crashes on fault by design, same as CS `inline-execute`) |

- **Fix (replay guard, architectural)**: the anti-replay counter was strictly
  monotonic per process — a migrated, restarted or (with RunKey persistence)
  rebooted beacon resets it and the server would reject it **forever**. Replay
  protection now rides on the per-request random nonce set + ±120 s timestamp
  freshness; the counter is an advisory high-water mark used for telemetry.
- **Fix (operator API visibility)**: unknown `/api/*` paths falling into the
  malleable catch-all returned a bare `C2 OK`, silently swallowing operator
  mistakes (a mistyped task POST looks like success). They now return 404;
  decoy `C2 OK` stays for genuine malleable-looking URIs.

#### Persistence rebuilt after field failure: no-disk rebirth verified E2E

Field test of the classic persist exposed a hard wall: McAfee allows the
beacon PE **on disk** (file survives untouched) but **blocks its execution**
("file contains a virus" at process start) and its remediation deletes the
RunKey seconds after install. Self-hollowing cannot help — it runs *after*
the blocked process start.

- **No-disk persistence (new default)**: `persist` now writes a RunKey that
  relaunches the **compact PowerShell stager** (embedded at build time as
  `C2_PS_STAGER_B64`). At logon the stager re-downloads the XOR PIC from
  `/x` and executes it in-memory — the exact path field-proven to survive
  real-time AV. Nothing malicious on disk, nothing to quarantine. Falls
  back to the classic PE path when no stager is embedded.
- **Self-hollow implemented for real**: `self_hollow()` in `injection.h`
  was a stub returning `false` while persistence advertised "self-hollow
  into RuntimeBroker at next login". It now reads its own image from disk,
  spawns a sacrificial `RuntimeBroker`/`svchost` with PPID spoofing,
  unmaps the host image (indirect syscalls), writes headers + sections,
  fixes the PEB ImageBase, relocates the entry point into `Rcx` and
  resumes. Used by the PE fallback path.
- **E2E rebirth verified on this host**: RunKey installed → every beacon
  process killed → RunKey command executed exactly as Winlogon would →
  same beacon identity checked in again within one sleep cycle (in-memory,
  no disk artifact). RunKey survived (the old one was remediated away);
  the encoded stager value is inert to AV.

#### Cleanup

After testing, every artifact was removed and verified: beacon processes
killed, RunKey deleted, `%APPDATA%\Microsoft\Phantom` deleted,
`%LOCALAPPDATA%\Phantom` (DPAPI auth state) deleted, listener stopped,
diagnostic files removed. **Nothing persists on the test host.**

#### 3.6.17 — 2026-09

#### Hunt engine validated against a live external target (demo.testfire.net)

First live-fire run of the hunt engine against IBM's AltoroJ (an
intentionally vulnerable public test app): **the real SQLi auth-bypass on
`/doLogin` is found and CONFIRMED** (`302 -> /bank/main.jsp` vs the
failed-login baseline), with zero false positives. Every fix below was
proven by that run, not by simulation alone:

- **body cap 2000 → 20000 chars** — testfire's login form sits below the
  old truncation, so discovery never saw the `uid`/`passw` fields;
- **relative form actions resolved** (`action="doLogin"` on `/login.jsp`
  → `/doLogin`) — they were silently dropped before;
- **login pages are fetched during discovery** (first 2 `login/signin/
  auth/logon` links found on the home) — unauthenticated users are
  redirected there, and that is where credential forms live;
- **credential forms are probed FIRST** (new `_FORM_ENDPOINTS` priority,
  dedup via `_push`) — on the 90 s budget the wide root library used to
  expire before `/doLogin` was ever reached;
- **auth-bypass via redirect target** — post probes now run with
  `follow=False`, and a 302 landing on a member page (`dashboard`/`main`/
  `admin`/…) vs the baseline's bounce-back to `login.jsp` scores as a
  strong signal; evidence shows `302 redirect -> /bank/main.jsp`;
- a probe that 302s back to the login form scores 0 (failed attempts are
  not findings).

Pinned by 6 new tests in `test_anomaly.py` (44 total, green), plus the
54-test hunt regression suite (anomaly_enterprise, differential, webcreds,
hunter, dynamic_exploits) green.

#### 3.6.16 — 2026-09

#### Lab: Samba AD domain controller is up — the deep/AD chain now has a REAL target

The `dc` lab host (a Samba 4.17 AD DC provisioning `CORP.LOCAL`) finally
boots and serves Kerberos/LDAP/SMB/GC. Three Docker/Samba fixes landed:

- install `samba-vfs-modules` — `acl_xattr` (required for the sysvol NT-ACL
  set during provisioning) is not shipped by the `samba` package;
- add `CAP_SYS_ADMIN` to the `dc` compose service — provisioning writes
  `security.NTACL` xattrs, which Docker denies without that capability;
- fix the seeding script: `--must-change-at-next-login` takes no value, and
  the AS-REP user is created without `--given-name`/`--surname` so its CN
  matches the `ldbmodify` DN that sets `DONT_REQUIRE_PREAUTH`.

The DC now seeds the kerberoast (`svc_sql` + SPN), AS-REP (`norep`,
`userAccountControl` `0x400200` verified server-side over LDAPS), and DCSync
(`adadmin` in Domain Admins) targets. Live-verified against the container:
anonymous LDAP rootDSE (the `ad_enum` operation), authenticated LDAP
read/modify, and SPN discovery via `GetUserSPNs`. Honest Samba↔impacket
environment notes (AS-REP KDC enforcement and `secretsdump` prefixMap
friction on Samba 4.17) are documented in `lab/README.md` for re-verification
from a Kali box.

#### Planner bug: cold `goal=crack` could never reach the beacon

`hash_crack` declared `creds` in its effects. Its `creds` output only
materializes AFTER a captured hash is cracked — an input it does not produce
itself. The backward-chainer therefore believed `creds` was already produced
once `hash_crack` was planned, silently dropped the real acquisition chain
(`web_creds`/`ssh_login` → `beacon_deploy`), and a cold `goal=crack` run
stalled after one port scan. Fixed by declaring only `cracked` as the effect
(the interpreter still emits `creds` findings at runtime). The previously
failing `test_dc_sync_and_hash_crack_full_chain` E2E (privesc → dc_sync →
hash_crack) is now green, with a planner regression test asserting a cold
`crack` plan still chains `ssh_login`/`beacon_deploy`.

#### Bug: `mobile_probe` never parsed endpoint hits

The adapter emits curl `%{http_code}:<path>` — the code comes BEFORE the
colon — but the interpreter matched `:200`/`:301` (colon first), so MDM/push
endpoint hits never produced findings. The interpreter now matches
`200:`/`301:`/`302:` prefixes; `mobile` surface findings flow again.

#### Bug: agent stall on unreachable targets (the real red-team case)

Three interacting defects turned "target that answers nothing" into a
multi-minute stall or an infinite loop — found by a faulthandler stack dump
inside the E2E suite:

- **`web_creds` probe battery with no reachability check** — every
  SSRF/SQLi probe carried its own 4s timeout against a dead IP. The dump now
  gates each web port with ONE short reachability request (live servers
  return a body; only network failure skips the port), so an unreachable
  target costs ~one request per port instead of a full battery.
- **no poisoning of deterministic dead ends** — a capability failing the
  same way three times is now poisoned (dropped from planning AND recovery
  re-arming), so the agent falls through to the next beacon source instead
  of re-planning `web_creds` forever.
- **no fallback from the credential path to code execution** — when a web
  service exists but every credential source is exhausted (and no beacon),
  stall recovery now escalates ONCE to the `web_rce` upload probe — the
  senior move that reaches the beacon without credentials. The
  `test_deliver_via_web_rce_without_creds` E2E (RCE without a single cred
  pair: scan → hunt/SSTI confirmation → web_rce → beacon_via_rce →
  persistence) is green again and now runs hermetically (offline hunt
  runner + bounded budgets) in ~1.6s instead of hanging.

#### New direct tests for the cloud / k8s / mobile capabilities

`tests/test_cloud_k8s_mobile.py` (22 tests) locks the adapter + interpreter
contract for `cloud_creds_harvest` (AWS IMDSv2 role JSON, GCP metadata,
Azure IMDS), `cloud_s3_enum` (sts `GetCallerIdentity` ARN + bucket listings),
`mobile_probe` (MDM/push endpoints, no-false-positive) and `k8s_escape`
(service-account token, privileged cgroup, kubelet — with the exact
sa-token/sa-list-cluster and admin/read-only distinctions). These surfaces
cannot exist in a unit environment, so the contracts are now pinned and
regressions are caught without a live cloud.

#### Manual core: `next` now routes the FULL capability map

The shell's reasoning-driven next-step suggestion (`next`) previously only
mapped the shallow capabilities (scan/web/brute/payload/pivot) — deeper
reasoning hypotheses (web_rce, beacon_via_rce, kerberoast, lateral pivots,
post-beacon cloud/k8s capabilities) had no module to route to and fell back
to a generic "re-enumerate" hint. The capability→module map now covers the
deep chain (web_rce/beacon_via_rce/AD capabilities → `exploit`, lateral
pivots → `pivot`, post-beacon cloud/k8s → the C2 operations center), so the
manual operator gets the same depth of guidance the autonomous agent uses.

---

#### 3.6.15 — 2026-08

#### Auto-mode: `goal=deep` full-engagement ladder + cross-engagement learning + social cadence

Three workflow upgrades that take the autonomous mode from "deliver" to a
complete enterprise engagement:

- **Deep mode (`--goal deep`)** — instead of stopping at beacon + persistence
  (goal `deliver`), the run walks the whole ladder back-to-back in ONE
  engagement: `deliver` (beacon + persistence) → `post_exploit`
  (SYSTEM/root + process injection through the beacon) → `ad` (domain
  enumeration + kerberoast / AS-REP roast) → `crack` (offline hash cracking)
  → `lateral` (pivot to in-scope peers). Every stage ends when its own goal
  facts exist OR the planner proves the stage is non-viable (no LDAP surface,
  no peer hosts...), so a deep run terminates with whatever depth the target
  allowed and hands the beacon over ONCE at the end. Each stage emits a
  `stage` event with its outcome; the final result contains a per-stage map
  (`deliver ✓ / post_exploit — / ad ✓ / ...`) feeding the reports.
- **Cross-engagement learning loop** — the planner now reads back the
  disk-persisted Bayesian calibration written by PREVIOUS engagements
  (`data/calibrated_weights.json`): a technique that historically failed is
  deprioritized before this run has any of its own observations, blended
  with the in-run success rate and regret-bounded to [0.5x, 1.5x] so no
  historic outlier can hijack a fresh engagement. The loop is closed:
  outcomes are recorded during the run, flushed at the end, loaded at the
  next start.
- **Social cadence (re-engagement)** — when the lead waits for a target and
  the grace delay passes with no open/click, the engine sends ONE
  second-chance lure with a fresh pretext and a new tracking link
  (`follow_up`), extends the deadline, and keeps polling; markers of the
  follow-up are never mistaken for an interaction (only a real open/click
  ends the wait). Bounded to one touch by default (`PHANTOM_SOCIAL_CADENCE`
  seconds + `PHANTOM_SOCIAL_CADENCE_MAX` attempts), disabled entirely in
  speed mode, and a re-run of a wait whose effect is already captured does a
  quick probe instead of sleeping a full horizon again.
- **Planner fix behind it** — the campaign-harvest wait and the single-shot
  grabber poll are now channel-aware: username/phone/profile (social) flows
  plan the harvest wait (cadence-capable, catches opens + creds), plain
  email flows keep the quick poll. Wait capabilities with their effect
  already in the world never re-enter the long sleep.
- Surfaced everywhere: `auto --goal deep`, `agent --goal deep`, the auto
  shell (`_GOALS`), the Electron Auto-Mode goal selector and the dry-run
  planner (each step tagged with its stage).

---

#### 3.6.14 — 2026-08

#### Hunt / anomaly engine: 5 → 13 bug classes, header-aware and discovery that reads modern apps

The behavioural anomaly engine — the part that finds bugs that are in NO CVE
list — grew from 5 to 13 classes, with response-header awareness and smarter
discovery. Verified live against the lab (verb + ssrf + open_redirect
confirmed, zero false positives on cmdi/crlf/nosqli/exposure):

- **8 new bug classes**: `cmdi` (command injection, separator + time-based),
  `open_redirect` (attacker host in Location — no-follow probes), `crlf`
  (header injection via injected response header), `nosqli` (Mongo operator
  payloads in params and JSON bodies), `header_ssti` (templated UA / Referer /
  X-Forwarded-For), `jndi` (Log4Shell-class reflection + case obfuscation),
  `exposure` (sensitive files: .git/HEAD, .env, backups, phpinfo, actuator),
  `verb` (TRACE / OPTIONS Allow / DELETE tampering).
- **Header-aware scoring** — `curl -i` captures real response headers; open
  redirect reads the Location header, CRLF reads the injected header name,
  verb reads the Allow header. Redirect probes deliberately do NOT follow
  3xx so the evidence is readable.
- **Monotonic time validation** — a time-based finding (SQLi SLEEP / cmdi
  sleep) is confirmed ONLY if the deeper payload is measurably slower than
  the original (SLEEP(5) > SLEEP(3)). A one-off timing ratio vs a fast
  baseline is jitter, not injection — kills the classic false positive.
- **Modern discovery** — JS bundles are fetched and scanned for `/api/...`
  paths (SPAs hide the whole API surface in one bundle), form `<input name>`
  attributes give the REAL parameter names instead of guessing `?id=`, and
  the common-path set now includes `/api/v1`, `/graphql`, `/actuator`,
  `/.well-known/`.
- **Kill-chain wiring** — the reasoning engine bridges the new classes:
  confirmed cmdi/jndi/header_ssti → `rce_foothold` (beacon via code exec),
  confirmed nosqli/exposure → `web_creds` (harvest creds from the store /
  mine secrets). Reports and severity flow generically.

#### Fixed: test-order dependency in the web module command counts

`test_build_commands_with_target` asserted a fixed group count that silently
broke when `test_hunter` ran first and left scan results in the global
session (adding a "SUGGESTED (web:...)" group). The test now isolates the
session state it depends on — no more order-dependent failures.

---

#### 3.6.13 — 2026-08

#### Added: manual-core creds→SSH→pivot bridge + cloud/IAM/mobile kill chain

**Manual core now drives the full kill chain to the beacon by hand.** Three
operational commands close the gap that previously forced a red teamer to
leave the shell and reuse harvested creds at the terminal:

- **`use web` → `creds`** — expose the same deterministic web-credential
  engine the auto-mode uses (`web_creds`): SSRF → leaked credential files,
  SQLi auth-bypass + UNION dump + MD5 hash-crack. Found pairs are written
  to the shared WorldModel, so the exploit / payload / pivot modules can
  reuse them.
- **`use exploit` → `ssh [user:pass]`** — open an SSH session with a
  harvested pair (or an explicit one), discovered port included; verifies
  access, tags the cred valid in shared knowledge.
- **`use pivot` → `ssh <peer-ip>`** — SSH lateral movement / pivot using
  the harvested credential pair through the compromised foothold, exposing
  a tunnel back so the operator reaches hosts only visible from the box.
- **`use payload` → `privesc`** upgraded from a static tool list to real
  post-exploitation escalation (sudo -l / SUID / GTFObins enumeration).

**Auto-mode cloud/IAM + mobile + Kubernetes capabilities.** New post-
/recon capabilities registered with the planner and inference engine:

- `cloud_creds_harvest` — capture instance IAM from inside the beacon via
  the metadata service (AWS IMDSv2, GCP, Azure managed identity).
- `cloud_s3_enum` — with harvested IAM creds, enumerate object storage
  (`aws sts` + `s3 ls`, gsutil) for stolen data access.
- `k8s_escape` — probe a compromised pod for container-escape primitives
  (mountable service-account token, privileged cgroup, reachable kubelet).
- `mobile_probe` — recognize the mobile / device-management surface (MDM,
  push gateways, mobile-web) and branch the engagement into the app surface.

The reasoning engine gained `_rule_cloud_operations` and `_rule_mobile_surface`
so it deduces these next moves from environment / cloud-cred / mobile findings
— observational inference over bug classes, not a CVE list.

#### Fixed: anomaly hunt deduplication

`use web` → `hunt` returned up to 21 duplicate anomalies for the same flaw
(SQLi ×11, SSRF ×8) because escaped mutations produced one finding each.
Anomalies are now grouped by `(class, endpoint)` keeping the strongest
confirmation, yielding 2 clean confirmed findings on the lab.

---

#### 3.6.12 — 2026-08

#### Fixed: anomaly hunt engine — validated live against the segmented lab

Field-testing the hunt engine (`HuntEngine`) against the lab's
"Corp Intranet" app exposed three real defects, all fixed:

- **curl meta-line polluted marker matching** — the trailing
  `curl -w` meta line (status, size, timing digits) was part of the
  stored body, so timing digits like `0.004905` matched the SSTI
  marker `"49"` on every 404 page. The meta line is now stripped
  before marker matching.
- **Timing false positives on fast pages** — sub-10 ms baselines
  (plain 404s) produced x2.5+ "timing" ratios from jitter alone.
  Timing signals now require an absolute baseline of >= 50 ms.
- **Baseline-contained markers counted as evidence** — a marker
  already present in the baseline body (e.g. `"49"` inside the md5
  hashes of the rendered user table) no longer scores as a new hit.
- **Redirect-based detection was impossible** — `-X POST` forced the
  method on every redirect hop, turning an SQLi auth bypass (302 ->
  /admin) into a 405. `-d` now implies POST (curl's native 302
  downgrade to GET is preserved), so bypasses are measurable.
- **POST-form SQLi had zero coverage** — the sqli library only probed
  GET query strings. Auth-form endpoints (`/login`, `/register`, ...)
  now get a POST-body probe family: failed-login baseline, quote /
  tautology / comment / UNION bypass payloads, and member-page
  markers (`user table`, `dashboard`, `admin panel`, `welcome back`)
  that fire when a bypass lands on an authenticated page.
- **SSRF parameter discovery was blind** — discovery never learns the
  parameter name, so SSRF probes guessed `?id=` and 404'd. SSRF
  probes now try the common URL-parameter names (`url`, `q`, `next`,
  `target`, `dest`, `uri`, `path`), `file://` probes reuse traversal
  markers, and SSRF-capable paths (`/export`, `/fetch`, `/proxy`, ...)
  get priority slots in the probe plan. Discovery common-path list
  extended accordingly (`_MAX_ENDPOINTS` 16 -> 20, `_MAX_REQUESTS`
  60 -> 400 to fit the larger plan).

Live lab result: the engine now **confirms** the real SSRF on
`/export?url=` (file-read of `/etc/passwd`, size x155 + `root:`
marker, validated by re-probe) and the SQLi auth bypass on `/login`
(`admin'--` landing on the member page), with the previous 404-page
false positives eliminated. 101 anomaly/exploit tests green.

---

#### 3.6.11 — 2026-08

#### Fixed: orchestrator drain-loop hang (test session / CLI exit)

The agent orchestrator's `run()` loop could stay alive forever when a
worker thread was stuck inside a capability (the `while not _stop.is_set()`
loop kept sleeping 0.1s because `_agents_active() > 0` never cleared).
This caused the entire pytest session — and the CLI process at exit —
to hang even after all tests/assertions passed.

- `phantom/automation/orchestrator.py` — `run()` now takes a bounded
  `drain_timeout` (default 120s): when the queue is empty but an agent
  is still running, the orchestrator stops waiting after the timeout
  instead of looping forever. New `stop()` method signals the loop.
- `phantom/automation/agent.py` — `run()` finally block now calls
  `orch.stop()` so no orchestrator thread outlives the agent run.

Verified: 24/24 agent tests pass and the process exits cleanly.

---

#### 3.6.10 — 2026-08

#### AD chain now works WITHOUT a beacon

The AD/domain capabilities were hard-gated behind a beacon session
(category `post`, precondition `_has_beacon()`), so a domain controller
could only be attacked from INSIDE via a foothold. Now the AD chain runs
**directly from the operator** against a reachable DC (LDAP/Kerberos) —
with a beacon session when one exists, without one when it does not.

- `phantom/automation/guidance/kit.py` — `ad_enum`, `kerberoast`,
  `as_rep_roast`, `dc_sync`, `hash_crack` moved to a new `ad` category;
  preconditions now require the AD surface (`_has_ad_service()`: scan sees
  88/389/636/3268/3269, domain known, or a beacon foothold) plus
  `_has_creds()` / `_has_ad_hash()` where needed — no more `_has_beacon()`
  gate except DCSync's SYSTEM requirement (kept: DCSync realistically needs
  a foothold).
- `phantom/automation/agent.py` — new `_execute_ad_capability` dual channel:
  queues through the C2 when a beacon session exists, otherwise runs the
  tool command operator-side via the runtime (same commands, same
  interpreters).
- `phantom/automation/planner.py` — `_precondition_facts` maps the AD
  surface to BOTH `beacon` and `service` so either path can satisfy it.
- New tests `tests/test_automation_ad_operator.py` proving `ad_enum` runs
  operator-side with NO beacon (scan sees 389), plus precondition unit
  tests. Existing AD E2E (beacon channel) and full deep-AD chain tests
  still green.
- `lab/dc/` — a Samba AD DC image (`lab-dc`) provisioned for `CORP.LOCAL`
  with SPN/AS-REP/DA test users. WIP: provisioning completes but the
  classic Samba-in-Docker sysvol-ACL/secrets wrinkle keeps `samba` from
  starting (image is present, container is disabled in compose until the
  startup fix lands).

---

#### 3.6.9 — 2026-08

#### Auto-mode now carries its own C2 — fully automatic beacon loop

The autonomous kill chain no longer needs the operator to prepare anything:
`run_auto_mode` now **auto-starts the C2 listener** (HTTPS + auto-generated
mTLS material, bound `0.0.0.0`) right before the agent runs, and the beacon
is compiled with the **operator's reachable address** instead of a hardcoded
`127.0.0.1`.

- `phantom/utils/network.py` — new `get_c2_endpoint()` (env override →
  `session.lhost/lport` → auto-derived operator IP via `get_lhost()`) and
  `own_ips()` (operator-local addresses).
- `phantom/automation/agent.py` — `_build_payload`/`_wrap_remote_exec` use
  `get_c2_endpoint()`; `_await_beacon` now accepts a NEW foreign
  registration (source IP ≠ operator-local) so a beacon dialing out through
  NAT checks in even when the listener sees a NAT address, not the target's.
- `phantom/core/automode.py` — auto-start the listener before the run
  (skipped for `--plan` dry-run), so a deployed beacon always has somewhere
  to check in.
- **Verified end-to-end from Kali WSL** against the two-host lab, no
  harness: scan → ssh_login (fail) → web_creds (backup creds via SQLi/SSRF)
  → beacon deploy → `BEACON UP` → persistence (`profile`) → raw + client
  reports. `deliver` completed in 4m34s with `beacon=True, persistenza=True,
  creds=1` and handoff.

---

#### 3.6.8 — 2026-08

#### Lab: single box → segmented two-host network

The `lab/` target changed from one vulnerable container to a small segmented
network so Phantom can be exercised with real **vertical and lateral
movement**, not just a single box.

- **`dmz`** (`172.28.0.10`; ssh 2222, ftp, web 8081 published): SQLi login +
  SSRF `/export` + upload path-traversal web app; `backup` SSH account with
  a strong password that is **not** in any wordlist (only reachable via the
  app), and a `sudo rsync` (GTFOBins) privesc → root on the DMZ.
- **`internal`** (`172.28.0.20`; no published ports): reachable only by
  pivoting from the DMZ. `dev` SSH credentials live in
  `/home/backup/.backup/pivot.txt` (lateral movement) and a SUID binary
  `/usr/local/bin/roothelper` gives root on the internal host
  (vertical movement). `/root/flag.txt` is the proof of compromise.
- The chain is verified by hand end-to-end: SQLi/SSRF → backup creds → ssh
  DMZ → sudo rsync → pivot → ssh `internal` → SUID → root → flag.
- `lab/README.md` rewritten for the multi-host scenario; `lab/` now builds
  two images (`lab-dmz`, `lab-internal`) on an isolated `172.28.0.0/24`
  docker network.

---

#### 3.6.7 — 2026-08

#### Fixed (web→creds bridge + test-suite hardening)

##### Auto-mode no longer dead-ends when credentials are only reachable through a web app
- The planner could not link a web app to the `creds` fact: when `ssh_login` (wordlist brute) failed — e.g. on a lab with SSH users/`passwords outside every wordlist` and a vulnerable portal as the actual access path — the plan stalled on `beacon_deploy → persistence_install` with no way to escalate. The agent never explored the web app.
- New capability **`web_creds`** (`phantom/automation/exploit/webcreds.py`): a socket-level web engine that (a) discovers SSRF-style file reaches and reads `creds`/API-key files, (b) tries SQL-injection dumps for login tables with hashes/plaintext, and (c) attempts auth-bypass on login endpoints. It runs in-process (like the hunt capabilities), emits `creds`/`web_leak` facts, and is registered as the first `creds` source in `_FACT_SOURCES` so the backward chain reaches `ssh_login → beacon_deploy` through a browser-side wall. The fetch path is non-lethal (bounded reads, 5s timeouts, no service degradation).
- Lab `lab/webapp/app.py` now exposes a real chain: portal login → SSRF parameter able to read an internal file holding a strong credential pair → SSH access → beacon. End-to-end: `scan → (ssh brute fails) → web_creds (SSRF leak) → ssh_login → beacon deploy → persistence → reports`.

##### Paranoid (`--stealth`) no longer rejects the whole kill chain
- The paranoid gate refused **every** capability with `stealth_level="aggressive"`, including the single precise moves `ssh_login`, `beacon_deploy`, `persistence_install` — the only viable route to the goal — so `--stealth` printed an empty plan and halted.
- Split capability intent: a new **`forceful`** flag marks the genuinely noisy actions (automated exploitation, legacy brute, AD attacks, lateral, impact). The paranoid gate now rejects only `forceful` capabilities; precise, low-noise moves that are required for the goal stay affordable. `--stealth` now completes deliver (beacon + persistence) — slower on purpose (2–3× cadence, `-T2` scan) but without null planning.

##### Test-suite hardening (3 failures caught by the field/full-suite runs)
- `tests/test_automation_post.py`: `_ssh/_smb_pivot_failing_runner` blocked on the generic `sshpass + nohup` pair, but the new scp beacon deploy also embeds `nohup` (chmod && nohup <beacon>), so the blocker swallowed the *deploy* — the beacon never checked in and `_await_beacon` burned its 30s retry repeatedly, hanging the pivot E2E tests. Restricting the block to the `PEER` host (+ not-scp) makes the ssh-pivot fail while the deploy registers. `test_recover_stall_noop_when_nothing_failed` was stale vs. the one-shot deep-scan escalation and now asserts the true no-op state.
- Removed stray build/runtime artifacts that had drifted into the repo tree (`data/agent.py`, `data/kit.py`, `%TEMP%pytest_all_out.txt`, `camp-cli-fail-*/`, `phantom_run_auto.py`).
- Full suite green: **1414 passed, 1 skipped, 0 failed.**

---

#### 3.6.6 — 2026-08

#### Fixed (auto-mode full-loop completion — first fully automatic deliver against the lab)

The autonomous kill chain now completes **scan → creds → beacon deploy → persistence → reports → handoff** with no manual intervention against the `lab/` container (SSH 2222, FTP 2121, web 8081). Field-tested from Kali WSL: `deliver` reached `beacon=True, persistenza=True, creds=1` in ~2 minutes, and the raw + client reports contain the real `beacon`, `persistence`, `creds` and `service` findings.

##### Port-scan coverage now follows the run flags
- Default and `--stealth` sweep the full range up front (`-p 1-65535`); `--speed` and `--aggressive` stay on fast top-ports (`--top-ports 100`, higher `--min-rate`). Plain `-sT` scans label non-standard ports with wrong table guesses (2222 → `EtherNetIP-1`), which broke every service precondition downstream — `-sV` is now always on so real service names/versions feed the planner.
- Stamped on the WorldModel by the agent (`wm.scan_style`), read by `_scan_port_spec()` in the scan adapters.

##### SSH credential verification broke on modern OpenSSH (CRITICAL)
- `_verify_ssh` always passed the legacy `KexAlgorithms=+diffie-hellman-group1-sha1` / `HostKeyAlgorithms=+ssh-rsa` options (for Metasploitable2-era servers). Against OpenSSH 9.x those options break auth entirely — "Permission denied" even with valid credentials, so the auto-mode could never harvest creds on modern targets.
- Also `-o BatchMode=yes` disabled sshpass's password feed on every attempt.
- Fix: try modern defaults first; re-add the legacy algorithm set only when the failure is an algorithm-negotiation error.

##### Beacon deploy over SSH (auto-mode)
- The deploy command must run ON the target — the old wrapper executed the dropper on the operator host, and a curl-dropper via ssh died of SIGHUP mid-download.
- New path: scp the compiled **static** binary (the dynamic one requires glibc ≥ 2.38 and dies on Debian bookworm-class targets; `compile_beacon` now keeps `beacon_linux_static`), then `setsid ssh … nohup beacon … </dev/null >/dev/null 2>&1 &` with full local redirection so the deploy step returns in <1 s (sshpass + `ssh -f` deadlocks on the pty). Unique staging path per attempt avoids ETXTBSY on a running beacon file.

##### Agent now observes the REAL C2, not its own empty state
- `_await_beacon`/`_BeaconSession` read the in-process `c2_state`, so an agent running in a different process than the listener could never see registrations, tasks or results.
- When the listener runs in the agent's process (the designed single-process flow: `auto` from the Phantom shell), everything now works end-to-end; loopback/NAT source IPs are accepted for lab targets.

##### Linux persistence with graceful fallback
- The cron method assumed `crontab` exists; minimal containers/stripped distros fail silently, so `persistence_install` never produced a finding. Now `cron → ~/.profile → systemd user unit` are tried in order until one confirms `PERSISTENCE_OK`.
- C2 auto-persist now queues `persist` (beacon default service name `PhantomBeacon`) instead of `persist systemd` (which created a unit literally named `systemd`).

---

#### 3.6.5 — 2026-08

#### Fixed (first full end-to-end C2 field test — local docker lab + Kali WSL)

Field setup: intentionally vulnerable target container (`lab/` — SSH weak creds, anonymous FTP, SQLi web app), Phantom core running in Kali WSL with real tooling (nmap/hydra/metasploit), C2 listener on the operator host. Full beacon chain exercised: build → deploy over SSH → check-in → task → result.

##### Malleable catch-all dropped the beacon body (CRITICAL)
- The beacon rotates URIs and randomizes their casing (`randomize_uri_casing`), but the C2 routed on exact paths. Most rotated POST check-ins (telemetry) fell through to the new catch-all, which consumed the body once for content sniffing; `handle_checkin` then saw `can_read_body == False`, re-read `""`, and every check-in carrying telemetry failed HMAC (signed body vs received empty body). Symptom: the beacon registered once after minutes of silent retries, then was rejected forever with exponential backoff.
- Fix: catch-all reads the payload once and passes it down (`pre_body=`) to `handle_checkin`/`handle_result`; aiohttp caches the read body, so no handler re-reads the socket.

##### Rotated malleable URIs 404ed (catch-all routing)
- `GET /JS/jquery-3.6.0.min.js`-style randomized paths had no route (aiohttp is case-sensitive); only the exact-cased lucky paths reached the check-in handler.
- Fix: catch-all GET/POST routes registered last — any unmatched URI carrying `X-Beacon-Id` is routed by CONTENT (GET → check-in; POST with decrypted `task_id` → result; POST otherwise → telemetry check-in). Path-based mTLS protection extended to any request presenting `X-Beacon-Id` (public stager downloads stay open).

##### Partial SSL_write silently dropped the beacon body (beacon C++)
- The Linux/Android network layer wrote the whole request (headers + body) with a single `SSL_write()`/`send()` and ignored the return value. TLS may accept a partial write — the server then sees a POST whose signed body is missing → guaranteed HMAC rejection on those requests (probabilistic, TLS-record dependent).
- Fix: bounded write loop for both `SSL_write` and `send` until the full request is handed off.

##### Beacon ↔ C2 key material alignment (operational note)
- `PHANTOM_C2_KEY` / `PHANTOM_C2_NONCE` overrides in the operator `.env` apply to the C2 at runtime; a beacon built from a checkout whose `.env`/state differs embeds a different AES key and can never decrypt task deliveries (silent backoff loop, HMAC still fine).
- Documented: build beacons from the operator checkout (or export the same `PHANTOM_C2_KEY`/`PHANTOM_C2_NONCE` to the build environment). Reproduced and verified: aligned-key build registers immediately, executes `whoami` and returns the encrypted result end-to-end.

##### Auto-mode field-test fixes (against the lab)
- **Full-range scan escalation:** default `scan_tcp` is top-100 ports only — non-standard SSH (2222) and custom services are invisible, so `deliver` runs on lab/hardened hosts dead-ended with "no path/move". `_recover_stall` now escalates ONCE to `nmap -p 1-65535 --min-rate` when the beacon goal is unmet and no remote-access service (SSH/RDP/WinRM/SMB) is known. Verified: second scan found `tcp/2222`.
- **SSH login on any port:** `ssh_login` precondition required the exact `tcp/22` finding; new `_has_service_kind("service", "ssh")` matches the SSH service on any discovered port.
- **Operator wordlists:** the offline brute only used built-in default credentials — real engagements bring their own lists. `load_custom_wordlists()` reads `data/wordlists/custom/<service>_users.txt` / `<service>_passwords.txt` (generic `users.txt`/`passwords.txt` as fallback), service-specific wins.
- **Dynamic service port for brute:** `_default_cred_discovery` used well-known ports (ssh→22); now prefers the port the scanner discovered (`_service_port`).
- Tests: `tests/test_automation_ssh_anyport.py` (precondition any-port, wordlist precedence, port discovery, escalation flag logic).

##### Local lab (`lab/`)
- Added `lab/`: single-container intentionally vulnerable target (SSH `victim`/`v1ct1m!` on 2222, anonymous FTP on 2121, SQLi login on 8081) + README with authorized-testing scope. Used for the beacon chain test above; reusable for exploit/brute/pivot drills.

#### Verified end-to-end
- Kali WSL: nmap scan of the lab → XML → `parse_nmap_xml` (3 services), hydra found the SSH credential, credential harvest written to the shared WorldModel, SQLi confirmed against the lab web app.
- Beacon: compile (Linux x64 static + XOR payload) → scp over SSH → run → immediate registration with aligned keys → queued `whoami` executed → encrypted result returned and stored by the C2.

---

#### 3.6.4 — 2026-08

#### Added (field test against testfire.net)

##### Pure-Python HTTP/HTTPS fingerprint probes
- The fingerprint engine had probes for SSH/SMB/MySQL/… but **no HTTP probe** — web fingerprinting depended on `curl` (silently skipped on hosts without it). Discovered while field-testing against IBM's public demo target `testfire.net` (authorized): ports 80/443 connected but returned `unknown`.
- Added `_probe_http`/`_probe_https` (pure socket + stdlib `ssl`, no curl): parses `Server` header, HTTP status, `Location` redirect, `<title>`, and CMS/framework markers (wordpress/drupal/joomla/nginx/apache/tomcat/iis/php/shibboleth).
- Registered in `PROBE_MAP` (now 17 protocols). Verified live: `testfire.net` → `Apache-Coyote/1.1`, status 200, title `Altoro Mutual`, cms apache — on both 80 and 443 (the Python probe's TLS worked where `curl -I` returned empty).
- Tests: `tests/test_fingerprint.py` — server/title/CMS parsing against a local socket server, empty-response error path, registry count updated.

---

#### 3.6.3 — 2026-08

#### Fixed (static-analysis pass — pyflakes over the whole tree)

##### Runtime crashes (undefined names)
- `phantom/core/shell.py` — `time` was used (auto-mode from the shell) but never imported → `NameError` at runtime.
- `phantom/modules/base_module.py` — `notifier` used in `do_preview`/`_execute_flow` (the default flow every module inherits) but never imported → every `preview` on a module without override crashed.
- `phantom/utils/rce_deployer.py` — `shutil` used in the SMB deploy path but never imported → `NameError` when deploying via psexec/wmiexec.
- `phantom/automation/fallback.py` — `Set` used in an annotation without import.
- `phantom/automation/fingerprint/probes.py` — `Callable` used in `PROBE_MAP` annotation without import.
- `phantom/automation/social/persona.py` — `Any` used in annotations without import.

##### Shared state file format conflict (engagement_history.json)
- **`HistoricalLearner` crashed on every init when the history file was in the legacy flat-list format** — the file is written as a list by `core.history` but `automations.fallback` expected a dict-of-techniques, so the auto-mode died at startup on machines with real engagement data. `_load` now migrates the legacy list format, skips junk records, and never raises on corrupt payloads.
- `core/history.py` now also normalises the dict-of-techniques shape (written by fallback) back into records, so both writers can share the file safely in either direction.
- Regression tests added in `tests/test_fallback.py` (legacy list migration, corrupt payload).

##### Tests
- `test_c2_resilience.py::test_backoff_restored_on_recovery` asserted the old hardcoded-5000 string; updated to assert the new `base_sleep_ms` recovery (the fix from 3.6.2).

---

#### 3.6.2 — 2026-08

#### Fixed (deep audit)

##### Beacon C++ — wire protocol & platform parity
- **CRITICAL: HMAC canonical mismatch between beacon and C2 server.** `make_request_auth` in `network.h` joined the canonical string with literal `\n` (backslash-n) while the server's `canonical_request()` joins with real newlines — so the beacon's HMAC never matched and **every authenticated check-in was rejected with 401**. The first field test would have failed immediately. Fixed to real newlines and verified end-to-end (C++-generated signature now passes `verify_request`).
- **macOS beacon could never use HTTPS without mTLS** — it forced `CURLOPT_SSL_VERIFYPEER=1` against the self-signed C2 certificate, so every TLS check-in failed (Windows/Linux both disable verification). Now mirrors Windows/Linux without mTLS and verifies against the private CA with hostname check off when mTLS is on.
- **Operator sleep cadence was lost after an outage** — `sleep_ms` doubled as outage backoff, so `sleep 30000` silently reverted to 5s on reconnect (more check-ins = less stealth). New `base_sleep_ms` field preserves the operator cadence across outages.

##### API server (Electron) — security
- **The localhost API had no authentication** — only a CORS `*` middleware, so any local process (or a malicious website open in the operator's browser) could read targets/credentials and revoke beacon identities. Every route now requires `Authorization: Bearer <PHANTOM_API_TOKEN>` (OPTIONS preflight exempt); the Electron main process injects the header from the state file, the renderer never sees the token.

##### Tests
- New `tests/test_api_auth.py` — 401 without/wrong token, 200 with token, OPTIONS exemption, rotation invalidates the old token.
- New `tests/test_modules_logic.py` — logic-level coverage for wifi (BSSID/channel/count validation, crack errors), handler (payload mapping, duplicate listener, kill), pivot (command construction, invalid type), telegram (auth headers, API JSON parsing, error handling).

---

#### 3.6.1 — 2026-08

#### Fixed (full-project audit)

##### Beacon & build pipeline
- **Windows beacon now compiles again** — 4 real C++ errors in `sleep_ekko.h` (missing enums/`WaitAny`), `malleable.h` (generated config included before the namespace declaration), and `winhttp_dynamic.h` (`PFN_WinHttpQueryOption` redeclared). `beacon.bin` builds cleanly.
- **`CONFIG_SEED` now actually rotates per build** — the header documented per-build rotation but nothing generated it: every binary shipped the same hardcoded seed, so the XOR keystream protecting C2_HOST/PORT was identical across all builds. `builder.py` now rewrites a fresh random 64-bit seed on every build.
- `config_encrypted.h` and `malleable_config.h` (auto-generated) added to `.gitignore`; `c2_config.h` remains tracked-but-ignored (dead ignore — needs `git rm --cached` at next commit).

##### Test suite (was silently broken)
- `test_features_final.py` and `test_real_deploy.py` are standalone integration scripts that call `sys.exit(1)` at module level — they killed the entire pytest run. Excluded via `tests/conftest.py` `collect_ignore` + `pytest.ini` (they remain runnable manually / by the release workflow).
- **Fake social engines in `test_automation_deliver.py` / `test_automation_resume.py` updated** to the full social interface (`set_social_config`, `persona_profile`, `dossier`, `profile_recon`, `campaign`, `dm`, `dm_follow`, `wait_follow`, `harvest`, `phish(use_video=…)`) — the agent was failing every social capability against stale fakes.
- **Preflight check-in probe now proves the real authenticated path**: it enrolls a throwaway identity in an isolated registry and signs both probe requests with HMAC (counter + nonce), matching the real beacon wire protocol. Previously the HMAC-auth feature rejected unenrolled probes with 401, making the gate fail by design.
- `test_fresh_run_with_state_path_writes_checkpoint` deployed to `10.0.0.9` while its fake C2 registered `10.0.0.5` — the beacon wait loop spun until timeout. Runner now told which IP the run deploys to.
- **Environment-dependent tests made deterministic**: `test_workflow_refactor.py` and `test_enterprise_scoring.py` read the operator's REAL `calibrated_weights.json` / `engagement_history.json` (which only exist on used machines), producing negative scores and wrong `decide_next` results. They now isolate the calibration + history singletons (INITIAL_WEIGHTS, empty history) in setUp/tearDown. `test_manual_core.py` replaced the module singletons without restoring them — now restored in `finally`.

##### Core, API, CI
- **Report export path traversal**: target-derived filenames were unsanitized — a URL target (`http://host/path`) created missing subdirectories and broke `export`, and `..` could escape the reports dir. Filenames now sanitize to `[A-Za-z0-9._-]`.
- **CI would have failed out of the box**: `pytest --timeout=120` requires `pytest-timeout`, which was neither installed in the workflow nor in the Docker test deps. Added to both.

---

#### 3.6.0 — 2026-08

#### Changed

##### Modes removed — the core is now guided, not scripted
- `MODE_SEQUENCES`, `set mode`, `next` and the mode-driven `run` are GONE. Static sequences duplicated what the adaptive `suggest` layer already does from real findings, and sat awkwardly between manual and auto-mode (the full chain belongs to `auto`, the step-by-step control belongs to the shell).
- `run` is now ADAPTIVE: it reads the live engagement — target type (ip/domain/url vs email/username/phone via `classify_target`), knowledge findings, and the senior reasoning hypotheses (the same engine as auto-mode) — and proposes the single best next module WITH the reason, then asks before executing. `run <module>` runs a specific module directly. No target → clear hint. Identity target → OSINT first; empty network target → scan; then reasoning/module-scoring drives.
- Status bar / dashboard / prompt now show the target TYPE tag (IP/EMAIL/...) instead of a mode; profile save/load dropped `mode`.

##### `preview` ≠ `run` (module level)
- `preview` is now REVIEW-ONLY (shows the command plan, executes nothing); `run` EXECUTES the interactive flow. Previously `do_run` without `--quiet` just called `do_preview` — they were literally the same. Modules' execution flows renamed to `_execute_flow` (10 command modules); the base provides the generic flow + review-only preview.
- Exploit keeps its dedicated `do_run` (full CVE correlation) — `_execute_flow` is the interactive command selection.

##### Identity targets in the MANUAL core
- `classify_target` now distinguishes **usernames with dots** from domains via a TLD heuristic: `mario.rossi`/`giulia.b` are usernames (OSINT chain), while `testfire.net`, `sub.example.co.uk` and internal suffixes (`dc01.corp`, `web.internal`, `build.local`) stay domains — in BOTH the manual core and auto-mode (shared classifier).
- `set target` accepts every target type: phones with `+`/dashes/spaces (`+391234567890`), emails, dotted usernames.
- `run` routes identity targets to **osint first**; network modules (scan/web/exploit/brute/pivot/wifi/handler/payload) warn clearly when used against an email/username/phone target instead of running nmap nonsense on them.

##### Electron
- Session Manager dropped the mode select + static sequences; new **Suggest Next** button calls `/api/session/next` (adaptive, same logic as CLI `run`) and shows the suggested module, reason and command preview, with a Run button.

#### Changed (API)
- `/api/session/next` → adaptive suggestion `{module, reason, commands}` (no execution); `/api/session/run` runs the adaptive step in background; `/api/session/preflight` without a module checks the adaptive next step; reports use the target TYPE instead of MODE.

---

#### 3.5.0 — 2026-08

#### Added

##### Deepen worker (work during social waits)
- New sub-agent goal `enrich`: while the lead agent sleeps waiting for the human (email open / link click / follow accept), a second agent works in parallel on deeper OSINT, breach checks, profile recon, dossier and persona cover, plus its own grabber polling — if the wait turns out unnecessary, the deepen worker proves it first.
- Deepen is deliberately passive: the `enrich` goal excludes `phish`/`dm_sent` facts, so it never launches new lures; only the lead sends, the worker enriches and polls.
- `_auto_workers` now returns 2 by default for identity targets too (previously exploit/web only) — lead + deepen even without `-a`.

##### Portable session bundles (.pm)
- `phantom/utils/session_bundle.py`: exports a complete engagement — session state + WorldModel + checkpoint + report index — into a single portable `.pm` file (gzipped JSON), and imports it back on any machine.
- Auto-mode now writes a checkpoint by default and supports `--resume`; the shell gains `export-session <path>.pm` / `import-session <path>.pm` (plus `--resume <path>` on `auto`) so a session can be handed between operators on opposite sides of the world.
- Import fully hydrates the reasoning state: the checkpoint's world model (or the manual session `_wm` when no checkpoint exists) is restored into the live knowledge base via `set_wm` — a `.pm` import now brings back findings, not just scalars (mirrors `Session.load`).

##### Encrypted .pm bundles + auto-session
- `.pm` files are now AES-256-GCM ENCRYPTED by default: key is the operator-local `PHANTOM_PM_KEY` secret (auto-generated once in `data/phantom_state.json`, gitignored, 0600; env override). Credentials/notes are never plaintext on disk or in transit; a tampered or wrong-key bundle is rejected cleanly (AES-GCM auth). Legacy plaintext bundles stay readable.
- `phantom/utils/auto_session.py`: every open is registered in `data/sessions/index.json`; every close auto-exports an encrypted .pm to `latest.pm` (always overwritten) + a dated copy `auto_<YYYY-MM-DD>.pm` that is overwritten only for the SAME engagement (same target + opening timestamp) — a new engagement gets a suffixed file, so per-day history survives.
- Hooks live in `main.py` (register + "Resume last engagement? [Y/n]" prompt on open, auto-export in `finally`) so `exit`, `quit` AND the double Ctrl+C path all persist the session without asking.
- `list-sessions` now shows the auto .pm bundles with metadata (target, findings, date, size).

##### Dedicated AUTO-MODE shell (CLI)
- `auto` with no arguments enters `phantom/core/auto_shell.py` — a first-class interface like `c2` for the C2, mirroring the Electron Auto-Mode panel 1:1
- Multi-target management (`targets add/rm/list` — the core shell holds one target, the auto shell holds a list), `scope add/rm`, `flags` (aggressive/stealth/speed/agents/goal/profile/llm, validated), `plan` (dry-run), `launch` (with C2 handoff on beacon), `resume <checkpoint|.pm>`, `status` (per-target event summary incl. waiting states), `export <file>.pm` / `import <file>.pm`, `back`
- Cyan PHANTOM wordmark banner + live status bar + context hints, same family as core (red) and C2 (magenta); double Ctrl+C exits
- One-shot `auto <targets> [flags]` remains unchanged for scripting

##### Identity targets are always in scope
- `is_identity_target` (email/username/phone/social handle) is exempted from scope pruning in both the agent and `_expand_targets` — a single identity target never wanders outside scope; the only off-target traffic is profile reverse-engineering, which maps the *same person's* public accounts (by design in scope).

---

#### 3.4.0 — 2026-08

#### Added

##### Real-video IP grabbing
- `video_picker.py` — picks a REAL, harmless public video the target would click on, driven by interests extracted from the profile bio: `yt-dlp ytsearch3:<topic>` when installed, a curated offline catalog of famous uploads otherwise; `--llm` refines the topic via a constrained, injection-hardened advisor call.
- Tracker lure pages now render the picked video with its real title/channel; `create_video_share_link()` carries the video metadata so `/@user/video/<code>`, `/reel/<code>`, `/shorts/<code>` serve a video that actually interests the victim.

##### Social sleep state (waiting for the human)
- `harvest_campaign` and the new `wait_follow` capability run as chunked sleeps that emit `waiting` events, breaking on the first real interaction (email open / click / follow accept).
- Horizon: 600s default, 30s under the fast flag, `PHANTOM_SOCIAL_WAIT` to override — the fast profile never sleeps.
- `dm_follow` capability + `FOLLOW_SENT:`/`FOLLOW_ACCEPTED:` markers: private accounts run follow → wait → DM → wait → victim_ip, fully unattended; email lures are gated off for private profiles.

##### Sender realism + homoglyphs
- `spoof.py` — `derive_sender()` builds the From identity from the dossier (service the target uses: platform brand + domain; person they know: a colleague at the corporate domain; company internal account; honest attacker-mailbox last resort).
- `homoglyph()` obfuscates the display name + subject with visually-identical Cyrillic lookalikes so naive text filters stop matching canonical keywords; on by default, off in aggressive mode (`PHANTOM_PHISH_HOMOGLYPH`).
- Zero-click open-tracking pixel now included in single-phish emails too (was campaigns-only).

##### Plumbing
- Planner: DM chain fixed (harvest/poll accept `dm_sent`; `_FACT_SOURCES` learns `follow_sent`/`follow_accepted`); `dm_ready` precondition ordered before the generic `ad` check (a closure-name collision bug that misplanned private-account DMs as AD work).
- Electron API: `/api/video-lure` endpoint.

---

#### 3.3.0 — 2026-08

#### Added

##### Coherent Persona Cover
- `generate_profile()` + `generate_avatar()` (`phantom/automation/social/persona.py`): name, age band *consistent with the job tier* (an intern is never 47), locale-matched city/country, interests, bio and avatar — deterministic per seed, reproducible campaigns
- Avatar offline-first: Pillow gradient+initials by default; `PHANTOM_PERSONA_AVATAR=randomuser` fetches a free portrait photo cached under `data/personas/avatars/`; graceful None when Pillow is missing
- New `persona_profile` capability wired into the planner + LLM advisor whitelist; marker `PERSONA_PROFILE:` → `persona_profile` finding

##### Video-Lure IP Grabbing
- Tracker route `/v/<code>` serves a page that mimics **Instagram Reels / TikTok / YouTube Shorts** (`PHANTOM_TRACK_SKIN`, embedded player via `PHANTOM_TRACK_VIDEO_ID`) and plays a real embedded video; page load records the victim's IP exactly like a click
- `IpGrabber.create_video_link()` + `use_video=True` on `phish`/`campaign` — reel/short links are the highest-converting IP-grab vector

##### Strategic Phishing (Target Dossier)
- `phantom/automation/social/dossier.py`: `TargetDossier` merges all discovered identity facts; **breach correlation across channels** — the same breach name on email *and* phone becomes a cross-channel hook ("Your email and phone were both exposed in the X breach")
- Deterministic pretext scorer ranks the library per target (phone-only → package_delivery, platform+breach → security_alert, platform-only → password_reset, company → IT/HR, public profile → recruiter)
- `SocialEngine.dossier()` + new `dossier_analyze` capability (marker `DOSSIER_RECOMMEND:` → `dossier` finding); `strategic=True` on `phish`/`campaign` uses scorer + dossier hook + optional subject twist
- LLM dossier advisor: `LLMAdvisor.analyze_dossier()` — strict `{pretext, hook, subject_twist}` schema, pretext validated against the library, hook/subject sanitized (no URLs, no braces/placeholders, no control chars, bounded length); a successful injection can only produce a bad hook, never change the channel or execute anything

##### Share-Format Video Links
- `IpGrabber.create_video_share_link()` emits the *real share URL shape* — `/@user/video/<code>` (TikTok), `/reel/<code>` (Instagram), `/shorts/<code>` (YouTube) — with the tracking code in the path and **no traceable profile identifier**
- Tracker serves these paths with the platform skin and records the victim's IP on page load

##### Audience-Aware Personas
- `generate_profile(audience=...)`: `middle` (11-14), `high` (14-19), `university` (18-25), `professional` (job-tier) with student datasets — schools by locale, age-appropriate interests/hobbies/bios; `PersonaProfile` gains `audience` + `school`
- `SocialEngine.persona_profile()` infers the audience from the discovered platform (Instagram/TikTok/Snapchat -> student) when not specified

##### Profile Reverse-Engineering
- `SocialEngine.profile_recon()` (new `profile_recon` capability): fetches the profile page, detects **private / public / missing**, extracts bio + link-in-bio + @handles + emails, and runs sherlock on discovered handles to map the **same person on other platforms** — pure OSINT, private profiles are mapped, never scraped
- Markers `PROFILE:` / `ACCOUNT_LINK:` -> `profile` / `account_link` findings; profile state feeds the strategic dossier (private profile boosts the security-alert pretext, platform fills from the profile)

##### Sender Realism
- Phish From derived from the target's corporate domain (`noreply@acme.it`) or the platform domain (`noreply@linkedin.com`); free-mail providers are never impersonated; fallback stays the configurable env default

##### Electron API
- `POST /api/persona-profile` (generate coherent cover + avatar, `audience` param) and `POST /api/dossier` (breach correlation + recommended pretext) and `POST /api/profile-recon` (profile OSINT mapping)

---

#### 3.2.0 — 2026-08

#### Added

##### Professional Social Engineering
- **Pretext library** (`phantom/automation/social/templates.py`): 7 believable lures (security_alert, it_helpdesk, hr_benefits, recruiter, package_delivery, password_reset, doc_share) rendered from real OSINT context — target name, platform, and the actual breach the address was found in
- **Credential harvesting**: the self-hosted tracker (`/l/<code>` login pages, `/c/<code>` capture) stores submitted username/password/OTP; `PHANTOM_TRACK_BRAND` + `PHANTOM_TRACK_OTP` env control the page
- **Campaign engine** (`SocialEngine.campaign/harvest`): multi-target campaigns with per-target lifecycle sent → opened → clicked → creds, stats and reports; new `campaign_launch` + `harvest_campaign` capabilities wired into the planner (`phish` / `victim_ip` / `creds` fact sources)
- **Advanced tracking**: 1x1 open-pixel (`/px/<code>`), UA→OS/device/browser fingerprinting, optional MaxMind geo (`PHANTOM_GEOIP_DB`), referrer capture
- **Delivery hardening**: HTML multipart emails with action button + tracking pixel, contextual From display names (`PHANTOM_PHISH_FROM`), Message-ID/Reply-To headers
- Harvested credentials become `creds` findings (service=harvest) that the planner verifies against live services — phish → creds → SSH/WinRM → beacon

##### Dynamic CVE Catalog
- Static registry expanded 7 → **12 curated modules** (Spring4Shell, Confluence OGNL, GitLab Exif, vCenter, Elasticsearch added) with **banner-product alias normalization** so real nmap/probe banners ("Apache", "GitLab") match canonical names
- `service_exploit` now falls back to **live NVD correlation** (resolver, cached) for every fingerprinted product@version not in the registry, then **discovers the weaponizing module dynamically** via `msfconsole search cve:<id>` (Metasploit's self-updating index) — the catalog is genuinely dynamic, never a hardcoded list
- Unweaponizable CVEs are recorded as `kind=note` knowledge findings so the bug-class anomaly path takes over instead of a dead end

##### Optional Local-LLM Advisor
- `phantom/automation/llm_advisor.py`: `--llm` flag; any GGUF via `PHANTOM_LLM_MODEL` (recommended Qwen2.5-Instruct); llama-cpp-python, zero data egress
- Injection-hardened: strict `{capability_id, reason}` JSON schema (extra fields dropped at parse), target content wrapped as `<UNTRUSTED_DATA>` and never mixed with instructions, registry validation, paranoid mode drops aggressive suggestions — the advisor can never authorize an action, only add hypotheses the deterministic layer verifies

##### Social DM (direct messages)
- `phantom/automation/social/social_dm.py`: short pretext DMs (security_verify, recruiter, collab, prize, invoice) with per-target tracking links; injectable transports (`TelegramDMTransport` via `PHANTOM_TELEGRAM_BOT_TOKEN`, `DiscordDMTransport` via `PHANTOM_DISCORD_WEBHOOK`, `ConsoleDMTransport` dry-run, `FakeDMTransport` for tests) and custom platform support via `PHANTOM_DM_TRANSPORT=<dotted.path.Class>`
- `SocialEngine.dm()`: per-target grabbit link, carrier of the identity chain — a DM click converts to `victim_ip` exactly like email
- New `dm_launch` capability (effects `dm_sent`), `DM_SENT:` marker interpreted into findings, planner fact source + LLM advisor whitelist updated; no transport configured → clear ERROR marker, never a hang
- Electron: new `POST /api/dm` endpoint (dry-run default from the GUI, real send when a transport is configured)

##### Real Exploit PoC Portfolio (core manual)
- Removed the `CVE_2024_TEST.py` placeholder entirely
- **6 real, verifiable, stdlib-only PoCs** in `phantom/exploits/pocs/`: Heartbleed (CVE-2014-0160), Apache 2.4.49 traversal+RCE (CVE-2021-41773), Struts2 OGNL RCE (CVE-2017-5638), Log4Shell delivery+reflection with callback mode (CVE-2021-44228), FortiOS SSL-VPN credential leak (CVE-2018-13379), Cisco ASA/FTD file read (CVE-2020-3452)
- Every PoC runs isolated in a subprocess with a hard timeout and fails softly on unreachable targets; `fire <cve>` / `execute <name>` now have a real catalog to act on

##### Install flow hardening
- `build_helper.py`: bounded subprocess timeouts (`apt-get update` 120s, install 300s) so a slow mirror can never hang the beacon build; EOF/KeyboardInterrupt-safe input; declining the install prints the manual command and skips gracefully instead of dead-ending

#### Changed
- `.env.example`: `PHANTOM_TRACK_BRAND`, `PHANTOM_TRACK_OTP`, `PHANTOM_GEOIP_DB`, `PHANTOM_PHISH_FROM`, `PHANTOM_LLM_MODEL`, `PHANTOM_DISCORD_WEBHOOK`, `PHANTOM_DM_TRANSPORT`, `PHANTOM_LOG4J_CALLBACK`

---

#### 3.0.0 — 2026-08

#### Added

##### Beacon Evasion (v3.1 Material)
- **Direct Syscalls**: embedded `syscall; ret` trampoline in own module — kernel stack return points into our `.text` instead of ntdll, defeating foreign-syscall heuristics
- **Ekko Sleep Obfuscation**: waitable-timer sleep via `NtWaitForMultipleObjects` with RC4-encrypted RW memory during the wait — thread never appears as "Sleep()-ing"
- **Early Bird APC Injection**: shellcode queued via `QueueUserAPC` on a suspended process's main thread, runs before `LdrInitializeThunk` — no remote thread
- **Threadless APC Injection**: `QueueUserAPC` onto existing threads of a running process — no new thread created, defeats thread-count and CreateRemoteThread hooks
- **RWX Hardening**: memory never allocated `PAGE_EXECUTE_READWRITE`; RW → write → RX flip via direct syscalls on every allocation
- **Malleable C2 Profiles**: JSON-driven beacon configuration — URIs, user-agent pool, sleep cadence, HTTP headers all customizable per-build; default profile mimics a generic static site + REST API
- **Profile Advisor**: target-aware auto-recommendation engine — analyzes OS, services, and network position to recommend the optimal profile family (7 families: generic CDN, MS corporate, Linux DevOps, WordPress CMS, Apple macOS, Android Mobile, SharePoint O365); tracks success per family via Beta-Binomial posteriors for continuous improvement
- **Encrypted Heap (FOLIAGE)**: `SecureBuffer` type wraps sensitive allocations (keys, shellcode) with RC4 encryption + 32-bit checksum; plaintext only lives during active use, ciphertext at rest
- **PEB Module Unlink**: beacon removed from all three PEB module lists (InLoadOrder, InMemoryOrder, InInitializationOrder) at startup; Process Explorer / EDR module-walk heuristics no longer see it
- **PPID Spoofing**: sacrificial processes now spawn with explorer.exe parent — EDR process-tree correlation eliminated
- **Dynamic WinHTTP**: all 12 WinHTTP API functions resolved via PEB hash lookup; zero static IAT entries for winhttp.dll — binaries no longer flagged as "non-browser calling WinHttpOpen"
- **Encrypted Config**: C2_HOST + C2_PORT XOR-encrypted at compile time with per-build rotating seed; plaintext never appears in binary
- **Module Stomping v2**: rewritten to use PEB-walked module enumeration (no GetModuleHandle/GetModuleInformation IAT); directly parses PE headers for `.text` section
- **HW Breakpoint Detection**: DR7 bitmask checked before clearing — only zeros debug registers when HW breakpoints are actually active, reducing anomaly
- **Stack Residue Cleanup**: `_mm_lfence()` after stack-spoofed calls prevents lingering function pointers on the call stack
- **Reflective Loader Fix**: DllBase offset corrected from 0x20 to 0x30 in PEB walker (LDR_DATA_TABLE_ENTRY)
- **CRT Initialization Skipped**: `__main` / `__do_global_ctors` bypassed in PIC shellcode — prevents crash on unmapped `.ctors` section during injection

##### Auto-Mode (Full Autonomous Kill Chain)
- Deterministic planner agent with weighted strategy engine
- Identity chain: OSINT → breach → persona → phish → IP-grabber → network chain
- Anomaly engine: bug-class hunting (SQLi, SSTI, XXE, SSRF, path traversal) with statistical baseline + validation pass
- RCE bridge: beacon deployment through confirmed code execution (SSTI/CVE → dropper) or cloud IAM via SSRF
- **Deep protocol fingerprinting** (15 protocols: SMB, MySQL, PostgreSQL, Redis, MongoDB, SSH, FTP, SMTP, SNMP, LDAP, RDP, MSSQL, Docker, Kubernetes, DNS)
- **Attack graph chaining** (25 cross-service rules: creds→SSH, SMB null→share, SSRF→cloud creds, SSTI→RCE→beacon)
- **Differential analysis engine** (protocol-agnostic: baseline + mutation + statistical scoring + validation, HTTP and raw protocols)
- **Active Directory awareness** (LDAP rootDSE, SMB domain extraction, DNS SRV, Kerberos pre-auth, functional level detection)
- **Intelligent fallback chain** (informed by failure: "brute failed but account 'admin' exists" → phish, not re-brute)
- **Historical self-learning** (Beta-Binomial posteriors over technique success rates per OS, persists to engagement_history.json)
- **Removed AI plugin** (ai_connector.py — unused, heavy dependency; Phantom is fully offline)
- Environment recognition: Docker/Kubernetes/SCADA/cloud classification
- Dynamic command shaping with per-run path randomization
- Version-matched exploitation via CVE module registry
- Dynamic CVE resolver (NVD API with TTL disk cache)
- Stealth engine with per-profile timing governance
- Sub-agents (`-aN`) with shared credential context
- Campaign report with cleanup & IOCs section
- `--plan` (dry-run), `--aggressive`, `--no-stealth` flags

##### Enterprise Decision Engine
- Threat intelligence: NVD, OTX, CISA KEV with 24h caching
- Bayesian calibration: Beta-Binomial weight learning
- MITRE ATT&CK mapper: service-to-technique, kill chain phase prioritization
- Risk engine: business criticality, network position, asset classification
- Historical learning: technique success/fail tracking with temporal decay

##### Shared Knowledge Engine
- Typed WorldModel shared between autonomous agent and manual modules
- `show knowledge`, `suggest` (deterministic reasoning from findings), `brute defaults`
- Step-aware `run` with precondition checking
- Session save/load with embedded WorldModel

##### Manual Modules (12 total)
- State-aware dynamic command suggestions (`preview` + `suggest_commands`)
- Version-matched MSF commands in exploit module
- Default credential check in brute module
- Wordlist generator with pattern tokens and mutation engine
- Anomaly hunt in web module

##### C2 Enhancements
- mTLS by default (auto-generated CA + per-beacon client certificates)
- Per-beacon HMAC authentication with key rotation (120s transition)
- Task ID collision prevention (timestamp + random suffix)
- Session resume detection with gap reporting
- Auto-persist queued on first beacon check-in
- C2 config command (show/rotate secrets, mTLS toggle)
- `certs` command (status/uninstall)
- Dedicated `beacon-auth` command (status/rotate/revoke)
- Socket limits and result caps

##### Beacon
- AES-256-GCM encryption with random nonce
- mTLS client certificates + pinned server fingerprint
- Per-beacon HMAC identity
- NTDLL unhooking (clean `.text` reload from disk via indirect syscalls)
- Stack spoofing (RET gadget from ntdll, 5 Win32 wrappers)
- Hardware breakpoint clearing (DR0-DR3)
- CPUID telemetry flush
- Memory sleep masking (.data/.rdata XOR encryption)
- Cross-platform: Windows (PE x64), Linux (ELF x64/x86), Android (ARM64), macOS
- Chrome CDP browser pivot (WebSocket, cookies, eval, navigation)
- Cookie stealer (Chrome DPAPI + inline SQLite parsing)
- GPS, camera, audio recording, screen recording (cross-platform)
- Wi-Fi and Bluetooth scanning
- TCP connection monitor (netstat)

##### Electron Desktop App
- React + TypeScript + Vite + Electron + Tailwind + Zustand
- Command Palette (Ctrl+K) — fuzzy search across all modules, beacons, credentials
- 18 panels: C2 Dashboard, Session, Auto-Mode, Timeline, Vault, Network Map, 12 modules, Reports, Settings
- Credential Vault (search, copy, show/hide)
- Campaign Timeline (color-coded event badges, auto-refresh)
- SVG Network Map (attacker → host → services → beacons)
- Module Panel with Run Selected / Run Group / Run All / Edit / Preflight
- Beacon generation (dropdown: Win/Linux/Android/macOS)
- Beacon auth management, certs management
- Wordlist generation, knowledge view, session save/load
- Dual report export + campaign ZIP export
- Backend dispatcher (WSL2 / Native / SSH) with auto-detection
- 45+ REST API endpoints
- Cross-platform packaging: Windows (NSIS), macOS (DMG), Linux (AppImage)
- GitHub Actions release workflow (PyInstaller backend + electron-builder)

##### CLI UX
- Artistic emoji-style ghost banner
- Live status bar (target · mode · scope · counters · beacon count · elapsed time)
- Faded context hints after every command
- Double Ctrl+C exit with auto-fading hint
- Preflight tool check with cross-platform install hints
- Quiet mode for scripting
- Tab completion for `use` and `set`

##### Reporting
- Dual report: raw operator (full details) + sanitized client (methodology, findings, MITRE, hardening)
- Campaign report for multi-target engagements
- Export formats: JSON, HTML, PDF, Markdown
- Cleanup & IOCs section derived from actual run data

##### CI/CD
- 74 test files with full coverage
- GitHub Actions: Python 3.10-3.12, C++ compilation, security scan, Electron release
- Automated cross-platform beacon compilation verification

---

#### 2.0.0 — 2025

#### Added
- C2 server with HTTPS listener and AES encryption
- Cross-platform beacon (Windows, Linux, Android)
- Reflective in-memory loader for Windows
- 8 manual pentest modules (scan, osint, wifi, web, brute, exploit, payload, handler)
- Session management with scope enforcement
- Plugin system
- Docker deployment
- Telegram C2 bot
- Indirect syscalls (Hell's Gate)
- AMSI/ETW patching
- SOCKS5 proxy, SMB pipe C2, browser pivot
- Screenshot, keylogger, process injection

---

#### 1.0.0 — 2024

#### Added
- Initial release
- Basic CLI pentest shell
- Core modules (scan, exploit, payload)
- Simple C2 communication
#### 3.7.4 — 2026-09-06

#### Fixed — Electron "everything fetch errors" root cause

**Token desync between the Electron main process and the Python backend.**
A `PHANTOM_API_TOKEN` inherited from a parent shell (e.g. after running
tests in the same terminal) took precedence over the persisted state file
on the backend side, while the Electron main process read the state file
— the two processes disagreed → **401 on every renderer fetch** (session,
C2 state, network scan, everything).

- `phantom/utils/state.py`: the persisted token is now authoritative; a
  *different* env value is ignored (matching env values are harmless).
- `electron/main.ts`: the main process reads the token from the state
  file first (same per-user file the backend uses), env only as fallback.
- Regression test `test_api_token_env_cannot_desync_persisted_state`.
- Network scan stays async (previous fix) and was re-verified live: the
  installed app boots, authenticates, and scans without blocking.

#### Fixed — network map, wordlists, CLI/C2 help

- **Network scan found 0 hosts (CLI + Electron)**: `_ping_sweep` passed
  `IPv4Address` objects to `subprocess.run` (expects strings) — every ping
  raised and the sweep returned empty in 0.1s. Fixed: 8 real LAN hosts
  discovered and seeded into the WorldModel from the installed app.
- **`wordlists list` empty on Windows**: `SEARCH_PATHS` only contained
  `/usr/share/*` (Linux). Added the project/app-data `data/wordlists`
  directory so wordlists work out of the box everywhere.
- **`/api/session/wordlists` broken**: the API called `list_entries()`,
  `search()`, `info()` — methods that did not exist (the manager only had
  CLI-printing methods). Added the data-returning API.
- **CLI help incomplete**: added the missing `agent`, `craft`, `map`,
  `install`, `wordlists` entries + a new "Tooling & Craft" table, and all
  missing modules (craft, handler, telegram, wordlist).
- **C2 help showed 15 of 30 commands**: added screenshot, keylog,
  persist/autopersist, inject (+tl/eb variants), migrate, mem-run,
  generate-shellcode, payloads, telegram, malleable.
- **`malleable` stays in the core help**: it is also usable from the core
  shell (profiles are shared by the beacon builder), not only inside C2.
