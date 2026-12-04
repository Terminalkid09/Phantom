# Release status — v3.0.1 (`main` and `dev`)

Snapshot: **2026-12-04**. v3.0.0 was the feature release; **v3.0.1 is the
desktop patch** that fixes the packaged-backend startup and the installer
path. This is the single current statement of what has been PROVEN. A green
claim is repeated here only with the evidence that produced it; anything else
is named as unverified.

## v3.0.1 delta

| Area | Level | Evidence |
| --- | --- | --- |
| Packaged backend startup | Built + run | The MSI/NSIS package now carries `app.asar`, `python3XX.dll` and `base_library.zip`; a packaged build refuses to spawn a backend whose runtime is incomplete and reports the missing files in the UI and in `%APPDATA%\phantom-electron\backend.log`. |
| Readiness retry | Built + run | A 45 s startup window, and a timeout is no longer cached, so a slow antivirus scan cannot leave the session in `API disconnected`. |
| Tool install | Unit + API | `install-tool` accepts only package names (no shell metacharacters, no path traversal) and runs the `winget`/`scoop` hint the registry advertises instead of falling back to `pip install nmap`. |
| Auto-mode refusal text | Unit + API | An unscoped run still refuses before starting (fail-closed), and the cause and remedy now reach the event stream instead of only backend stdout. |

## Verification levels

| Level | Meaning |
| --- | --- |
| **Compiled** | A real artifact was produced for that platform; it has not been run. |
| **Lab** | Executed against the local lab (Docker: attacker `172.28.0.99`, target `172.28.0.10`). |
| **Endpoint** | Executed on a real, operator-owned machine. |
| **Reported** | Operator ran it outside the repository; the result is recorded here but no log is attached. |

## Verified for 3.0.0

| Area | Level | Evidence |
| --- | --- | --- |
| Python suite | Lab + CI | Full suite green in CI at `f3d2ca8` (run [`43395995444`](https://github.com/Terminalkid09/Phantom/actions/runs/43395995444)); **6,603 tests collected locally**. The preceding full local baseline (2026-11-12) was **6,595 passed, 5 skipped, 115 subtests, 508.91 s** on the Windows lab (8 workers). |
| CI `main` / `dev` | CI | Run [`43395995444`](https://github.com/Terminalkid09/Phantom/actions/runs/43395995444) at `f3d2ca8`: **success, 21/21 jobs** — Python 3.10/3.11/3.12, Electron build, C2, beacon smoke Windows/Linux/macOS/Android, security, Docker, integration-tools, c2d and model-integrity. The merge commit before the changelog audit, `5de69fc`, was also green (run `43394592667`). One non-blocking annotation remains: pinned actions still target Node 20. |
| Release | Published | GitHub release [`v3.0.0`](https://github.com/Terminalkid09/Phantom/releases/tag/v3.0.0). Its Full changelog link resolves to `main`; a downloaded source archive is fixed at the tag (see gate 5). |
| Auto-mode kill chain (Linux) | Lab | 2026-11-12: HTTPS/mTLS C2, real beacon check-in **`B-975383D9360DB20A`**, **`beacon=True persistence=True creds=2 actions=4`**, goal `deliver` reached in **41 s**. |
| Persistence (Linux) | Lab | The same run records `persistence_installed=True`. The beacon's native `persist` verb had already succeeded on this host; the defect was in auto-mode's separate shell path (below). |
| CLI | Lab (real PTY) | **17/17** checks: `set target`, `suggest`, real `nmap` run, quiet scan, `auto`, refusal of `run` in AUTO-MODE, Ctrl+C auto→manual, final Ctrl+C. |
| Electron desktop | Lab | `tsc --noEmit` exit 0; Playwright **1 passed (57.5 s)** across all 25 panels, with a safe action and visible busy feedback. |
| Windows beacon | Endpoint + CI | CI compiles a real PE through the release path on `windows-latest`. Live check-in on a Windows 11 host is recorded in `CHANGELOG.md` (2026-11-03); the operator re-confirmed Defender/McAfee field tests on 10–11 Nov (**Reported**). |
| McAfee / Defender | Reported | No detection on the builds and environments the operator tested. This is evidence for those environments, **not** a general immunity claim. |
| macOS / Android | Compiled | CI produces the artifact and verifies its container/architecture. Runtime is not exercised. |
| Phishing | Lab (local half) | Everything up to the send works; an end-to-end send has never been exercised. See [`PHISHING_STATUS.md`](PHISHING_STATUS.md). |
| Auto-mode benchmark | Lab (offline) | Ground-truth scenarios with a simulated runner; it does not prove effectiveness on a real target. See [`AutoModeBenchmark.md`](AutoModeBenchmark.md). |

## The red CI was a test leak (fixed 2026-11-12)

Run `43257501577` failed on all three Python legs, but the failures were one
defect: the autouse fixture in `tests/test_executor.py` patched global
`shutil.which` to return `/usr/bin/tool`. A second `monkeypatch` in the same
module was restored after the fixture, so the fake path survived into later
files. Those files then tried to execute it, or believed `nmap` was installed,
and failed only in the full run.

The fixture now replaces only the executor's view of `shutil`, and the test
that actually launches external binaries is marked `integration_tool` (it runs
in the job that installs `nmap`). The full suite is green locally, and the
release runs are green. This was a test defect, not a regression in the product.

## The persistence defect (fixed 2026-11-12)

Auto-mode was **not skipping** `persistence_install`: the step ran and the
beacon answered

```
sh: 1: Syntax error: Unterminated quoted string
```

The Linux builder ships a systemd unit with real newlines inside single quotes.
The beacon's `shell` / `exec` / `run` dispatcher read its argument with
`std::getline`, which stops at the first newline, so the target's `sh -c`
received an unterminated quote. The dispatcher now takes the whole argument
(`command_line.h`), pinned by a compile-and-run test
(`tests/test_beacon_command_line.py`). The re-run above is the end-to-end proof.

## Remaining release gates

1. **Code signing is absent.** Windows SmartScreen shows an unknown-publisher
   warning; this limitation is stated in the root README next to the installers.
2. **Clean-machine installer smoke is now automated in CI** via the new
   `installer-smoke` job (Linux + Windows runners): it runs the real one-liner
   end-to-end (download → archive verify → lean copy → venv → launchers) and
   checks `phantom --version`. Source-level contracts remain in
   `tests/test_install_packaging.py`.
3. **Cross-compilation is implemented but not exercised both ways in CI.**
   Windows→Linux (Kali WSL) and Linux→Windows (MinGW) exist in the builder; CI
   builds each OS on its own runner instead of testing both cross directions.
4. **macOS and Android runtime** are compiled, not exercised.
5. **The tag snapshot can lag the documentation head.** The release page's
   Full changelog link resolves to `main`, so it shows the corrected file; a
   source archive is fixed at the tag. Before treating the tag as the complete
   release snapshot, verify that `v3.0.0` points at the current `main`/`dev`
   head, and retag it if it does not.

## Verdict

**v3.0.0 is published as a controlled release.** `main` and `dev` are at the
same documentation head; CI is green across all 21 jobs, the kill chain is
green end-to-end, the full suite is green, and the desktop and CLI paths have
been exercised. The remaining items are distribution evidence, not code
failures. Until a clean-machine install smoke and an explicit
signing/SmartScreen decision are recorded, describe the release as *verified
in the lab and on the operator's Windows endpoint*, not as *installer-verified
on a clean machine of every OS*.
