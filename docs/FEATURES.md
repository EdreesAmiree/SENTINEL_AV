# SENTINEL — implemented / partial / not implemented

Status legend: **Yes** = implemented and exercised · **Partial** = works with documented limits ·
**No** = deliberately absent.

## A. Real-time process monitor

| Capability | Status | Notes |
|---|---|---|
| Enumerate processes | Yes | `CreateToolhelp32Snapshot`, one row per process |
| Name, PID, parent PID, path | Yes | `PROCESS_QUERY_LIMITED_INFORMATION` + `QueryFullProcessImageNameW` |
| CPU usage per process | Yes | `GetProcessTimes` deltas ÷ wall time ÷ core count |
| Memory usage | Yes | `GetProcessMemoryInfo` working set |
| Signature status + publisher | Yes | WinTrust + PKCS#7 signer extraction, cached by path+size+mtime |
| Process start time | Yes | `GetProcessTimes` creation time |
| Network activity per process | Yes | joined from the TCP/UDP tables (connection counts per page) |
| Executables in temp/user-writable dirs | Yes | path heuristics, +25 risk |
| Unsigned executables | Yes | **never classifies as malware by itself**; contributes +12 |
| Unexpected process spawning | Partial | parent→child name rules (Office/browser → script host/LOLBin). Command-line capture is *not* implemented. |
| Suspicious process relationships | Partial | as above; no full process-tree anomaly model |
| Unexpected executable change | Partial | signature cache invalidates on size/mtime change; no binary-content diffing |
| Known malicious file hashes | Partial | checked by the Scanner against the local hash DB; not run on every process tick (performance) |
| Inspect / suspend / resume / terminate | Yes | `NtSuspendProcess`/`NtResumeProcess`/`TerminateProcess`, with confirmations |
| Never terminate critical Windows processes | Yes | name list + PID ≤ 4 + self, enforced inside the API |

## B. Ransomware defense engine

| Capability | Status | Notes |
|---|---|---|
| User-selected protected directories | Yes | defaults to Documents/Desktop/Pictures, add/remove in UI |
| Mass modification rate detection | Yes | sliding window (default 10 s / 180 writes) |
| Mass rename detection | Yes | 70 renames / window |
| Unusual new extensions | Yes | rename old-ext ≠ new-ext and new ext not in benign set |
| Rapid deletion detection | Yes | 60 deletions / window |
| Abnormal write operations | Yes | per-process write-volume tracking via `GetProcessIoCounters` |
| Attribution of the responsible process | Partial | **heuristic, two-pass**: highest write volume, else recently-started unsigned user-writable binaries by risk score. `ReadDirectoryChangesW` carries no PID without a driver. `GetProcessIoCounters` can return 0 (VMs, restricted handles, Wine), which is exactly why the fallback exists |
| Alert rate limiting | Yes | max 1 ransomware alert per 10 s, next alert reports the suppressed cycle count |
| Auto-containment | Yes | `NtSuspendProcess` on up to 3 unsigned user-writable candidates, fully reversible, logged as CRITICAL |
| Respects a manual Resume | Yes | a process the user released is not re-contained for 180 s |
| Shows which processes it froze | Yes | `State = SUSPENDED` column + "N suspended by SENTINEL" in Process Monitor, also in the Inspect dialog |
| Configurable thresholds | Yes | Low/Medium/High presets + individual keys in `config.ini` |
| Immediate alert | Yes | event log + tray balloon + dashboard alert list |
| Evidence recording | Yes | counts, samples, file paths logged; forensic JSON on lockdown |
| Containment | Partial | suspends the attributed process when auto-contain is on; no filesystem-level block |
| Prevent further damage "where technically possible" | Partial | suspend/terminate only; a user-mode watcher cannot block a write |
| Canary tripwires | Yes | inert `.sentinel_canary_*.txt` files; touch → critical alert; auto-restored |
| Never modify or delete user files | Yes | the engine only reads directory notifications and writes its own canary |

## C. Emergency lockdown

| Capability | Status | Notes |
|---|---|---|
| Prominent emergency button | Yes | red button in the top bar on every page, plus tray menu |
| Network isolation via Windows Firewall | Yes (needs admin) | default outbound BLOCK on all profiles + SENTINEL allow rule |
| Abort if state is unreadable | Yes | fail-safe: never isolate without a recorded way back |
| Suspend suspect processes | Yes | risk-threshold selection, capped at 64, protects criticals |
| Terminate confirmed malicious processes | Partial | only with *armed termination* enabled + second confirmation |
| Protect itself and essential services | Yes | path/PID self-protection, critical-name list |
| Preserve forensic information | Yes | `forensics\lockdown_<ts>.json` |
| Status display | Yes | pill, banner, auto-recovery countdown, lockdown page state |
| Controlled recovery | Yes | RECOVER NETWORK button, tray entry, and `--recover` without the GUI |
| Recovery timeout | Yes | default 30 min, configurable, can be disabled |
| Confirmation for destructive actions | Yes | every destructive path asks first |

## D. Network monitor

| Capability | Status | Notes |
|---|---|---|
| Active TCP connections | Yes | `GetExtendedTcpTable` (v4 + v6, owner PID) |
| UDP endpoints | Yes | `GetExtendedUdpTable` |
| Local/remote IP and ports | Yes | port-normalised, IPv6 formatted |
| Associated process IDs | Yes | PID + resolved image name |
| Suspicious connection patterns | Partial | heuristics: uncommon remote ports, privileged listeners, high-port listeners, remote-access tooling names — **no behavioural baselining** |
| Remote-access software recognition | Yes | known-tool name match flagged as *review*, never as malware |
| Inspect / alert / contain | Yes | Inspect dialog, per-IP outbound block rule, terminate owning process |
| Reverse DNS / geolocation | No | deliberately offline: SENTINEL makes no outbound requests |

## E. Startup & persistence inspector

| Capability | Status | Notes |
|---|---|---|
| Run / RunOnce (HKCU, HKLM, WOW6432Node) | Yes | value name, command, resolved binary |
| Startup folders (user + common) | Yes | `.lnk` targets resolved via `IShellLink` |
| Scheduled tasks | Yes | Task Scheduler COM, all folders, action paths, enabled state |
| Windows services | Yes | SCM enumeration, binary path, start type, state |
| Publisher / signature / location | Yes | WinTrust + publisher for each resolved binary |
| Disable safely | Yes | registry values moved to a backup key; folder files moved (not deleted); tasks/services set to disabled |
| Re-enable | Yes | Run keys, tasks, services; startup-folder files are restored manually (path shown) |

## F. File & executable scanner

| Capability | Status | Notes |
|---|---|---|
| SHA-256 hashing | Yes | CNG `BCrypt*`, streaming, verified against the NIST `"abc"` vector |
| Known-malicious hash comparison | Yes | local `hashes.txt` (`sha256<TAB>verdict<TAB>name`) |
| Digital signature verification | Yes | Verified / Untrusted / Invalid / Unsigned / Unknown |
| File metadata inspection | Yes | size, version resource, company/description |
| Suspicious executable location | Yes | temp/public/recycle/AppData heuristics |
| Manual file & folder scanning | Yes | file picker / folder picker, recursion toggle, bounded (20 000 files, depth 8) |
| Microsoft Defender integration | Yes (if installed) | `MpCmdRun.exe -Scan -ScanType 3`, threat exit code mapped to verdict |
| "Clean means safe" claims | Never | every result is labelled as *local checks only* |
| Archive/container inspection | No | no unpacking (keeps the binary small) |
| Real-time on-write scanning | No | on-demand only |

## G. Security event logger

| Capability | Status | Notes |
|---|---|---|
| Detected threats / process activity | Yes | every alert, action and result |
| Lockdown, isolation, file protection events | Yes | separate module tags |
| User actions and recovery operations | Yes | suspend/resume/terminate/disable/recover all logged |
| Lightweight local format | Yes | append-only JSONL, 8 MB rotation |
| Survives restart | Yes | verified by test (write → process restart → read) |
| Crash-resistant | Yes | line-append + flush; unhandled exceptions written to `crash_<ts>.txt` |
| No unnecessary sensitive data | Yes | no passwords, no file contents, no telemetry |

## UI / Windows integration

| Capability | Status | Notes |
|---|---|---|
| Native Win32 dark UI | Yes | owner-drawn controls, custom table headers, DPI-aware |
| Eight pages, resizable | Yes | sidebar navigation, min-size enforced |
| Application icon | Yes | multi-size `.ico` (16→256), embedded + tray |
| System tray + native notifications | Yes | balloon notifications, tray menu with lockdown/recover/exit |
| Window behaviour | Yes | minimise/close to tray, single-instance activation |
| Administrator detection & UAC elevation | Yes | status shown in sidebar; on-demand `runas` relaunch |
| Start with Windows | Yes | HKCU Run entry, opt-in via Settings |
| Defender left untouched | Yes | never disabled, modified or impersonated |
| Kernel driver | No | by design; no unsigned driver is installed |
| Registered AV status | No | SENTINEL never claims to be a registered antivirus |
