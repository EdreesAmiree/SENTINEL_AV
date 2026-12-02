# Testing SENTINEL on your own PC — the 10-minute reality check

This is the guide you asked for: **how to run it on your machine, what to expect, and how to prove to
yourself that the three headline claims are true** (it detects, it contains, it releases).

Everything labelled *verified* below was actually executed during development — the same build you have,
same code path — under Wine with a real attack simulation. The things that can only be proven on real
Windows are listed explicitly in [§7](#7-what-could-still-differ-on-real-windows).

> **Read this first.** SENTINEL is a defensive tool. Nothing it does is destructive: it never deletes or
> overwrites your files, and it never kills a process without you asking. The most invasive thing it can
> do is **suspend** a process (reversible, from the UI) and **block outbound network traffic** during an
> emergency lockdown (reversed by RECOVER NETWORK, or `SENTINEL.exe --recover`). Do your first lockdown
> test on a machine you can afford to be offline for a minute.

---

## 1. What you need

| Requirement | Detail |
|---|---|
| OS | Windows 10/11 x64 (built and tested against Windows 11 semantics) |
| Rights | **Standard user is enough** for monitoring, detection, containment and scanning. **Administrator is required** for firewall isolation, terminating other users' processes, and disabling scheduled tasks/services. |
| Files | one output file, `SENTINEL.exe` (~1.2 MB, static CRT, no installer, no DLLs, no runtime) |
| Optional | `hashes.txt` next to the exe — a local malicious-hash DB (`sha256  name` per line). Copy `hashes.txt.example` to start. Without it, hash matching simply has no data. |
| Network | Not used. SENTINEL makes no outbound connections and sends no telemetry. |

**You build it yourself** — the package is source only, so there is no prebuilt hash to compare
against. Build it once (see [../README.md](../README.md)):

```bat
cmake -S . -B build-vs2026 -G "Visual Studio 18 2026" -A x64
cmake --build build-vs2026 --config Release --parallel
:: -> build-vs2026\Release\SENTINEL.exe
```

Then keep `SENTINEL.exe`, `tools\simulate-attack.ps1` and a copy of
`config\hashes.txt.example` (renamed to `hashes.txt`) in one folder — that is the whole "install".

---

## 2. First launch (30 seconds)

1. Put `SENTINEL.exe` in a folder of your choice, e.g. `C:\Tools\SENTINEL\`. **It does not need to be
   in Program Files and does not install anything.**
2. Double-click it. Approve the UAC prompt if you want full capabilities (recommended); declining runs
   it in reduced mode and the status pill says *Standard user*.
3. Windows SmartScreen may warn about an unknown publisher — the exe is unsigned (code-signing
   certificates cost money; a self-signed one would be ignored by SmartScreen anyway). *More info →
   Run anyway*. Verify the hash first if you want certainty.

**What you should see:**

* A dark window titled **SENTINEL — Security & Emergency Defense**, with the red
  **EMERGENCY LOCKDOWN** button in the top bar on every page, and a left nav with 8 pages.
* Dashboard: protection status, the process count updating every ~3 s, your protected folders
  (defaults: Documents, Desktop, Pictures), network endpoint count, last event.
* The **Events** page already has an entry: `SENTINEL started … N protected directories monitored`.
  That is the proof the whole stack (config → watchers → logger) came up.

**Where its state went** (deleting this folder = full uninstall):

```
%LOCALAPPDATA%\SENTINEL\
  config.ini        settings, all keys are plain text and editable
  events.jsonl      audit trail, JSONL, 8 MB rotation
  hashes.txt        optional local malicious-hash DB
  lockdown_state.txt  exists ONLY while network isolation is active
  forensics\        lockdown_<timestamp>.json snapshots
  disabled_startup\ Startup-folder items you disabled (moved, never deleted)
  crash_<ts>.txt    only if it ever crashed
```

Verified: a fresh machine with an empty `%LOCALAPPDATA%` produces a working `config.ini` (3 protected
dirs, thresholds 180 writes / 70 renames / 60 deletes per 10 s window, auto-containment ON) and a valid
`events.jsonl` on the **first** run, with no setup steps.

---

## 3. Prove the machinery works (1 minute)

Run the built-in self-test first — this is the fastest way to know the binary is healthy on your exact
Windows build:

```powershell
.\SENTINEL.exe --selftest
```

It runs silently and writes a report. Expected last line:

```
=== 35 passed, 0 failed, 3 skipped ===
```

The 3 skips are environment-dependent probes (e.g. *Microsoft Defender CLI detected*, *stale lockdown
state*). A skip is not a failure. Open the report with:

```powershell
notepad "$env:LOCALAPPDATA\SENTINEL\selftest.txt"
```

If you see a `FAIL` line, that is a real defect on your machine — copy the line and the Windows build
number (`winver`) when you report it.

Now eyeball each page, because every one is backed by a real API call, not a mock:

| Page | What to check |
|---|---|
| **Processes** | Sorted by risk. Hover/select a row → **Inspect** shows PPID, path, signature, signer, start time, risk reasons. Right-click-free, keyboard-free, no console flashes. Sort by CPU % and confirm the numbers move. |
| **Ransomware** | Your protected folders listed with live event counters. Add a new folder → it is watched immediately (no restart). Set a threshold to a silly value like 2 writes and it will fire within seconds while you save files — a good way to see the alert path. |
| **Network** | Every TCP/UDP endpoint with local/remote IP:port, state and the owning PID resolved to a name. Compare against `netstat -ano` — they should agree. |
| **Startup** | Run/RunOnce keys, Startup folders, scheduled tasks, services — each with publisher and signature state. Try **Disable** on one of your own entries and confirm it moves rather than disappears. |
| **Scanner** | Scan any benign exe (e.g. `C:\Windows\System32\notepad.exe`): SHA-256, Authenticode verification, publisher. Scan a folder. A "clean" verdict means *no local indicator matched* — it is not a safety guarantee, and the UI says so. |
| **Events** | The persistent trail. Close SENTINEL (**tray → Exit**, not Task Manager) and reopen: the entries are still there. |
| **Settings** | Toggle a setting, close, reopen: it persisted to `config.ini`. |

---

## 4. The real test: simulate an attack and watch containment (5 minutes)

This is the test that matters. It uses a **benign** script that behaves like ransomware (mass create,
mass rename to a new extension) inside **one folder you choose**, and deletes nothing.

### 4a. Set up

1. Create a lab folder, e.g. `C:\SentinelLab`. Put `simulate-attack.ps1` (it lives in `tools\` of the source tree) next to `SENTINEL.exe`, or just run it from the source tree with the full path. **Never point this at real documents.**
2. In SENTINEL → **Ransomware** page → **Add folder** → `C:\SentinelLab`.
   (The simulator writes hundreds of files; keep it out of Documents for a clean demonstration.)
3. Keep SENTINEL visible on the **Processes** page.
4. Open PowerShell **as the same user**, in the folder where `SENTINEL.exe` lives, and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\simulate-attack.ps1 -Folder C:\SentinelLab -Seconds 45
```

(No script? Any burst works: `1..3000 | ForEach-Object { Set-Content "C:\SentinelLab\f$_.bin" "x" }` —
but the shipped script also does the rename pattern, which is what trips the extension rule.)

### 4b. What you should see, and roughly when

| Time | Expected |
|---|---|
| 0–3 s | Ransomware page counters climb; **Processes** shows `powershell.exe` rising in risk. |
| ~3–10 s | A **CRITICAL** toast: *Ransomware-like file activity* — with write/rename/delete/new-extension counts, the thresholds used, and the most recent file path. |
| same moment | A second **CRITICAL**: *Auto-contained process — powershell.exe (PID …) suspended after rapid file activity was detected.* |
| within ~1 refresh | The `powershell.exe` row gets **`State = SUSPENDED`** and the header line shows **`1 suspended by SENTINEL`**. |
| immediately after | **The script stops making files.** This is the whole point: damage stops. |

Verified numbers from the development run (same build): detection at **242 writes / 40 renames inside
10 s**; containment froze the writer with `risk 57`; the file count went **2 502 → 2 502** over the next
5 seconds, and in a separate run **80 → 80**, while the attack process was still alive and trying to
write. Screenshots: [`05-containment.png`](screenshots/05-containment.png).

### 4c. Prove it is reversible

1. Select the suspended row → **Resume**.
2. The `SUSPENDED` flag disappears and — if the script is still within its `-Seconds` budget — **file
   creation resumes**, because the process is genuinely running again, not killed. Verified:
   `2 220 → 3 340` files after Resume, with `Process resumed — PID … resumed.` in the events log.

SENTINEL deliberately does **not** re-freeze a process you just released (180 s grace), otherwise the
Resume button would be useless. It keeps detecting and alerting during that window.

Delete the lab files afterwards:

```powershell
Remove-Item C:\SentinelLab\sentinel-sim-* -Force
```

### 4d. Things worth checking while you are there

* **Admire the restraint**: no files were deleted, no other folder was touched, nothing was terminated.
  Check `Get-ChildItem C:\SentinelLab | Measure-Object` before/after containment.
* **Alert volume**: you get a couple of notifications, not one per detection cycle. Rates are capped at
  one ransomware alert per 10 s and the next alert tells you how many cycles were suppressed
  (`[38 further detection cycle(s) rate-limited …]`).
* **Task Manager / Process Explorer** shows the suspended process with all threads suspended — an
  independent confirmation that the state is real, not a UI label.
* Try **Terminate** on it too: it asks for confirmation, then the process goes away and no lock remains.

---

## 5. Emergency lockdown — test this once, deliberately

Do it on a machine where 60 seconds offline is acceptable, and **as administrator** (otherwise the
firewall step aborts by design, which is the correct fail-safe).

1. Click the red **EMERGENCY LOCKDOWN** button (top bar, any page). Read the confirmation, accept.
2. Expected sequence, visible in the UI and in **Events**:
   * firewall state recorded to `lockdown_state.txt` *before* any change
   * outbound default set to **BLOCK** on Domain/Private/Public + an allow rule for SENTINEL
   * processes above the risk threshold suspended (never critical ones, never SENTINEL)
   * forensic snapshot in `%LOCALAPPDATA%\SENTINEL\forensics\lockdown_<ts>.json`
   * a countdown to auto-recovery (default 30 min) in the status bar
3. Confirm isolation: `ping 8.8.8.8` fails, browsing fails, **loopback still works**
   (`ping 127.0.0.1`).
4. Click **RECOVER NETWORK** (or wait for the timer, or run `SENTINEL.exe --recover` from a shell if the
   GUI is gone). Everything it suspended is resumed, its firewall rules are removed, the recorded
   outbound actions are restored, and `lockdown_state.txt` disappears.

**Crash safety:** if the app dies or you kill it during a lockdown, the next start detects the leftover
state file, warns you on the dashboard, and `SENTINEL.exe --recover` restores the network without the GUI.
This is verified, including a synthetic-tampered state file.

---

## 6. Everyday use, and how to stop it

* **Tray**: closing the window keeps it running in the tray (that is the point — protection should
  survive a closed window). Right-click the tray icon for *Open / Lockdown / Recover / Exit*.
* **Start with Windows**: Settings → *Start with Windows* (per-user `Run` key, removable from the same
  toggle). Never forced on you.
* **Notifications**: normal Windows toast/balloon, no custom notification stack.
* **Exit cleanly**: tray → **Exit** (or `SENTINEL.exe --close`). It stops watchers, resumes anything it
  suspended, and writes `SENTINEL stopped` to the log. Do not kill it with Task Manager — you would
  strand a suspended process and possibly an isolation state.
* **Uninstall**: exit it, delete the exe, delete `%LOCALAPPDATA%\SENTINEL`. If you enabled
  *Start with Windows*, turn it off first (or delete
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SENTINEL`).

---

## 7. What could still differ on real Windows

Honest list — these are the paths the development environment (Wine, no Defender, standard user) could
not exercise end-to-end:

| Area | Risk | What to watch for |
|---|---|---|
| Windows Firewall isolation | Low — uses the documented `INetFwPolicy2` COM API, and the restore path is tested | If the app reports *"abort: cannot read firewall state"*, it refused to isolate. That is by design. Try running elevated. |
| Microsoft Defender bridge | Low | Settings → *Use Defender CLI*. If `MpCmdRun.exe` is missing, the scanner says so instead of guessing. |
| Authenticode on your binaries | Low | Signature states come from WinTrust; Wine reports everything unsigned, real Windows will show real publishers. |
| Suspending *other users'* processes | n/a | Requires admin; the API will refuse and say so. |
| Auto-containment attribution | **Medium — heuristic** | `ReadDirectoryChangesW` does not report a PID without a kernel driver, so SENTINEL infers the writer (write-volume first, then recent-unsigned-user-writable risk score). If a burst has an innocent bystander as top candidate, it can suspend the wrong process. That is why it is reversible, logged, and grace-protected. **A user-mode tool cannot do better without a signed minifilter driver; that is deliberately out of scope.** |
| Fonts / DPI | Cosmetic only | Built DPI-aware; layout adapts. Report anything clipped. |

Report back with: the `FAIL`/odd line, your `winver`, and the relevant slice of
`%LOCALAPPDATA%\SENTINEL\events.jsonl` (it contains no personal data beyond file paths you chose).

---

## 8. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| "SENTINEL is already running" | Single-instance guard: use the tray icon, or `SENTINEL.exe --close`. |
| Nothing in the Ransomware page despite saving files | The folder is not in the protected list, or you saved into a subfolder that is not watched. Add it explicitly. |
| Detection fires but nothing is suspended | Auto-containment is off in Settings, or the writer is signed / in a protected path / not user-writable — all deliberate refusals, all logged in **Events**. |
| No notification toast | Windows Focus Assist / notification settings; the event log is authoritative. |
| Lockdown button does nothing visible | Running non-elevated: the firewall step aborts (fail-safe) and the event says so. Relaunch as administrator. |
| Status says *Standard user* | Relaunch and accept UAC; monitoring works either way, isolation does not. |
| `--selftest` shows FAIL | Note the line + `winver`; that is the fastest bug report you can file. |

---

## 9. The one-paragraph summary

`SENTINEL.exe` → look at the pages (all live data) → `--selftest` (expect 35/0/3) → add a lab folder →
run `simulate-attack.ps1` at it → watch a CRITICAL alert, a `SUSPENDED` row, and a file count that
stops growing → hit **Resume** and watch it start growing again → then, when you are ready, one
deliberate **EMERGENCY LOCKDOWN** and one **RECOVER NETWORK**. That is the whole product, and each step
of it is observable.
