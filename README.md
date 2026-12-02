# SENTINEL

**Native Windows Security & Emergency Defense Companion**

<p align="center">
  <img src="docs/screenshots/01-dashboard.png" alt="SENTINEL Dashboard" width="900">
</p>

<p align="center">
  <strong>Monitor. Detect. Investigate. Contain.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Windows%2011-0078D4?logo=windows&logoColor=white" alt="Windows 11">
  <img src="https://img.shields.io/badge/Language-C%2B%2B20-00599C?logo=cplusplus&logoColor=white" alt="C++20">
  <img src="https://img.shields.io/badge/Build-MSVC%202026-blue" alt="MSVC">
  <img src="https://img.shields.io/badge/Architecture-x64-informational" alt="x64">
  <img src="https://img.shields.io/badge/License-See%20Repository-lightgrey" alt="License">
</p>

SENTINEL is a lightweight, native Windows security monitoring and emergency-containment application designed for security researchers, penetration testers, and users who operate controlled analysis environments.

Built with C++20 and the Windows API, SENTINEL brings process monitoring, ransomware-behavior observation, network inspection, startup auditing, file scanning, and emergency containment together in one desktop application.

It is designed to provide visibility into system activity and give users additional tools to investigate and respond to suspicious behavior.

> **Important:** SENTINEL is not a certified antivirus product and is not a replacement for Microsoft Defender or another established endpoint protection solution. It does not install a kernel filesystem minifilter and cannot guarantee prevention or detection of malware. Keep your existing security software enabled.

---

## Screenshots

### Dashboard

Overview of system activity, protection modules, monitored processes, network endpoints, and security alerts.

![SENTINEL Dashboard](docs/screenshots/01-dashboard.png)

### Process Monitor

![SENTINEL Process Monitor](docs/screenshots/02-processes.png)

### Ransomware Protection

![SENTINEL Ransomware Protection](docs/screenshots/03-ransomware.png)

### Settings

![SENTINEL Settings](docs/screenshots/04-settings.png)

### Process Containment

A process suspended through SENTINEL's containment functionality.

![SENTINEL Process Suspended](docs/screenshots/05-containment.png)

### Process Recovery

The same process after being released using the Resume action.

![SENTINEL Process Resumed](docs/screenshots/06-resume.png)

---

## Features

| Module | Capabilities |
|---|---|
| **Dashboard** | Security overview, module status, alerts, and system activity |
| **Process Monitor** | Process enumeration, PID/PPID, CPU usage, memory usage, signatures, and risk scoring |
| **Ransomware Monitor** | Protected-directory monitoring, file activity observation, canary tripwires, and behavioral alerts |
| **Network Monitor** | TCP/UDP endpoint inspection, connection states, remote addresses, and process attribution |
| **Startup Inspector** | Startup registry entries, startup folders, scheduled tasks, and services |
| **File Scanner** | SHA-256 hashing, Authenticode verification, local hash database, and optional Microsoft Defender integration |
| **Event Monitor** | Persistent security event logging and investigation history |
| **Emergency Lockdown** | Firewall isolation, suspicious-process containment, forensic snapshots, and recovery mechanisms |
| **Settings** | Monitoring intervals, thresholds, protected directories, and security options |

## Emergency Lockdown

SENTINEL includes an emergency lockdown mechanism designed to help users respond to suspicious activity.

Depending on permissions and configuration, it can:

1. Record the current Windows Firewall profile state.
2. Apply outbound firewall restrictions.
3. Suspend processes that meet configured risk criteria.
4. Generate a forensic snapshot of relevant system activity.
5. Start an automatic recovery timer.
6. Restore the recorded firewall state and resume processes through recovery.

Destructive actions require confirmation. Process termination, when explicitly enabled, requires additional confirmation.

**Important:** Emergency lockdown changes system firewall settings and process states. Test it in a disposable virtual machine before relying on it. Always understand the recovery procedure before enabling isolation.

## Ransomware Behavior Monitoring

The ransomware module observes activity inside configured protected directories.

Its behavioral checks include:

- File write activity.
- File rename and deletion activity.
- New file extensions.
- Activity rates over a sliding time window.
- Canary tripwire events.
- Heuristic process attribution.

When configured thresholds are exceeded, SENTINEL can generate alerts and initiate process containment according to its safety rules.

This is behavioral monitoring, not guaranteed ransomware prevention. It may produce false positives and can miss attacks.

## Process Containment

SENTINEL supports process suspension and recovery.

The process monitor can display suspended processes, while the Resume action allows users to release processes suspended by SENTINEL.

Safety interlocks are implemented to refuse operations against protected critical processes and SENTINEL itself.

Process suspension is not equivalent to malware removal. A suspended process may still have caused damage before detection.

---

## Requirements

- Windows 11 x64.
- Visual Studio 2026 with **Desktop development with C++**.
- CMake.
- Windows SDK.
- Administrator privileges for certain advanced operations.

Standard-user operation supports monitoring features, while some containment, firewall, and system-inspection operations require elevation.

## Build from Source

### Visual Studio 2026 / MSVC

Open **Visual Studio 2026 Developer Command Prompt**.

Clone the repository:

```cmd
git clone https://github.com/EdreesAmiree/SENTINEL_AV.git
cd SENTINEL_AV
```

Configure the project:

```cmd
cmake -S . -B build-vs2026 -G "Visual Studio 18 2026" -A x64
```

Build Release:

```cmd
cmake --build build-vs2026 --config Release --parallel
```

The executable is generated at:

```text
build-vs2026/Release/SENTINEL.exe
```

Run it:

```cmd
build-vs2026\Release\SENTINEL.exe
```

### Build Notes

The project uses C++20 and native Windows APIs.

Windows-specific configuration is centralized in:

```text
src/core/platform.h
```

The application manifest is embedded through:

```text
resources/sentinel.rc
resources/sentinel.manifest
```

The MSVC build uses `/MANIFEST:NO` to avoid embedding a duplicate manifest resource.

Task Scheduler integration requires the `taskschd` import library.

For additional compiler and troubleshooting details, see:

- [MSVC Build Notes](docs/MSVC-BUILD.md)

---

## Command-Line Options

| Command | Description |
|---|---|
| `SENTINEL.exe` | Start the application normally |
| `SENTINEL.exe --minimized` | Start minimized to the system tray |
| `SENTINEL.exe --close` | Request graceful shutdown |
| `SENTINEL.exe --recover` | Run emergency recovery without opening the GUI |
| `SENTINEL.exe --selftest` | Run the built-in functional self-tests |
| `SENTINEL.exe --selftest=report.txt` | Run self-tests and write a report |

The recovery command is especially important if a previous lockdown leaves the machine without network connectivity.

---

## Data Storage

SENTINEL stores its application data under:

```text
%LOCALAPPDATA%\SENTINEL\
```

Typical files include:

| File | Purpose |
|---|---|
| `config.ini` | Application configuration |
| `events.jsonl` | Persistent security event log |
| `hashes.txt` | Local SHA-256 hash database |
| `lockdown_state.txt` | Recovery state during active lockdown |
| `forensics/` | Forensic snapshots |
| `disabled_startup/` | Reversibly disabled startup files |
| `crash_*.txt` | Crash reports |

SENTINEL is designed to perform local monitoring without cloud reputation services or telemetry.

---

## Project Structure

```text
SENTINEL_AV/
├── config/
├── docs/
│   ├── screenshots/
│   ├── FEATURES.md
│   ├── MSVC-BUILD.md
│   └── TEST-ON-YOUR-PC.md
├── resources/
│   ├── sentinel.rc
│   └── sentinel.manifest
├── src/
│   ├── app/
│   ├── core/
│   ├── modules/
│   ├── ui/
│   └── main.cpp
├── tools/
├── CMakeLists.txt
├── build.sh
├── README.md
└── .gitignore
```

## Verification Status

The project has been configured, compiled, linked, and launched on a real Windows 11 environment using Visual Studio 2026 and MSVC.

| Verification | Status |
|---|---|
| CMake configuration with Visual Studio 2026 | Passed |
| MSVC Release compilation | Passed |
| Windows linking | Passed |
| Task Scheduler linking | Passed |
| Executable generation | Passed |
| Native Windows GUI launch | Confirmed |
| Dashboard and monitoring display | Confirmed |

The Windows Release executable generated during this verification was **754,688 bytes (approximately 737 KB)**.

Additional functional tests, including process control, ransomware-behavior simulations, and GUI checks, were previously performed under Wine. These results do not establish equivalent behavior on real Windows.

**Further real-Windows testing is required**, particularly for Microsoft Defender integration, firewall isolation, recovery, and protection effectiveness.

For more information:

- [Feature Matrix](docs/FEATURES.md)
- [Testing Guide](docs/TEST-ON-YOUR-PC.md)
- [MSVC Build Notes](docs/MSVC-BUILD.md)

---

## Security Limitations

SENTINEL is an independent security research project. It deliberately does not attempt to replace a full endpoint detection and response platform.

The following capabilities are outside its current scope:

- Kernel filesystem minifilter protection.
- Guaranteed pre-write ransomware prevention.
- Memory and YARA scanning.
- Cloud malware reputation services.
- Per-file rollback and recovery.
- Tamper protection against administrators or kernel-level attackers.
- Guaranteed malware identification or removal.

A clean scan does not prove that a file is safe. Heuristic detection can produce false positives and false negatives.

**Always keep Microsoft Defender or another established antivirus enabled.**

## Development Roadmap

SENTINEL is an evolving project. Future releases will focus on improving:

- Detection accuracy and monitoring performance.
- User interface and usability.
- Reliability of containment and recovery.
- Windows compatibility.
- Logging and investigation capabilities.
- Testing and verification.

Improvements will be introduced through future versions.

## Contributing

Contributions, bug reports, suggestions, and security-related feedback are welcome.

If you find a problem, please open a GitHub Issue with:

- A clear description of the issue.
- Steps to reproduce it.
- Relevant logs or screenshots.
- Windows version and build configuration.

Do not submit real malware samples or sensitive personal data in public issues.

## License

See the repository's license file for licensing terms.

---

<p align="center">
  <strong>SENTINEL — Security visibility. Emergency control.</strong>
</p>
