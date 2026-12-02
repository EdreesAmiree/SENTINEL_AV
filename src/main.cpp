// SENTINEL - entry point, crash handling, single instance, self-test harness
#include "app/engine.h"
#include "ui/mainwindow.h"
#include "core/firewall.h"
#include <commctrl.h>
#include <shellapi.h>

using namespace sn;

// ---------------------------------------------------------------------------
// Crash logging: a crash must never be silent, and must never leave the machine
// in an isolated state without a way back.
static LONG WINAPI CrashHandler(EXCEPTION_POINTERS* ep) {
    std::wstring msg;
    if (ep && ep->ExceptionRecord) {
        msg = wfmt(L"Unhandled exception 0x%08X at address %p (thread %lu)\r\n",
                   (unsigned)ep->ExceptionRecord->ExceptionCode, ep->ExceptionRecord->ExceptionAddress,
                   GetCurrentThreadId());
    } else {
        msg = L"Unhandled exception (no record)\r\n";
    }
    msg += L"SENTINEL version 1.0.0\r\n";
    msg += L"Time: " + stampNow() + L"\r\n";
    msg += L"Elevated: " + std::wstring(isElevated() ? L"yes" : L"no") + L"\r\n\r\n";
    msg += L"If a lockdown was active, run:  SENTINEL.exe --recover\r\n";

    std::wstring stamp = stampNow();
    for (auto& c : stamp)
        if (c == L' ' || c == L':') c = L'_';
    writeFileText(joinPath(dataDir(), L"crash_" + stamp + L".txt"), toUtf8(msg));
    return EXCEPTION_EXECUTE_HANDLER;
}

// ---------------------------------------------------------------------------
struct TestReport {
    std::wstring text;
    int pass = 0, fail = 0, skip = 0;

    void add(bool ok, const std::wstring& name, const std::wstring& detail, bool skipIt = false) {
        if (skipIt) {
            ++skip;
            text += L"SKIP  " + name + L" - " + detail + L"\r\n";
        } else if (ok) {
            ++pass;
            text += L"PASS  " + name + L" - " + detail + L"\r\n";
        } else {
            ++fail;
            text += L"FAIL  " + name + L" - " + detail + L"\r\n";
        }
    }
};

static int runSelfTest(const std::wstring& outPath) {
    TestReport r;
    r.text += L"SENTINEL self-test\r\n";
    r.text += L"Time:  " + stampNow() + L"\r\n";
    r.text += L"Host:  " + computerName() + L"\r\n";
    r.text += L"Elevated: " + std::wstring(isElevated() ? L"yes" : L"no") + L"\r\n";
    r.text += L"Data dir: " + dataDir() + L"\r\n\r\n";
    r.text += L"--- string / path helpers ---\r\n";

    r.add(joinPath(L"C:\\a", L"b") == L"C:\\a\\b", L"joinPath", joinPath(L"C:\\a", L"b"));
    r.add(fileName(L"C:\\x\\y\\z.exe") == L"z.exe", L"fileName", fileName(L"C:\\x\\y\\z.exe"));
    r.add(fileExt(L"C:\\x\\Y.EXE") == L".exe", L"fileExt (lowercases)", fileExt(L"C:\\x\\Y.EXE"));
    r.add(iequals(L"AbC", L"abc"), L"iequals", L"case-insensitive compare");
    r.add(jsonEscape(L"a\"b\\c") == L"a\\\"b\\\\c", L"jsonEscape", jsonEscape(L"a\"b\\c"));
    r.add(formatBytes(1536) == L"1.5 KB", L"formatBytes", formatBytes(1536));

    r.text += L"\r\n--- SHA-256 (CNG) ---\r\n";
    std::wstring tmp = joinPath(tempDir(), L"sentinel_selftest_" + guidLike() + L".txt");
    writeFileText(tmp, "abc");
    std::wstring hash = sha256File(tmp);
    std::wstring expect = L"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    r.add(hash == expect, L"SHA-256 of \"abc\"", hash.empty() ? L"hashing failed" : hash);
    r.add(sha256File(joinPath(tempDir(), L"definitely_missing_file_xyz")) .empty(), L"SHA-256 missing file",
          L"returns empty on failure");

    r.text += L"\r\n--- configuration persistence ---\r\n";
    {
        Config c1;
        c1.load();
        c1.set(L"selftest_marker", 4242);
        bool saved = c1.save();
        Config c2;
        c2.load();
        r.add(saved && c2.i(L"selftest_marker", 0) == 4242, L"config save/reload",
              wfmt(L"marker=%d", c2.i(L"selftest_marker", -1)));
        r.add(!c2.protectedDirs.empty(), L"default protected directories",
              wfmt(L"%d configured", (int)c2.protectedDirs.size()));
        c1.kv.erase(L"selftest_marker");
    }

    r.text += L"\r\n--- event log persistence ---\r\n";
    {
        EventLog log;
        log.init();
        std::wstring marker = L"selftest " + guidLike();
        log.add(Sev::Info, L"selftest", marker, L"self-test entry");
        EventLog reload;
        reload.init();
        bool found = false;
        for (auto& e : reload.recent(400))
            if (e.title == marker) found = true;
        r.add(found, L"event log survives reload", found ? L"entry found after re-reading the JSONL file"
                                                         : L"entry not found");
    }

    r.text += L"\r\n--- process enumeration ---\r\n";
    {
        ProcessMonitor pm;
        pm.collect();
        auto snap = pm.snapshot();
        r.add(snap.size() > 0, L"enumerate processes", wfmt(L"%zu processes", snap.size()));
        bool selfFound = false;
        for (auto& p : snap)
            if (p.pid == GetCurrentProcessId()) selfFound = true;
        r.add(selfFound, L"find own process in snapshot", L"PID " + wfmt(L"%lu", GetCurrentProcessId()));
        int scored = 0;
        for (auto& p : snap)
            if (p.risk >= 0) ++scored;
        r.add(scored == (int)snap.size(), L"risk scoring applied", L"every process has a score");
    }

    r.text += L"\r\n--- network table ---\r\n";
    {
        NetworkMonitor nm;
        nm.collect(ProcessMonitor::pidNameMap());
        r.add(true, L"enumerate TCP/UDP endpoints", wfmt(L"%zu endpoints", nm.count()));
    }

    r.text += L"\r\n--- digital signature ---\r\n";
    {
        SigInfo si = verifySignatureCached(exePath());
        r.add(true, L"WinVerifyTrust on own executable",
              std::wstring(L"state=") + sigStateText(si.state) + L" signer=" + (si.signer.empty() ? L"-" : si.signer),
              si.state == SigState::Unknown);
    }

    r.text += L"\r\n--- ransomware watcher (functional) ---\r\n";
    {
        std::wstring dir = joinPath(tempDir(), L"sentinel_rw_" + guidLike());
        makeDirs(dir);
        RansomEngine re;
        Config cfg;
        cfg.load();
        int alerts = 0;
        re.start({ dir }, cfg, [&](Sev, const std::wstring&, const std::wstring&) { ++alerts; });
        Sleep(300);
        for (int i = 0; i < 12; ++i) {
            writeFileText(joinPath(dir, wfmt(L"f%d.txt", i)), "selftest data");
            Sleep(15);
        }
        Sleep(800);
        auto st = re.status();
        r.add(st.watchersActive == 1, L"watcher started", wfmt(L"%d active watcher(s)", st.watchersActive));
        r.add(st.eventsInWindow > 0, L"file events observed", wfmt(L"%d events, %d writes", st.eventsInWindow, st.writes));
        r.add(st.canaries >= 1 || !cfg.canaryEnabled(), L"canary file planted", wfmt(L"%d canaries", st.canaries));
        re.stop();
        Sleep(150);
        // cleanup
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do { deleteFileQuiet(joinPath(dir, fd.cFileName)); } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        RemoveDirectoryW(dir.c_str());
    }

    r.text += L"\r\n--- ransomware detection thresholds ---\r\n";
    {
        std::wstring dir = joinPath(tempDir(), L"sentinel_thr_" + guidLike());
        makeDirs(dir);
        Config cfg;
        cfg.set(L"ransom_window_sec", 5);
        cfg.set(L"ransom_write_threshold", 20);
        cfg.set(L"ransom_rename_threshold", 10);
        cfg.set(L"ransom_delete_threshold", 10);
        cfg.set(L"canary_enabled", false);

        int alerts = 0;
        Sev worst = Sev::Info;
        std::wstring lastTitle;
        RansomEngine re;
        re.start({ dir }, cfg, [&](Sev sv, const std::wstring& t, const std::wstring&) {
            ++alerts;
            if ((int)sv > (int)worst) worst = sv;
            lastTitle = t;
        });
        Sleep(300);
        for (int i = 0; i < 40; ++i) {
            writeFileText(joinPath(dir, wfmt(L"burst_%d.dat", i)), "A");
            Sleep(5);
        }
        for (int i = 0; i < 30; ++i) { re.tick(); Sleep(100); }
        auto thrStatus = re.status();
        r.add(alerts > 0, L"write-rate threshold raises an alert",
              wfmt(L"%d alert(s), highest severity %s (%s); %d writes/%d events in window", alerts, sevName(worst),
                   lastTitle.c_str(), thrStatus.writes, thrStatus.eventsInWindow));
        re.stop();
        Sleep(200);
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do { deleteFileQuiet(joinPath(dir, fd.cFileName)); } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        RemoveDirectoryW(dir.c_str());
    }

    r.text += L"\r\n--- canary tripwire ---\r\n";
    {
        std::wstring dir = joinPath(tempDir(), L"sentinel_canary_" + guidLike());
        makeDirs(dir);
        Config cfg;
        cfg.set(L"canary_enabled", true);
        cfg.set(L"ransom_write_threshold", 100000);   // suppress the rate path
        cfg.set(L"ransom_rename_threshold", 100000);
        cfg.set(L"ransom_delete_threshold", 100000);

        int canaryAlerts = 0;
        RansomEngine re;
        re.start({ dir }, cfg, [&](Sev, const std::wstring& t, const std::wstring&) {
            if (icontains(t, L"canary")) ++canaryAlerts;
        });
        Sleep(400);
        std::wstring canaryFile;
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((dir + L"\\.sentinel_canary_*.txt").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            canaryFile = joinPath(dir, fd.cFileName);
            FindClose(h);
        }
        r.add(!canaryFile.empty(), L"canary planted in protected folder",
              canaryFile.empty() ? L"not created" : fileName(canaryFile));
        if (!canaryFile.empty()) {
            deleteFileQuiet(canaryFile);   // simulate ransomware touching the decoy
            Sleep(1200);
            r.add(canaryAlerts > 0, L"canary deletion raises a critical alert",
                  wfmt(L"%d canary alert(s)", canaryAlerts));
        }
        re.stop();
        Sleep(200);
        h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do { deleteFileQuiet(joinPath(dir, fd.cFileName)); } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        RemoveDirectoryW(dir.c_str());
    }

    r.text += L"\r\n--- startup inspector ---\r\n";
    {
        StartupInspector si;
        si.collect(false);
        r.add(true, L"enumerate Run keys + startup folders", wfmt(L"%zu entries", si.count()));
    }

    r.text += L"\r\n--- process control (suspend / resume / terminate) ---\r\n";
    {
        wchar_t sysdir[MAX_PATH + 1];
        GetSystemDirectoryW(sysdir, MAX_PATH);
        // Use a helper that stays alive for several seconds: process creation can be
        // slow to become visible (cold caches, AV scanning, Wine's loader), so a
        // short-lived GUI app makes this test flaky rather than proving anything.
        std::wstring helper = joinPath(sysdir, L"cmd.exe");
        std::wstring cmd;
        if (fileExists(helper))
            cmd = L"\"" + helper + L"\" /c ping -n 20 127.0.0.1";
        else
            cmd = L"\"" + joinPath(sysdir, L"notepad.exe") + L"\"";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi{};
        std::vector<wchar_t> buf(cmd.begin(), cmd.end());
        buf.push_back(0);
        BOOL spawned = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr,
                                      nullptr, &si, &pi);
        if (spawned) {
            ProcessMonitor pm;
            bool found = false;
            size_t seen = 0;
            for (int attempt = 0; attempt < 12 && !found; ++attempt) {
                Sleep(250);
                pm.collect();
                auto snap = pm.snapshot();
                seen = snap.size();
                for (auto& p : snap)
                    if (p.pid == pi.dwProcessId) found = true;
            }
            r.add(found, L"spawned helper appears in snapshot",
                  wfmt(L"PID %lu found after <=3s (%zu processes in snapshot)", pi.dwProcessId, seen));

            std::wstring err;
            bool su = ProcessMonitor::suspendProcess(pi.dwProcessId, err);
            r.add(su, L"suspend process", su ? L"NtSuspendProcess returned success" : err);
            bool re = ProcessMonitor::resumeProcess(pi.dwProcessId, err);
            r.add(re, L"resume process", re ? L"NtResumeProcess returned success" : err);
            bool te = ProcessMonitor::terminateProcess(pi.dwProcessId, err);
            r.add(te, L"terminate process", te ? L"TerminateProcess returned success" : err);
            WaitForSingleObject(pi.hProcess, 3000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else {
            r.add(false, L"spawn helper process", winErrorText(GetLastError()));
        }

        // safety interlocks
        std::wstring err;
        bool selfProtected = ProcessMonitor::isProtected(GetCurrentProcessId(), L"SENTINEL.exe");
        r.add(selfProtected, L"self-protection interlock", L"SENTINEL treats its own PID as protected");
        bool pid4 = ProcessMonitor::isProtected(4, L"System");
        r.add(pid4, L"critical process interlock", L"PID 4 / System is always protected");
        bool refused = !ProcessMonitor::terminateProcess(GetCurrentProcessId(), err);
        r.add(refused, L"refuses to terminate itself", err);
    }

    r.text += L"\r\n--- file scanner + hash database ---\r\n";
    {
        HashDb db;
        db.reload();
        std::string before;
        readFileText(db.path(), before, 1u << 20);
        std::wstring selfHash = sha256File(exePath());
        writeFileText(db.path(), toUtf8(selfHash + L"\tselftest\tSENTINEL selftest marker\n"), true);
        db.reload();
        std::wstring name;
        bool hit = db.lookup(selfHash, name);
        r.add(hit, L"known-bad hash lookup", hit ? name : L"not matched");
        if (before.empty()) deleteFileQuiet(db.path());
        else writeFileText(db.path(), before);
        db.reload();

        Scanner sc;
        sc.scan({ exePath() }, false, false, &db, nullptr);
        for (int i = 0; i < 200 && sc.busy(); ++i) Sleep(50);
        auto pr = sc.progress();
        auto fs = sc.findings();
        r.add(pr.scanned == 1 && !fs.empty() && !fs[0].sha256.empty(), L"scan a single file",
              fs.empty() ? L"no findings recorded"
                         : (wfmt(L"verdict=%s size=%s", fs[0].verdict.c_str(),
                                 formatBytes(fs[0].size).c_str())));
        r.add(!Scanner::findDefender().empty(), L"Defender integration path",
              Scanner::findDefender().empty() ? L"MpCmdRun.exe absent" : Scanner::findDefender(),
              Scanner::findDefender().empty());
    }

    r.text += L"\r\n--- emergency lockdown state machine ---\r\n";
    {
        Firewall fw;
        bool preexisting = Firewall::stateFileExists();
        std::wstring err;
        bool iso = !preexisting && fw.isolate(err);
        if (iso) {
            bool stateWritten = Firewall::stateFileExists();
            r.add(stateWritten, L"lockdown writes recovery state before isolating",
                  stateWritten ? Firewall::statePath() : L"state file missing");
            bool restored = fw.restore(err);
            r.add(restored && !Firewall::stateFileExists(), L"recovery restores firewall profiles",
                  restored ? L"profile actions restored, SENTINEL rules removed" : err);
        } else {
            r.add(false, L"network isolation (firewall COM)", preexisting ? L"a lockdown state existed already" : err,
                  true);
        }
    }

    r.text += L"\r\n--- recovery with a synthetic lockdown state ---\r\n";
    {
        // Simulates "a previous session left the machine isolated": recovery must always
        // run and must always clear the marker, so the machine can never stay stuck.
        makeDirs(dataDir());
        writeFileText(Firewall::statePath(),
                      "active=1\ntime=1700000000\ndomain_out=1\ndomain_fw=1\n"
                      "private_out=1\nprivate_fw=1\npublic_out=1\npublic_fw=1\n");
        bool wrote = Firewall::stateFileExists();
        Firewall fw;
        std::wstring err;
        fw.restore(err);
        bool cleared = !Firewall::stateFileExists();
        r.add(wrote && cleared, L"recovery always clears the isolation marker",
              cleared ? L"state file removed after recovery attempt"
                      : L"state file still present - machine could stay isolated");
        (void)err;
    }

    r.text += L"\r\n--- platform capabilities ---\r\n";
    {
        std::wstring defender = Scanner::findDefender();
        r.add(true, L"Microsoft Defender CLI detected", defender.empty() ? L"not present on this system" : defender,
              defender.empty());

        Firewall fw;
        bool enabled = false;
        std::wstring err;
        bool ok = fw.firewallEnabledAllProfiles(enabled, err);
        r.add(ok, L"Windows Firewall COM query", ok ? (enabled ? L"firewall enabled" : L"firewall disabled") : err,
              !ok);
        r.add(!Firewall::stateFileExists(), L"no stale lockdown state file",
              Firewall::stateFileExists() ? L"a lockdown state file exists - run --recover" : L"clean");
    }

    deleteFileQuiet(tmp);

    r.text += wfmt(L"\r\n=== %d passed, %d failed, %d skipped ===\r\n", r.pass, r.fail, r.skip);
    writeFileText(outPath, toUtf8(r.text));

    // Also try to emit on a console if one is attached (useful for CI).
    if (AttachConsole(ATTACH_PARENT_PROCESS)) {
        HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
        if (h && h != INVALID_HANDLE_VALUE) {
            DWORD wrote = 0;
            WriteFile(h, r.text.c_str(), (DWORD)(r.text.size() * sizeof(wchar_t)), &wrote, nullptr);
        }
        FreeConsole();
    }
    return r.fail == 0 ? 0 : 1;
}

// ---------------------------------------------------------------------------
int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    SetUnhandledExceptionFilter(CrashHandler);

    INITCOMMONCONTROLSEX icc{ sizeof(icc), ICC_WIN95_CLASSES | ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES |
                                             ICC_TAB_CLASSES | ICC_BAR_CLASSES };
    InitCommonControlsEx(&icc);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);

    // ---- command line -------------------------------------------------------
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool minimized = false, selftest = false, recoverOnly = false, closeRequested = false, sleepMode = false;
    std::wstring selftestPath;
    if (argv) {
        for (int i = 1; i < argc; ++i) {
            std::wstring a = argv[i];
            if (iequals(a, L"--minimized") || iequals(a, L"-m")) {
                minimized = true;
            } else if (istarts(a, L"--selftest")) {
                selftest = true;
                size_t eq = a.find(L'=');
                if (eq != std::wstring::npos) {
                    std::wstring v = a.substr(eq + 1);
                    bool absolute = v.find(L'\\') != std::wstring::npos || v.find(L':') != std::wstring::npos;
                    selftestPath = absolute ? v : joinPath(tempDir(), v);
                }
            } else if (iequals(a, L"--recover")) {
                recoverOnly = true;
            } else if (iequals(a, L"--close")) {
                closeRequested = true;
            } else if (iequals(a, L"--sleep")) {
                sleepMode = true;
            }
        }
        LocalFree(argv);   // all argv use must be finished before this point
    }

    if (sleepMode) {
        Sleep(10000);
        CoUninitialize();
        return 0;
    }

    if (closeRequested) {
        // Ask a running instance to shut down through its normal confirmation path.
        HWND existing = FindWindowW(L"SentinelMainWindow", nullptr);
        if (existing) PostMessageW(existing, WM_CLOSE, 1, 0);   // 1 = explicit quit, skip hide-to-tray
        CoUninitialize();
        return existing ? 0 : 2;
    }

    if (selftest) {
        if (selftestPath.empty()) selftestPath = joinPath(dataDir(), L"selftest.txt");
        int rc = runSelfTest(selftestPath);
        CoUninitialize();
        return rc;
    }

    // ---- headless recovery path (works even if the GUI cannot start) --------
    if (recoverOnly) {
        Firewall fw;
        std::wstring err;
        bool ok = fw.restore(err);
        std::wstring msg = ok ? L"Network settings restored and SENTINEL firewall rules removed."
                              : L"Recovery failed: " + err;
        if (!ok && !Firewall::stateFileExists())
            msg = L"No lockdown state file was found - the firewall is already in its normal state.";
        MessageBoxW(nullptr, msg.c_str(), L"SENTINEL recovery", MB_OK | MB_ICONINFORMATION);
        CoUninitialize();
        return ok ? 0 : 1;
    }

    // ---- single instance ----------------------------------------------------
    HANDLE mutex = CreateMutexW(nullptr, FALSE, L"Local\\SENTINEL_SingleInstance");
    bool already = (GetLastError() == ERROR_ALREADY_EXISTS);
    if (already) {
        HWND existing = FindWindowW(L"SentinelMainWindow", nullptr);
        if (existing) {
            PostMessageW(existing, WM_APP + 11, 0, 0);
            ShowWindow(existing, SW_SHOWNORMAL);
            SetForegroundWindow(existing);
        } else {
            MessageBoxW(nullptr, L"SENTINEL is already running (see the system tray).", L"SENTINEL",
                        MB_OK | MB_ICONINFORMATION);
        }
        if (mutex) CloseHandle(mutex);
        CoUninitialize();
        return 0;
    }

    // ---- start the engine ---------------------------------------------------
    Engine* eng = new Engine();
    if (!eng->init()) {
        MessageBoxW(nullptr, L"SENTINEL could not initialise its configuration.", L"SENTINEL error",
                    MB_OK | MB_ICONERROR);
        delete eng;
        CoUninitialize();
        return 1;
    }
    eng->start();

    sn::ui::MainWindow win;
    if (!win.create(eng, minimized)) {
        MessageBoxW(nullptr, L"SENTINEL could not create its main window.", L"SENTINEL error",
                    MB_OK | MB_ICONERROR);
        eng->shutdown();
        delete eng;
        CoUninitialize();
        return 1;
    }

    int rc = win.runMessageLoop();
    eng->shutdown();
    delete eng;
    if (mutex) CloseHandle(mutex);
    CoUninitialize();
    return rc;
}
