// SENTINEL - Startup Inspector, File Scanner, Security Events and Settings pages
#include "pages.h"
#include <algorithm>
#include <shellapi.h>

namespace sn::ui {

// ===========================================================================
// Startup Inspector
// ===========================================================================
enum { kStTable = 5100, kStRefresh = 5001, kStDisable, kStEnable, kStInspect };

struct StartupPage : Page {
    HWND table = nullptr, bRefresh = nullptr, bDisable = nullptr, bEnable = nullptr, bInspect = nullptr;
    std::vector<StartupEntry> cached;
    bool loaded = false;
    RECT tableRc{};

    const wchar_t* title() const override { return kPageTitles[kStartup]; }
    const wchar_t* subtitle() const override { return kPageSubtitles[kStartup]; }
    void onShow() override {
        if (eng->startupState() != 1) eng->refreshStartup(true);
        tick();
    }

    void build() override {
        std::vector<Column> cols = {
            { L"Location", 14, 120 }, { L"Name", 18, 110 }, { L"Publisher", 16, 110 },
            { L"Signature", 10, 80 }, { L"Enabled", 8, 60 },  { L"Risk", 5, 40 },
            { L"Command / binary", 30, 180 },
        };
        table = createTable(hwnd, kStTable, cols);
        bRefresh = theme::makeButton(hwnd, kStRefresh, L"Rescan", theme::kBtnPrimary, theme::px(86), theme::px(26));
        bInspect = theme::makeButton(hwnd, kStInspect, L"Inspect", theme::kBtnGhost, theme::px(86), theme::px(26));
        bDisable = theme::makeButton(hwnd, kStDisable, L"Disable", theme::kBtnNormal, theme::px(86), theme::px(26));
        bEnable = theme::makeButton(hwnd, kStEnable, L"Re-enable", theme::kBtnNormal, theme::px(96), theme::px(26));
    }

    void layout(const RECT& c) override {
        int pad = theme::px(16), top = pad, x = c.right - pad;
        HWND btns[] = { bEnable, bDisable, bInspect, bRefresh };
        for (HWND b : btns) {
            RECT br;
            GetWindowRect(b, &br);
            int w = br.right - br.left, h = br.bottom - br.top;
            x -= w;
            MoveWindow(b, x, top, w, h, TRUE);
            x -= theme::px(8);
        }
        tableRc = { pad, top + theme::px(34), c.right - pad, c.bottom - pad };
        tableLayout(table, tableRc);
    }

    void tick() override {
        int state = eng->startupState();
        if (state == 2 || (state == 0 && !loaded)) {
            cached = eng->startup().snapshot();
            if (!cached.empty()) loaded = true;
        }
        std::vector<std::vector<std::wstring>> rows;
        std::vector<int> sev;
        for (auto& e : cached) {
            wchar_t risk[16];
            swprintf(risk, 16, L"%d", e.risk);
            rows.push_back({ e.type, e.name, e.publisher, sigStateText(e.sig), e.enabled ? L"yes" : L"no", risk,
                             e.command });
            sev.push_back(e.risk >= 60 ? 2 : (e.risk >= 30 ? 1 : 0));
        }
        tableSetRows(table, rows, sev);
        invalidate();
    }

    bool onCommand(int id, int code) override {
        (void)code;
        if (id == kStRefresh) {
            eng->refreshStartup(true);
            tick();
            return true;
        }
        int idx = tableSelectedIndex(table);
        if (idx < 0 || idx >= (int)cached.size()) {
            info(hwnd, L"Select an entry first.");
            return true;
        }
        auto e = cached[idx];
        if (id == kStInspect) {
            std::wstring msg;
            msg += L"Location:  " + e.type + L"\n";
            msg += L"Name:      " + e.name + L"\n";
            msg += L"Command:   " + e.command + L"\n";
            msg += L"Binary:    " + (e.exePath.empty() ? L"(none)" : e.exePath) + L"\n";
            msg += L"Publisher: " + e.publisher + L"\n";
            msg += L"Signature: " + std::wstring(sigStateText(e.sig)) + L"\n";
            msg += std::wstring(L"Enabled:   ") + (e.enabled ? L"yes" : L"no") + L"\n";
            msg += wfmt(L"Risk:      %d\n", e.risk);
            msg += L"Identifier: " + e.id;
            info(hwnd, msg, L"Startup entry");
            return true;
        }
        if (id == kStDisable) {
            if (!e.enabled) {
                info(hwnd, L"That entry is already disabled.");
                return true;
            }
            std::wstring q = L"Disable this startup entry?\n\n" + e.type + L": " + e.name + L"\n" + e.command +
                             L"\n\nSENTINEL does not delete anything: Run-key values are moved to a backup key, "
                             L"startup files are moved to the SENTINEL data folder, and tasks/services are set to "
                             L"disabled.";
            if (confirm(hwnd, q) != IDYES) return true;
            std::wstring err;
            if (eng->startup().disable(e.id, err)) {
                eng->raise(Sev::Warn, L"startup", L"Startup entry disabled",
                           e.type + L" / " + e.name + L" (" + e.command + L")");
                eng->refreshStartup(true);
            } else {
                warn(hwnd, L"Could not disable the entry:\n\n" + err);
            }
            return true;
        }
        if (id == kStEnable) {
            std::wstring err;
            if (eng->startup().enable(e.id, err)) {
                eng->raise(Sev::Info, L"startup", L"Startup entry re-enabled", e.type + L" / " + e.name);
                eng->refreshStartup(true);
            } else {
                warn(hwnd, err);
            }
            return true;
        }
        return false;
    }

    void paint(HDC dc, const RECT& c) override {
        int pad = theme::px(16);
        RECT info{ pad, pad, c.right - pad - theme::px(400), pad + theme::px(34) };
        std::wstring s = eng->startupState() == 1 ? L"Scanning startup locations, tasks and services..."
                                                  : wfmt(L"%zu autostart entries", cached.size());
        theme::label(dc, s, info, theme::dim(), theme::smallFont(), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }
};

std::unique_ptr<Page> makeStartup(Engine* eng) {
    auto p = std::make_unique<StartupPage>();
    p->eng = eng;
    return p;
}

// ===========================================================================
// File Scanner
// ===========================================================================
enum { kScTable = 6100, kScFile = 6001, kScFolder, kScStop, kScClear, kScRecurse, kScDefender };

struct ScannerPage : Page {
    HWND table = nullptr, bFile = nullptr, bFolder = nullptr, bStop = nullptr, bClear = nullptr,
         bRecurse = nullptr, bDefender = nullptr;
    bool recurse = true;
    bool useDefender = false;
    Scanner::Progress prog;
    std::vector<ScanFinding> cached;
    RECT tableRc{}, progRc{};

    const wchar_t* title() const override { return kPageTitles[kScanner]; }
    const wchar_t* subtitle() const override { return kPageSubtitles[kScanner]; }
    void onShow() override { tick(); }

    void build() override {
        std::vector<Column> cols = {
            { L"File", 34, 200 }, { L"Size", 8, 60 }, { L"Verdict", 16, 130 },
            { L"Signature", 10, 80 }, { L"Defender", 9, 70 }, { L"SHA-256", 23, 200 },
        };
        table = createTable(hwnd, kScTable, cols);
        bFile = theme::makeButton(hwnd, kScFile, L"Scan file...", theme::kBtnPrimary, theme::px(100), theme::px(26));
        bFolder = theme::makeButton(hwnd, kScFolder, L"Scan folder...", theme::kBtnPrimary, theme::px(112),
                                    theme::px(26));
        bStop = theme::makeButton(hwnd, kScStop, L"Stop", theme::kBtnNormal, theme::px(70), theme::px(26));
        bClear = theme::makeButton(hwnd, kScClear, L"Clear", theme::kBtnGhost, theme::px(70), theme::px(26));
        bRecurse = theme::makeButton(hwnd, kScRecurse, L"Recurse: ON", theme::kBtnGhost, theme::px(112),
                                     theme::px(26));
        bDefender = theme::makeButton(hwnd, kScDefender, L"Defender: OFF", theme::kBtnGhost, theme::px(120),
                                      theme::px(26));
    }

    void layout(const RECT& c) override {
        int pad = theme::px(16), top = pad, x = c.right - pad;
        HWND btns[] = { bClear, bStop, bDefender, bRecurse, bFolder, bFile };
        for (HWND b : btns) {
            RECT br;
            GetWindowRect(b, &br);
            int w = br.right - br.left, h = br.bottom - br.top;
            x -= w;
            MoveWindow(b, x, top, w, h, TRUE);
            x -= theme::px(8);
        }
        progRc = { pad, top + theme::px(6), c.right - pad - theme::px(660), top + theme::px(22) };
        tableRc = { pad, top + theme::px(34), c.right - pad, c.bottom - pad };
        tableLayout(table, tableRc);
    }

    void tick() override {
        prog = eng->scanner().progress();
        auto all = eng->scanner().findings();
        if (all.size() > 400) all.resize(400);
        cached = all;
        std::vector<std::vector<std::wstring>> rows;
        std::vector<int> sev;
        for (auto& f : cached) {
            rows.push_back({ f.file, formatBytes(f.size), f.verdict, sigStateText(f.sig),
                             f.defender.empty() ? L"-" : f.defender, f.sha256 });
            sev.push_back(f.severity);
        }
        tableSetRows(table, rows, sev);
        SetWindowTextW(bRecurse, recurse ? L"Recurse: ON" : L"Recurse: OFF");
        SetWindowTextW(bDefender, useDefender ? L"Defender: ON" : L"Defender: OFF");
        EnableWindow(bStop, eng->scanner().busy());
        invalidate();
    }

    void startScan(const std::wstring& target) {
        if (eng->scanner().busy()) {
            warn(hwnd, L"A scan is already running.");
            return;
        }
        eng->hashDb().reload();
        eng->scanner().scan({ target }, recurse, useDefender, &eng->hashDb(), &eng->log());
        eng->raise(Sev::Info, L"scanner", L"Scan started", target);
        tick();
    }

    bool onCommand(int id, int code) override {
        (void)code;
        switch (id) {
            case kScFile: {
                std::wstring f;
                if (pickFile(hwnd, f, L"All files\0*.*\0Executables\0*.exe;*.dll;*.sys\0")) startScan(f);
                return true;
            }
            case kScFolder: {
                std::wstring d;
                if (pickFolder(hwnd, d)) startScan(d);
                return true;
            }
            case kScStop:
                eng->scanner().cancel();
                return true;
            case kScClear:
                eng->scanner().clearFindings();
                tick();
                return true;
            case kScRecurse:
                recurse = !recurse;
                tick();
                return true;
            case kScDefender: {
                if (!useDefender) {
                    std::wstring mp = Scanner::findDefender();
                    if (mp.empty()) {
                        warn(hwnd, L"Microsoft Defender's command-line scanner (MpCmdRun.exe) was not found on "
                                   L"this system. Defender integration stays off.");
                        return true;
                    }
                    useDefender = true;
                } else {
                    useDefender = false;
                }
                tick();
                return true;
            }
            default:
                if (id == kScTable) return false;
                return false;
        }
    }

    bool onNotify(NMHDR* hdr) override {
        if (hdr->idFrom == kScTable && hdr->code == NM_DBLCLK) {
            int idx = tableSelectedIndex(table);
            if (idx >= 0 && idx < (int)cached.size()) {
                auto& f = cached[idx];
                std::wstring msg = L"File:      " + f.file + L"\n";
                msg += wfmt(L"Size:      %s\n", formatBytes(f.size).c_str());
                msg += L"SHA-256:   " + f.sha256 + L"\n";
                msg += L"Signature: " + std::wstring(sigStateText(f.sig)) +
                       (f.signer.empty() ? L"" : L" (" + f.signer + L")") + L"\n";
                msg += L"Verdict:   " + f.verdict + L"\n";
                msg += L"Detail:    " + f.detail + L"\n";
                if (!f.defender.empty()) msg += L"Defender:  " + f.defender + L"\n";
                msg += L"\nA clean result only means the local checks found nothing; it is not proof of safety.";
                info(hwnd, msg, L"Scan result");
            }
            return true;
        }
        return false;
    }

    void paint(HDC dc, const RECT& c) override {
        (void)c;
        if (prog.scanned > 0 || eng->scanner().busy()) {
            theme::progressBar(dc, progRc, prog.done ? 1.0 : 0.35, eng->scanner().busy() ? theme::accent() : theme::green());
            RECT tr{ progRc.left, progRc.top - theme::px(2), progRc.right, progRc.bottom + theme::px(16) };
            std::wstring s = wfmt(L"%d files scanned, %d suspicious, %d malicious%s", prog.scanned, prog.suspicious,
                                  prog.malicious, prog.done ? L" (done)" : L"...");
            theme::label(dc, s, tr, theme::dim(), theme::smallFont(), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        }
    }
};

std::unique_ptr<Page> makeScanner(Engine* eng) {
    auto p = std::make_unique<ScannerPage>();
    p->eng = eng;
    return p;
}

// ===========================================================================
// Security Events
// ===========================================================================
enum { kEvTable = 7100, kEvRefresh = 7001, kEvClear, kEvFolder, kEvFilter };

struct EventsPage : Page {
    HWND table = nullptr, bRefresh = nullptr, bClear = nullptr, bFolder = nullptr, bFilter = nullptr;
    std::vector<Event> cached;
    bool warnOnly = false;
    RECT tableRc{};

    const wchar_t* title() const override { return kPageTitles[kEvents]; }
    const wchar_t* subtitle() const override { return kPageSubtitles[kEvents]; }
    void onShow() override { tick(); }

    void build() override {
        std::vector<Column> cols = {
            { L"Time", 14, 130 }, { L"Severity", 9, 80 }, { L"Module", 9, 80 },
            { L"Event", 26, 180 }, { L"Detail", 42, 260 },
        };
        table = createTable(hwnd, kEvTable, cols);
        bFilter = theme::makeButton(hwnd, kEvFilter, L"Show: all", theme::kBtnGhost, theme::px(140), theme::px(26));
        bRefresh = theme::makeButton(hwnd, kEvRefresh, L"Refresh", theme::kBtnNormal, theme::px(86), theme::px(26));
        bClear = theme::makeButton(hwnd, kEvClear, L"Clear log", theme::kBtnNormal, theme::px(96), theme::px(26));
        bFolder = theme::makeButton(hwnd, kEvFolder, L"Log folder", theme::kBtnGhost, theme::px(100), theme::px(26));
    }

    void layout(const RECT& c) override {
        int pad = theme::px(16), top = pad, x = c.right - pad;
        HWND btns[] = { bFolder, bClear, bRefresh };
        for (HWND b : btns) {
            RECT br;
            GetWindowRect(b, &br);
            int w = br.right - br.left, h = br.bottom - br.top;
            x -= w;
            MoveWindow(b, x, top, w, h, TRUE);
            x -= theme::px(8);
        }
        MoveWindow(bFilter, pad, top, theme::px(140), theme::px(26), TRUE);
        tableRc = { pad, top + theme::px(34), c.right - pad, c.bottom - pad };
        tableLayout(table, tableRc);
    }

    void tick() override {
        cached = eng->log().recent(600);
        std::vector<std::vector<std::wstring>> rows;
        std::vector<int> sev;
        for (auto& e : cached) {
            if (warnOnly && (int)e.sev < (int)Sev::Warn) continue;
            rows.push_back({ stampOf(e.ts), sevName(e.sev), e.module, e.title, e.detail });
            sev.push_back(e.sev == Sev::Critical ? 2 : (e.sev == Sev::Alert ? 1 : 0));
        }
        tableSetRows(table, rows, sev);
        SetWindowTextW(bFilter, warnOnly ? L"Show: warnings+" : L"Show: all");
        invalidate();
    }

    bool onCommand(int id, int code) override {
        (void)code;
        switch (id) {
            case kEvRefresh: tick(); return true;
            case kEvFilter: warnOnly = !warnOnly; tick(); return true;
            case kEvFolder: {
                ShellExecuteW(hwnd, L"open", dataDir().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                return true;
            }
            case kEvClear: {
                if (confirm(hwnd, L"Delete the entire security event log?\n\nThis removes the audit trail that "
                                   L"documents what SENTINEL detected and did. Consider keeping it.") != IDYES)
                    return true;
                eng->log().clearAll();
                eng->raise(Sev::Warn, L"events", L"Event log cleared",
                           L"The operator deleted the persisted security event log.");
                tick();
                return true;
            }
            default: return false;
        }
    }

    void paint(HDC dc, const RECT& c) override {
        (void)c;
    }
};

std::unique_ptr<Page> makeEvents(Engine* eng) {
    auto p = std::make_unique<EventsPage>();
    p->eng = eng;
    return p;
}

// ===========================================================================
// Settings
// ===========================================================================
enum { kSetApply = 8001, kSetElevate, kSetFolder, kSetFirewallRules };

struct SettingsPage : Page {
    HWND bApply = nullptr, bElevate = nullptr, bFolder = nullptr, bRules = nullptr;
    RECT rowRects[16]{};
    int rowCount = 0;
    RECT noteRc{};

    const wchar_t* title() const override { return kPageTitles[kSettings]; }
    const wchar_t* subtitle() const override { return kPageSubtitles[kSettings]; }
    void onShow() override { invalidate(); }

    void build() override {
        bApply = theme::makeButton(hwnd, kSetApply, L"Save && apply", theme::kBtnPrimary, theme::px(120),
                                   theme::px(28));
        bElevate = theme::makeButton(hwnd, kSetElevate, L"Restart as administrator", theme::kBtnNormal, theme::px(190),
                                    theme::px(28));
        bFolder = theme::makeButton(hwnd, kSetFolder, L"Open data folder", theme::kBtnGhost, theme::px(140),
                                    theme::px(28));
        bRules = theme::makeButton(hwnd, kSetFirewallRules, L"Remove SENTINEL firewall rules", theme::kBtnGhost,
                                   theme::px(220), theme::px(28));
    }

    int rowH() const { return theme::px(44); }

    void layout(const RECT& c) override {
        int pad = theme::px(16);
        int y = pad;
        rowCount = 0;
        for (int i = 0; i < 12; ++i) {
            rowRects[rowCount++] = { pad, y, c.right - pad, y + rowH() };
            y += rowH();
        }
        RECT br{ pad, y + theme::px(10), 0, 0 };
        HWND btns[] = { bApply, bElevate, bFolder, bRules };
        int widths[] = { 120, 190, 140, 220 };
        int x = pad;
        for (int i = 0; i < 4; ++i) {
            MoveWindow(btns[i], x, br.top, theme::px(widths[i]), theme::px(28), TRUE);
            x += theme::px(widths[i]) + theme::px(8);
        }
        noteRc = { pad, br.top + theme::px(44), c.right - pad, c.bottom - pad };
    }

    // --- row model -------------------------------------------------------
    struct RowState {
        std::wstring label;
        std::wstring value;
        bool on = false;
        bool isToggle = true;
    };

    RowState rowState(int i) {
        auto& cfg = eng->config();
        RowState r;
        switch (i) {
            case 0: r.label = L"Start with Windows"; r.on = eng->autostartEnabled(); break;
            case 1: r.label = L"Minimise to system tray"; r.on = cfg.minimizeToTray(); break;
            case 2: r.label = L"Close button hides to tray"; r.on = cfg.closeToTray(); break;
            case 3: r.label = L"Desktop notifications"; r.on = cfg.notifications(); break;
            case 4: r.label = L"Auto-contain on ransomware detection"; r.on = cfg.autoContain(); break;
            case 5: r.label = L"Armed termination during lockdown"; r.on = cfg.armedTerminate(); break;
            case 6: r.label = L"Canary files in protected folders"; r.on = cfg.canaryEnabled(); break;
            case 7: r.label = L"Network monitoring"; r.on = cfg.monitorNetwork(); break;
            case 8:
                r.label = L"Process poll interval";
                r.isToggle = false;
                r.value = wfmt(L"%d ms", cfg.procIntervalMs());
                break;
            case 9: {
                r.label = L"Lockdown auto-recovery";
                r.isToggle = false;
                int m = cfg.lockdownAutoRecoverMin();
                r.value = m == 0 ? L"disabled (manual only)" : wfmt(L"%d min", m);
                break;
            }
            case 10:
                r.label = L"Risk alert threshold";
                r.isToggle = false;
                r.value = wfmt(L"%d / 100", cfg.riskAlertThreshold());
                break;
            case 11: r.label = L"Pause all background monitoring"; r.on = eng->protectionPaused(); break;
            default: break;
        }
        return r;
    }

    void cycle(int i) {
        auto& cfg = eng->config();
        switch (i) {
            case 8: {
                int ms = cfg.procIntervalMs();
                int next = ms <= 1000 ? 2000 : ms <= 2000 ? 3000 : ms <= 3000 ? 5000 : ms <= 5000 ? 10000 : 1000;
                cfg.set(L"proc_interval_ms", next);
                break;
            }
            case 9: {
                int m = cfg.lockdownAutoRecoverMin();
                int next = m == 0 ? 5 : m == 5 ? 15 : m == 15 ? 30 : m == 30 ? 60 : 0;
                cfg.set(L"lockdown_auto_recover_min", next);
                break;
            }
            case 10: {
                int t = cfg.riskAlertThreshold();
                int next = t <= 50 ? 70 : t <= 70 ? 85 : 50;
                cfg.set(L"risk_alert_threshold", next);
                break;
            }
            default: break;
        }
        cfg.save();
    }

    void toggle(int i) {
        auto& cfg = eng->config();
        std::wstring err;
        switch (i) {
            case 0: {
                bool cur = eng->autostartEnabled();
                if (!eng->setAutostart(!cur, err)) warn(hwnd, err);
                break;
            }
            case 1: cfg.set(L"minimize_to_tray", !cfg.minimizeToTray()); cfg.save(); break;
            case 2: cfg.set(L"close_to_tray", !cfg.closeToTray()); cfg.save(); break;
            case 3: cfg.set(L"notifications", !cfg.notifications()); cfg.save(); break;
            case 4: cfg.set(L"auto_contain", !cfg.autoContain()); cfg.save(); break;
            case 5: cfg.set(L"armed_terminate", !cfg.armedTerminate()); cfg.save(); break;
            case 6:
                cfg.set(L"canary_enabled", !cfg.canaryEnabled());
                eng->applySettings();   // restarts watchers, creates/removes canaries
                break;
            case 7: cfg.set(L"monitor_network", !cfg.monitorNetwork()); eng->applySettings(); break;
            case 11: eng->setProtectionPaused(!eng->protectionPaused()); break;
            default: break;
        }
        invalidate();
    }

    bool onMouse(UINT msg, int x, int y) override {
        if (msg != WM_LBUTTONUP) return false;
        POINT pt{ x, y };
        for (int i = 0; i < rowCount; ++i) {
            if (PtInRect(&rowRects[i], pt)) {
                RowState st = rowState(i);
                if (st.isToggle) toggle(i);
                else cycle(i);
                invalidate();
                return true;
            }
        }
        return false;
    }

    bool onCommand(int id, int code) override {
        (void)code;
        switch (id) {
            case kSetApply:
                eng->applySettings();
                info(hwnd, L"Configuration saved to:\n\n" + eng->config().path());
                return true;
            case kSetElevate: {
                if (eng->elevated()) {
                    info(hwnd, L"SENTINEL is already running as administrator.");
                    return true;
                }
                if (confirm(hwnd, L"Restart SENTINEL with administrator rights?\n\nThis is needed for firewall "
                                   L"isolation, disabled services and terminating protected processes.") != IDYES)
                    return true;
                if (!relaunchElevated(L"--elevated")) warn(hwnd, L"Elevation was cancelled or failed.");
                else PostMessageW(GetParent(hwnd), WM_CLOSE, 0, 0);
                return true;
            }
            case kSetFolder:
                ShellExecuteW(hwnd, L"open", dataDir().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                return true;
            case kSetFirewallRules: {
                std::wstring err;
                if (eng->firewall().removeGroupRules(err)) {
                    eng->raise(Sev::Info, L"settings", L"SENTINEL firewall rules removed",
                               L"All rules in the SENTINEL group were deleted (network blocks and lockdown allow).");
                    info(hwnd, L"SENTINEL firewall rules were removed.");
                } else {
                    warn(hwnd, L"Could not remove rules:\n\n" + err);
                }
                return true;
            }
            default: return false;
        }
    }

    void paint(HDC dc, const RECT& c) override {
        (void)c;
        for (int i = 0; i < rowCount; ++i) {
            RECT r = rowRects[i];
            RECT bg = r;
            bg.bottom -= theme::px(4);
            theme::roundRect(dc, bg, theme::px(6), theme::panel(), theme::border());
            RowState st = rowState(i);
            RECT lr{ r.left + theme::px(14), r.top, r.right - theme::px(220), r.top + rowH() - theme::px(4) };
            theme::label(dc, st.label, lr, theme::text(), theme::body(), DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            if (st.isToggle) {
                int w = theme::px(44), h = theme::px(22);
                RECT sw{ r.right - theme::px(16) - w, r.top + (rowH() - theme::px(4) - h) / 2, 0, 0 };
                sw.right = sw.left + w;
                sw.bottom = sw.top + h;
                theme::roundRect(dc, sw, h / 2, st.on ? theme::green() : theme::panel2(),
                                 st.on ? theme::green() : theme::border());
                int knob = h - theme::px(6);
                int kx = st.on ? sw.right - theme::px(3) - knob : sw.left + theme::px(3);
                theme::dot(dc, kx + knob / 2, sw.top + h / 2, knob / 2, st.on ? RGB(255, 255, 255) : theme::dim());
            } else {
                RECT vr{ r.right - theme::px(210), r.top, r.right - theme::px(14), r.top + rowH() - theme::px(4) };
                theme::label(dc, st.value, vr, theme::accent(), theme::bodyBold(),
                             DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
            }
        }

        theme::labelTop(dc,
                        L"Notes\n"
                        L"- SENTINEL is not a registered antivirus and does not replace Microsoft Defender. It is a "
                        L"monitoring and containment companion.\n"
                        L"- File monitoring observes changes after they happen; only a kernel filter driver could block a "
                        L"write before it lands, and SENTINEL does not install one.\n"
                        L"- Firewall isolation, service changes and terminating protected processes require the "
                        L"administrator token.\n"
                        L"- Canary files are small inert text files named .sentinel_canary_*.txt inside protected "
                        L"folders; disable the option to remove them.\n"
                        L"- Settings are stored in " + eng->config().path(),
                        noteRc, theme::muted(), theme::smallFont(), DT_LEFT | DT_TOP | DT_WORDBREAK);
    }
};

std::unique_ptr<Page> makeSettings(Engine* eng) {
    auto p = std::make_unique<SettingsPage>();
    p->eng = eng;
    return p;
}

} // namespace sn::ui
