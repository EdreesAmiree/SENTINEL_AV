// SENTINEL - Dashboard and Process Monitor pages
#include "pages.h"
#include <algorithm>

namespace sn::ui {

// ===========================================================================
// Dashboard
// ===========================================================================
struct DashboardPage : Page {
    Engine::Stats st;
    std::vector<AlertRecord> recent;
    RECT cards[6]{};
    RECT modulesRc{}, alertsRc{};

    const wchar_t* title() const override { return kPageTitles[kDashboard]; }
    const wchar_t* subtitle() const override { return kPageSubtitles[kDashboard]; }
    void onShow() override { tick(); }

    void tick() override {
        st = eng->stats();
        recent = eng->alerts();
        if (recent.size() > 5) recent.resize(5);
        invalidate();
    }

    void layout(const RECT& c) override {
        int m = theme::px(16);
        int gap = theme::px(12);
        int w = c.right - c.left - 2 * m;
        int cardW = (w - 2 * gap) / 3;
        int cardH = theme::px(86);
        for (int i = 0; i < 3; ++i) {
            cards[i].left = m + i * (cardW + gap);
            cards[i].right = cards[i].left + cardW;
            cards[i].top = m;
            cards[i].bottom = m + cardH;
            cards[3 + i] = cards[i];
            cards[3 + i].top += cardH + gap;
            cards[3 + i].bottom += cardH + gap;
        }
        int top = cards[3].bottom + gap;
        int h = c.bottom - m - top;
        if (h < theme::px(120)) h = theme::px(120);
        int leftW = w * 45 / 100;
        modulesRc = { m, top, m + leftW, top + h };
        alertsRc = { m + leftW + gap, top, m + w, top + h };
    }

    void drawCard(HDC dc, RECT r, const wchar_t* title, const std::wstring& value, const std::wstring& sub,
                  COLORREF accentCol, int sev) {
        RECT inner = card(dc, r, title, accentCol);
        RECT vr = inner;
        vr.top = inner.top + theme::px(2);
        vr.bottom = vr.top + theme::px(30);
        theme::label(dc, value, vr, sev > 0 ? theme::amber() : theme::text(), theme::huge(),
                     DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        RECT sr = inner;
        sr.top = vr.bottom;
        sr.bottom = inner.bottom;
        theme::label(dc, sub, sr, theme::dim(), theme::smallFont(), DT_LEFT | DT_TOP | DT_WORDBREAK);
    }

    void paint(HDC dc, const RECT& c) override {
        bool paused = eng->protectionPaused();
        (void)paused;

        wchar_t buf[128];
        // 1. protection
        bool admin = st.lockdown.networkIsolated;
        std::wstring prot = eng->protectionPaused() ? L"PAUSED" : (st.ransom.watchersActive > 0 ? L"ACTIVE" : L"DEGRADED");
        drawCard(dc, cards[0], L"PROTECTION", prot,
                 eng->elevated() ? L"Administrator rights" : L"Standard user - limited actions",
                 prot == L"ACTIVE" ? theme::green() : theme::amber(), prot == L"ACTIVE" ? 0 : 2);
        (void)admin;

        // 2. processes
        swprintf(buf, 128, L"%zu", st.processCount);
        drawCard(dc, cards[1], L"MONITORED PROCESSES", buf,
                 wfmt(L"%zu above the risk threshold of %d", st.highRiskProcesses, eng->config().riskAlertThreshold()),
                 theme::accent(), 0);

        // 3. alerts
        swprintf(buf, 128, L"%zu", eng->alertCount());
        drawCard(dc, cards[2], L"ACTIVE ALERTS", buf, wfmt(L"%zu warning+ events in the last 24h", st.alerts24h),
                 theme::red(), eng->alertCount() > 0 ? 2 : 0);

        // 4. protected dirs
        swprintf(buf, 128, L"%d", st.protectedDirs);
        drawCard(dc, cards[3], L"PROTECTED DIRECTORIES", buf,
                 wfmt(L"%d watcher(s), %d file events in window", st.ransom.watchersActive, st.ransom.eventsInWindow),
                 theme::purple(), 0);

        // 5. network
        swprintf(buf, 128, L"%zu", st.connectionCount);
        drawCard(dc, cards[4], L"NETWORK ENDPOINTS", buf,
                 wfmt(L"%d outbound established, %d listening", st.establishedExternal, st.listening),
                 theme::accent(), 0);

        // 6. last event
        drawCard(dc, cards[5], L"LAST SECURITY EVENT",
                 st.lastEvent ? fmtRelative(st.lastEvent) : std::wstring(L"none"),
                 st.lastEventTitle.empty() ? L"No events recorded yet" : st.lastEventTitle, theme::green(), 0);

        // ---- module status ---------------------------------------------------
        RECT mi = card(dc, modulesRc, L"PROTECTION MODULES", theme::text());
        struct Row { const wchar_t* name; bool ok; std::wstring detail; };
        std::vector<Row> rows;
        rows.push_back({ L"Process monitor", !eng->protectionPaused(),
                         wfmt(L"%zu tracked, %d ms interval", st.processCount, eng->config().procIntervalMs()) });
        rows.push_back({ L"Ransomware engine", st.ransom.watchersActive > 0,
                         wfmt(L"%d dir(s), %d canar%s, %.1f ev/s", st.ransom.watchersActive, st.ransom.canaries,
                              st.ransom.canaries == 1 ? L"y" : L"ies", st.ransom.ratePerSec) });
        rows.push_back({ L"Network monitor", eng->config().monitorNetwork(),
                         wfmt(L"%zu endpoints mapped to processes", st.connectionCount) });
        rows.push_back({ L"Windows Firewall", st.firewallOn,
                         st.lockdown.networkIsolated ? L"ISOLATION ACTIVE" : (st.firewallOn ? L"enabled" : L"disabled") });
        rows.push_back({ L"Event log", true, wfmt(L"%zu events persisted", st.totalEvents) });
        rows.push_back({ L"Elevation", eng->elevated(),
                         eng->elevated() ? L"full containment available" : L"suspend/terminate need admin" });

        int y = mi.top + theme::px(4);
        int rowH = theme::px(26);
        for (auto& r : rows) {
            if (y + rowH > mi.bottom) break;
            theme::dot(dc, mi.left + theme::px(5), y + rowH / 2, theme::px(4),
                       r.ok ? theme::green() : theme::amber());
            RECT nr{ mi.left + theme::px(16), y, mi.left + theme::px(150), y + rowH };
            theme::label(dc, r.name, nr, theme::text(), theme::body(), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            RECT dr{ mi.left + theme::px(152), y, mi.right, y + rowH };
            theme::label(dc, r.detail, dr, theme::dim(), theme::smallFont(), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            y += rowH;
        }

        // ---- recent alerts ---------------------------------------------------
        RECT ai = card(dc, alertsRc, L"RECENT ALERTS", theme::text());
        if (recent.empty()) {
            theme::label(dc, L"No alerts. SENTINEL is watching and everything looks quiet.",
                         ai, theme::dim(), theme::body(), DT_LEFT | DT_TOP | DT_WORDBREAK);
        } else {
            int ry = ai.top + theme::px(2);
            int rh = theme::px(38);
            for (auto& a : recent) {
                if (ry + rh > ai.bottom) break;
                int sev = (int)a.sev;
                theme::dot(dc, ai.left + theme::px(5), ry + theme::px(9), theme::px(4), sevColor(sev));
                RECT t1{ ai.left + theme::px(16), ry, ai.right - theme::px(60), ry + theme::px(18) };
                theme::label(dc, a.title, t1, theme::text(), theme::bodyBold(), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                RECT t2{ ai.right - theme::px(58), ry, ai.right, ry + theme::px(18) };
                theme::label(dc, fmtRelative(a.ts), t2, theme::muted(), theme::smallFont(),
                             DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
                RECT t3{ ai.left + theme::px(16), ry + theme::px(17), ai.right, ry + rh - 2 };
                theme::label(dc, a.detail, t3, theme::dim(), theme::smallFont(), DT_LEFT | DT_TOP | DT_SINGLELINE | DT_END_ELLIPSIS);
                ry += rh;
            }
        }
    }
};

std::unique_ptr<Page> makeDashboard(Engine* eng) {
    auto p = std::make_unique<DashboardPage>();
    p->eng = eng;
    return p;
}

// ===========================================================================
// Process Monitor
// ===========================================================================
enum {
    kProcTable = 2100,
    kProcSuspend = 2001,
    kProcResume,
    kProcTerminate,
    kProcDetails,
    kProcFilter,
};

struct ProcessPage : Page {
    HWND table = nullptr;
    HWND bSuspend = nullptr, bResume = nullptr, bTerminate = nullptr, bDetails = nullptr, bFilter = nullptr;
    std::vector<ProcInfo> cached;
    bool highRiskOnly = false;
    RECT tableRc{};

    const wchar_t* title() const override { return kPageTitles[kProcesses]; }
    const wchar_t* subtitle() const override { return kPageSubtitles[kProcesses]; }

    void build() override {
        std::vector<Column> cols = {
            { L"PID", 6, 50 },      { L"Process", 15, 125 }, { L"Parent", 8, 70 },
            { L"CPU %", 6, 50 },    { L"Working set", 9, 75 }, { L"Signature", 10, 75 },
            { L"Risk", 5, 40 },     { L"State", 10, 98 },      { L"Publisher / signer", 14, 100 },
            { L"Executable path", 23, 140 },
        };
        table = createTable(hwnd, kProcTable, cols);
        bFilter = theme::makeButton(hwnd, kProcFilter, L"Show: all processes", theme::kBtnGhost, theme::px(150),
                                    theme::px(26));
        bSuspend = theme::makeButton(hwnd, kProcSuspend, L"Suspend", theme::kBtnNormal, theme::px(86), theme::px(26));
        bResume = theme::makeButton(hwnd, kProcResume, L"Resume", theme::kBtnNormal, theme::px(86), theme::px(26));
        bTerminate = theme::makeButton(hwnd, kProcTerminate, L"Terminate", theme::kBtnDanger, theme::px(90),
                                       theme::px(26));
        bDetails = theme::makeButton(hwnd, kProcDetails, L"Inspect", theme::kBtnGhost, theme::px(86), theme::px(26));
    }

    void layout(const RECT& c) override {
        int pad = theme::px(16);
        int top = pad;
        int x = c.right - pad;
        HWND btns[] = { bDetails, bTerminate, bResume, bSuspend };
        for (HWND b : btns) {
            RECT br;
            GetWindowRect(b, &br);
            int w = br.right - br.left, h = br.bottom - br.top;
            x -= w;
            MoveWindow(b, x, top, w, h, TRUE);
            x -= theme::px(8);
        }
        MoveWindow(bFilter, pad, top, theme::px(150), theme::px(26), TRUE);
        int tableTop = top + theme::px(34);
        tableRc = { pad, tableTop, c.right - pad, c.bottom - pad };
        tableLayout(table, tableRc);
    }

    void tick() override {
        auto snap = eng->procs().snapshot();
        std::sort(snap.begin(), snap.end(), [](const ProcInfo& a, const ProcInfo& b) {
            if (a.risk != b.risk) return a.risk > b.risk;
            return a.cpu > b.cpu;
        });
        int thr = eng->config().riskAlertThreshold();
        cached.clear();
        std::vector<std::vector<std::wstring>> rows;
        std::vector<int> sev;
        for (auto& p : snap) {
            if (highRiskOnly && p.risk < thr) continue;
            cached.push_back(p);
            wchar_t cpu[32], ram[32], risk[16], pid[24], ppid[24];
            swprintf(cpu, 32, L"%.1f", p.cpu);
            wcscpy_s(ram, formatBytes(p.rss).c_str());
            swprintf(risk, 16, L"%d", p.risk);
            swprintf(pid, 24, L"%lu", p.pid);
            swprintf(ppid, 24, L"%lu", p.ppid);
            rows.push_back({ pid, p.name, ppid, cpu, ram, sigStateText(p.sig), risk,
                             p.suspended ? L"SUSPENDED" : L"",
                             p.signer.empty() ? L"-" : shortSig(p.signer), p.path });
            sev.push_back(p.suspended ? 1 : (p.risk >= thr ? 2 : (p.risk >= 40 ? 1 : 0)));
        }
        tableSetRows(table, rows, sev);
        SetWindowTextW(bFilter, (L"Show: " + std::wstring(highRiskOnly ? L"high risk" : L"all processes") +
                                 wfmt(L" (%zu)", cached.size())).c_str());
        invalidate();
    }

    void showDetails() {
        int idx = tableSelectedIndex(table);
        if (idx < 0 || idx >= (int)cached.size()) {
            info(hwnd, L"Select a process first.");
            return;
        }
        auto& p = cached[idx];
        std::wstring msg;
        msg += L"Process:      " + p.name + L"\n";
        msg += wfmt(L"PID / PPID:   %lu / %lu\n", p.pid, p.ppid);
        msg += L"Path:         " + (p.path.empty() ? L"(not readable)" : p.path) + L"\n";
        msg += L"Started:      " + p.startText() + L"\n";
        msg += wfmt(L"CPU / RAM:    %.1f %%  /  %s\n", p.cpu, formatBytes(p.rss).c_str());
        msg += L"Signature:    " + std::wstring(sigStateText(p.sig)) + L"\n";
        msg += L"Signer:       " + (p.signer.empty() ? L"-" : p.signer) + L"\n";
        msg += wfmt(L"Risk score:   %d / 100\n", p.risk);
        if (p.suspended) msg += L"State:        SUSPENDED by SENTINEL (all threads frozen; use Resume to release)\n";
        msg += L"Reasons:      " + (p.reasons.empty() ? L"none" : join(p.reasons, L"; ")) + L"\n";
        if (ProcessMonitor::isProtected(p.pid, p.name))
            msg += L"\nNOTE: this process is protected by SENTINEL (critical system component).\n";
        info(hwnd, msg, L"Process details");
    }

    bool onCommand(int id, int code) override {
        (void)code;
        switch (id) {
            case kProcFilter:
                highRiskOnly = !highRiskOnly;
                tick();
                return true;
            case kProcDetails:
                showDetails();
                return true;
            case kProcSuspend:
            case kProcResume:
            case kProcTerminate: {
                int idx = tableSelectedIndex(table);
                if (idx < 0 || idx >= (int)cached.size()) {
                    info(hwnd, L"Select a process first.");
                    return true;
                }
                auto p = cached[idx];
                std::wstring err;
                if (id == kProcSuspend) {
                    if (eng->suspendPid(p.pid, err)) tick();
                    else warn(hwnd, err);
                } else if (id == kProcResume) {
                    if (eng->resumePid(p.pid, err)) tick();
                    else warn(hwnd, err);
                } else {
                    if (ProcessMonitor::isProtected(p.pid, p.name)) {
                        warn(hwnd, L"Refused: " + p.name + L" is a protected system process.");
                        return true;
                    }
                    std::wstring q = L"Terminate " + p.name + wfmt(L" (PID %lu)?\n\nPath: ", p.pid) +
                                     (p.path.empty() ? L"(unknown)" : p.path) +
                                     L"\n\nUnsaved work in that process will be lost.";
                    if (confirm(hwnd, q) != IDYES) return true;
                    if (eng->terminatePid(p.pid, err)) tick();
                    else warn(hwnd, err);
                }
                return true;
            }
            default: return false;
        }
    }

    bool onNotify(NMHDR* hdr) override {
        if (hdr->idFrom == kProcTable && hdr->code == LVN_ITEMCHANGED) {
            invalidate();
            return true;
        }
        return false;
    }

    void paint(HDC dc, const RECT& c) override {
        (void)c;
        int pad = theme::px(16);
        RECT info{ pad + theme::px(158), pad, c.right - pad, pad + theme::px(34) };
        size_t susp = ProcessMonitor::suspendedCount();
        std::wstring s = wfmt(L"%zu process object%s tracked", cached.size(), cached.size() == 1 ? L"" : L"s");
        if (susp) s += wfmt(L" - %zu suspended by SENTINEL", susp);
        theme::label(dc, s, info, susp ? theme::amber() : theme::dim(), theme::smallFont(),
                     DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }
};

std::unique_ptr<Page> makeProcesses(Engine* eng) {
    auto p = std::make_unique<ProcessPage>();
    p->eng = eng;
    return p;
}

} // namespace sn::ui
