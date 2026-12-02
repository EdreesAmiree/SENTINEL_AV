// SENTINEL - Ransomware Protection and Network Monitor pages
#include "pages.h"
#include <algorithm>
#include <shellapi.h>

namespace sn::ui {

// ===========================================================================
// Ransomware Protection
// ===========================================================================
enum {
    kRanTable = 3100,
    kRanAdd = 3001,
    kRanRemove,
    kRanRefresh,
    kRanOpenEvidence,
    kRanSensitivity,
};

struct RansomPage : Page {
    HWND table = nullptr, bAdd = nullptr, bRemove = nullptr, bRefresh = nullptr, bEvidence = nullptr,
         bSens = nullptr;
    std::vector<std::wstring> dirs;
    RansomStatus st;
    RECT cards[3]{}, tableRc{}, infoRc{};

    const wchar_t* title() const override { return kPageTitles[kRansomware]; }
    const wchar_t* subtitle() const override { return kPageSubtitles[kRansomware]; }
    void onShow() override { tick(); }

    void build() override {
        std::vector<Column> cols = { { L"Protected directory", 60, 320 }, { L"Status", 20, 110 },
                                     { L"Monitoring", 20, 110 } };
        table = createTable(hwnd, kRanTable, cols);
        bSens = theme::makeButton(hwnd, kRanSensitivity, L"Sensitivity: medium", theme::kBtnGhost, theme::px(150),
                                  theme::px(26));
        bAdd = theme::makeButton(hwnd, kRanAdd, L"Add folder", theme::kBtnPrimary, theme::px(100), theme::px(26));
        bRemove = theme::makeButton(hwnd, kRanRemove, L"Remove", theme::kBtnNormal, theme::px(86), theme::px(26));
        bEvidence = theme::makeButton(hwnd, kRanOpenEvidence, L"Evidence folder", theme::kBtnGhost, theme::px(120),
                                      theme::px(26));
        bRefresh = theme::makeButton(hwnd, kRanRefresh, L"Refresh", theme::kBtnNormal, theme::px(86), theme::px(26));
    }

    void layout(const RECT& c) override {
        int pad = theme::px(16), gap = theme::px(12);
        int m = pad;
        int w = c.right - c.left - 2 * pad;
        int cardW = (w - 2 * gap) / 3;
        int cardH = theme::px(84);
        for (int i = 0; i < 3; ++i) {
            cards[i] = { m + i * (cardW + gap), m, m + i * (cardW + gap) + cardW, m + cardH };
        }
        int top = cards[0].bottom + gap;
        int x = c.right - pad;
        HWND btns[] = { bRefresh, bEvidence, bRemove, bAdd };
        for (HWND b : btns) {
            RECT br;
            GetWindowRect(b, &br);
            int bw = br.right - br.left, bh = br.bottom - br.top;
            x -= bw;
            MoveWindow(b, x, top, bw, bh, TRUE);
            x -= theme::px(8);
        }
        MoveWindow(bSens, pad, top, theme::px(150), theme::px(26), TRUE);

        int tableTop = top + theme::px(34);
        int infoH = theme::px(112);
        tableRc = { pad, tableTop, c.right - pad, c.bottom - pad - infoH };
        tableLayout(table, tableRc);
        infoRc = { pad, c.bottom - pad - infoH + theme::px(8), c.right - pad, c.bottom - pad };
    }

    void tick() override {
        st = eng->ransom().status();
        dirs = eng->config().protectedDirs;
        std::vector<std::vector<std::wstring>> rows;
        std::vector<int> sev;
        auto activeDirs = eng->ransom().dirs();
        for (auto& d : dirs) {
            bool active = std::find(activeDirs.begin(), activeDirs.end(), d) != activeDirs.end();
            bool exists = dirExists(d);
            rows.push_back({ d, exists ? (active ? L"watching" : L"not watched") : L"missing",
                             exists ? (active ? L"active" : L"inactive") : L"-" });
            sev.push_back(exists ? (active ? 0 : 2) : 2);
        }
        tableSetRows(table, rows, sev);

        int w = eng->config().ransomWriteThreshold();
        const wchar_t* name = w >= 400 ? L"low" : (w >= 180 ? L"medium" : L"high");
        SetWindowTextW(bSens, (L"Sensitivity: " + std::wstring(name)).c_str());
        invalidate();
    }

    void paint(HDC dc, const RECT& c) override {
        (void)c;
        auto drawCard = [&](RECT r, const wchar_t* t, const std::wstring& v, const std::wstring& sub,
                            COLORREF col) {
            RECT inner = card(dc, r, t, theme::text());
            RECT vr{ inner.left, inner.top, inner.right, inner.top + theme::px(28) };
            theme::label(dc, v, vr, theme::text(), theme::huge(), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            RECT sr{ inner.left, vr.bottom, inner.right, inner.bottom };
            theme::label(dc, sub, sr, theme::dim(), theme::smallFont(), DT_LEFT | DT_TOP | DT_SINGLELINE);
        };
        drawCard(cards[0], L"DIRECTORIES WATCHED", wfmt(L"%d", st.watchersActive),
                 wfmt(L"%d configured, %d canary file(s)", (int)dirs.size(), st.canaries), theme::purple());
        drawCard(cards[1], L"EVENTS IN WINDOW", wfmt(L"%d", st.eventsInWindow),
                 wfmt(L"%d writes, %d renames, %d deletes, %d new ext", st.writes, st.renames, st.deletes,
                      st.newExt),
                 theme::accent());
        drawCard(cards[2], L"CURRENT RATE", wfmt(L"%.1f/s", st.ratePerSec),
                 st.lastEvent ? L"last activity " + fmtRelative(st.lastEvent) : L"no file activity seen",
                 theme::green());

        RECT inner = card(dc, infoRc, L"DETECTION & CONTAINMENT", theme::text());
        std::wstring line1 = wfmt(
            L"Thresholds per %d s window: %d writes / %d renames / %d deletions. Exceeding one raises an alert, "
            L"two or more raise a critical alert.",
            eng->config().ransomWindowSec(), eng->config().ransomWriteThreshold(),
            eng->config().ransomRenameThreshold(), eng->config().ransomDeleteThreshold());
        std::wstring line2 = eng->config().autoContain()
                                 ? L"Auto-containment: ON - a non-signed high-write process is suspended when rapid "
                                   L"activity is detected (attribution is heuristic)."
                                 : L"Auto-containment: OFF - SENTINEL alerts only; you decide what to contain.";
        std::wstring line3 = st.lastAlert
                                 ? L"Last alert " + fmtRelative(st.lastAlert) + L": " + st.lastAlertText
                                 : L"No ransomware alert has been raised on this machine.";
        int lh = theme::px(20);
        RECT r1{ inner.left, inner.top, inner.right, inner.top + lh };
        theme::label(dc, line1, r1, theme::text(), theme::body(), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        RECT r2{ inner.left, r1.bottom, inner.right, r1.bottom + lh };
        theme::label(dc, line2, r2, theme::dim(), theme::body(), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        RECT r3{ inner.left, r2.bottom, inner.right, inner.bottom };
        theme::label(dc, line3, r3, st.lastAlert ? theme::amber() : theme::dim(), theme::smallFont(),
                     DT_LEFT | DT_TOP | DT_WORDBREAK);
    }

    bool onCommand(int id, int code) override {
        (void)code;
        switch (id) {
            case kRanAdd: {
                std::wstring dir;
                if (!pickFolder(hwnd, dir)) return true;
                auto& v = eng->config().protectedDirs;
                if (std::find(v.begin(), v.end(), dir) != v.end()) {
                    info(hwnd, L"That directory is already protected.");
                    return true;
                }
                v.push_back(dir);
                eng->applySettings();
                tick();
                return true;
            }
            case kRanRemove: {
                int idx = tableSelectedIndex(table);
                if (idx < 0 || idx >= (int)dirs.size()) {
                    info(hwnd, L"Select a protected directory first.");
                    return true;
                }
                if (confirm(hwnd, L"Stop protecting:\n\n" + dirs[idx] +
                                      L"\n\nNo files are changed; only monitoring stops.") != IDYES)
                    return true;
                auto& v = eng->config().protectedDirs;
                v.erase(v.begin() + idx);
                eng->applySettings();
                tick();
                return true;
            }
            case kRanRefresh:
                tick();
                return true;
            case kRanOpenEvidence: {
                std::wstring dir = joinPath(dataDir(), L"forensics");
                makeDirs(dir);
                ShellExecuteW(hwnd, L"open", dir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                return true;
            }
            case kRanSensitivity: {
                int w = eng->config().ransomWriteThreshold();
                auto& cfg = eng->config();
                if (w >= 400) {   // low -> medium
                    cfg.set(L"ransom_write_threshold", 180);
                    cfg.set(L"ransom_rename_threshold", 70);
                    cfg.set(L"ransom_delete_threshold", 60);
                } else if (w >= 180) {   // medium -> high
                    cfg.set(L"ransom_write_threshold", 80);
                    cfg.set(L"ransom_rename_threshold", 30);
                    cfg.set(L"ransom_delete_threshold", 25);
                } else {   // high -> low
                    cfg.set(L"ransom_write_threshold", 400);
                    cfg.set(L"ransom_rename_threshold", 150);
                    cfg.set(L"ransom_delete_threshold", 120);
                }
                eng->applySettings();
                tick();
                return true;
            }
            default: return false;
        }
    }
};

std::unique_ptr<Page> makeRansomware(Engine* eng) {
    auto p = std::make_unique<RansomPage>();
    p->eng = eng;
    return p;
}

// ===========================================================================
// Network Monitor
// ===========================================================================
enum {
    kNetTable = 4100,
    kNetRefresh = 4001,
    kNetBlock,
    kNetTerminate,
    kNetInspect,
};

struct NetworkPage : Page {
    HWND table = nullptr, bRefresh = nullptr, bBlock = nullptr, bTerm = nullptr, bInspect = nullptr;
    std::vector<NetConn> cached;
    RECT tableRc{};

    const wchar_t* title() const override { return kPageTitles[kNetwork]; }
    const wchar_t* subtitle() const override { return kPageSubtitles[kNetwork]; }
    void onShow() override { tick(); }

    void build() override {
        std::vector<Column> cols = {
            { L"Proto", 6, 50 }, { L"Local endpoint", 22, 150 }, { L"Remote endpoint", 22, 150 },
            { L"State", 11, 90 },  { L"Process", 16, 100 },      { L"PID", 6, 48 },
            { L"Risk", 5, 40 },    { L"Notes", 30, 140 },
        };
        table = createTable(hwnd, kNetTable, cols);
        bRefresh = theme::makeButton(hwnd, kNetRefresh, L"Refresh", theme::kBtnNormal, theme::px(86), theme::px(26));
        bInspect = theme::makeButton(hwnd, kNetInspect, L"Inspect", theme::kBtnGhost, theme::px(86), theme::px(26));
        bBlock = theme::makeButton(hwnd, kNetBlock, L"Block remote IP", theme::kBtnDanger, theme::px(130),
                                   theme::px(26));
        bTerm = theme::makeButton(hwnd, kNetTerminate, L"Terminate process", theme::kBtnNormal, theme::px(140),
                                  theme::px(26));
    }

    void layout(const RECT& c) override {
        int pad = theme::px(16);
        int top = pad, x = c.right - pad;
        HWND btns[] = { bTerm, bBlock, bInspect, bRefresh };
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
        cached = eng->net().snapshot();
        std::vector<std::vector<std::wstring>> rows;
        std::vector<int> sev;
        for (auto& n : cached) {
            wchar_t pid[24], risk[16];
            swprintf(pid, 24, L"%lu", n.pid);
            swprintf(risk, 16, L"%d", n.risk);
            rows.push_back({ n.proto, n.local, n.remote, n.state, n.proc, pid, risk, n.note });
            sev.push_back(n.risk >= 25 ? 2 : (n.risk >= 10 ? 1 : 0));
        }
        tableSetRows(table, rows, sev);
        invalidate();
    }

    static std::wstring ipOf(const std::wstring& endpoint) {
        if (endpoint.empty()) return L"";
        std::wstring e = endpoint;
        if (e[0] == L'[') {
            size_t close = e.find(L']');
            if (close != std::wstring::npos) return e.substr(1, close - 1);
        }
        size_t colon = e.find_last_of(L':');
        return colon == std::wstring::npos ? e : e.substr(0, colon);
    }

    bool onCommand(int id, int code) override {
        (void)code;
        int idx = tableSelectedIndex(table);
        if (id == kNetRefresh) {
            tick();
            return true;
        }
        if (idx < 0 || idx >= (int)cached.size()) {
            info(hwnd, L"Select a connection first.");
            return true;
        }
        auto n = cached[idx];
        switch (id) {
            case kNetInspect: {
                std::wstring msg;
                msg += L"Protocol:   " + n.proto + L"\n";
                msg += L"Local:      " + n.local + L"\n";
                msg += L"Remote:     " + n.remote + L"\n";
                msg += L"State:      " + n.state + L"\n";
                msg += wfmt(L"Owning PID: %lu (%s)\n", n.pid, n.proc.c_str());
                msg += wfmt(L"Risk score: %d\n", n.risk);
                msg += L"Notes:      " + (n.note.empty() ? L"none" : n.note) + L"\n\n";
                msg += L"Remote-access software is not treated as malicious by itself; it is flagged so you can "
                       L"confirm it is something you installed.";
                info(hwnd, msg, L"Connection details");
                return true;
            }
            case kNetBlock: {
                std::wstring ip = ipOf(n.remote);
                if (ip.empty() || ip == L"*") {
                    warn(hwnd, L"This endpoint has no remote address to block.");
                    return true;
                }
                if (confirm(hwnd, L"Add an outbound Windows Firewall block rule for:\n\n" + ip +
                                      L"\n\nRule group: SENTINEL. Remove it later from Settings or by releasing "
                                      L"the lockdown.") != IDYES)
                    return true;
                std::wstring err, ruleName;
                if (eng->firewall().blockRemote(ip, err, ruleName)) {
                    eng->raise(Sev::Alert, L"network", L"Remote host blocked",
                               L"Outbound traffic to " + ip + L" is now blocked by firewall rule " + ruleName + L".",
                               true);
                    info(hwnd, L"Blocked " + ip);
                } else {
                    warn(hwnd, L"Could not create the firewall rule:\n\n" + err);
                }
                return true;
            }
            case kNetTerminate: {
                if (n.pid == 0) {
                    warn(hwnd, L"This endpoint has no owning process (kernel/system).");
                    return true;
                }
                ProcInfo p = eng->procs().find(n.pid);
                if (ProcessMonitor::isProtected(n.pid, p.name.empty() ? n.proc : p.name)) {
                    warn(hwnd, L"Refused: this is a protected system process.");
                    return true;
                }
                if (confirm(hwnd, L"Terminate " + n.proc + wfmt(L" (PID %lu)?", n.pid)) != IDYES) return true;
                std::wstring err;
                if (!eng->terminatePid(n.pid, err)) warn(hwnd, err);
                tick();
                return true;
            }
            default: return false;
        }
    }

    void paint(HDC dc, const RECT& c) override {
        int pad = theme::px(16);
        RECT info{ pad, pad, c.right - pad - theme::px(560), pad + theme::px(34) };
        int ext = 0, listen = 0;
        for (auto& n : cached) {
            if (n.external) ++ext;
            if (n.state == L"LISTEN") ++listen;
        }
        std::wstring s = wfmt(L"%zu endpoints - %d established outbound, %d listening", cached.size(), ext, listen);
        theme::label(dc, s, info, theme::dim(), theme::smallFont(), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }
};

std::unique_ptr<Page> makeNetwork(Engine* eng) {
    auto p = std::make_unique<NetworkPage>();
    p->eng = eng;
    return p;
}

} // namespace sn::ui
