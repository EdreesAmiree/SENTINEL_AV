#include "mainwindow.h"
#include <shellapi.h>
#include <dwmapi.h>
#include <windowsx.h>

namespace sn::ui {

static const wchar_t* kClassName = L"SentinelMainWindow";
static const UINT WM_TRAYICON = WM_APP + 10;
static const UINT_PTR kTimerId = 1;

enum {
    kIdLockdown = 9001,
    kIdRecover = 9002,
    kTrayOpen = 9100,
    kTrayLockdown,
    kTrayRecover,
    kTrayExit,
};

bool MainWindow::create(Engine* eng, bool startHidden) {
    eng_ = eng;
    startHidden_ = startHidden;

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = nullptr;
    wc.lpszClassName = kClassName;
    wc.hIcon = (HICON)LoadImageW(GetModuleHandleW(nullptr), L"IDI_SENTINEL", IMAGE_ICON, 0, 0,
                                 LR_DEFAULTSIZE | LR_SHARED);
    wc.hIconSm = wc.hIcon;
    RegisterClassExW(&wc);

    iconLarge_ = (HICON)LoadImageW(GetModuleHandleW(nullptr), L"IDI_SENTINEL", IMAGE_ICON, 32, 32, LR_SHARED);
    iconSmall_ = (HICON)LoadImageW(GetModuleHandleW(nullptr), L"IDI_SENTINEL", IMAGE_ICON, 16, 16, LR_SHARED);
    if (!iconLarge_) iconLarge_ = LoadIconW(nullptr, IDI_APPLICATION);
    if (!iconSmall_) iconSmall_ = LoadIconW(nullptr, IDI_APPLICATION);

    int w = theme::px(1280), h = theme::px(820);
    hwnd_ = CreateWindowExW(0, kClassName, L"SENTINEL - Security & Emergency Defense",
                            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT, w, h, nullptr,
                            nullptr, GetModuleHandleW(nullptr), this);
    if (!hwnd_) return false;

    theme::setScaleFromWindow(hwnd_);
    theme::init();

    // Native dark title bar where supported.
    BOOL dark = TRUE;
    DwmSetWindowAttribute(hwnd_, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &dark, sizeof(dark));

    for (int i = 0; i < kPageCount; ++i) {
        pages_[i] = createPage(i, eng_, hwnd_);
        if (pages_[i] && pages_[i]->hwnd) ShowWindow(pages_[i]->hwnd, SW_HIDE);
    }

    bLockdown_ = theme::makeButton(hwnd_, kIdLockdown, L"EMERGENCY LOCKDOWN", theme::kBtnDanger, theme::px(196),
                                   theme::px(36));
    bRecover_ = theme::makeButton(hwnd_, kIdRecover, L"RECOVER NETWORK", theme::kBtnSuccess, theme::px(170),
                                  theme::px(36));
    ShowWindow(bRecover_, SW_HIDE);

    layout();
    switchPage(kDashboard);
    addTrayIcon();
    SetTimer(hwnd_, kTimerId, 1000, nullptr);

    if (startHidden_ && eng_->config().startWithWindows()) {
        // keep window hidden; tray notification explains how to open
        balloon(L"SENTINEL is running", L"Background protection is active. Click the tray icon to open.", NIIF_INFO);
    } else {
        show(SW_SHOWNORMAL);
    }
    return true;
}

void MainWindow::show(int cmd) {
    ShowWindow(hwnd_, cmd);
    if (cmd != SW_HIDE) {
        SetForegroundWindow(hwnd_);
        if (pages_[current_]) pages_[current_]->onShow();
    }
}

int MainWindow::runMessageLoop() {
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(hwnd_, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    return (int)msg.wParam;
}

// ---------------------------------------------------------------------------
int MainWindow::navHitTest(int x, int y) const {
    POINT p{ x, y };
    for (int i = 0; i < kPageCount; ++i)
        if (PtInRect(&navRects_[i], p)) return i;
    return -1;
}

void MainWindow::layout() {
    if (!hwnd_) return;
    RECT rc;
    GetClientRect(hwnd_, &rc);
    int sidebarW = theme::px(216);
    int topH = theme::px(68);

    sidebarRc_ = { 0, 0, sidebarW, rc.bottom };
    topBarRc_ = { sidebarW, 0, rc.right, topH };
    contentRc_ = { sidebarW, topH, rc.right, rc.bottom };

    int navTop = theme::px(96);
    int navItemH = theme::px(40);
    for (int i = 0; i < kPageCount; ++i) {
        navRects_[i] = { theme::px(12), navTop + i * navItemH, sidebarW - theme::px(12),
                         navTop + i * navItemH + navItemH - theme::px(4) };
    }

    // top bar buttons, right aligned
    int right = rc.right - theme::px(18);
    if (bLockdown_) {
        int bw = theme::px(196), bh = theme::px(36);
        MoveWindow(bLockdown_, right - bw, (topH - bh) / 2, bw, bh, TRUE);
        right -= bw + theme::px(10);
    }
    if (bRecover_) {
        int bw = theme::px(170), bh = theme::px(36);
        MoveWindow(bRecover_, right - bw, (topH - bh) / 2, bw, bh, TRUE);
        right -= bw + theme::px(10);
    }

    for (int i = 0; i < kPageCount; ++i) {
        if (pages_[i] && pages_[i]->hwnd)
            MoveWindow(pages_[i]->hwnd, contentRc_.left, contentRc_.top, contentRc_.right - contentRc_.left,
                       contentRc_.bottom - contentRc_.top, TRUE);
    }
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void MainWindow::updateButtons() {
    if (!eng_) return;
    auto st = eng_->lockdown().status();
    bool needRecover = st.networkIsolated || st.containedProcesses > 0 || st.pendingRecovery;
    static bool lastIso = false;
    if (needRecover != lastIso) {
        lastIso = needRecover;
        ShowWindow(bRecover_, needRecover ? SW_SHOW : SW_HIDE);
        if (bLockdown_) {
            SetWindowTextW(bLockdown_, st.networkIsolated ? L"LOCKDOWN ACTIVE" : L"EMERGENCY LOCKDOWN");
            InvalidateRect(bLockdown_, nullptr, TRUE);
        }
        layout();
    }
}

// ---------------------------------------------------------------------------
void MainWindow::paintSidebar(HDC dc) {
    RECT r = sidebarRc_;
    theme::fill(dc, r, theme::panel());
    RECT edge{ r.right - 1, r.top, r.right, r.bottom };
    theme::fill(dc, edge, theme::border());

    // logo
    int cx = theme::px(30), cy = theme::px(34);
    POINT shield[7] = {
        { cx - theme::px(11), cy - theme::px(13) }, { cx + theme::px(11), cy - theme::px(13) },
        { cx + theme::px(11), cy + theme::px(2) },   { cx + theme::px(6), cy + theme::px(11) },
        { cx, cy + theme::px(15) },                   { cx - theme::px(6), cy + theme::px(11) },
        { cx - theme::px(11), cy + theme::px(2) },
    };
    HBRUSH sb = CreateSolidBrush(theme::accent());
    HPEN sp = CreatePen(PS_SOLID, 1, theme::accent());
    HGDIOBJ ob = SelectObject(dc, sb);
    HGDIOBJ op = SelectObject(dc, sp);
    Polygon(dc, shield, 7);
    SelectObject(dc, ob);
    SelectObject(dc, op);
    DeleteObject(sb);
    DeleteObject(sp);
    // check mark inside the shield
    HPEN chk = CreatePen(PS_SOLID, theme::px(2), RGB(255, 255, 255));
    HGDIOBJ op2 = SelectObject(dc, chk);
    MoveToEx(dc, cx - theme::px(5), cy - theme::px(1), nullptr);
    LineTo(dc, cx - theme::px(1), cy + theme::px(4));
    LineTo(dc, cx + theme::px(6), cy - theme::px(6));
    SelectObject(dc, op2);
    DeleteObject(chk);

    RECT tr{ theme::px(52), theme::px(20), sidebarRc_.right, theme::px(44) };
    theme::label(dc, L"SENTINEL", tr, theme::text(), theme::h1(), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    RECT vr{ theme::px(52), theme::px(44), sidebarRc_.right, theme::px(60) };
    theme::label(dc, L"security & emergency", vr, theme::muted(), theme::smallFont(),
                 DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // nav items
    for (int i = 0; i < kPageCount; ++i) {
        RECT nr = navRects_[i];
        bool sel = (i == current_);
        bool hover = (i == hoverNav_);
        if (sel || hover) {
            theme::roundRect(dc, nr, theme::px(6), sel ? theme::panel2() : theme::panel(), theme::border(),
                             false);
        }
        if (sel) {
            RECT bar{ nr.left, nr.top + theme::px(6), nr.left + theme::px(3), nr.bottom - theme::px(6) };
            theme::fill(dc, bar, theme::accent());
        }
        COLORREF dotCol = theme::dim();
        switch (i) {
            case kDashboard: dotCol = theme::green(); break;
            case kProcesses: dotCol = theme::accent(); break;
            case kRansomware: dotCol = theme::purple(); break;
            case kNetwork: dotCol = theme::accent(); break;
            case kStartup: dotCol = theme::amber(); break;
            case kScanner: dotCol = theme::green(); break;
            case kEvents: dotCol = theme::red(); break;
            default: dotCol = theme::dim(); break;
        }
        theme::dot(dc, nr.left + theme::px(18), (nr.top + nr.bottom) / 2, theme::px(3),
                   sel ? dotCol : (hover ? theme::dim() : RGB(70, 82, 98)));
        RECT lr{ nr.left + theme::px(32), nr.top, nr.right - theme::px(6), nr.bottom };
        theme::label(dc, kPageNavTitles[i], lr, sel ? theme::text() : theme::dim(),
                     sel ? theme::bodyBold() : theme::body(), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    // footer: elevation + pause state
    int fy = sidebarRc_.bottom - theme::px(74);
    RECT fr{ theme::px(14), fy, sidebarRc_.right - theme::px(14), fy + theme::px(60) };
    theme::roundRect(dc, fr, theme::px(6), theme::panel2(), theme::border());
    bool admin = eng_->elevated();
    theme::dot(dc, fr.left + theme::px(12), fr.top + theme::px(16), theme::px(4),
               admin ? theme::green() : theme::amber());
    RECT l1{ fr.left + theme::px(24), fr.top + theme::px(6), fr.right - theme::px(8), fr.top + theme::px(28) };
    theme::label(dc, admin ? L"Administrator" : L"Standard user", l1, theme::text(), theme::smallFont(),
                 DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    RECT l2{ fr.left + theme::px(12), fr.top + theme::px(28), fr.right - theme::px(8), fr.top + theme::px(50) };
    std::wstring sub = eng_->protectionPaused() ? L"Monitoring paused" : L"Monitoring running";
    theme::label(dc, sub, l2, eng_->protectionPaused() ? theme::amber() : theme::dim(), theme::smallFont(),
                 DT_LEFT | DT_VCENTER | DT_SINGLELINE);
}

void MainWindow::paintTopBar(HDC dc) {
    RECT r = topBarRc_;
    theme::fill(dc, r, theme::bg());
    RECT line{ r.left, r.bottom - 1, r.right, r.bottom };
    theme::fill(dc, line, theme::border());

    auto st = eng_->lockdown().status();

    RECT tr{ r.left + theme::px(18), theme::px(10), r.right - theme::px(640), theme::px(38) };
    theme::label(dc, pages_[current_] ? pages_[current_]->title() : L"", tr, theme::text(), theme::h1(),
                 DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    RECT sr{ r.left + theme::px(18), theme::px(38), r.right - theme::px(640), theme::px(58) };
    theme::label(dc, pages_[current_] ? pages_[current_]->subtitle() : L"", sr, theme::dim(), theme::smallFont(),
                 DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // status pill
    std::wstring pillText;
    COLORREF pillCol = theme::green();
    if (st.networkIsolated || st.containedProcesses > 0) {
        pillText = L"LOCKDOWN ACTIVE";
        pillCol = theme::red();
    } else if (eng_->protectionPaused()) {
        pillText = L"MONITORING PAUSED";
        pillCol = theme::amber();
    } else if (!eng_->elevated()) {
        pillText = L"LIMITED RIGHTS";
        pillCol = theme::amber();
    } else {
        pillText = L"PROTECTION ACTIVE";
        pillCol = theme::green();
    }
    int pw = theme::textW(dc, pillText, theme::smallFont()) + theme::px(28);
    RECT pr{ r.right - theme::px(18) - theme::px(196) - theme::px(10) - (st.networkIsolated ? theme::px(180) : 0) - pw,
             (topBarRc_.bottom - theme::px(24)) / 2, 0, 0 };
    pr.right = pr.left + pw;
    pr.bottom = pr.top + theme::px(24);
    theme::pill(dc, pr, pillText, pillCol, theme::panel2());
    theme::dot(dc, pr.left + theme::px(10), (pr.top + pr.bottom) / 2, theme::px(3), pillCol);

    if (st.networkIsolated && st.autoRecoverAt > 0) {
        RECT ar{ pr.left, pr.bottom + theme::px(2), pr.right + theme::px(200), pr.bottom + theme::px(16) };
        theme::label(dc, L"auto-recovery at " + stampOf(st.autoRecoverAt), ar, theme::muted(), theme::smallFont(),
                     DT_LEFT | DT_TOP | DT_SINGLELINE);
    }
}

void MainWindow::paintAll(HDC dc, const RECT& rc) {
    theme::fill(dc, rc, theme::bg());
    paintSidebar(dc);
    paintTopBar(dc);
}

// ---------------------------------------------------------------------------
void MainWindow::switchPage(int kind) {
    if (kind < 0 || kind >= kPageCount) return;
    if (pages_[current_] && pages_[current_]->hwnd) ShowWindow(pages_[current_]->hwnd, SW_HIDE);
    current_ = kind;
    if (pages_[current_]) {
        if (pages_[current_]->hwnd) ShowWindow(pages_[current_]->hwnd, SW_SHOW);
        pages_[current_]->onShow();
    }
    layout();
}

void MainWindow::onTimer() {
    updateButtons();
    if (pages_[current_]) pages_[current_]->tick();

    std::vector<Notification> notes;
    if (eng_->drainNotifications(notes)) {
        bool doNotify = eng_->config().notifications();
        for (auto& n : notes) {
            if (!doNotify || !n.balloon) continue;
            balloon(n.title, n.detail, n.sev == Sev::Critical ? NIIF_ERROR
                                                     : n.sev == Sev::Alert ? NIIF_WARNING
                                                                           : NIIF_INFO);
            break;   // one balloon per tick keeps the UI calm
        }
    }
    InvalidateRect(hwnd_, &topBarRc_, FALSE);
}

// ---------------------------------------------------------------------------
void MainWindow::doLockdown() {
    auto st = eng_->lockdown().status();
    if (st.networkIsolated || st.pendingRecovery) {
        info(hwnd_, L"A lockdown is already active. Use RECOVER NETWORK to release it.");
        return;
    }
    std::wstring msg =
        L"EMERGENCY LOCKDOWN will immediately:\n\n"
        L"1. Set Windows Firewall to block ALL outbound traffic on every profile\n"
        L"   (only SENTINEL keeps network access; loopback is unaffected).\n"
        L"2. Suspend every process scoring above the risk threshold.\n"
        L"3. Write a forensic snapshot to the SENTINEL data folder.\n\n"
        L"Critical Windows processes are never touched. You can restore networking at any "
        L"time with RECOVER NETWORK, and automatic recovery will run after ";
    int mins = eng_->config().lockdownAutoRecoverMin();
    msg += mins > 0 ? wfmt(L"%d minutes", mins) : std::wstring(L"... (automatic recovery is disabled)");
    msg += L".\n\nProceed with lockdown?";
    if (confirm(hwnd_, msg) != IDYES) return;

    bool arm = eng_->config().armedTerminate();
    if (arm) {
        if (confirm(hwnd_, L"Armed termination is ENABLED.\n\nProcesses scoring 85+ will be TERMINATED "
                            L"instead of suspended, losing unsaved work.\n\nContinue?") != IDYES)
            arm = false;
    }

    std::wstring err;
    eng_->lockdown().engage(arm, {}, err);
    updateButtons();
    if (pages_[current_]) pages_[current_]->tick();
}

void MainWindow::doRecover() {
    auto st = eng_->lockdown().status();
    if (!st.networkIsolated && st.containedProcesses == 0) {
        info(hwnd_, L"No lockdown is active.");
        return;
    }
    if (confirm(hwnd_, L"Release the lockdown?\n\nFirewall profile settings will be restored to the values "
                        L"recorded before isolation, SENTINEL firewall rules removed, and suspended "
                        L"processes resumed.") != IDYES)
        return;
    std::wstring err;
    if (!eng_->lockdown().recover(err) && !err.empty()) warn(hwnd_, L"Recovery reported an issue:\n\n" + err);
    updateButtons();
    if (pages_[current_]) pages_[current_]->tick();
}

// ---------------------------------------------------------------------------
void MainWindow::addTrayIcon() {
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = hwnd_;
    nid.uID = 1;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = WM_TRAYICON;
    nid.hIcon = iconSmall_ ? iconSmall_ : LoadIconW(nullptr, IDI_APPLICATION);
    wcscpy_s(nid.szTip, L"SENTINEL - protection active");
    trayAdded_ = Shell_NotifyIconW(NIM_ADD, &nid) != FALSE;
    nid.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconW(NIM_SETVERSION, &nid);
}

void MainWindow::removeTrayIcon() {
    if (!trayAdded_) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = hwnd_;
    nid.uID = 1;
    Shell_NotifyIconW(NIM_DELETE, &nid);
    trayAdded_ = false;
}

void MainWindow::balloon(const std::wstring& title, const std::wstring& text, DWORD flags) {
    if (!trayAdded_) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = hwnd_;
    nid.uID = 1;
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = flags;
    wcsncpy_s(nid.szInfoTitle, title.c_str(), _TRUNCATE);
    wcsncpy_s(nid.szInfo, text.c_str(), _TRUNCATE);
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

void MainWindow::showTrayMenu() {
    POINT pt;
    GetCursorPos(&pt);
    HMENU m = CreatePopupMenu();
    auto st = eng_->lockdown().status();
    AppendMenuW(m, MF_STRING, kTrayOpen, L"Open SENTINEL");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING | (st.networkIsolated ? MF_GRAYED : 0), kTrayLockdown, L"Emergency lockdown");
    AppendMenuW(m, MF_STRING | (st.networkIsolated ? 0 : MF_GRAYED), kTrayRecover, L"Recover network");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING, kTrayExit, L"Exit");
    SetForegroundWindow(hwnd_);
    int cmd = (int)TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd_, nullptr);
    DestroyMenu(m);
    switch (cmd) {
        case kTrayOpen: show(SW_SHOWNORMAL); break;
        case kTrayLockdown: show(SW_SHOWNORMAL); doLockdown(); break;
        case kTrayRecover: show(SW_SHOWNORMAL); doRecover(); break;
        case kTrayExit: PostMessageW(hwnd_, WM_CLOSE, 1, 0); break;
        default: break;
    }
}

// ---------------------------------------------------------------------------
LRESULT CALLBACK MainWindow::WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    MainWindow* self = (MainWindow*)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    if (msg == WM_NCCREATE) {
        auto* cs = (CREATESTRUCTW*)lp;
        self = (MainWindow*)cs->lpCreateParams;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)self);
        if (self) self->hwnd_ = hwnd;
    }
    if (!self) return DefWindowProcW(hwnd, msg, wp, lp);
    return self->handle(msg, wp, lp);
}

LRESULT MainWindow::handle(UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_ERASEBKGND:
            return 1;

        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC dc = BeginPaint(hwnd_, &ps);
            RECT rc;
            GetClientRect(hwnd_, &rc);
            HDC mem = CreateCompatibleDC(dc);
            HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
            HGDIOBJ old = SelectObject(mem, bmp);
            paintAll(mem, rc);
            BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
            SelectObject(mem, old);
            DeleteObject(bmp);
            DeleteDC(mem);
            EndPaint(hwnd_, &ps);
            return 0;
        }

        case WM_SIZE:
            layout();
            return 0;

        case WM_GETMINMAXINFO: {
            auto* mmi = (MINMAXINFO*)lp;
            mmi->ptMinTrackSize.x = theme::px(1020);
            mmi->ptMinTrackSize.y = theme::px(660);
            return 0;
        }

        case WM_LBUTTONUP: {
            int idx = navHitTest(GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
            if (idx >= 0) {
                switchPage(idx);
                return 0;
            }
            break;
        }
        case WM_MOUSEMOVE: {
            int idx = navHitTest(GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
            if (idx != hoverNav_) {
                hoverNav_ = idx;
                RECT r = sidebarRc_;
                InvalidateRect(hwnd_, &r, FALSE);
                TRACKMOUSEEVENT tme{ sizeof(tme), TME_LEAVE, hwnd_, 0 };
                TrackMouseEvent(&tme);
            }
            return 0;
        }
        case WM_MOUSELEAVE:
            if (hoverNav_ != -1) {
                hoverNav_ = -1;
                InvalidateRect(hwnd_, &sidebarRc_, FALSE);
            }
            return 0;

        case WM_COMMAND: {
            int id = LOWORD(wp);
            if (id == kIdLockdown) { doLockdown(); return 0; }
            if (id == kIdRecover) { doRecover(); return 0; }
            break;
        }

        case WM_DRAWITEM:
            theme::paintButton((DRAWITEMSTRUCT*)lp);
            return TRUE;

        case WM_APP + 11:   // second instance asked us to come to the front
            show(SW_SHOWNORMAL);
            SetForegroundWindow(hwnd_);
            return 0;

        case WM_TIMER:
            if (wp == kTimerId) {
                onTimer();
                return 0;
            }
            break;

        case WM_TRAYICON: {
            UINT ev = LOWORD(lp);
            if (ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK) show(SW_SHOWNORMAL);
            else if (ev == WM_RBUTTONUP || ev == WM_CONTEXTMENU) showTrayMenu();
            else if (ev == NIN_BALLOONUSERCLICK) show(SW_SHOWNORMAL);
            return 0;
        }

        case WM_SYSCOMMAND:
            if ((wp & 0xFFF0) == SC_MINIMIZE && eng_->config().minimizeToTray()) {
                ShowWindow(hwnd_, SW_HIDE);
                return 0;
            }
            break;

        case WM_CLOSE: {
            bool forceQuit = wp == 1;
            eng_->raise(Sev::Info, L"core", L"Shutdown requested",
                        forceQuit ? L"explicit quit requested" : L"window close button");
            if (!forceQuit && eng_->config().closeToTray()) {
                ShowWindow(hwnd_, SW_HIDE);
                balloon(L"SENTINEL is still protecting you",
                        L"Monitoring continues in the background. Right-click the tray icon to exit.", NIIF_INFO);
                return 0;
            }
            if (confirm(hwnd_, L"Exit SENTINEL?\n\nBackground monitoring, ransomware protection and network "
                                L"monitoring will stop. If a lockdown is active it will be released.") != IDYES)
                return 0;
            quitting_ = true;
            DestroyWindow(hwnd_);
            return 0;
        }

        case WM_DESTROY:
            KillTimer(hwnd_, kTimerId);
            removeTrayIcon();
            PostQuitMessage(0);
            return 0;

        default: break;
    }
    return DefWindowProcW(hwnd_, msg, wp, lp);
}

} // namespace sn::ui
