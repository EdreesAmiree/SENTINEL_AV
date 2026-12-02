// SENTINEL - page window class, factory, shared helpers
#include "pages.h"
#include <windowsx.h>

namespace sn::ui {

const wchar_t* kPageTitles[] = {
    L"Dashboard", L"Process Monitor", L"Ransomware Protection", L"Network Monitor",
    L"Startup Inspector", L"File Scanner", L"Security Events", L"Settings",
};
const wchar_t* kPageNavTitles[] = {
    L"Dashboard", L"Processes", L"Ransomware", L"Network",
    L"Startup", L"Scanner", L"Events", L"Settings",
};
const wchar_t* kPageSubtitles[] = {
    L"Live security posture of this machine",
    L"Running processes, signatures and risk assessment",
    L"Behavioural monitoring of protected directories",
    L"TCP/UDP endpoints with process attribution",
    L"Autostart entries, scheduled tasks and services",
    L"SHA-256, signatures and optional Defender scan",
    L"Persistent audit trail of everything SENTINEL did",
    L"Monitoring, containment and integration options",
};

COLORREF sevColor(int sev) {
    switch (sev) {
        case 3: return theme::red();
        case 2: return theme::amber();
        case 1: return theme::accent();
        default: return theme::dim();
    }
}

std::wstring shortSig(const std::wstring& signer) {
    if (signer.empty()) return L"-";
    std::wstring s = signer;
    if (s.size() > 34) s = s.substr(0, 32) + L"...";
    return s;
}

static const wchar_t* kPageClass = L"SentinelPage";

static LRESULT CALLBACK PageProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    Page* page = (Page*)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    if (!page) return DefWindowProcW(hwnd, msg, wp, lp);

    switch (msg) {
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC dc = BeginPaint(hwnd, &ps);
            RECT rc;
            GetClientRect(hwnd, &rc);
            if (rc.right > 0 && rc.bottom > 0) {
                HDC mem = CreateCompatibleDC(dc);
                HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
                HGDIOBJ old = SelectObject(mem, bmp);
                theme::fill(mem, rc, theme::bg());
                page->paint(mem, rc);
                paintTableHeaders(mem, hwnd);   // custom header strips (native header hidden)
                BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
                SelectObject(mem, old);
                DeleteObject(bmp);
                DeleteDC(mem);
            }
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_SIZE: {
            RECT rc;
            GetClientRect(hwnd, &rc);
            page->layout(rc);
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        case WM_COMMAND:
            if (page->onCommand(LOWORD(wp), HIWORD(wp))) return 0;
            break;
        case WM_NOTIFY: {
            auto* hdr = (NMHDR*)lp;
            LRESULT out = 0;
            if (theme::handleHeaderCustomDraw(hdr, out)) return out;   // must run before list handling
            if (theme::handleListCustomDraw(hdr, out)) return out;
            if (page->onNotify(hdr)) return 0;
            break;
        }
        case WM_DRAWITEM:
            theme::paintButton((DRAWITEMSTRUCT*)lp);
            return TRUE;
        case WM_LBUTTONUP:
            if (page->onMouse(msg, GET_X_LPARAM(lp), GET_Y_LPARAM(lp))) return 0;
            break;
        case WM_LBUTTONDBLCLK:
            if (page->onMouse(msg, GET_X_LPARAM(lp), GET_Y_LPARAM(lp))) return 0;
            break;
        case WM_MOUSEMOVE:
            if (page->onMouse(msg, GET_X_LPARAM(lp), GET_Y_LPARAM(lp))) return 0;
            break;
        case WM_SETCURSOR:
            break;
        default: break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

void registerPageClass() {
    static bool done = false;
    if (done) return;
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_DBLCLKS;
    wc.lpfnWndProc = PageProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = kPageClass;
    RegisterClassExW(&wc);
    done = true;
}

std::unique_ptr<Page> createPage(int kind, Engine* eng, HWND parent) {
    registerPageClass();
    std::unique_ptr<Page> p;
    switch (kind) {
        case kDashboard:  p = makeDashboard(eng); break;
        case kProcesses:  p = makeProcesses(eng); break;
        case kRansomware: p = makeRansomware(eng); break;
        case kNetwork:    p = makeNetwork(eng); break;
        case kStartup:    p = makeStartup(eng); break;
        case kScanner:    p = makeScanner(eng); break;
        case kEvents:     p = makeEvents(eng); break;
        case kSettings:   p = makeSettings(eng); break;
        default: return nullptr;
    }
    if (!p) return nullptr;
    p->eng = eng;
    p->kind = kind;
    p->hwnd = CreateWindowExW(0, kPageClass, L"",
                              WS_CHILD | WS_CLIPCHILDREN | WS_CLIPSIBLINGS, 0, 0, 100, 100, parent,
                              (HMENU)(INT_PTR)(100 + kind), GetModuleHandleW(nullptr), nullptr);
    if (!p->hwnd) return nullptr;
    SetWindowLongPtrW(p->hwnd, GWLP_USERDATA, (LONG_PTR)p.get());
    p->build();
    return p;
}

} // namespace sn::ui
