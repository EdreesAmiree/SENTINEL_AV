#include "theme.h"
#include <commctrl.h>
#include <map>
#include <vector>

namespace sn::theme {

int S = 100;

static HFONT fBody = nullptr, fBodyBold = nullptr, fH1 = nullptr, fH2 = nullptr, fSmall = nullptr,
             fMono = nullptr, fHuge = nullptr;
static std::map<HWND, int> g_btnKind;
static std::map<HWND, std::map<int, int>> g_rowSev;

COLORREF bg() { return RGB(10, 14, 19); }
COLORREF panel() { return RGB(18, 24, 33); }
COLORREF panel2() { return RGB(27, 36, 50); }
COLORREF border() { return RGB(35, 48, 63); }
COLORREF text() { return RGB(230, 237, 243); }
COLORREF dim() { return RGB(139, 152, 169); }
COLORREF muted() { return RGB(93, 106, 122); }
COLORREF accent() { return RGB(56, 139, 253); }
COLORREF green() { return RGB(63, 185, 80); }
COLORREF amber() { return RGB(210, 153, 34); }
COLORREF red() { return RGB(248, 81, 73); }
COLORREF purple() { return RGB(163, 113, 247); }

static HFONT mkFont(int pt, int weight, const wchar_t* face) {
    LOGFONTW lf{};
    lf.lfHeight = -MulDiv(pt, S, 72);
    lf.lfWeight = weight;
    lf.lfCharSet = DEFAULT_CHARSET;
    lf.lfQuality = CLEARTYPE_QUALITY;
    wcscpy_s(lf.lfFaceName, face);
    return CreateFontIndirectW(&lf);
}

void setScaleFromWindow(HWND hwnd) {
    int dpi = 96;
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32) {
        typedef UINT(WINAPI * GetDpiForWindowFn)(HWND);
        auto fn = (GetDpiForWindowFn)GetProcAddress(user32, "GetDpiForWindow");
        if (fn && hwnd) dpi = (int)fn(hwnd);
    }
    if (dpi <= 0) dpi = 96;
    S = MulDiv(dpi, 100, 96);
    if (S < 100) S = 100;
    if (S > 300) S = 300;
}

void init() {
    shutdown();
    fBody = mkFont(10, FW_NORMAL, L"Segoe UI");
    fBodyBold = mkFont(10, FW_SEMIBOLD, L"Segoe UI");
    fH1 = mkFont(19, FW_SEMIBOLD, L"Segoe UI");
    fH2 = mkFont(12, FW_SEMIBOLD, L"Segoe UI");
    fSmall = mkFont(9, FW_NORMAL, L"Segoe UI");
    fMono = mkFont(9, FW_NORMAL, L"Consolas");
    fHuge = mkFont(26, FW_BOLD, L"Segoe UI");
}

void shutdown() {
    HFONT* fons[] = { &fBody, &fBodyBold, &fH1, &fH2, &fSmall, &fMono, &fHuge };
    for (auto f : fons)
        if (*f) { DeleteObject(*f); *f = nullptr; }
}

HFONT body() { return fBody; }
HFONT bodyBold() { return fBodyBold; }
HFONT h1() { return fH1; }
HFONT h2() { return fH2; }
HFONT smallFont() { return fSmall; }
HFONT mono() { return fMono; }
HFONT huge() { return fHuge; }

void fill(HDC dc, const RECT& r, COLORREF c) {
    HBRUSH b = CreateSolidBrush(c);
    ::FillRect(dc, &r, b);
    DeleteObject(b);
}

void frame(HDC dc, const RECT& r, COLORREF c) {
    HPEN p = CreatePen(PS_SOLID, 1, c);
    HGDIOBJ oldPen = SelectObject(dc, p);
    HGDIOBJ oldBr = SelectObject(dc, GetStockObject(NULL_BRUSH));
    Rectangle(dc, r.left, r.top, r.right, r.bottom);
    SelectObject(dc, oldBr);
    SelectObject(dc, oldPen);
    DeleteObject(p);
}

void roundRect(HDC dc, RECT r, int radius, COLORREF fillCol, COLORREF borderCol, bool borderOnly) {
    HBRUSH br = CreateSolidBrush(borderOnly ? panel() : fillCol);
    HPEN pen = CreatePen(PS_SOLID, 1, borderCol);
    HGDIOBJ ob = SelectObject(dc, br);
    HGDIOBJ op = SelectObject(dc, pen);
    RoundRect(dc, r.left, r.top, r.right, r.bottom, radius, radius);
    SelectObject(dc, ob);
    SelectObject(dc, op);
    DeleteObject(br);
    DeleteObject(pen);
}

void label(HDC dc, const std::wstring& s, RECT r, COLORREF c, HFONT f, UINT fmt) {
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, c);
    HGDIOBJ old = SelectObject(dc, f ? f : body());
    DrawTextW(dc, s.c_str(), (int)s.size(), &r, fmt | DT_NOPREFIX);
    SelectObject(dc, old);
}

void labelTop(HDC dc, const std::wstring& s, RECT r, COLORREF c, HFONT f, UINT fmt) {
    label(dc, s, r, c, f, fmt);
}

int textW(HDC dc, const std::wstring& s, HFONT f) {
    HGDIOBJ old = SelectObject(dc, f ? f : body());
    SIZE sz{};
    GetTextExtentPoint32W(dc, s.c_str(), (int)s.size(), &sz);
    SelectObject(dc, old);
    return sz.cx;
}

void dot(HDC dc, int x, int y, int r, COLORREF c) {
    HBRUSH b = CreateSolidBrush(c);
    HPEN p = CreatePen(PS_SOLID, 1, c);
    HGDIOBJ ob = SelectObject(dc, b);
    HGDIOBJ op = SelectObject(dc, p);
    Ellipse(dc, x - r, y - r, x + r, y + r);
    SelectObject(dc, ob);
    SelectObject(dc, op);
    DeleteObject(b);
    DeleteObject(p);
}

void pill(HDC dc, RECT r, const std::wstring& s, COLORREF fg, COLORREF bgCol) {
    roundRect(dc, r, px(10), bgCol, bgCol);
    label(dc, s, r, fg, smallFont(), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

void progressBar(HDC dc, RECT r, double frac, COLORREF c) {
    if (frac < 0) frac = 0;
    if (frac > 1) frac = 1;
    fill(dc, r, panel2());
    RECT fillR = r;
    fillR.right = r.left + (LONG)((r.right - r.left) * frac);
    if (fillR.right > fillR.left) fill(dc, fillR, c);
}

// ---------------------------------------------------------------------------
static LRESULT CALLBACK ListViewSubclass(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR) {
    // A header control sends NM_CUSTOMDRAW to its PARENT (the list view), so the
    // dark header has to be painted from here rather than from a header subclass.
    if (msg == WM_NOTIFY) {
        auto* hdr = (NMHDR*)lp;
        if (hdr && hdr->code == NM_CUSTOMDRAW) {
            HWND headerHwnd = ListView_GetHeader(hwnd);
            if (headerHwnd && hdr->hwndFrom == headerHwnd) {
                auto* cd = (LPNMCUSTOMDRAW)lp;
                switch (cd->dwDrawStage) {
                    case CDDS_PREPAINT:
                        return CDRF_NOTIFYITEMDRAW;
                    case CDDS_ITEMPREPAINT: {
                        HBRUSH b = CreateSolidBrush(panel2());
                        FillRect(cd->hdc, &cd->rc, b);
                        DeleteObject(b);
                        SetTextColor(cd->hdc, dim());
                        SetBkColor(cd->hdc, panel2());
                        SetBkMode(cd->hdc, TRANSPARENT);
                        SelectObject(cd->hdc, bodyBold());
                        return CDRF_NEWFONT;
                    }
                    default: return CDRF_DODEFAULT;
                }
            }
        }
    }
    if (msg == WM_ERASEBKGND) {
        RECT rc;
        GetClientRect(hwnd, &rc);
        fill((HDC)wp, rc, panel());
        return 1;
    }
    return DefSubclassProc(hwnd, msg, wp, lp);
}

void styleListView(HWND lv) {
    if (!lv) return;
    ListView_SetBkColor(lv, panel());
    ListView_SetTextBkColor(lv, panel());
    ListView_SetTextColor(lv, text());
    ListView_SetExtendedListViewStyle(
        lv, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP | LVS_EX_HEADERDRAGDROP);
    SendMessageW(lv, WM_SETFONT, (WPARAM)body(), FALSE);
    HWND hdr = ListView_GetHeader(lv);
    if (hdr) SendMessageW(hdr, WM_SETFONT, (WPARAM)bodyBold(), FALSE);
    SetWindowSubclass(lv, ListViewSubclass, 1, 0);
}

bool handleListCustomDraw(NMHDR* hdr, LRESULT& out) {
    if (!hdr || hdr->code != NM_CUSTOMDRAW) return false;
    auto* cd = (LPNMLVCUSTOMDRAW)hdr;
    switch (cd->nmcd.dwDrawStage) {
        case CDDS_PREPAINT:
            out = CDRF_NOTIFYITEMDRAW;
            return true;
        case CDDS_ITEMPREPAINT: {
            out = CDRF_NOTIFYSUBITEMDRAW;
            return true;
        }
        case CDDS_ITEMPREPAINT | CDDS_SUBITEM: {
            int idx = (int)cd->nmcd.lItemlParam;
            int sev = 0;
            auto it = g_rowSev.find((HWND)hdr->hwndFrom);
            if (it != g_rowSev.end()) {
                auto s = it->second.find(idx);
                if (s != it->second.end()) sev = s->second;
            }
            if (cd->iSubItem == 0) {
                if (sev >= 3) cd->clrText = red();
                else if (sev == 2) cd->clrText = amber();
                else if (sev == 1) cd->clrText = accent();
                else cd->clrText = text();
            } else {
                cd->clrText = dim();
                if (sev >= 3) cd->clrText = RGB(240, 150, 145);
            }
            cd->clrTextBk = (cd->nmcd.uItemState & CDIS_SELECTED) ? panel2() : panel();
            out = CDRF_NEWFONT;
            return true;
        }
        default: return false;
    }
}

bool handleHeaderCustomDraw(NMHDR* hdr, LRESULT& out) {
    if (!hdr || hdr->code != NM_CUSTOMDRAW || !hdr->hwndFrom) return false;
    wchar_t cls[64] = { 0 };
    if (!GetClassNameW(hdr->hwndFrom, cls, 63)) return false;
    if (_wcsicmp(cls, L"SysHeader32") != 0) return false;

    auto* cd = (LPNMCUSTOMDRAW)hdr;
    switch (cd->dwDrawStage) {
        case CDDS_PREPAINT:
            out = CDRF_NOTIFYITEMDRAW;
            return true;
        case CDDS_ITEMPREPAINT: {
            HBRUSH b = CreateSolidBrush(panel2());
            FillRect(cd->hdc, &cd->rc, b);
            DeleteObject(b);
            SetTextColor(cd->hdc, dim());
            SetBkColor(cd->hdc, panel2());
            SetBkMode(cd->hdc, TRANSPARENT);
            SelectObject(cd->hdc, bodyBold());
            out = CDRF_NEWFONT;
            return true;
        }
        case CDDS_POSTPAINT: {
            // paint any area not covered by items
            RECT rc;
            GetClientRect(hdr->hwndFrom, &rc);
            HBRUSH b = CreateSolidBrush(panel2());
            FrameRect(cd->hdc, &rc, b);
            DeleteObject(b);
            out = CDRF_DODEFAULT;
            return true;
        }
        default:
            out = CDRF_DODEFAULT;
            return true;
    }
}

void setRowSeverity(HWND lv, int row, int sev) { g_rowSev[lv][row] = sev; }

// ---------------------------------------------------------------------------
void registerButton(HWND h, int kind) { g_btnKind[h] = kind; }

HWND makeButton(HWND parent, int id, const wchar_t* caption, int kind, int w, int h) {
    HWND btn = CreateWindowExW(0, L"BUTTON", caption,
                               WS_CHILD | WS_VISIBLE | BS_OWNERDRAW | WS_TABSTOP, 0, 0, w, h, parent,
                               (HMENU)(INT_PTR)id, GetModuleHandleW(nullptr), nullptr);
    if (btn) {
        SendMessageW(btn, WM_SETFONT, (WPARAM)bodyBold(), FALSE);
        registerButton(btn, kind);
    }
    return btn;
}

void paintButton(const DRAWITEMSTRUCT* dis) {
    if (!dis) return;
    HDC dc = dis->hDC;
    RECT r = dis->rcItem;
    int kind = kBtnNormal;
    auto it = g_btnKind.find(dis->hwndItem);
    if (it != g_btnKind.end()) kind = it->second;

    bool pressed = (dis->itemState & ODS_SELECTED) != 0;
    bool disabled = (dis->itemState & ODS_DISABLED) != 0;
    bool focus = (dis->itemState & ODS_FOCUS) != 0;

    COLORREF fillCol = panel2(), borderCol = border(), textCol = text();
    switch (kind) {
        case kBtnPrimary:
            fillCol = accent();
            borderCol = accent();
            textCol = RGB(255, 255, 255);
            break;
        case kBtnDanger:
            fillCol = RGB(190, 43, 37);
            borderCol = red();
            textCol = RGB(255, 255, 255);
            break;
        case kBtnSuccess:
            fillCol = RGB(28, 110, 48);
            borderCol = green();
            textCol = RGB(240, 255, 240);
            break;
        case kBtnGhost:
            fillCol = panel();
            borderCol = border();
            textCol = dim();
            break;
        default: break;
    }
    if (pressed) {
        fillCol = RGB(GetRValue(fillCol) * 8 / 10, GetGValue(fillCol) * 8 / 10, GetBValue(fillCol) * 8 / 10);
    }
    if (disabled) {
        fillCol = panel();
        borderCol = border();
        textCol = muted();
    }

    HBRUSH bgBr = CreateSolidBrush(panel());
    FillRect(dc, &r, bgBr);
    DeleteObject(bgBr);

    RECT rr = r;
    rr.bottom -= px(1);
    roundRect(dc, rr, px(6), fillCol, borderCol);
    if (focus && !disabled) {
        RECT fr = rr;
        InflateRect(&fr, -px(2), -px(2));
        HPEN p = CreatePen(PS_DOT, 1, RGB(255, 255, 255));
        HGDIOBJ op = SelectObject(dc, p);
        HGDIOBJ ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
        Rectangle(dc, fr.left, fr.top, fr.right, fr.bottom);
        SelectObject(dc, ob);
        SelectObject(dc, op);
        DeleteObject(p);
    }
    wchar_t caption[256] = { 0 };
    GetWindowTextW(dis->hwndItem, caption, 256);
    label(dc, caption, rr, textCol, bodyBold(), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

} // namespace sn::theme
