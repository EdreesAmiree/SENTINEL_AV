// SENTINEL - dark theme, fonts, custom drawing primitives
#pragma once
#include "../core/util.h"
#include <commctrl.h>

namespace sn::theme {

enum ButtonKind { kBtnNormal = 0, kBtnPrimary = 1, kBtnDanger = 2, kBtnGhost = 3, kBtnSuccess = 4 };

extern int S;   // DPI scale percent (96 dpi == 100)
inline int px(int v) { return MulDiv(v, S, 100); }

void init();          // fonts + scale
void shutdown();
void setScaleFromWindow(HWND hwnd);

COLORREF bg();
COLORREF panel();
COLORREF panel2();
COLORREF border();
COLORREF text();
COLORREF dim();
COLORREF accent();
COLORREF green();
COLORREF amber();
COLORREF red();
COLORREF purple();
COLORREF muted();

HFONT body();
HFONT bodyBold();
HFONT h1();
HFONT h2();
// NOTE: this used to be called small(). <rpcndr.h> (pulled in by the OLE/COM
// headers) does "#define small char" for MIDL compatibility, so the name turned
// into "HFONT char();" -- MSVC reported that as
//   C2628: 'HFONT' followed by 'char' is illegal
//   C2059: syntax error
// and every "theme::small()" call site as
//   C2589: 'char': illegal token on right side of '::'
// Renaming the function is the correct fix: the macro belongs to a third-party
// header we cannot remove, and undefining it would break the COM headers.
HFONT smallFont();
HFONT mono();
HFONT huge();

void fill(HDC dc, const RECT& r, COLORREF c);
void frame(HDC dc, const RECT& r, COLORREF c);
void roundRect(HDC dc, RECT r, int radius, COLORREF fillCol, COLORREF borderCol, bool borderOnly = false);
void label(HDC dc, const std::wstring& s, RECT r, COLORREF c, HFONT f, UINT fmt = DT_LEFT | DT_VCENTER | DT_SINGLELINE);
void labelTop(HDC dc, const std::wstring& s, RECT r, COLORREF c, HFONT f, UINT fmt = DT_LEFT | DT_TOP | DT_WORDBREAK);
int  textW(HDC dc, const std::wstring& s, HFONT f);
void dot(HDC dc, int x, int y, int r, COLORREF c);
void pill(HDC dc, RECT r, const std::wstring& s, COLORREF fg, COLORREF bgCol);
void progressBar(HDC dc, RECT r, double frac, COLORREF c);

void styleListView(HWND lv);
bool handleListCustomDraw(NMHDR* hdr, LRESULT& out);
bool handleHeaderCustomDraw(NMHDR* hdr, LRESULT& out);   // header of a list view

void registerButton(HWND h, int kind);
void paintButton(const DRAWITEMSTRUCT* dis);
HWND makeButton(HWND parent, int id, const wchar_t* caption, int kind, int w, int h);

void setRowSeverity(HWND lv, int row, int sev);

} // namespace sn::theme
