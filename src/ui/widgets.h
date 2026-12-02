// SENTINEL - small reusable native UI helpers
#pragma once
#include "theme.h"
#include <commctrl.h>
#include <vector>
#include <string>

namespace sn::ui {

struct Column {
    const wchar_t* title;
    int weight;    // relative width
    int minWidth;  // device pixels at 100% scale
};

HWND createTable(HWND parent, int id, const std::vector<Column>& cols);
void tableView(HWND lv);   // apply dark theme once
void tableLayout(HWND lv, RECT r);
void tableSetRows(HWND lv, const std::vector<std::vector<std::wstring>>& rows, const std::vector<int>& sev);
int  tableSelectedIndex(HWND lv);           // returns data index stored in lParam, -1 if none
std::wstring tableCell(HWND lv, int dataIndex, int subItem);
void tableClear(HWND lv);
void tableSelectFirst(HWND lv);
int  tableHeaderHeight();
void paintTableHeaders(HDC dc, HWND pageHwnd);   // draws the custom header strip for every table

// simple message boxes with the app title
int  confirm(HWND owner, const std::wstring& text, const std::wstring& caption = L"SENTINEL");
void info(HWND owner, const std::wstring& text, const std::wstring& caption = L"SENTINEL");
void warn(HWND owner, const std::wstring& text, const std::wstring& caption = L"SENTINEL");
bool pickFolder(HWND owner, std::wstring& out);
bool pickFile(HWND owner, std::wstring& out, const wchar_t* filter);

// draw a card with title and returns the inner rect
RECT card(HDC dc, RECT r, const std::wstring& title, COLORREF accentCol);

} // namespace sn::ui
