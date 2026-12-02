#include "widgets.h"
#include <shlobj.h>
#include <commdlg.h>
#include <map>

namespace sn::ui {

struct TableMeta {
    std::vector<Column> cols;
    size_t signature = 0;
    std::vector<std::vector<std::wstring>> rows;
    RECT headerRect{};
    bool headerValid = false;
};
static std::map<HWND, TableMeta> g_tables;

HWND createTable(HWND parent, int id, const std::vector<Column>& cols) {
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"",
                              WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS |
                                  LVS_NOCOLUMNHEADER | WS_TABSTOP,
                              0, 0, 10, 10, parent, (HMENU)(INT_PTR)id, GetModuleHandleW(nullptr), nullptr);
    if (!lv) return nullptr;
    for (size_t i = 0; i < cols.size(); ++i) {
        LVCOLUMNW c{};
        c.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM | LVCF_FMT;
        c.pszText = (LPWSTR)cols[i].title;
        c.cx = theme::px(cols[i].minWidth);
        c.iSubItem = (int)i;
        c.fmt = LVCFMT_LEFT;
        ListView_InsertColumn(lv, (int)i, &c);
    }
    g_tables[lv].cols = cols;
    tableView(lv);
    return lv;
}

void tableView(HWND lv) { theme::styleListView(lv); }

int tableHeaderHeight() { return theme::px(28); }

void tableLayout(HWND lv, RECT r) {
    if (!lv) return;
    auto& metaRef = g_tables[lv];
    metaRef.headerRect = { r.left, r.top, r.right, r.top + tableHeaderHeight() };
    metaRef.headerValid = true;
    r.top += tableHeaderHeight();
    MoveWindow(lv, r.left, r.top, r.right - r.left, r.bottom - r.top, TRUE);
    auto it = g_tables.find(lv);
    if (it == g_tables.end()) return;
    auto& cols = it->second.cols;
    int avail = (r.right - r.left) - theme::px(4);
    int totalWeight = 0;
    for (auto& c : cols) totalWeight += c.weight;
    if (totalWeight <= 0) return;
    int used = 0;
    for (size_t i = 0; i < cols.size(); ++i) {
        int w = MulDiv(avail, cols[i].weight, totalWeight);
        int minw = theme::px(cols[i].minWidth);
        if (w < minw) w = minw;
        if (i + 1 == cols.size()) w = avail - used;
        if (w < theme::px(30)) w = theme::px(30);
        ListView_SetColumnWidth(lv, (int)i, w);
        used += w;
    }
}

static size_t hashRows(const std::vector<std::vector<std::wstring>>& rows, const std::vector<int>& sev) {
    size_t h = rows.size() * 131;
    for (auto& r : rows) {
        for (auto& c : r) {
            for (wchar_t ch : c) h = h * 1315423911u + (size_t)ch;
        }
        h = h * 31 + r.size();
    }
    for (int s : sev) h = h * 17 + (size_t)s;
    return h;
}

void tableSetRows(HWND lv, const std::vector<std::vector<std::wstring>>& rows, const std::vector<int>& sev) {
    if (!lv) return;
    auto& meta = g_tables[lv];
    size_t sig = hashRows(rows, sev);
    if (sig == meta.signature && meta.rows.size() == rows.size()) return;
    meta.signature = sig;
    meta.rows = rows;

    // preserve scroll position and selection index
    int topIndex = ListView_GetTopIndex(lv);
    int sel = tableSelectedIndex(lv);

    SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(lv);
    for (size_t i = 0; i < rows.size(); ++i) {
        LVITEMW it{};
        it.mask = LVIF_TEXT | LVIF_PARAM;
        it.iItem = (int)i;
        it.lParam = (LPARAM)i;
        it.pszText = (LPWSTR)(rows[i].empty() ? L"" : rows[i][0].c_str());
        ListView_InsertItem(lv, &it);
        for (size_t c = 1; c < rows[i].size(); ++c) {
            ListView_SetItemText(lv, (int)i, (int)c, (LPWSTR)rows[i][c].c_str());
        }
        theme::setRowSeverity(lv, (int)i, i < sev.size() ? sev[i] : 0);
        if ((int)i == sel) ListView_SetItemState(lv, (int)i, LVIS_SELECTED | LVIS_FOCUSED,
                                                 LVIS_SELECTED | LVIS_FOCUSED);
    }
    SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
    if (topIndex > 0) ListView_EnsureVisible(lv, topIndex, FALSE);
    InvalidateRect(lv, nullptr, TRUE);
}

int tableSelectedIndex(HWND lv) {
    int item = ListView_GetNextItem(lv, -1, LVNI_SELECTED);
    if (item < 0) return -1;
    LVITEMW it{};
    it.mask = LVIF_PARAM;
    it.iItem = item;
    if (!ListView_GetItem(lv, &it)) return -1;
    return (int)it.lParam;
}

std::wstring tableCell(HWND lv, int dataIndex, int subItem) {
    wchar_t buf[2048] = { 0 };
    ListView_GetItemText(lv, dataIndex, subItem, buf, 2047);
    return buf;
}

static BOOL CALLBACK PaintHeaderProc(HWND child, LPARAM lp) {
    HDC dc = (HDC)lp;
    wchar_t cls[64] = { 0 };
    if (!GetClassNameW(child, cls, 63)) return TRUE;
    if (_wcsicmp(cls, WC_LISTVIEWW) != 0) return TRUE;
    auto it = g_tables.find(child);
    if (it == g_tables.end() || !it->second.headerValid) return TRUE;
    const RECT& hr = it->second.headerRect;
    theme::fill(dc, hr, theme::panel2());
    RECT line{ hr.left, hr.bottom - 1, hr.right, hr.bottom };
    theme::fill(dc, line, theme::border());

    int x = hr.left;
    int count = (int)it->second.cols.size();
    for (int i = 0; i < count && i < 32; ++i) {
        int w = ListView_GetColumnWidth(child, i);
        if (w <= 0) continue;
        RECT cr{ x, hr.top, x + w - theme::px(6), hr.bottom - theme::px(2) };
        cr.left += theme::px(6);
        theme::label(dc, it->second.cols[i].title, cr, theme::dim(), theme::bodyBold(),
                     DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        // subtle column separator
        RECT sep{ x + w - theme::px(3), hr.top + theme::px(7), x + w - theme::px(2), hr.bottom - theme::px(7) };
        theme::fill(dc, sep, theme::border());
        x += w;
    }
    return TRUE;
}

void paintTableHeaders(HDC dc, HWND pageHwnd) {
    EnumChildWindows(pageHwnd, PaintHeaderProc, (LPARAM)dc);
}

void tableClear(HWND lv) {
    if (!lv) return;
    ListView_DeleteAllItems(lv);
    g_tables[lv].signature = 0;
    g_tables[lv].rows.clear();
}

void tableSelectFirst(HWND lv) {
    if (!lv) return;
    if (ListView_GetItemCount(lv) > 0)
        ListView_SetItemState(lv, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
}

int confirm(HWND owner, const std::wstring& text, const std::wstring& caption) {
    return MessageBoxW(owner, text.c_str(), caption.c_str(), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
}
void info(HWND owner, const std::wstring& text, const std::wstring& caption) {
    MessageBoxW(owner, text.c_str(), caption.c_str(), MB_OK | MB_ICONINFORMATION);
}
void warn(HWND owner, const std::wstring& text, const std::wstring& caption) {
    MessageBoxW(owner, text.c_str(), caption.c_str(), MB_OK | MB_ICONWARNING);
}

bool pickFolder(HWND owner, std::wstring& out) {
    BROWSEINFOW bi{};
    bi.hwndOwner = owner;
    bi.lpszTitle = L"Select a folder to protect";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_USENEWUI;
    LPITEMIDLIST pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return false;
    wchar_t path[MAX_PATH * 2] = { 0 };
    bool ok = SHGetPathFromIDListW(pidl, path);
    CoTaskMemFree(pidl);
    if (ok) out = path;
    return ok;
}

bool pickFile(HWND owner, std::wstring& out, const wchar_t* filter) {
    wchar_t buf[MAX_PATH * 2] = { 0 };
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = buf;
    ofn.nMaxFile = MAX_PATH * 2;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    if (!GetOpenFileNameW(&ofn)) return false;
    out = buf;
    return true;
}

RECT card(HDC dc, RECT r, const std::wstring& title, COLORREF accentCol) {
    theme::roundRect(dc, r, theme::px(8), theme::panel(), theme::border());
    RECT inner = r;
    inner.left += theme::px(14);
    inner.right -= theme::px(12);
    inner.top += theme::px(10);
    if (!title.empty()) {
        RECT t = inner;
        t.bottom = t.top + theme::px(18);
        theme::label(dc, title, t, accentCol, theme::h2(), DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        inner.top += theme::px(20);
    }
    inner.bottom -= theme::px(8);
    return inner;
}

} // namespace sn::ui
