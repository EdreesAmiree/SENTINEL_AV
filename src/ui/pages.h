// SENTINEL - page framework
#pragma once
#include "../app/engine.h"
#include "widgets.h"
#include <memory>

namespace sn::ui {

enum PageKind {
    kDashboard = 0,
    kProcesses,
    kRansomware,
    kNetwork,
    kStartup,
    kScanner,
    kEvents,
    kSettings,
    kPageCount
};

struct Page {
    Engine* eng = nullptr;
    HWND hwnd = nullptr;
    int kind = 0;

    virtual ~Page() = default;
    virtual const wchar_t* title() const = 0;
    virtual const wchar_t* subtitle() const = 0;

    virtual void build() {}
    virtual void layout(const RECT& client) {}
    virtual void paint(HDC dc, const RECT& client) {}
    virtual void tick() {}
    virtual bool onCommand(int id, int code) { return false; }
    virtual bool onNotify(NMHDR* hdr) { return false; }
    virtual bool onMouse(UINT msg, int x, int y) { return false; }
    virtual void onShow() {}

    void invalidate() { if (hwnd) InvalidateRect(hwnd, nullptr, FALSE); }
};

std::unique_ptr<Page> createPage(int kind, Engine* eng, HWND parent);

// per-page constructors (implemented in the page translation units)
std::unique_ptr<Page> makeDashboard(Engine* eng);
std::unique_ptr<Page> makeProcesses(Engine* eng);
std::unique_ptr<Page> makeRansomware(Engine* eng);
std::unique_ptr<Page> makeNetwork(Engine* eng);
std::unique_ptr<Page> makeStartup(Engine* eng);
std::unique_ptr<Page> makeScanner(Engine* eng);
std::unique_ptr<Page> makeEvents(Engine* eng);
std::unique_ptr<Page> makeSettings(Engine* eng);
extern const wchar_t* kPageTitles[];
extern const wchar_t* kPageNavTitles[];
extern const wchar_t* kPageSubtitles[];

// shared helpers for pages
std::wstring shortSig(const std::wstring& signer);
COLORREF sevColor(int sev);

} // namespace sn::ui
