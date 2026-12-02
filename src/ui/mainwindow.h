// SENTINEL - main window: sidebar navigation, top bar, tray integration
#pragma once
#include "pages.h"
#include <memory>

namespace sn::ui {

class MainWindow {
public:
    bool create(Engine* eng, bool startHidden);
    HWND hwnd() const { return hwnd_; }
    void show(int cmd);
    int  runMessageLoop();

private:
    static LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);
    LRESULT handle(UINT, WPARAM, LPARAM);

    void layout();
    void paintAll(HDC dc, const RECT& rc);
    void paintSidebar(HDC dc);
    void paintTopBar(HDC dc);
    void switchPage(int kind);
    void onTimer();
    void addTrayIcon();
    void removeTrayIcon();
    void showTrayMenu();
    void balloon(const std::wstring& title, const std::wstring& text, DWORD flags);
    void doLockdown();
    void doRecover();
    void updateButtons();
    int  navHitTest(int x, int y) const;

    Engine* eng_ = nullptr;
    HWND hwnd_ = nullptr;
    HWND pageHost_ = nullptr;
    HWND bLockdown_ = nullptr;
    HWND bRecover_ = nullptr;
    std::unique_ptr<Page> pages_[kPageCount];
    int current_ = 0;
    int hoverNav_ = -1;
    RECT navRects_[kPageCount]{};
    RECT sidebarRc_{}, topBarRc_{}, contentRc_{};
    bool trayAdded_ = false;
    bool quitting_ = false;
    bool startHidden_ = false;
    HICON iconLarge_ = nullptr;
    HICON iconSmall_ = nullptr;
};

} // namespace sn::ui
