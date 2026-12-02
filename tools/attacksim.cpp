// SENTINEL test harness - benign "ransomware-like" activity simulator.
//
// Writes and renames junk .txt/.bin files inside a folder YOU choose, at a rate that
// trips SENTINEL's behavioural thresholds. It touches nothing outside <dir>, never
// deletes outside it, and stops after <seconds>. Used to prove the detection path
// end-to-end; kept out of the shipped dist folder on purpose.
//
// build: x86_64-w64-mingw32-g++-posix -std=c++20 -O2 -static -municode -mwindows
//        tools/attacksim.cpp -o attacksim.exe -luser32
#include <windows.h>
#include <cstdio>
#include <string>

static std::wstring joinPath(const std::wstring& a, const std::wstring& b) {
    std::wstring r = a;
    if (!r.empty() && r.back() != L'\\') r += L'\\';
    return r + b;
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR cmdline, int) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv || argc < 2) {
        MessageBoxW(nullptr, L"usage: attacksim.exe <folder> [seconds]", L"attacksim", MB_OK);
        return 2;
    }
    std::wstring dir = argv[1];
    int seconds = (argc >= 3) ? _wtoi(argv[2]) : 8;
    LocalFree(argv);

    if (GetFileAttributesW(dir.c_str()) == INVALID_FILE_ATTRIBUTES) {
        MessageBoxW(nullptr, L"target folder does not exist", L"attacksim", MB_OK);
        return 2;
    }

    char payload[4096];
    for (size_t i = 0; i < sizeof(payload); ++i) payload[i] = (char)('A' + (i % 26));

    DWORD start = GetTickCount();
    int created = 0, renamed = 0, round = 0;
    wchar_t name[MAX_PATH];

    while (GetTickCount() - start < (DWORD)seconds * 1000) {
        // burst of new files (mass-creation)
        for (int i = 0; i < 20; ++i) {
            swprintf(name, MAX_PATH, L"sentinel-sim-%03d-%03d.bin", round, i);
            std::wstring full = joinPath(dir, name);
            HANDLE h = CreateFileW(full.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                   FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h != INVALID_HANDLE_VALUE) {
                DWORD wrote = 0;
                WriteFile(h, payload, sizeof(payload), &wrote, nullptr);
                CloseHandle(h);
                ++created;
            }
        }
        // mass-rename to an "encrypted" extension (extension churn)
        for (int i = 0; i < 10; ++i) {
            swprintf(name, MAX_PATH, L"sentinel-sim-%03d-%03d.bin", round, i);
            std::wstring from = joinPath(dir, name);
            std::wstring to = from + L".locked";
            if (MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_REPLACE_EXISTING)) ++renamed;
        }
        ++round;
        Sleep(60);
    }

    std::wstring msg = L"attack simulation finished\n\nfolder:  " + dir + L"\nfiles created: " +
                       std::to_wstring(created) + L"\nrenamed to .locked: " + std::to_wstring(renamed) +
                       L"\n\nSENTINEL should have raised at least one alert.";
    MessageBoxW(nullptr, msg.c_str(), L"attacksim", MB_OK);
    return 0;
}
