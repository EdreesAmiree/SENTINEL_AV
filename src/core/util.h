// SENTINEL - core utility layer
//
// NOTE: Windows configuration (WIN32_LEAN_AND_MEAN / NOMINMAX / _WIN32_WINNT and
// the winsock2-before-windows include order) lives in platform.h and nowhere
// else. Defining those macros here as well as on the compiler command line is
// what produced the "macro redefinition" warnings with MSVC.
#pragma once

#include "platform.h"

#include <string>
#include <vector>
#include <map>
#include <mutex>
#include <atomic>
#include <algorithm>   // std::min / std::max / std::sort (used all over)
#include <cstddef>     // size_t
#include <cstdarg>     // va_list (wfmt)
#include <cstdint>
#include <cstdio>
#include <ctime>       // time_t
#include <cwchar>      // swprintf / wcscpy_s / _vsnwprintf
#include <cwctype>     // towlower

namespace sn {

// ---- string helpers -------------------------------------------------------
std::string  toUtf8(const std::wstring& s);
std::wstring fromUtf8(const std::string& s);
std::wstring wfmt(const wchar_t* fmt, ...);
std::wstring lower(std::wstring s);
bool icontains(const std::wstring& hay, const std::wstring& needle);
bool iequals(const std::wstring& a, const std::wstring& b);
bool istarts(const std::wstring& s, const std::wstring& prefix);
bool iends(const std::wstring& s, const std::wstring& suffix);
std::wstring trim(const std::wstring& s);
std::vector<std::wstring> split(const std::wstring& s, wchar_t sep);
std::wstring join(const std::vector<std::wstring>& v, const std::wstring& sep);
std::wstring jsonEscape(const std::wstring& s);

// ---- time -----------------------------------------------------------------
std::wstring stampOf(time_t t);          // "2026-12-01 14:05:11"
std::wstring stampNow();
time_t       nowEpoch();
std::wstring fmtRelative(time_t t);      // "12s ago"

// ---- paths / files --------------------------------------------------------
std::wstring exePath();
std::wstring exeDir();
std::wstring dataDir();                  // %LOCALAPPDATA%\SENTINEL (created on demand)
std::wstring joinPath(const std::wstring& a, const std::wstring& b);
std::wstring fileName(const std::wstring& p);
std::wstring fileExt(const std::wstring& p);
std::wstring parentDir(const std::wstring& p);
std::wstring envExpand(const std::wstring& p);
std::wstring tempDir();
std::wstring windowsDir();
std::wstring programFilesDir();
std::wstring localAppDataDir();
bool makeDirs(const std::wstring& p);
bool fileExists(const std::wstring& p);
bool dirExists(const std::wstring& p);
uint64_t fileSize(const std::wstring& p);
uint64_t fileWriteTime(const std::wstring& p);   // FILETIME as u64, 0 = n/a
bool readFileText(const std::wstring& p, std::string& out, size_t maxBytes = 4u << 20);
bool writeFileText(const std::wstring& p, const std::string& data, bool append = false);
bool deleteFileQuiet(const std::wstring& p);
std::wstring guidLike();

// ---- formatting -----------------------------------------------------------
std::wstring formatBytes(uint64_t b);
std::wstring formatCount(uint64_t v);

// ---- system ---------------------------------------------------------------
bool isElevated();
bool relaunchElevated(const std::wstring& args);
std::wstring hresultText(HRESULT hr);
std::wstring winErrorText(DWORD err);
std::wstring computerName();
DWORD  currentSessionId();

// ---- registry -------------------------------------------------------------
bool regReadString(HKEY root, const std::wstring& sub, const std::wstring& name, std::wstring& out);
bool regWriteString(HKEY root, const std::wstring& sub, const std::wstring& name, const std::wstring& val);
bool regDeleteValue(HKEY root, const std::wstring& sub, const std::wstring& name);
bool regDeleteKeyTree(HKEY root, const std::wstring& sub);

// raii guard
struct HKey {
    HKEY h = nullptr;
    HKey() = default;
    explicit HKey(HKEY v) : h(v) {}
    ~HKey() { if (h) RegCloseKey(h); }
    HKey(const HKey&) = delete;
    HKey& operator=(const HKey&) = delete;
    HKEY* addr() { return &h; }
};

} // namespace sn
