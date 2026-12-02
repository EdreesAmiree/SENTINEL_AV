#include "util.h"
#include <shlobj.h>
#include <knownfolders.h>
#include <shellapi.h>
#include <cstdarg>
#include <cwchar>
#include <ctime>

namespace sn {

std::string toUtf8(const std::wstring& s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring fromUtf8(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring out((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), out.data(), n);
    return out;
}

std::wstring wfmt(const wchar_t* f, ...) {
    wchar_t buf[2048];
    va_list ap;
    va_start(ap, f);
    int n = _vsnwprintf(buf, 2047, f, ap);
    va_end(ap);
    if (n < 0) n = 2047;
    buf[n] = L'\0';
    return std::wstring(buf);
}

std::wstring lower(std::wstring s) {
    for (auto& c : s) c = (wchar_t)towlower(c);
    return s;
}

bool icontains(const std::wstring& hay, const std::wstring& needle) {
    return lower(hay).find(lower(needle)) != std::wstring::npos;
}
bool iequals(const std::wstring& a, const std::wstring& b) { return _wcsicmp(a.c_str(), b.c_str()) == 0; }
bool istarts(const std::wstring& s, const std::wstring& p) {
    return s.size() >= p.size() && _wcsnicmp(s.c_str(), p.c_str(), p.size()) == 0;
}
bool iends(const std::wstring& s, const std::wstring& suf) {
    return s.size() >= suf.size() && _wcsicmp(s.c_str() + s.size() - suf.size(), suf.c_str()) == 0;
}

std::wstring trim(const std::wstring& s) {
    size_t a = s.find_first_not_of(L" \t\r\n");
    if (a == std::wstring::npos) return {};
    size_t b = s.find_last_not_of(L" \t\r\n");
    return s.substr(a, b - a + 1);
}

std::vector<std::wstring> split(const std::wstring& s, wchar_t sep) {
    std::vector<std::wstring> out;
    std::wstring cur;
    for (wchar_t c : s) {
        if (c == sep) { out.push_back(cur); cur.clear(); }
        else cur.push_back(c);
    }
    out.push_back(cur);
    return out;
}

std::wstring join(const std::vector<std::wstring>& v, const std::wstring& sep) {
    std::wstring out;
    for (size_t i = 0; i < v.size(); ++i) { if (i) out += sep; out += v[i]; }
    return out;
}

std::wstring jsonEscape(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size() + 8);
    for (wchar_t c : s) {
        switch (c) {
            case L'"':  out += L"\\\""; break;
            case L'\\': out += L"\\\\"; break;
            case L'\n': out += L"\\n";  break;
            case L'\r': out += L"\\r";  break;
            case L'\t': out += L"\\t";  break;
            default:
                if (c < 0x20) out += wfmt(L"\\u%04x", (unsigned)c);
                else out += c;
        }
    }
    return out;
}

std::wstring stampOf(time_t t) {
    struct tm tmv;
    if (localtime_s(&tmv, &t) != 0) return L"--";
    return wfmt(L"%04d-%02d-%02d %02d:%02d:%02d", tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
                tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
}
std::wstring stampNow() { return stampOf(nowEpoch()); }
time_t nowEpoch() { return (time_t)time(nullptr); }

std::wstring fmtRelative(time_t t) {
    long d = (long)(nowEpoch() - t);
    if (d < 0) d = 0;
    if (d < 60) return wfmt(L"%lds ago", d);
    if (d < 3600) return wfmt(L"%ldm ago", d / 60);
    if (d < 86400) return wfmt(L"%ldh ago", d / 3600);
    return wfmt(L"%ldd ago", d / 86400);
}

std::wstring exePath() {
    wchar_t buf[MAX_PATH * 4];
    DWORD n = GetModuleFileNameW(nullptr, buf, (DWORD)(sizeof(buf) / sizeof(wchar_t)));
    if (!n) return L"";
    return std::wstring(buf, n);
}

std::wstring exeDir() { return parentDir(exePath()); }

std::wstring dataDir() {
    static std::wstring cached;
    if (!cached.empty()) return cached;
    std::wstring base = localAppDataDir();
    if (base.empty()) base = exeDir();
    std::wstring d = joinPath(base, L"SENTINEL");
    makeDirs(d);
    cached = d;
    return cached;
}

std::wstring joinPath(const std::wstring& a, const std::wstring& b) {
    if (a.empty()) return b;
    if (b.empty()) return a;
    std::wstring r = a;
    if (r.back() != L'\\' && r.back() != L'/') r += L'\\';
    return r + b;
}

std::wstring fileName(const std::wstring& p) {
    size_t i = p.find_last_of(L"\\/");
    return (i == std::wstring::npos) ? p : p.substr(i + 1);
}

std::wstring fileExt(const std::wstring& p) {
    std::wstring f = fileName(p);
    size_t i = f.find_last_of(L'.');
    if (i == std::wstring::npos) return L"";
    return lower(f.substr(i));
}

std::wstring parentDir(const std::wstring& p) {
    size_t i = p.find_last_of(L"\\/");
    if (i == std::wstring::npos) return L"";
    return p.substr(0, i);
}

std::wstring envExpand(const std::wstring& p) {
    wchar_t buf[2048];
    DWORD n = ExpandEnvironmentStringsW(p.c_str(), buf, 2048);
    if (!n || n > 2048) return p;
    return std::wstring(buf);
}

std::wstring tempDir() {
    wchar_t buf[MAX_PATH + 1];
    DWORD n = GetTempPathW(MAX_PATH, buf);
    std::wstring s(buf, n);
    while (!s.empty() && (s.back() == L'\\' || s.back() == L'/')) s.pop_back();
    return s;
}

std::wstring windowsDir() {
    wchar_t buf[MAX_PATH + 1];
    GetWindowsDirectoryW(buf, MAX_PATH);
    return buf;
}

std::wstring programFilesDir() {
    wchar_t buf[MAX_PATH + 1];
    if (GetEnvironmentVariableW(L"ProgramFiles", buf, MAX_PATH)) return buf;
    return L"C:\\Program Files";
}

std::wstring localAppDataDir() {
    wchar_t* p = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &p)) && p) {
        std::wstring s(p);
        CoTaskMemFree(p);
        return s;
    }
    if (p) CoTaskMemFree(p);
    wchar_t buf[MAX_PATH + 1];
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH)) return buf;
    return L"";
}

bool makeDirs(const std::wstring& p) {
    if (p.empty() || dirExists(p)) return true;
    std::wstring parent = parentDir(p);
    if (!parent.empty() && parent != p) makeDirs(parent);
    return CreateDirectoryW(p.c_str(), nullptr) != 0 || GetLastError() == ERROR_ALREADY_EXISTS;
}

bool fileExists(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}
bool dirExists(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

uint64_t fileSize(const std::wstring& p) {
    WIN32_FILE_ATTRIBUTE_DATA d{};
    if (!GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &d)) return 0;
    return ((uint64_t)d.nFileSizeHigh << 32) | d.nFileSizeLow;
}

uint64_t fileWriteTime(const std::wstring& p) {
    WIN32_FILE_ATTRIBUTE_DATA d{};
    if (!GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &d)) return 0;
    return ((uint64_t)d.ftLastWriteTime.dwHighDateTime << 32) | d.ftLastWriteTime.dwLowDateTime;
}

bool readFileText(const std::wstring& p, std::string& out, size_t maxBytes) {
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    GetFileSizeEx(h, &sz);
    size_t want = (size_t)((uint64_t)sz.QuadPart > maxBytes ? maxBytes : (uint64_t)sz.QuadPart);
    out.resize(want);
    size_t got = 0;
    while (got < want) {
        DWORD chunk = 0;
        DWORD req = (DWORD)std::min<size_t>(want - got, 1u << 20);
        if (!ReadFile(h, out.data() + got, req, &chunk, nullptr) || chunk == 0) break;
        got += chunk;
    }
    out.resize(got);
    CloseHandle(h);
    return true;
}

bool writeFileText(const std::wstring& p, const std::string& data, bool append) {
    makeDirs(parentDir(p));
    HANDLE h = CreateFileW(p.c_str(), append ? FILE_APPEND_DATA : GENERIC_WRITE,
                           FILE_SHARE_READ, nullptr, append ? OPEN_ALWAYS : CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    size_t off = 0;
    bool ok = true;
    while (off < data.size()) {
        DWORD wrote = 0;
        DWORD req = (DWORD)std::min<size_t>(data.size() - off, 1u << 20);
        if (!WriteFile(h, data.data() + off, req, &wrote, nullptr) || wrote == 0) { ok = false; break; }
        off += wrote;
    }
    FlushFileBuffers(h);
    CloseHandle(h);
    return ok;
}

bool deleteFileQuiet(const std::wstring& p) {
    SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_NORMAL);
    return DeleteFileW(p.c_str()) != 0;
}

std::wstring guidLike() {
    GUID g{};
    if (FAILED(CoCreateGuid(&g))) return wfmt(L"%08x", GetTickCount());
    return wfmt(L"%08x%04x%04x", g.Data1, g.Data2, g.Data3);
}

std::wstring formatBytes(uint64_t b) {
    const wchar_t* u[] = { L"B", L"KB", L"MB", L"GB", L"TB" };
    double v = (double)b;
    int i = 0;
    while (v >= 1024.0 && i < 4) { v /= 1024.0; ++i; }
    if (i == 0) return wfmt(L"%llu B", (unsigned long long)b);
    return wfmt(L"%.1f %s", v, u[i]);
}

std::wstring formatCount(uint64_t v) { return wfmt(L"%llu", (unsigned long long)v); }

bool isElevated() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION el{};
    DWORD ret = 0;
    bool out = false;
    if (GetTokenInformation(tok, TokenElevation, &el, sizeof(el), &ret)) out = el.TokenIsElevated != 0;
    CloseHandle(tok);
    return out;
}

bool relaunchElevated(const std::wstring& args) {
    wchar_t self[MAX_PATH * 4];
    GetModuleFileNameW(nullptr, self, (DWORD)(sizeof(self) / sizeof(wchar_t)));
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = L"runas";
    sei.lpFile = self;
    sei.lpParameters = args.empty() ? nullptr : args.c_str();
    sei.lpDirectory = nullptr;
    sei.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei)) return false;
    if (sei.hProcess) {
        WaitForSingleObject(sei.hProcess, 2000);
        CloseHandle(sei.hProcess);
    }
    return true;
}

std::wstring hresultText(HRESULT hr) {
    wchar_t* buf = nullptr;
    DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                             FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, (DWORD)hr, 0, (LPWSTR)&buf, 0, nullptr);
    std::wstring s = (n && buf) ? trim(std::wstring(buf, n)) : wfmt(L"HRESULT 0x%08X", (unsigned)hr);
    if (buf) LocalFree(buf);
    return s;
}

std::wstring winErrorText(DWORD err) { return hresultText((HRESULT)err); }

std::wstring computerName() {
    wchar_t buf[256];
    DWORD n = 256;
    if (!GetComputerNameW(buf, &n)) return L"UNKNOWN";
    return std::wstring(buf, n);
}

DWORD currentSessionId() {
    DWORD sid = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &sid);
    return sid;
}

bool regReadString(HKEY root, const std::wstring& sub, const std::wstring& name, std::wstring& out) {
    HKey k;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ, k.addr()) != ERROR_SUCCESS) return false;
    DWORD type = 0, cb = 0;
    if (RegQueryValueExW(k.h, name.c_str(), nullptr, &type, nullptr, &cb) != ERROR_SUCCESS) return false;
    if (type != REG_SZ && type != REG_EXPAND_SZ) return false;
    std::vector<wchar_t> buf(cb / sizeof(wchar_t) + 2, L'\0');
    if (RegQueryValueExW(k.h, name.c_str(), nullptr, &type, (LPBYTE)buf.data(), &cb) != ERROR_SUCCESS) return false;
    out = buf.data();
    return true;
}

bool regWriteString(HKEY root, const std::wstring& sub, const std::wstring& name, const std::wstring& val) {
    HKEY h = nullptr;
    if (RegCreateKeyExW(root, sub.c_str(), 0, nullptr, 0, KEY_WRITE, nullptr, &h, nullptr) != ERROR_SUCCESS)
        return false;
    LONG r = RegSetValueExW(h, name.c_str(), 0, REG_SZ, (const BYTE*)val.c_str(),
                            (DWORD)((val.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(h);
    return r == ERROR_SUCCESS;
}

bool regDeleteValue(HKEY root, const std::wstring& sub, const std::wstring& name) {
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_SET_VALUE, &h) != ERROR_SUCCESS) return false;
    LONG r = RegDeleteValueW(h, name.empty() ? nullptr : name.c_str());
    RegCloseKey(h);
    return r == ERROR_SUCCESS;
}

bool regDeleteKeyTree(HKEY root, const std::wstring& sub) {
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | KEY_WRITE, &h) != ERROR_SUCCESS) return false;
    // recursive delete
    std::vector<std::wstring> kids;
    wchar_t name[512];
    DWORD idx = 0;
    for (;;) {
        DWORD n = 512;
        if (RegEnumKeyExW(h, idx, name, &n, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        kids.push_back(name);
        ++idx;
    }
    for (auto& k : kids) regDeleteKeyTree(h, k);
    RegCloseKey(h);
    return RegDeleteKeyW(root, sub.c_str()) == ERROR_SUCCESS;
}

} // namespace sn
