#include "scanner.h"
#include "process.h"
#include <vector>
#include <algorithm>

namespace sn {

static const int kMaxFiles = 20000;
static const int kMaxDepth = 8;

std::wstring Scanner::findDefender() {
    // Classic location
    std::wstring p1 = windowsDir() + L"\\System32\\MpCmdRun.exe";
    if (fileExists(p1)) return p1;
    // Platform-specific location: pick the highest version folder
    std::wstring base = L"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((base + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return L"";
    std::wstring best;
    std::wstring bestVer;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (fd.cFileName[0] == L'.') continue;
        std::wstring ver = fd.cFileName;
        std::wstring cand = base + L"\\" + ver + L"\\MpCmdRun.exe";
        if (fileExists(cand) && ver > bestVer) { bestVer = ver; best = cand; }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return best;
}

bool Scanner::defenderScan(const std::wstring& file, int& exitCode, std::wstring& output) {
    std::wstring mp = findDefender();
    if (mp.empty()) { output = L"Microsoft Defender command-line scanner not found"; return false; }

    std::wstring outFile = joinPath(dataDir(), L"defender_out.txt");
    deleteFileQuiet(outFile);
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE hOut = CreateFileW(outFile.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    std::wstring cmd = L"\"" + mp + L"\" -Scan -ScanType 3 -DisableRemediation -File \"" + file + L"\"";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = (hOut != INVALID_HANDLE_VALUE) ? hOut : nullptr;
    si.hStdError = si.hStdOutput;
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    BOOL ok = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    if (hOut != INVALID_HANDLE_VALUE) CloseHandle(hOut);
    if (!ok) {
        output = L"could not launch MpCmdRun: " + winErrorText(GetLastError());
        return false;
    }
    WaitForSingleObject(pi.hProcess, 120000);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    exitCode = (int)code;
    std::string raw;
    readFileText(outFile, raw, 64 * 1024);
    output = fromUtf8(raw);
    deleteFileQuiet(outFile);
    return true;
}

void Scanner::scan(std::vector<std::wstring> targets, bool recurse, bool useDefender, HashDb* db, EventLog* log) {
    if (busy_) return;
    if (th_.joinable()) th_.join();
    targets_ = std::move(targets);
    recurse_ = recurse;
    useDefender_ = useDefender;
    db_ = db;
    log_ = log;
    stop_ = false;
    busy_ = true;
    {
        std::lock_guard<std::mutex> lk(mu_);
        findings_.clear();
        prog_ = Progress{};
        prog_.done = false;
        prog_.target = targets_.empty() ? L"" : targets_.front();
    }
    th_ = std::thread([this] { run(); });
}

void Scanner::cancel() {
    stop_ = true;
}

Scanner::~Scanner() {
    stop_ = true;
    if (th_.joinable()) th_.join();
}

void Scanner::walk(const std::wstring& dir, int depth) {
    if (stop_ || depth > kMaxDepth) return;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (prog_.scanned >= kMaxFiles) return;
    }
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    std::vector<std::wstring> subdirs;
    do {
        if (stop_) break;
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;  // avoid link loops
        std::wstring full = joinPath(dir, name);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            subdirs.push_back(full);
        } else {
            scanOne(full);
            std::lock_guard<std::mutex> lk(mu_);
            if (prog_.scanned >= kMaxFiles) { prog_.error = L"File limit reached (20000 files)"; break; }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    for (auto& d : subdirs) {
        if (stop_) break;
        walk(d, depth + 1);
    }
}

void Scanner::scanOne(const std::wstring& path) {
    if (stop_) return;
    {
        std::lock_guard<std::mutex> lk(mu_);
        prog_.current = path;
        ++prog_.scanned;
    }

    ScanFinding f;
    f.file = path;
    f.size = fileSize(path);
    f.sha256 = sha256File(path);
    if (f.sha256.empty()) {
        f.verdict = L"Unreadable";
        f.detail = L"Could not read the file (locked or access denied)";
        f.severity = 0;
        std::lock_guard<std::mutex> lk(mu_);
        ++prog_.found;
        findings_.push_back(std::move(f));
        return;
    }

    bool isExe = iends(path, L".exe") || iends(path, L".dll") || iends(path, L".sys") ||
                 iends(path, L".scr") || iends(path, L".com") || iends(path, L".cpl") ||
                 iends(path, L".msi") || iends(path, L".ps1") || iends(path, L".js") || iends(path, L".vbs");

    if (isExe) {
        SigInfo si = verifySignatureCached(path);
        f.sig = si.state;
        f.signer = si.signer;
    }

    std::wstring badName;
    if (db_ && db_->lookup(f.sha256, badName)) {
        f.verdict = L"Malicious (local hash DB)";
        f.severity = 3;
        f.detail = L"Hash matches local signature list entry: " + badName;
    } else if (f.sig == SigState::Invalid) {
        f.verdict = L"Suspicious";
        f.severity = 2;
        f.detail = L"Authenticode signature is present but invalid - file may be tampered";
    } else if (isExe && pathLooksWritable(path)) {
        f.verdict = L"Suspicious location";
        f.severity = 2;
        f.detail = L"Executable stored in a temporary or user-writable directory: " + parentDir(path);
    } else {
        f.verdict = L"No detection (local checks)";
        f.severity = 0;
        f.detail = isExe ? (f.sig == SigState::Verified ? L"Signed by " + f.signer
                                                        : std::wstring(L"Unsigned - verify publisher before running"))
                         : std::wstring(L"Contents hashed; local checks only");
    }

    if (useDefender_ && isExe && !stop_) {
        int code = -1;
        std::wstring out;
        if (defenderScan(path, code, out)) {
            if (code == 2) {
                f.defender = L"THREAT FOUND";
                f.verdict = L"Malicious (Defender)";
                f.severity = 3;
                f.detail = L"Microsoft Defender reported a threat for this file";
            } else if (code == 0) {
                f.defender = L"Clean";
            } else {
                f.defender = wfmt(L"exit %d", code);
            }
        } else {
            f.defender = L"unavailable";
        }
    }

    {
        std::lock_guard<std::mutex> lk(mu_);
        ++prog_.found;
        if (f.severity == 3) ++prog_.malicious;
        else if (f.severity == 2) ++prog_.suspicious;
        findings_.push_back(std::move(f));
    }
}

void Scanner::run() {
    for (auto& t : targets_) {
        if (stop_) break;
        {
            std::lock_guard<std::mutex> lk(mu_);
            prog_.target = t;
        }
        if (dirExists(t)) {
            if (recurse_) walk(t, 0);
            else {
                WIN32_FIND_DATAW fd{};
                HANDLE h = FindFirstFileW((t + L"\\*").c_str(), &fd);
                if (h != INVALID_HANDLE_VALUE) {
                    do {
                        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                        scanOne(joinPath(t, fd.cFileName));
                    } while (FindNextFileW(h, &fd) && !stop_);
                    FindClose(h);
                }
            }
        } else if (fileExists(t)) {
            scanOne(t);
        } else {
            std::lock_guard<std::mutex> lk(mu_);
            prog_.error = L"Target not found: " + t;
        }
    }

    std::lock_guard<std::mutex> lk(mu_);
    prog_.done = true;
    prog_.cancelled = stop_;
    prog_.current.clear();
    std::sort(findings_.begin(), findings_.end(),
              [](const ScanFinding& a, const ScanFinding& b) { return a.severity > b.severity; });
    busy_ = false;

    if (log_) {
        log_->add(prog_.malicious > 0 ? Sev::Alert : Sev::Info, L"scanner", L"Scan finished",
                  wfmt(L"%d files scanned, %d suspicious, %d malicious", prog_.scanned, prog_.suspicious,
                       prog_.malicious));
    }
}

Scanner::Progress Scanner::progress() const {
    std::lock_guard<std::mutex> lk(mu_);
    return prog_;
}

std::vector<ScanFinding> Scanner::findings() const {
    std::lock_guard<std::mutex> lk(mu_);
    return findings_;
}

void Scanner::clearFindings() {
    std::lock_guard<std::mutex> lk(mu_);
    findings_.clear();
}

} // namespace sn
