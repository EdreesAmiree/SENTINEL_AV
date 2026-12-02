#include "ransomware.h"
#include <unordered_set>

namespace sn {

static const DWORD kFilter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
                             FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE |
                             FILE_NOTIFY_CHANGE_CREATION;

static bool benignNewExt(const std::wstring& ext) {
    static const std::unordered_set<std::wstring> benign = {
        L"",       L".tmp",   L".temp",  L".crdownload", L".part", L".partial", L".download",
        L".bak",   L".old",   L".swp",   L".log",        L".dat",  L".ini",    L".db",
        L".docx",  L".doc",   L".xlsx",  L".xls",        L".pptx", L".pdf",    L".txt",
        L".rtf",   L".csv",   L".json",  L".xml",        L".html", L".htm",    L".md",
        L".jpg",   L".jpeg",  L".png",   L".gif",        L".bmp",  L".svg",    L".heic",
        L".mp3",   L".mp4",   L".mkv",   L".avi",        L".mov",  L".wav",    L".flac",
        L".zip",   L".7z",    L".rar",   L".tar",        L".gz",   L".iso",    L".eml",
        L".msg",   L".pst",   L".ost",   L".one",        L".vsdx", L".psd",    L".ai",
        L".dwg",   L".sql",   L".py",    L".js",         L".cpp",  L".h",      L".cs",
        L".lnk",   L".url",   L".desktop",
    };
    return benign.count(lower(ext)) > 0;
}

RansomEngine::~RansomEngine() { stop(); }

void RansomEngine::createCanary(Watcher* w) {
    if (!canaryOn_ || w->dir.empty()) return;
    // Reuse an existing canary so restarts never litter the user's folders.
    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW((w->dir + L"\\.sentinel_canary_*.txt").c_str(), &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        std::wstring existing = joinPath(w->dir, fd.cFileName);
        FindClose(hFind);
        if (fileExists(existing)) { w->canary = existing; return; }
    }
    std::wstring name = L".sentinel_canary_" + guidLike().substr(0, 8) + L".txt";
    std::wstring full = joinPath(w->dir, name);
    std::string body = "SENTINEL canary file. Its content is not user data.\r\n"
                       "If this file is renamed, modified or deleted by anything other than the user,\r\n"
                       "SENTINEL raises a high-confidence ransomware alert.\r\n";
    if (writeFileText(full, body)) w->canary = full;
}

void RansomEngine::start(const std::vector<std::wstring>& dirs, const Config& cfg, AlertFn alert) {
    stop();
    alert_ = std::move(alert);
    winSec_ = cfg.ransomWindowSec();
    thrW_ = cfg.ransomWriteThreshold();
    thrR_ = cfg.ransomRenameThreshold();
    thrD_ = cfg.ransomDeleteThreshold();
    canaryOn_ = cfg.canaryEnabled();
    if (winSec_ < 3) winSec_ = 3;

    {
        std::lock_guard<std::mutex> lk(mu_);
        window_.clear();
    }
    if (!canaryOn_) {
        for (auto& d : dirs) {
            if (!dirExists(d)) continue;
            WIN32_FIND_DATAW fd{};
            HANDLE hFind = FindFirstFileW((d + L"\\.sentinel_canary_*.txt").c_str(), &fd);
            if (hFind == INVALID_HANDLE_VALUE) continue;
            do {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
                    deleteFileQuiet(joinPath(d, fd.cFileName));
            } while (FindNextFileW(hFind, &fd));
            FindClose(hFind);
        }
    }
    int started = 0;
    for (auto& d : dirs) {
        if (d.empty()) continue;
        if (!dirExists(d)) continue;
        if (started >= 16) break;   // bounded: one thread per protected directory
        auto w = std::make_unique<Watcher>();
        w->dir = d;
        Watcher* raw = w.get();
        watchers_.push_back(std::move(w));
        createCanary(raw);
        raw->th = std::thread([this, raw] { watchLoop(raw); });
        ++started;
    }
    running_ = started > 0;
}

void RansomEngine::stop() {
    for (auto& w : watchers_) {
        w->stop = true;
    }
    for (auto& w : watchers_) {
        if (w->th.joinable()) w->th.join();
    }
    watchers_.clear();
    running_ = false;
}

std::vector<std::wstring> RansomEngine::dirs() const {
    std::vector<std::wstring> v;
    for (auto& w : watchers_) v.push_back(w->dir);
    return v;
}

int RansomEngine::canaryCount() const {
    int n = 0;
    for (auto& w : watchers_) if (!w->canary.empty()) ++n;
    return n;
}

void RansomEngine::watchLoop(Watcher* w) {
    HANDLE hDir = CreateFileW(w->dir.c_str(), FILE_LIST_DIRECTORY,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                              FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, nullptr);
    if (hDir == INVALID_HANDLE_VALUE) {
        w->error = L"Cannot open directory: " + winErrorText(GetLastError());
        return;
    }

    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::vector<BYTE> buf(64 * 1024);

    while (!w->stop) {
        ResetEvent(ev);
        OVERLAPPED ov{};
        ov.hEvent = ev;
        DWORD ret = 0;
        if (!ReadDirectoryChangesW(hDir, buf.data(), (DWORD)buf.size(), TRUE, kFilter, &ret, &ov, nullptr)) break;

        DWORD wr = WaitForSingleObject(ev, 400);
        if (wr == WAIT_TIMEOUT) {
            CancelIoEx(hDir, &ov);
            DWORD got = 0;
            GetOverlappedResult(hDir, &ov, &got, TRUE);
            continue;
        }
        DWORD bytes = 0;
        if (!GetOverlappedResult(hDir, &ov, &bytes, FALSE) || bytes == 0) continue;

        std::vector<Ev> evs;
        uint64_t now = GetTickCount64();
        BYTE* base = buf.data();
        DWORD off = 0;
        std::wstring pendingOldExt;
        for (;;) {
            auto* fni = (FILE_NOTIFY_INFORMATION*)(base + off);
            std::wstring name(fni->FileName, fni->FileNameLength / sizeof(wchar_t));
            std::wstring rel = name;
            // relative path inside the tree
            if (!w->canary.empty() && !rel.empty()) {
                std::wstring baseName = fileName(rel);
                std::wstring canaryName = fileName(w->canary);
                if (_wcsicmp(baseName.c_str(), canaryName.c_str()) == 0) {
                    // canary touched: high confidence signal
                    Ev e;
                    e.tick = now;
                    e.kind = 9;
                    e.name = rel;
                    evs.push_back(e);
                }
            }
            if (!w->canary.empty() && _wcsicmp(fileName(rel).c_str(), fileName(w->canary).c_str()) == 0) {
                // skip normal counting for our own canary
            } else {
                Ev e;
                e.tick = now;
                e.name = rel;
                switch (fni->Action) {
                    case FILE_ACTION_ADDED:
                    case FILE_ACTION_MODIFIED: {
                        // size/modify events for directories are noisy; still useful but weight later
                        e.kind = 1;
                        evs.push_back(e);
                        break;
                    }
                    case FILE_ACTION_REMOVED: {
                        e.kind = 3;
                        evs.push_back(e);
                        break;
                    }
                    case FILE_ACTION_RENAMED_OLD_NAME: {
                        pendingOldExt = fileExt(rel);
                        break;
                    }
                    case FILE_ACTION_RENAMED_NEW_NAME: {
                        e.kind = 2;
                        evs.push_back(e);
                        std::wstring newExt = fileExt(rel);
                        if (!pendingOldExt.empty() || !newExt.empty()) {
                            if (_wcsicmp(pendingOldExt.c_str(), newExt.c_str()) != 0 && !benignNewExt(newExt)) {
                                Ev e2;
                                e2.tick = now;
                                e2.kind = 4;
                                e2.name = rel;
                                evs.push_back(e2);
                            }
                        }
                        pendingOldExt.clear();
                        break;
                    }
                    default: break;
                }
            }
            w->events++;
            if (fni->NextEntryOffset == 0) break;
            off += fni->NextEntryOffset;
        }
        if (!evs.empty()) onEvents(w, evs);
    }

    CloseHandle(ev);
    CloseHandle(hDir);
}

void RansomEngine::onEvents(Watcher* w, std::vector<Ev>& evs) {
    std::vector<Ev> alerts;
    {
        std::lock_guard<std::mutex> lk(mu_);
        uint64_t cutoff = GetTickCount64() - (uint64_t)winSec_ * 1000;
        for (auto& e : evs) {
            window_.push_back(e);
            totalEvents_++;
            if (e.kind == 9) {
                lastAlertText_ = L"Canary file touched in " + w->dir + L" (" + fileName(e.name) + L")";
                alerts.push_back(e);
            }
            if (!e.name.empty()) lastFile_ = joinPath(w->dir, e.name);
        }
        while (!window_.empty() && window_.front().tick < cutoff) window_.pop_front();
        while (window_.size() > 20000) window_.pop_front();

        // throttle evaluation to 4 Hz
        uint64_t nowTick = GetTickCount64();
        if (nowTick - lastAlertTick_ > 250) {
            lastAlertTick_ = nowTick;
            evaluateLocked();
        }
    }
    for (auto& e : alerts) {
        if (alert_) {
            alert_(Sev::Critical, L"Canary file tampered",
                   L"A decoy file in " + w->dir + L" was modified, renamed or deleted: " + fileName(e.name) +
                       L". This is a high-confidence ransomware signal.");
        }
        if (!w->canary.empty() && !fileExists(w->canary)) createCanary(w);
    }
}

void RansomEngine::evaluateLocked() {
    int writes = 0, renames = 0, deletes = 0, newExt = 0;
    std::wstring sample;
    for (auto& e : window_) {
        switch (e.kind) {
            case 1: ++writes; break;
            case 2: ++renames; break;
            case 3: ++deletes; break;
            case 4: ++newExt; break;
            default: break;
        }
    }
    int categories = 0;
    if (writes >= thrW_) ++categories;
    if (renames >= thrR_) ++categories;
    if (deletes >= thrD_) ++categories;
    if (newExt >= 15) ++categories;
    if (categories == 0) return;

    // Rate limit unconditionally: a sustained attack must not flood the log or the
    // notification queue. Suppressed cycles are counted and reported with the next alert.
    time_t now = nowEpoch();
    if (lastAlert_ != 0 && (now - lastAlert_) < 10) {
        ++suppressed_;
        return;
    }
    lastAlert_ = now;

    Sev sev = categories >= 2 ? Sev::Critical : Sev::Alert;
    std::wstring detail = wfmt(
        L"Rapid file activity detected in a protected directory: %d writes, %d renames, %d deletions, "
        L"%d new/unknown extensions within %d seconds. Thresholds: %d/%d/%d.",
        writes, renames, deletes, newExt, winSec_, thrW_, thrR_, thrD_);
    if (!lastFile_.empty()) detail += L" Most recent: " + lastFile_;
    if (suppressed_ > 0) {
        detail += wfmt(L" [%d further detection cycle(s) rate-limited since the previous alert]", suppressed_);
        suppressed_ = 0;
    }
    lastAlertText_ = detail;
    if (alert_) alert_(sev, L"Ransomware-like file activity", detail);
}

// A burst of writes followed by silence is exactly how ransomware finishes a folder.
// Event-driven evaluation alone would miss it, so the engine also evaluates on a timer.
void RansomEngine::tick() {
    if (!running_) return;
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t cutoff = GetTickCount64() - (uint64_t)winSec_ * 1000;
    while (!window_.empty() && window_.front().tick < cutoff) window_.pop_front();
    evaluateLocked();
}

RansomStatus RansomEngine::status() const {
    RansomStatus st;
    st.protectedDirs = (int)watchers_.size();
    for (auto& w : watchers_) if (w->th.joinable()) ++st.watchersActive;
    st.canaries = canaryCount();
    st.elevatedMonitoring = isElevated();

    std::lock_guard<std::mutex> lk(mu_);
    uint64_t now = GetTickCount64();
    uint64_t cutoff = now - (uint64_t)winSec_ * 1000;
    int n = 0;
    for (auto& e : window_) {
        if (e.tick < cutoff) continue;
        ++n;
        switch (e.kind) {
            case 1: ++st.writes; break;
            case 2: ++st.renames; break;
            case 3: ++st.deletes; break;
            case 4: ++st.newExt; break;
            default: break;
        }
        if (e.kind == 1 || e.kind == 2 || e.kind == 3) st.lastEvent = nowEpoch();
    }
    st.eventsInWindow = n;
    st.ratePerSec = (double)n / (double)winSec_;
    st.lastAlert = lastAlert_;
    st.lastAlertText = lastAlertText_;
    st.lastFile = lastFile_;
    return st;
}

} // namespace sn
