#include "log.h"
#include <cstdlib>

namespace sn {

static const size_t kRingMax = 4000;
static const uint64_t kRotateBytes = 8u << 20;

void EventLog::init() {
    std::lock_guard<std::mutex> lk(mu_);
    if (inited_) return;
    inited_ = true;
    loadTail(600);
}

void EventLog::rotateIfNeeded() {
    uint64_t sz = fileSize(filePath());
    if (sz < kRotateBytes) return;
    std::wstring old = filePath() + L".1";
    deleteFileQuiet(old);
    MoveFileExW(filePath().c_str(), old.c_str(), MOVEFILE_REPLACE_EXISTING);
}

// Minimal JSONL reader for the exact shape we write.
// Handles both quoted strings (with the escapes we emit) and bare numbers,
// which the first version got wrong: timestamps were read as 0.
static bool readJsonField(const std::wstring& line, const wchar_t* name, std::wstring& out) {
    std::wstring key = std::wstring(L"\"") + name + L"\"";
    size_t p = line.find(key);
    if (p == std::wstring::npos) return false;
    p = line.find(L':', p + key.size());
    if (p == std::wstring::npos) return false;
    ++p;
    while (p < line.size() && (line[p] == L' ' || line[p] == L'\t')) ++p;
    if (p >= line.size()) return false;

    std::wstring v;
    if (line[p] == L'"') {
        for (size_t i = p + 1; i < line.size(); ++i) {
            wchar_t c = line[i];
            if (c == L'\\' && i + 1 < line.size()) {
                wchar_t n = line[++i];
                if (n == L'n') v += L'\n';
                else if (n == L'r') v += L'\r';
                else if (n == L't') v += L'\t';
                else if (n == L'u') { i += 4; v += L'?'; }
                else v += n;
            } else if (c == L'"') {
                break;
            } else {
                v += c;
            }
        }
    } else {
        for (size_t i = p; i < line.size(); ++i) {
            wchar_t c = line[i];
            if (c == L',' || c == L'}' || c == L'\r' || c == L'\n') break;
            v += c;
        }
        v = trim(v);
    }
    out = v;
    return true;
}

static bool parseLine(const std::wstring& line, Event& ev) {
    std::wstring ts;
    if (!readJsonField(line, L"ts", ts) || ts.empty()) return false;
    ev.ts = (time_t)_wtoi64(ts.c_str());
    std::wstring sv, mod, title, detail;
    readJsonField(line, L"sev", sv);
    readJsonField(line, L"mod", mod);
    readJsonField(line, L"title", title);
    readJsonField(line, L"detail", detail);
    ev.sev = sv == L"CRITICAL" ? Sev::Critical : sv == L"ALERT" ? Sev::Alert : sv == L"WARN" ? Sev::Warn : Sev::Info;
    ev.module = mod;
    ev.title = title;
    ev.detail = detail;
    return true;
}

void EventLog::loadTail(size_t maxLines) {
    std::string raw;
    if (!readFileText(filePath(), raw, 2u << 20)) return;
    std::wstring text = fromUtf8(raw);
    std::vector<Event> evs;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find(L'\n', pos);
        std::wstring line = text.substr(pos, (nl == std::wstring::npos) ? std::wstring::npos : nl - pos);
        pos = (nl == std::wstring::npos) ? text.size() : nl + 1;
        Event e;
        if (parseLine(line, e)) { evs.push_back(e); ++total_; }
    }
    size_t start = evs.size() > maxLines ? evs.size() - maxLines : 0;
    for (size_t i = start; i < evs.size(); ++i) ring_.push_back(evs[i]);
    while (ring_.size() > kRingMax) ring_.pop_front();
}

void EventLog::add(Sev sev, const std::wstring& module, const std::wstring& title, const std::wstring& detail) {
    Event ev;
    ev.ts = nowEpoch();
    ev.sev = sev;
    ev.module = module;
    ev.title = title;
    ev.detail = detail;

    std::wstring line = wfmt(
        L"{\"ts\":%lld,\"t\":\"%s\",\"sev\":\"%s\",\"mod\":\"%s\",\"title\":\"%s\",\"detail\":\"%s\"}\n",
        (long long)ev.ts, stampOf(ev.ts).c_str(), sevName(sev), jsonEscape(module).c_str(),
        jsonEscape(title).c_str(), jsonEscape(detail).c_str());

    std::lock_guard<std::mutex> lk(mu_);
    ring_.push_back(ev);
    ++total_;
    while (ring_.size() > kRingMax) ring_.pop_front();
    rotateIfNeeded();
    writeFileText(filePath(), toUtf8(line), true);
}

std::vector<Event> EventLog::recent(size_t n) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<Event> out;
    size_t start = ring_.size() > n ? ring_.size() - n : 0;
    for (size_t i = ring_.size(); i > start; --i) out.push_back(ring_[i - 1]);
    return out;
}

size_t EventLog::countSince(time_t t, Sev minSev) const {
    std::lock_guard<std::mutex> lk(mu_);
    size_t c = 0;
    for (auto& e : ring_) if (e.ts >= t && (int)e.sev >= (int)minSev) ++c;
    return c;
}

void EventLog::clearAll() {
    std::lock_guard<std::mutex> lk(mu_);
    ring_.clear();
    total_ = 0;
    writeFileText(filePath(), "");
}

} // namespace sn
