// SENTINEL - hashing (CNG) and Authenticode verification (WinTrust)
#pragma once
#include "util.h"
#include <map>

namespace sn {

enum class SigState { Unknown = 0, Unsigned = 1, Verified = 2, Untrusted = 3, Invalid = 4 };

const wchar_t* sigStateText(SigState s);
bool sigIsGood(SigState s);

struct SigInfo {
    SigState state = SigState::Unknown;
    std::wstring signer;   // simple display name of signer
    std::wstring issuer;
};

// SHA-256 of a file, lowercase hex. Empty string on failure.
std::wstring sha256File(const std::wstring& path);

// Authenticode verification. Caches by path+size+mtime.
SigInfo verifySignature(const std::wstring& path);

// Signed/unsigned but cached: cheap for repeated calls in monitor loops.
SigInfo verifySignatureCached(const std::wstring& path);

// File version metadata (CompanyName / FileDescription), best effort.
struct FileMeta {
    std::wstring company;
    std::wstring description;
    std::wstring version;
    bool isPE = false;
};
FileMeta fileMetadata(const std::wstring& path);

// Local known-hash database: lines of "sha256<TAB>verdict<TAB>name"
class HashDb {
public:
    void reload();
    // returns true if hash known-bad
    bool lookup(const std::wstring& sha, std::wstring& name) const;
    size_t size() const { return (size_t)map_.size(); }
    std::wstring path() const { return joinPath(dataDir(), L"hashes.txt"); }

private:
    std::map<std::wstring, std::wstring> map_;
    mutable std::mutex mu_;
};

} // namespace sn
