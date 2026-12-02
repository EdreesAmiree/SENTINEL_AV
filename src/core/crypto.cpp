#include "crypto.h"
#include <bcrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <winver.h>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

namespace sn {

const wchar_t* sigStateText(SigState s) {
    switch (s) {
        case SigState::Unsigned:  return L"Unsigned";
        case SigState::Verified:  return L"Verified";
        case SigState::Untrusted: return L"Untrusted";
        case SigState::Invalid:   return L"Invalid";
        default:                  return L"Unknown";
    }
}
bool sigIsGood(SigState s) { return s == SigState::Verified; }

// ---------------------------------------------------------------------------
std::wstring sha256File(const std::wstring& path) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (f == INVALID_HANDLE_VALUE) return L"";

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD objSize = 0, cb = 0;
    std::vector<BYTE> objBuf, digest(32);
    std::vector<BYTE> buff(65536);
    std::wstring result;

    auto cleanup = [&]() {
        if (hash) BCryptDestroyHash(hash);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
        CloseHandle(f);
    };

    bool ok = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
              BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objSize, sizeof(objSize), &cb, 0) == 0;
    if (ok) {
        objBuf.resize(objSize);
        ok = BCryptCreateHash(alg, &hash, objBuf.data(), objSize, nullptr, 0, 0) == 0;
    }
    while (ok) {
        DWORD got = 0;
        if (!ReadFile(f, buff.data(), (DWORD)buff.size(), &got, nullptr)) { ok = false; break; }
        if (got == 0) break;
        if (BCryptHashData(hash, buff.data(), got, 0) != 0) { ok = false; break; }
    }
    if (ok && BCryptFinishHash(hash, digest.data(), (ULONG)digest.size(), 0) == 0) {
        wchar_t hex[65];
        for (int i = 0; i < 32; ++i) swprintf(hex + i * 2, 3, L"%02x", digest[i]);
        hex[64] = 0;
        result = hex;
    }
    cleanup();
    return result;
}

// ---------------------------------------------------------------------------
static std::wstring certName(PCCERT_CONTEXT ctx, DWORD type) {
    if (!ctx) return L"";
    DWORD n = CertGetNameStringW(ctx, type, 0, nullptr, nullptr, 0);
    if (n <= 1) return L"";
    std::wstring s(n, L'\0');
    CertGetNameStringW(ctx, type, 0, nullptr, s.data(), n);
    while (!s.empty() && s.back() == L'\0') s.pop_back();
    return s;
}

// Pull the signer certificate out of the file's PKCS#7 signature block.
static void extractSigner(const std::wstring& path, SigInfo& si) {
    HCERTSTORE store = nullptr;
    HCRYPTMSG msg = nullptr;
    DWORD enc = 0, contentType = 0, format = 0;
    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, path.c_str(),
                          CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                          CERT_QUERY_FORMAT_FLAG_BINARY, 0, &enc, &contentType, &format,
                          &store, &msg, nullptr))
        return;

    DWORD signerSize = 0;
    if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signerSize) && signerSize) {
        std::vector<BYTE> buf(signerSize);
        if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, buf.data(), &signerSize)) {
            auto* si_ = (CMSG_SIGNER_INFO*)buf.data();
            CERT_INFO ci{};
            ci.Issuer = si_->Issuer;
            ci.SerialNumber = si_->SerialNumber;
            PCCERT_CONTEXT cert = CertFindCertificateInStore(
                store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &ci, nullptr);
            if (cert) {
                si.signer = certName(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE);
                DWORD n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG,
                                             nullptr, nullptr, 0);
                if (n > 1) {
                    std::wstring iss(n, L'\0');
                    CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, nullptr,
                                       iss.data(), n);
                    while (!iss.empty() && iss.back() == L'\0') iss.pop_back();
                    si.issuer = iss;
                }
                CertFreeCertificateContext(cert);
            }
        }
    }
    if (msg) CryptMsgClose(msg);
    if (store) CertCloseStore(store, 0);
}

static SigInfo verifyUncached(const std::wstring& path) {
    SigInfo si;
    if (!fileExists(path)) { si.state = SigState::Unknown; return si; }

    std::wstring native = path;
    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = native.c_str();

    WINTRUST_DATA wd{};
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;   // offline-safe, no network stall
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_SAFER_FLAG;

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG st = WinVerifyTrust(nullptr, &action, &wd);

    switch (st) {
        case ERROR_SUCCESS:
            si.state = SigState::Verified;
            break;
        case TRUST_E_NOSIGNATURE:
        case TRUST_E_SUBJECT_FORM_UNKNOWN:
        case TRUST_E_PROVIDER_UNKNOWN:
            si.state = SigState::Unsigned;
            break;
        case TRUST_E_EXPLICIT_DISTRUST:
        case CERT_E_UNTRUSTEDROOT:
        case CERT_E_CHAINING:
        case CERT_E_REVOKED:
        case TRUST_E_SUBJECT_NOT_TRUSTED:
            si.state = SigState::Untrusted;
            break;
        default:
            si.state = SigState::Invalid;
            break;
    }

    if (si.state == SigState::Verified || si.state == SigState::Untrusted) extractSigner(path, si);

    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &wd);
    return si;
}

// cache: key = path, value = (size, mtime, SigInfo)
struct CacheEntry { uint64_t size, mtime; SigInfo info; };
static std::map<std::wstring, CacheEntry> g_cache;
static std::mutex g_cacheMu;

SigInfo verifySignature(const std::wstring& path) {
    SigInfo si = verifyUncached(path);
    std::lock_guard<std::mutex> lk(g_cacheMu);
    if (g_cache.size() > 4096) g_cache.clear();
    g_cache[path] = CacheEntry{ fileSize(path), fileWriteTime(path), si };
    return si;
}

SigInfo verifySignatureCached(const std::wstring& path) {
    if (path.empty()) return SigInfo{};
    uint64_t sz = fileSize(path), mt = fileWriteTime(path);
    {
        std::lock_guard<std::mutex> lk(g_cacheMu);
        auto it = g_cache.find(path);
        if (it != g_cache.end() && it->second.size == sz && it->second.mtime == mt) return it->second.info;
    }
    return verifySignature(path);
}

// ---------------------------------------------------------------------------
FileMeta fileMetadata(const std::wstring& path) {
    FileMeta m;
    DWORD handle = 0;
    DWORD sz = GetFileVersionInfoSizeW(path.c_str(), &handle);
    if (!sz) return m;
    std::vector<BYTE> buf(sz);
    if (!GetFileVersionInfoW(path.c_str(), 0, sz, buf.data())) return m;

    struct { const wchar_t* key; std::wstring* out; } fields[] = {
        { L"CompanyName", &m.company },
        { L"FileDescription", &m.description },
    };
    for (auto& f : fields) {
        wchar_t* val = nullptr;
        UINT len = 0;
        if (VerQueryValueW(buf.data(), (L"\\StringFileInfo\\040904B0\\" + std::wstring(f.key)).c_str(),
                           (LPVOID*)&val, &len) && val) {
            *f.out = std::wstring(val, len ? len - 1 : 0);
        }
    }
    VS_FIXEDFILEINFO* fi = nullptr;
    UINT fl = 0;
    if (VerQueryValueW(buf.data(), L"\\", (LPVOID*)&fi, &fl) && fi) {
        m.version = wfmt(L"%u.%u.%u.%u", HIWORD(fi->dwFileVersionMS), LOWORD(fi->dwFileVersionMS),
                         HIWORD(fi->dwFileVersionLS), LOWORD(fi->dwFileVersionLS));
        m.isPE = true;
    }
    return m;
}

// ---------------------------------------------------------------------------
void HashDb::reload() {
    std::lock_guard<std::mutex> lk(mu_);
    map_.clear();
    std::string raw;
    if (!readFileText(path(), raw, 16u << 20)) return;
    std::wstring text = fromUtf8(raw);
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find(L'\n', pos);
        std::wstring line = text.substr(pos, (nl == std::wstring::npos) ? std::wstring::npos : nl - pos);
        pos = (nl == std::wstring::npos) ? text.size() : nl + 1;
        line = trim(line);
        if (line.empty() || line[0] == L'#') continue;
        auto parts = split(line, L'\t');
        if (parts.empty()) continue;
        std::wstring hash = lower(trim(parts[0]));
        if (hash.size() != 64) continue;
        std::wstring name = parts.size() > 2 ? parts[2] : (parts.size() > 1 ? parts[1] : L"listed");
        map_[hash] = name;
    }
}

bool HashDb::lookup(const std::wstring& sha, std::wstring& name) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = map_.find(lower(sha));
    if (it == map_.end()) return false;
    name = it->second;
    return true;
}

} // namespace sn
