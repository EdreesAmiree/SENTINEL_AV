// SENTINEL - TCP/UDP endpoint monitor with risk heuristics
#pragma once
#include "../app/model.h"
#include <mutex>
#include <map>

namespace sn {

class NetworkMonitor {
public:
    void collect(const std::map<DWORD, std::wstring>& pidNames);
    std::vector<NetConn> snapshot() const;
    int establishedExternal() const;
    int listeningCount() const;
    size_t count() const;
    NetConn find(const std::wstring& proto, const std::wstring& local, const std::wstring& remote, DWORD pid) const;

    static bool isRemoteAccessTool(const std::wstring& procName);
    static bool isLoopback(const std::wstring& ip);
    static bool isPrivateIp(const std::wstring& ip);

private:
    void addRows(const void* table, bool isV6, bool isUdp, const std::map<DWORD, std::wstring>& pidNames,
                 std::vector<NetConn>& out);

    mutable std::mutex mu_;
    std::vector<NetConn> rows_;
};

} // namespace sn
