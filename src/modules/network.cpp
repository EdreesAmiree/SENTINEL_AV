// Include order matters here (MSVC): platform.h puts <winsock2.h> and
// <ws2tcpip.h> in front of <windows.h>. Without that ordering the IPv6 owner-PID
// structures below (MIB_TCP6ROW_OWNER_PID / MIB_UDP6ROW_OWNER_PID) are not
// declared by <iphlpapi.h> and the file does not compile.
#include "../core/platform.h"

#include "network.h"
#include "process.h"

#include <iphlpapi.h>
#include <algorithm>

namespace sn {

static std::wstring fmtV4(DWORD addr) {
    const BYTE* b = (const BYTE*)&addr;
    return wfmt(L"%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

static std::wstring fmtV6(const UCHAR* a) {
    // 8 big-endian 16-bit groups, no zero compression (kept simple and unambiguous)
    return wfmt(L"%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12], a[13],
                a[14], a[15]);
}

static const wchar_t* tcpStateText(DWORD st) {
    switch (st) {
        case MIB_TCP_STATE_CLOSED: return L"CLOSED";
        case MIB_TCP_STATE_LISTEN: return L"LISTEN";
        case MIB_TCP_STATE_SYN_SENT: return L"SYN_SENT";
        case MIB_TCP_STATE_SYN_RCVD: return L"SYN_RCVD";
        case MIB_TCP_STATE_ESTAB: return L"ESTABLISHED";
        case MIB_TCP_STATE_FIN_WAIT1: return L"FIN_WAIT1";
        case MIB_TCP_STATE_FIN_WAIT2: return L"FIN_WAIT2";
        case MIB_TCP_STATE_CLOSE_WAIT: return L"CLOSE_WAIT";
        case MIB_TCP_STATE_CLOSING: return L"CLOSING";
        case MIB_TCP_STATE_LAST_ACK: return L"LAST_ACK";
        case MIB_TCP_STATE_TIME_WAIT: return L"TIME_WAIT";
        case MIB_TCP_STATE_DELETE_TCB: return L"DELETE_TCB";
        default: return L"?";
    }
}

bool NetworkMonitor::isRemoteAccessTool(const std::wstring& procName) {
    static const wchar_t* tools[] = {
        L"anydesk", L"teamviewer", L"tv_w32", L"tv_x64", L"rustdesk", L"vnc", L"winvnc",
        L"screenconnect", L"connectwisecontrol", L"gotohttp", L"logmein", L"splashtop", L"ammyy",
        L"supremo", L"dwagent", L"remoting_host", L"mstsc", L"rdpclip", L"ngrok", L"cloudflared",
        L"plink", L"putty", L"ssh", L"r_server", L"radmin", L"ateraagent", L"assist", L"parsec",
    };
    std::wstring n = lower(procName);
    for (auto t : tools) if (n.find(t) != std::wstring::npos) return true;
    return false;
}

bool NetworkMonitor::isLoopback(const std::wstring& ip) {
    return ip.rfind(L"127.", 0) == 0 || ip == L"::1" || ip == L"0.0.0.0" || ip == L"::";
}

bool NetworkMonitor::isPrivateIp(const std::wstring& ip) {
    if (isLoopback(ip)) return true;
    if (ip.rfind(L"10.", 0) == 0 || ip.rfind(L"192.168.", 0) == 0) return true;
    if (ip.rfind(L"172.16.", 0) == 0) return true;
    for (int i = 17; i <= 31; ++i) {
        if (ip.rfind(wfmt(L"172.%d.", i), 0) == 0) return true;
    }
    if (ip.rfind(L"169.254.", 0) == 0 || ip.rfind(L"fe80", 0) == 0) return true;
    return false;
}

void NetworkMonitor::addRows(const void* table, bool isV6, bool isUdp,
                             const std::map<DWORD, std::wstring>& pidNames, std::vector<NetConn>& out) {
    if (!table) return;
    if (!isUdp) {
        DWORD n = *(const DWORD*)table;
        for (DWORD i = 0; i < n; ++i) {
            NetConn c;
            c.proto = L"TCP";
            if (!isV6) {
                auto* row = (const MIB_TCPROW_OWNER_PID*)((const BYTE*)table + sizeof(DWORD)) + i;
                c.local = fmtV4(row->dwLocalAddr) + wfmt(L":%u", ntohs((u_short)row->dwLocalPort));
                c.lport = ntohs((u_short)row->dwLocalPort);
                c.remote = fmtV4(row->dwRemoteAddr) + wfmt(L":%u", ntohs((u_short)row->dwRemotePort));
                c.rport = ntohs((u_short)row->dwRemotePort);
                c.state = tcpStateText(row->dwState);
                c.pid = row->dwOwningPid;
            } else {
                auto* row = (const MIB_TCP6ROW_OWNER_PID*)((const BYTE*)table + sizeof(DWORD)) + i;
                c.local = L"[" + fmtV6(row->ucLocalAddr) + L"]" + wfmt(L":%u", ntohs((u_short)row->dwLocalPort));
                c.lport = ntohs((u_short)row->dwLocalPort);
                c.remote = L"[" + fmtV6(row->ucRemoteAddr) + L"]" + wfmt(L":%u", ntohs((u_short)row->dwRemotePort));
                c.rport = ntohs((u_short)row->dwRemotePort);
                c.state = tcpStateText(row->dwState);
                c.pid = row->dwOwningPid;
            }
            out.push_back(std::move(c));
        }
    } else {
        DWORD n = *(const DWORD*)table;
        for (DWORD i = 0; i < n; ++i) {
            NetConn c;
            c.proto = L"UDP";
            c.state = L"-";
            if (!isV6) {
                auto* row = (const MIB_UDPROW_OWNER_PID*)((const BYTE*)table + sizeof(DWORD)) + i;
                c.local = fmtV4(row->dwLocalAddr) + wfmt(L":%u", ntohs((u_short)row->dwLocalPort));
                c.lport = ntohs((u_short)row->dwLocalPort);
                c.pid = row->dwOwningPid;
            } else {
                auto* row = (const MIB_UDP6ROW_OWNER_PID*)((const BYTE*)table + sizeof(DWORD)) + i;
                c.local = L"[" + fmtV6(row->ucLocalAddr) + L"]" + wfmt(L":%u", ntohs((u_short)row->dwLocalPort));
                c.lport = ntohs((u_short)row->dwLocalPort);
                c.pid = row->dwOwningPid;
            }
            c.remote = L"*:*";
            out.push_back(std::move(c));
        }
    }
}

static std::vector<BYTE> getTable(bool isUdp, bool isV6, DWORD* rc) {
    DWORD size = 32 * 1024;
    std::vector<BYTE> buf(size);
    ULONG fam = isV6 ? AF_INET6 : AF_INET;
    for (int attempt = 0; attempt < 6; ++attempt) {
        ULONG len = size;
        DWORD r = isUdp ? GetExtendedUdpTable(buf.data(), &len, FALSE, fam, UDP_TABLE_OWNER_PID, 0)
                        : GetExtendedTcpTable(buf.data(), &len, FALSE, fam, TCP_TABLE_OWNER_PID_ALL, 0);
        *rc = r;
        if (r == NO_ERROR) return buf;
        if (r != ERROR_INSUFFICIENT_BUFFER) return {};
        size = len + 4096;
        buf.assign(size, 0);
    }
    return {};
}

void NetworkMonitor::collect(const std::map<DWORD, std::wstring>& pidNames) {
    std::vector<NetConn> out;
    DWORD rc = 0;

    if (auto t = getTable(false, false, &rc); !t.empty()) addRows(t.data(), false, false, pidNames, out);
    if (auto t = getTable(false, true, &rc); !t.empty()) addRows(t.data(), true, false, pidNames, out);
    if (auto t = getTable(true, false, &rc); !t.empty()) addRows(t.data(), false, true, pidNames, out);
    if (auto t = getTable(true, true, &rc); !t.empty()) addRows(t.data(), true, true, pidNames, out);

    // annotate
    for (auto& c : out) {
        auto it = pidNames.find(c.pid);
        c.proc = (it != pidNames.end()) ? it->second : (c.pid == 0 ? L"(system)" : L"(unknown)");
        bool ext = c.proto == L"TCP" && !c.remote.empty() && !isLoopback(c.remote);
        c.external = ext && c.state == L"ESTABLISHED";

        int risk = 0;
        std::wstring note;
        if (isRemoteAccessTool(c.proc)) {
            risk += 25;
            note = L"Remote-access software (may be legitimate - verify)";
        }
        if (c.state == L"LISTEN" && c.lport < 1024) {
            note = note.empty() ? L"Privileged listening port" : note + L"; privileged port";
        } else if (c.state == L"LISTEN" && c.lport >= 1024) {
            risk += 5;
            if (note.empty()) note = L"Listening on high port";
        }
        if (c.external) {
            if (isRemoteAccessTool(c.proc)) risk += 10;
            if (c.rport == 4444 || c.rport == 1337 || c.rport == 31337 || c.rport == 6667 || c.rport == 8888 ||
                c.rport == 9001 || c.rport == 5555) {
                risk += 25;
                note = L"Uncommon remote port (common in tooling/backdoors)";
            }
            if (!isPrivateIp(c.remote)) risk += 3;
        }
        if (c.proto == L"UDP" && c.lport == 0) risk = 0;
        c.risk = risk > 100 ? 100 : risk;
        c.note = note;
    }

    std::sort(out.begin(), out.end(), [](const NetConn& a, const NetConn& b) {
        auto rank = [](const NetConn& c) {
            if (c.state == L"ESTABLISHED") return 0;
            if (c.state == L"LISTEN") return 1;
            return 2;
        };
        int ra = rank(a), rb = rank(b);
        if (ra != rb) return ra < rb;
        if (a.risk != b.risk) return a.risk > b.risk;
        return a.proc < b.proc;
    });

    std::lock_guard<std::mutex> lk(mu_);
    rows_ = std::move(out);
}

std::vector<NetConn> NetworkMonitor::snapshot() const {
    std::lock_guard<std::mutex> lk(mu_);
    return rows_;
}

size_t NetworkMonitor::count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return rows_.size();
}

int NetworkMonitor::establishedExternal() const {
    std::lock_guard<std::mutex> lk(mu_);
    int n = 0;
    for (auto& c : rows_) if (c.external) ++n;
    return n;
}

int NetworkMonitor::listeningCount() const {
    std::lock_guard<std::mutex> lk(mu_);
    int n = 0;
    for (auto& c : rows_) if (c.state == L"LISTEN") ++n;
    return n;
}

NetConn NetworkMonitor::find(const std::wstring& proto, const std::wstring& local, const std::wstring& remote,
                             DWORD pid) const {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& c : rows_)
        if (c.proto == proto && c.local == local && c.remote == remote && c.pid == pid) return c;
    return NetConn{};
}

} // namespace sn
