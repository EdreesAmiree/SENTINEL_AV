// SENTINEL - Windows Firewall control (INetFwPolicy2) for network isolation
#pragma once
#include "util.h"
#include <netfw.h>

namespace sn {

class Firewall {
public:
    ~Firewall();

    // Isolate the host: set default outbound action to block on every profile and
    // allow only SENTINEL itself. Original profile state is persisted first so the
    // machine can always be recovered, including after a crash.
    bool isolate(std::wstring& err);

    // Restore the exact profile state recorded by isolate().
    bool restore(std::wstring& err);

    bool isolatedActive() const;
    static bool stateFileExists();
    static std::wstring statePath();

    // Per-address outbound block rule used by the network module.
    bool blockRemote(const std::wstring& remoteIp, std::wstring& err, std::wstring& ruleName);
    bool removeRule(const std::wstring& ruleName, std::wstring& err);

    // Remove every SENTINEL-owned rule (group "SENTINEL"). Safe to call any time.
    bool removeGroupRules(std::wstring& err);

    bool firewallEnabledAllProfiles(bool& enabled, std::wstring& err) const;

    mutable int lastContainedRules = 0;

private:
    bool applyProfileAction(long profileBit, NET_FW_ACTION action, std::wstring& err);
    NET_FW_ACTION profileAction(long profileBit, std::wstring& err);
    bool addAllowSelfRule(std::wstring& err);
};

} // namespace sn
