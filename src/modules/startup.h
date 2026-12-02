// SENTINEL - startup / persistence inspector
//
// Enumerates Run & RunOnce keys, Startup folders, Scheduled Tasks and Services.
// Disabling is always reversible: registry values are moved into a SENTINEL backup
// key, startup files are moved (not deleted) into the app data folder, and
// task/service entries are set to disabled rather than removed.
#pragma once
#include "../app/model.h"
#include <mutex>

namespace sn {

class StartupInspector {
public:
    void collect(bool includeTasksAndServices);
    std::vector<StartupEntry> snapshot() const;
    bool disable(const std::wstring& id, std::wstring& err);
    bool enable(const std::wstring& id, std::wstring& err);
    size_t count() const;

private:
    void collectRunKeys();
    void collectFolders();
    void collectTasks();
    void collectServices();
    void addEntry(StartupEntry e);

    mutable std::mutex mu_;
    std::vector<StartupEntry> entries_;
};

} // namespace sn
