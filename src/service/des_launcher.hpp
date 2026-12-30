#pragma once

#include "cert_validator.hpp"
#include "pipe_rpc_servers.hpp"
#include "raii.hpp"

#include <windows.h>

#include <mutex>
#include <string>

namespace tbm {

class DesLauncher {
public:
    DesLauncher() = default;
    ~DesLauncher();

    DesLauncher(const DesLauncher&) = delete;
    DesLauncher& operator=(const DesLauncher&) = delete;

    void Configure(CertValidator& certValidator, PipeRpcServers& ipc, const std::wstring& companionExePath);
    bool EnsureLaunchedInActiveSession();
    void OnSessionChange(DWORD eventType, DWORD sessionId);
    void Shutdown();

private:
    bool IsRunningLocked() const noexcept;
    void StopLocked();

    CertValidator* certValidator_ = nullptr;
    PipeRpcServers* ipc_ = nullptr;
    std::wstring companionExePath_;

    std::mutex mutex_;
    UniqueNullHandle processHandle_;
    DWORD processPid_ = 0;
    DWORD launchedSessionId_ = 0xFFFFFFFFu;
};

} // namespace tbm
