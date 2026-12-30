#pragma once

#include "cert_validator.hpp"
#include "pipe_rpc_servers.hpp"
#include "raii.hpp"

#include <windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>

namespace tbm {

class DesLauncher {
public:
    DesLauncher() = default;
    ~DesLauncher();

    DesLauncher(const DesLauncher&) = delete;
    DesLauncher& operator=(const DesLauncher&) = delete;

    void Configure(CertValidator& certValidator,
                   PipeRpcServers& ipc,
                   const std::wstring& companionExePath,
                   HANDLE serviceStopEvent);
    bool EnsureLaunchedInActiveSession();
    void OnSessionChange(DWORD eventType, DWORD sessionId);
    void Shutdown();

private:
    static VOID CALLBACK OnCompanionProcessExitedStatic(PVOID context, BOOLEAN timerOrWaitFired) noexcept;
    void OnCompanionProcessExited();

    bool IsRunningLocked() const noexcept;
    void StopLocked();

    CertValidator* certValidator_ = nullptr;
    PipeRpcServers* ipc_ = nullptr;
    std::wstring companionExePath_;
    HANDLE serviceStopEvent_ = nullptr;

    std::mutex mutex_;
    UniqueNullHandle processHandle_;
    HANDLE processWaitHandle_ = nullptr;
    DWORD processPid_ = 0;
    DWORD launchedSessionId_ = 0xFFFFFFFFu;
    std::uint64_t launchGeneration_ = 0;
    bool shuttingDown_ = false;
    std::array<ULONGLONG, 3> recentUnexpectedExitTicks_{};
    std::size_t unexpectedExitIdx_ = 0;
};

} // namespace tbm
