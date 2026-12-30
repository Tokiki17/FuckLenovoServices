#pragma once

#include "cert_validator.hpp"
#include "config_policy.hpp"
#include "ipc_wire.hpp"
#include "raii.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

namespace tbm {

struct IpcCallbacks {
    std::function<void(std::uint32_t flag, std::uint32_t pid, const std::wstring& imageName, std::uint32_t appInfo2Ai)> onRpcMessage;
    std::function<void()> onRpcDesActive;
    std::function<void(std::uint32_t processId, std::uint32_t turboTime)> onSeTurbo1000;
    std::function<void(const std::wstring& appName)> onSeTurbo1001;
};

class PipeRpcServers {
public:
    PipeRpcServers() = default;
    ~PipeRpcServers();

    PipeRpcServers(const PipeRpcServers&) = delete;
    PipeRpcServers& operator=(const PipeRpcServers&) = delete;

    bool Start(const policy::PolicyConfig& cfg,
               CertValidator& certValidator,
               const std::wstring& companionExePath,
               IpcCallbacks callbacks);
    void Stop();

    // Primary 041978ea command senders (to ThinkBookDES.exe).
    bool SendStopCommand();
    bool SendOpstCommand(std::uint8_t itsMode, std::uint8_t enable, std::uint8_t arg2, std::uint8_t arg3 = 0, std::uint16_t extra = 0);
    bool SendMiniWinCommand(std::uint8_t enable);
    bool SendThermalGateCommand(std::uint8_t level);
    bool SendSwOemvCommand(std::uint16_t p0, std::uint16_t p1, std::uint16_t p2);
    bool SendProcExitBatch(const std::array<std::uint32_t, 8>& pids);

    bool IsCompanionConnected() const noexcept { return companionConnected_.load(std::memory_order_acquire); }

private:
    bool StartRpcServer();
    void StopRpcServer();
    void PrimaryPipeThread(std::stop_token st);
    void SecondaryPipeThread(std::stop_token st);

    bool SendPrimaryFrame(std::uint16_t cmd, const void* payload, std::uint16_t payloadLen, DWORD timeoutMs = 1000u);

    std::uint8_t NextSeq() noexcept;

    policy::PolicyConfig cfg_{};
    CertValidator* certValidator_ = nullptr;
    std::wstring companionExePath_;
    IpcCallbacks callbacks_{};

    UniqueNullHandle stopEvent_;
    UniqueNullHandle replyEvent_;
    UniqueNullHandle reconnectEvent_;
    UniqueNullHandle writeEvent_;

    std::mutex primaryPipeMutex_;
    UniqueFileHandle primaryPipe_;
    std::atomic<bool> companionConnected_{false};
    std::uint8_t seq_ = 0;

    std::mutex writeMutex_;
    std::mutex replyMutex_;
    wire::DispatcherPipeHeader lastReply_{};
    bool hasPendingReply_ = false;
    std::uint16_t pendingCmd_ = 0;
    std::uint8_t pendingSeq_ = 0;

    std::jthread primaryThread_;
    std::jthread secondaryThread_;

    bool rpcRegistered_ = false;
    UniqueRpcBindingVec rpcBindings_;
};

} // namespace tbm
