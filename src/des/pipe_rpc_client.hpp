#pragma once

#include "des_raii.hpp"
#include "foreground_rawinput.hpp"
#include "igcl_opst.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <thread>

namespace des {

struct OverlappedIoState {
    OVERLAPPED ov{};
    UniqueNullHandle event;
    std::array<std::uint8_t, 128> buffer{};

    bool EnsureEvent() noexcept {
        if (!event) {
            event.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        }
        return static_cast<bool>(event);
    }

    void PrepareOverlapped() noexcept {
        ov = {};
        if (event) {
            ResetEvent(event.get());
            ov.hEvent = event.get();
        }
    }
};

class PipeRpcClient {
public:
    PipeRpcClient(bool namedPipeEnabled, bool useRpc, HANDLE stopEvent,
                  ForegroundRawInputController& fgController, igcl::IgclOpstController& igcl);
    ~PipeRpcClient() noexcept;

    PipeRpcClient(const PipeRpcClient&) = delete;
    PipeRpcClient& operator=(const PipeRpcClient&) = delete;

    // Initializes SCM handle and RPC binding (best-effort) and starts 041978ea client thread.
    void Start(HWND msgHwnd, DWORD msgThreadId);

    // Stops pipe client thread safely (CancelIoEx + drain + join) and tears down RPC/SCM handles.
    void Stop() noexcept;

    // Sends control notification (0x94->flag 2, 0xB2->flag 1, 0xB3->flag 3, 0xB4->flag 4) via
    // MS-RPC if enabled, falling back to ControlService on failure or when useRpc == false.
    bool SendControlNotification(DWORD dwControl, std::uint32_t size, const std::uint8_t* data);

    // Pure frame dispatcher helper used by both pipe loop and --self-test validation.
    static bool ValidateFrameLength(std::uint16_t cmd, std::size_t bytesRead) noexcept;

private:
    bool InitServiceHandle() noexcept;
    bool EnsureRpcConnectedLocked() noexcept;
    bool TryRpcSendLocked(DWORD dwControl, std::uint32_t size, const std::uint8_t* data) noexcept;
    bool SendViaControlService(DWORD dwControl) noexcept;

    void PipeThreadProc();
    bool ReadMessageWithCancel(HANDLE pipe, OverlappedIoState& io, DWORD& outBytesRead) noexcept;
    bool WriteReplyWithCancel(HANDLE pipe, OverlappedIoState& io,
                              const DispatcherPipeHeader& reply) noexcept;
    bool DispatchCommand(const std::uint8_t* data, std::size_t bytesRead,
                         DispatcherPipeHeader& outReply, bool& outRequestStop);
    void SignalGracefulExit() noexcept;

    const bool named_pipe_enabled_;
    const bool use_rpc_;
    HANDLE stop_event_ = nullptr;
    ForegroundRawInputController& fg_;
    igcl::IgclOpstController& igcl_;

    HWND msg_hwnd_ = nullptr;
    DWORD msg_thread_id_ = 0;
    std::atomic<bool> exiting_{false};

    std::mutex svc_mutex_;
    UniqueScHandle scm_handle_;
    UniqueScHandle svc_handle_;

    std::mutex rpc_mutex_;
    UniqueRpcBinding rpc_binding_;
    bool rpc_active_notified_ = false;
    ULONGLONG last_rpc_attempt_ms_ = 0;

    // Dedicated heap/member I/O buffers outliving all pending overlapped IRPs.
    OverlappedIoState read_io_;
    OverlappedIoState write_io_;

    std::jthread pipe_thread_;
};

} // namespace des
