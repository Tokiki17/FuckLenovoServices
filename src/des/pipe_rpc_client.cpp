#include "pipe_rpc_client.hpp"
#include "display_ipf_ops.hpp"
#include "lenovo_pm_client.h"

#include <cstdlib>
#include <cstring>

extern "C" void* __RPC_USER midl_user_allocate(size_t size) {
    return std::malloc(size == 0 ? 1 : size);
}

extern "C" void __RPC_USER midl_user_free(void* ptr) {
    std::free(ptr);
}

namespace des {
namespace {

constexpr DWORD kConnectRetryDelayMs = 2000u;
constexpr DWORD kWaitNamedPipeTimeoutMs = 2000u;
constexpr DWORD kReplyWriteTimeoutMs = 1000u;
constexpr ULONGLONG kRpcReconnectCooldownMs = 3000u;

// Bare C-style SEH wrappers (no C++ objects with destructors in scope).
long InvokeSendWin32MessageSeh(RPC_BINDING_HANDLE binding, unsigned long flag, unsigned long size,
                               const unsigned char* data) noexcept {
    __try {
        return SendWin32Message(binding, flag, size, data);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return static_cast<long>(RpcExceptionCode());
    }
}

long InvokeSetLnvDesActiveSeh(RPC_BINDING_HANDLE binding) noexcept {
    __try {
        return SetLNVDESActive(binding);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return static_cast<long>(RpcExceptionCode());
    }
}

bool MapControlCodeToRpcFlag(DWORD dwControl, unsigned long& outFlag) noexcept {
    switch (dwControl) {
        case kCtrlFgUnmatched:
            outFlag = kRpcFlagFgUnmatched;
            return true;
        case kCtrlFgMatched:
            outFlag = kRpcFlagFgMatched;
            return true;
        case kCtrlInputActivity:
            outFlag = kRpcFlagInputActivity;
            return true;
        case kCtrlAqmBackground:
            outFlag = kRpcFlagAqmBackground;
            return true;
        default:
            outFlag = 0;
            return false;
    }
}

void DrainOverlapped(HANDLE pipe, OVERLAPPED& ov) noexcept {
    CancelIoEx(pipe, &ov);
    DWORD transferred = 0;
    (void)GetOverlappedResult(pipe, &ov, &transferred, TRUE);
}

} // namespace

PipeRpcClient::PipeRpcClient(bool namedPipeEnabled, bool useRpc, HANDLE stopEvent,
                             ForegroundRawInputController& fgController,
                             igcl::IgclOpstController& igcl)
    : named_pipe_enabled_(namedPipeEnabled),
      use_rpc_(useRpc),
      stop_event_(stopEvent),
      fg_(fgController),
      igcl_(igcl) {}

PipeRpcClient::~PipeRpcClient() noexcept {
    Stop();
}

void PipeRpcClient::Start(HWND msgHwnd, DWORD msgThreadId) {
    msg_hwnd_ = msgHwnd;
    msg_thread_id_ = msgThreadId;
    exiting_.store(false, std::memory_order_release);

    (void)InitServiceHandle();
    if (use_rpc_) {
        std::lock_guard<std::mutex> lock(rpc_mutex_);
        (void)EnsureRpcConnectedLocked();
    }

    if (named_pipe_enabled_ && read_io_.EnsureEvent() && write_io_.EnsureEvent()) {
        pipe_thread_ = std::jthread([this]() { PipeThreadProc(); });
    }
}

void PipeRpcClient::Stop() noexcept {
    exiting_.store(true, std::memory_order_release);
    if (stop_event_) {
        SetEvent(stop_event_);
    }

    if (pipe_thread_.joinable()) {
        pipe_thread_.join();
    }

    {
        std::lock_guard<std::mutex> lock(rpc_mutex_);
        rpc_binding_.reset();
        rpc_active_notified_ = false;
    }
    {
        std::lock_guard<std::mutex> lock(svc_mutex_);
        svc_handle_.reset();
        scm_handle_.reset();
    }
}

bool PipeRpcClient::InitServiceHandle() noexcept {
    std::lock_guard<std::mutex> lock(svc_mutex_);
    if (svc_handle_) {
        return true;
    }
    scm_handle_.reset(OpenSCManagerW(nullptr, SERVICES_ACTIVE_DATABASEW, SC_MANAGER_CONNECT));
    if (!scm_handle_) {
        return false;
    }
    svc_handle_.reset(
        OpenServiceW(scm_handle_.get(), kServiceName, SERVICE_USER_DEFINED_CONTROL));
    return static_cast<bool>(svc_handle_);
}

bool PipeRpcClient::EnsureRpcConnectedLocked() noexcept {
    if (rpc_binding_) {
        if (!rpc_active_notified_) {
            const long rc = InvokeSetLnvDesActiveSeh(rpc_binding_.get());
            if (rc == RPC_S_OK) {
                rpc_active_notified_ = true;
            }
        }
        return true;
    }

    const ULONGLONG now = GetTickCount64();
    if (last_rpc_attempt_ms_ != 0 && (now - last_rpc_attempt_ms_) < kRpcReconnectCooldownMs) {
        return false;
    }
    last_rpc_attempt_ms_ = now;

    UniqueRpcString stringBinding;
    RPC_WSTR protSeq = reinterpret_cast<RPC_WSTR>(const_cast<wchar_t*>(kRpcProtSeq));
    RPC_WSTR endpoint = reinterpret_cast<RPC_WSTR>(const_cast<wchar_t*>(kRpcEndpoint));
    RPC_STATUS status = RpcStringBindingComposeW(nullptr, protSeq, nullptr, endpoint, nullptr,
                                                 stringBinding.put());
    if (status != RPC_S_OK || !stringBinding) {
        return false;
    }

    UniqueRpcBinding binding;
    status = RpcBindingFromStringBindingW(stringBinding.get(), binding.put());
    if (status != RPC_S_OK || !binding) {
        return false;
    }

    RPC_SECURITY_QOS qos{};
    qos.Version = RPC_C_SECURITY_QOS_VERSION_1;
    qos.Capabilities = RPC_C_QOS_CAPABILITIES_DEFAULT;
    qos.IdentityTracking = RPC_C_QOS_IDENTITY_DYNAMIC;
    qos.ImpersonationType = RPC_C_IMP_LEVEL_IMPERSONATE;

    status = RpcBindingSetAuthInfoExW(binding.get(), nullptr, RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                                      RPC_C_AUTHN_WINNT, nullptr, RPC_C_AUTHZ_NONE, &qos);
    if (status != RPC_S_OK) {
        status = RpcBindingSetAuthInfoW(binding.get(), nullptr, RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                                        RPC_C_AUTHN_WINNT, nullptr, RPC_C_AUTHZ_NONE);
        if (status != RPC_S_OK) {
            return false;
        }
    }

    rpc_binding_ = std::move(binding);
    const long activeRc = InvokeSetLnvDesActiveSeh(rpc_binding_.get());
    rpc_active_notified_ = (activeRc == RPC_S_OK);
    return true;
}

bool PipeRpcClient::TryRpcSendLocked(DWORD dwControl, std::uint32_t size,
                                     const std::uint8_t* data) noexcept {
    unsigned long flag = 0;
    if (!MapControlCodeToRpcFlag(dwControl, flag)) {
        return false;
    }
    if (!EnsureRpcConnectedLocked()) {
        return false;
    }

    unsigned char dummyByte = 0;
    const unsigned char* wirePtr = (size > 0 && data != nullptr) ? data : &dummyByte;
    const long rc = InvokeSendWin32MessageSeh(rpc_binding_.get(), flag, size, wirePtr);
    if (rc != RPC_S_OK) {
        rpc_binding_.reset();
        rpc_active_notified_ = false;
        return false;
    }
    return true;
}

bool PipeRpcClient::SendViaControlService(DWORD dwControl) noexcept {
    std::lock_guard<std::mutex> lock(svc_mutex_);
    if (!svc_handle_) {
        return false;
    }
    SERVICE_STATUS status{};
    return ControlService(svc_handle_.get(), dwControl, &status) != FALSE;
}

bool PipeRpcClient::SendControlNotification(DWORD dwControl, std::uint32_t size,
                                            const std::uint8_t* data) {
    if (exiting_.load(std::memory_order_acquire)) {
        return false;
    }
    if (use_rpc_) {
        bool rpcOk = false;
        {
            std::lock_guard<std::mutex> lock(rpc_mutex_);
            rpcOk = TryRpcSendLocked(dwControl, size, data);
        }
        if (rpcOk) {
            return true;
        }
    }
    return SendViaControlService(dwControl);
}

bool PipeRpcClient::ValidateFrameLength(std::uint16_t cmd, std::size_t bytesRead) noexcept {
    switch (cmd) {
        case kCmdStop:
            return bytesRead >= sizeof(DispatcherPipeHeader);
        case kCmdOpst:
            return bytesRead >= sizeof(OpstCommandFrame);
        case kCmdMiniWin:
            return bytesRead >= sizeof(MiniWinCommandFrame);
        case kCmdFgGate:
            return bytesRead >= sizeof(FgGateCommandFrame);
        case kCmdSwOemv:
            return bytesRead >= sizeof(SwOemvCommandFrame);
        case kCmdVb:
            return bytesRead >= sizeof(VbCommandFrame);
        case kCmdProcExit:
            return bytesRead >= sizeof(ProcExitCommandFrame);
        default:
            return false;
    }
}

bool PipeRpcClient::ReadMessageWithCancel(HANDLE pipe, OverlappedIoState& io,
                                          DWORD& outBytesRead) noexcept {
    outBytesRead = 0;
    io.PrepareOverlapped();
    io.buffer.fill(0);

    DWORD bytesRead = 0;
    const BOOL ok =
        ReadFile(pipe, io.buffer.data(), static_cast<DWORD>(io.buffer.size()), &bytesRead, &io.ov);
    if (ok) {
        outBytesRead = bytesRead;
        return true;
    }

    const DWORD err = GetLastError();
    if (err != ERROR_IO_PENDING) {
        return false;
    }

    HANDLE waits[2] = {io.event.get(), stop_event_};
    const DWORD wr = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
    if (wr == WAIT_OBJECT_0) {
        DWORD transferred = 0;
        if (!GetOverlappedResult(pipe, &io.ov, &transferred, FALSE)) {
            return false;
        }
        outBytesRead = transferred;
        return true;
    }

    DrainOverlapped(pipe, io.ov);
    return false;
}

bool PipeRpcClient::WriteReplyWithCancel(HANDLE pipe, OverlappedIoState& io,
                                         const DispatcherPipeHeader& reply) noexcept {
    io.PrepareOverlapped();
    static_assert(sizeof(DispatcherPipeHeader) <= 128);
    std::memcpy(io.buffer.data(), &reply, sizeof(reply));

    DWORD written = 0;
    const BOOL ok = WriteFile(pipe, io.buffer.data(), static_cast<DWORD>(sizeof(reply)), &written,
                              &io.ov);
    if (ok) {
        return written == sizeof(reply);
    }

    const DWORD err = GetLastError();
    if (err != ERROR_IO_PENDING) {
        return false;
    }

    HANDLE waits[2] = {io.event.get(), stop_event_};
    const DWORD wr = WaitForMultipleObjects(2, waits, FALSE, kReplyWriteTimeoutMs);
    if (wr == WAIT_OBJECT_0) {
        DWORD transferred = 0;
        return GetOverlappedResult(pipe, &io.ov, &transferred, FALSE) &&
               transferred == sizeof(reply);
    }

    DrainOverlapped(pipe, io.ov);
    return false;
}

bool PipeRpcClient::DispatchCommand(const std::uint8_t* data, std::size_t bytesRead,
                                    DispatcherPipeHeader& outReply, bool& outRequestStop) {
    outRequestStop = false;
    outReply = {};
    if (!data || bytesRead < sizeof(DispatcherPipeHeader)) {
        return false;
    }

    DispatcherPipeHeader hdr{};
    std::memcpy(&hdr, data, sizeof(hdr));
    outReply.seq = hdr.seq;
    outReply.reserved0 = hdr.reserved0;
    outReply.cmd = hdr.cmd;
    outReply.reserved1 = 0u;
    outReply.status = kStatusError;
    outReply.payload_len = 0u;

    if (!ValidateFrameLength(hdr.cmd, bytesRead)) {
        return true;
    }

    bool ok = false;
    switch (hdr.cmd) {
        case kCmdStop:
            ok = true;
            outRequestStop = true;
            break;
        case kCmdOpst: {
            OpstCommandFrame frame{};
            std::memcpy(&frame, data, sizeof(frame));
            if (frame.enable == 0u) {
                ok = true;
            } else {
                ok = (igcl_.ApplyOpst(frame.its_mode, frame.arg2) == igcl::CTL_RESULT_SUCCESS);
            }
            break;
        }
        case kCmdMiniWin: {
            MiniWinCommandFrame frame{};
            std::memcpy(&frame, data, sizeof(frame));
            ok = HandleMiniWinCommand(frame.enable);
            break;
        }
        case kCmdFgGate: {
            FgGateCommandFrame frame{};
            std::memcpy(&frame, data, sizeof(frame));
            ok = fg_.ApplyFgGateLevel(frame.level);
            break;
        }
        case kCmdSwOemv: {
            SwOemvCommandFrame frame{};
            std::memcpy(&frame, data, sizeof(frame));
            ok = HandleSwOemvCommand(frame.p0, frame.p1, frame.p2);
            break;
        }
        case kCmdVb:
            // Excluded AMD ADLX Vari-Bright path on Intel 21VH.
            ok = true;
            break;
        case kCmdProcExit: {
            ProcExitCommandFrame frame{};
            std::memcpy(&frame, data, sizeof(frame));
            (void)fg_.RemoveExitPid(frame.pids, 8);
            ok = true;
            break;
        }
        default:
            ok = false;
            break;
    }

    outReply.status = ok ? kStatusOk : kStatusError;
    return true;
}

void PipeRpcClient::SignalGracefulExit() noexcept {
    exiting_.store(true, std::memory_order_release);
    if (stop_event_) {
        SetEvent(stop_event_);
    }
    bool posted = false;
    if (msg_hwnd_ != nullptr && IsWindow(msg_hwnd_)) {
        posted = (PostMessageW(msg_hwnd_, WM_CLOSE, 0, 0) != FALSE);
    }
    if (!posted && msg_thread_id_ != 0) {
        PostThreadMessageW(msg_thread_id_, WM_QUIT, 0, 0);
    }
}

void PipeRpcClient::PipeThreadProc() {
    DWORD retryDelayMs = 0;

    while (!exiting_.load(std::memory_order_acquire)) {
        if (retryDelayMs > 0) {
            if (WaitForSingleObject(stop_event_, retryDelayMs) == WAIT_OBJECT_0) {
                break;
            }
        }
        retryDelayMs = kConnectRetryDelayMs;

        if (!WaitNamedPipeW(kPipeName, kWaitNamedPipeTimeoutMs)) {
            continue;
        }
        if (exiting_.load(std::memory_order_acquire)) {
            break;
        }

        // Check INVALID_HANDLE_VALUE (not nullptr), fixing stock bug at 0x14000B283.
        UniqueFileHandle pipe(CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                          OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr));
        if (!pipe) {
            continue;
        }

        DWORD pipeMode = PIPE_READMODE_MESSAGE;
        (void)SetNamedPipeHandleState(pipe.get(), &pipeMode, nullptr, nullptr);

        while (!exiting_.load(std::memory_order_acquire)) {
            DWORD bytesRead = 0;
            if (!ReadMessageWithCancel(pipe.get(), read_io_, bytesRead)) {
                break;
            }

            DispatcherPipeHeader reply{};
            bool requestStop = false;
            if (DispatchCommand(read_io_.buffer.data(), bytesRead, reply, requestStop)) {
                (void)WriteReplyWithCancel(pipe.get(), write_io_, reply);
            }
            if (requestStop) {
                SignalGracefulExit();
                return;
            }
        }
    }
}

} // namespace des
