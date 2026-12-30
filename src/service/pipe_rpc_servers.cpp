#include "pipe_rpc_servers.hpp"
#include "lenovo_pm.h"
#include "logging.hpp"

#include <sddl.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {

std::atomic<tbm::IpcCallbacks*> g_rpcCallbacks{nullptr};

RPC_STATUS RPC_ENTRY RpcSecurityCallback(RPC_IF_HANDLE /*ifUuid*/, void* ctx) {
    RPC_AUTHZ_HANDLE privs = nullptr;
    unsigned long authnLevel = 0;
    unsigned long authnSvc = 0;
    const RPC_STATUS st = ::RpcBindingInqAuthClientW(
        static_cast<RPC_BINDING_HANDLE>(ctx),
        &privs,
        nullptr,
        &authnLevel,
        &authnSvc,
        nullptr);
    if (st != RPC_S_OK) {
        return RPC_S_ACCESS_DENIED;
    }
    if (authnSvc != RPC_C_AUTHN_WINNT || authnLevel != RPC_C_AUTHN_LEVEL_PKT_PRIVACY) {
        return RPC_S_ACCESS_DENIED;
    }
    return RPC_S_OK;
}

} // namespace

// MIDL memory allocators required by lenovo_pm_s.c.
extern "C" void* __RPC_USER midl_user_allocate(size_t size) {
    return std::malloc(size);
}

extern "C" void __RPC_USER midl_user_free(void* ptr) {
    std::free(ptr);
}

// MIDL server routines matching lenovo_pm.idl.
extern "C" long SendWin32Message(
    handle_t /*hBinding*/,
    unsigned long flag,
    unsigned long size,
    const unsigned char* data) {
    auto* cbs = g_rpcCallbacks.load(std::memory_order_acquire);
    if (!cbs || !cbs->onRpcMessage) {
        return 0;
    }

    if (flag == tbm::wire::kRpcFlagFocusUi) {
        cbs->onRpcMessage(flag, 0u, {}, 0u);
        return 0;
    }

    if ((flag == tbm::wire::kRpcFlagFgChange ||
         flag == tbm::wire::kRpcFlagFgChangeApp ||
         flag == tbm::wire::kRpcFlagAqmBackground) &&
        data != nullptr &&
        size >= sizeof(tbm::wire::RpcForegroundPayload)) {
        tbm::wire::RpcForegroundPayload payload{};
        std::memcpy(&payload, data, sizeof(payload));
        payload.imageName[_countof(payload.imageName) - 1] = L'\0';
        std::wstring name(payload.imageName);
        cbs->onRpcMessage(flag, payload.pid, name, payload.dwAPPInfo2AI);
        return 0;
    }

    return ERROR_INVALID_PARAMETER;
}

extern "C" long SetLNVDESActive(handle_t /*hBinding*/) {
    auto* cbs = g_rpcCallbacks.load(std::memory_order_acquire);
    if (cbs && cbs->onRpcDesActive) {
        cbs->onRpcDesActive();
    }
    return 0;
}

namespace tbm {

namespace {

bool CreatePipeInstanceWithSddl(const wchar_t* pipeName,
                                const wchar_t* sddl,
                                DWORD inBufSize,
                                DWORD outBufSize,
                                UniqueFileHandle& outPipe) {
    outPipe.reset();
    PSECURITY_DESCRIPTOR rawSd = nullptr;
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, &rawSd, nullptr)) {
        log::Write(log::Level::Error, L"ipc", L"ConvertStringSecurityDescriptor failed for %s gle=%lu",
                   pipeName, ::GetLastError());
        return false;
    }
    UniqueLocalMem sd(rawSd);

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd.get();
    sa.bInheritHandle = FALSE;

    HANDLE h = ::CreateNamedPipeW(
        pipeName,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1u,
        outBufSize,
        inBufSize,
        0u,
        &sa);
    if (h == INVALID_HANDLE_VALUE) {
        log::Write(log::Level::Error, L"ipc", L"CreateNamedPipeW(%s) failed gle=%lu", pipeName, ::GetLastError());
        return false;
    }
    outPipe.reset(h);
    return true;
}

// Handles synchronous TRUE, ERROR_PIPE_CONNECTED, and ERROR_IO_PENDING with clean CancelIoEx drain.
bool ConnectPipeOverlapped(HANDLE hPipe, HANDLE ovEvent, HANDLE stopEvent) noexcept {
    OVERLAPPED ov{};
    ::ResetEvent(ovEvent);
    ov.hEvent = ovEvent;

    if (::ConnectNamedPipe(hPipe, &ov)) {
        return true;
    }
    const DWORD gle = ::GetLastError();
    if (gle == ERROR_PIPE_CONNECTED) {
        return true;
    }
    if (gle != ERROR_IO_PENDING) {
        return false;
    }

    HANDLE waits[2] = {ovEvent, stopEvent};
    const DWORD wr = ::WaitForMultipleObjects(2, waits, FALSE, INFINITE);
    if (wr != WAIT_OBJECT_0) {
        ::CancelIoEx(hPipe, &ov);
        DWORD drained = 0;
        ::GetOverlappedResult(hPipe, &ov, &drained, TRUE);
        return false;
    }
    DWORD dummy = 0;
    return ::GetOverlappedResult(hPipe, &ov, &dummy, FALSE) != FALSE;
}

bool WritePipeOverlapped(HANDLE hPipe,
                         const void* data,
                         DWORD len,
                         HANDLE ovEvent,
                         HANDLE stopEvent,
                         DWORD timeoutMs) noexcept {
    OVERLAPPED ov{};
    ::ResetEvent(ovEvent);
    ov.hEvent = ovEvent;

    DWORD written = 0;
    if (::WriteFile(hPipe, data, len, &written, &ov)) {
        return written == len;
    }
    if (::GetLastError() != ERROR_IO_PENDING) {
        return false;
    }

    HANDLE waits[2] = {ovEvent, stopEvent};
    const DWORD wr = ::WaitForMultipleObjects(2, waits, FALSE, timeoutMs);
    if (wr != WAIT_OBJECT_0) {
        ::CancelIoEx(hPipe, &ov);
        DWORD drained = 0;
        ::GetOverlappedResult(hPipe, &ov, &drained, TRUE);
        return false;
    }
    DWORD transferred = 0;
    return ::GetOverlappedResult(hPipe, &ov, &transferred, FALSE) && transferred == len;
}

} // namespace

PipeRpcServers::~PipeRpcServers() {
    Stop();
}

bool PipeRpcServers::Start(const policy::PolicyConfig& cfg,
                           CertValidator& certValidator,
                           const std::wstring& companionExePath,
                           IpcCallbacks callbacks) {
    Stop();
    cfg_ = cfg;
    certValidator_ = &certValidator;
    companionExePath_ = companionExePath;
    callbacks_ = std::move(callbacks);
    g_rpcCallbacks.store(&callbacks_, std::memory_order_release);

    stopEvent_.reset(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    replyEvent_.reset(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    reconnectEvent_.reset(::CreateEventW(nullptr, FALSE, TRUE, nullptr));
    writeEvent_.reset(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!stopEvent_ || !replyEvent_ || !reconnectEvent_ || !writeEvent_) {
        Stop();
        return false;
    }

    if (cfg_.policySend2ServOption != 0u) {
        StartRpcServer();
    }

    if (cfg_.policyNamedPipe != 0u) {
        primaryThread_ = std::jthread([this](std::stop_token st) { PrimaryPipeThread(st); });
    }

    if (cfg_.hasAiPerfSvc) {
        secondaryThread_ = std::jthread([this](std::stop_token st) { SecondaryPipeThread(st); });
    }

    return true;
}

void PipeRpcServers::Stop() {
    if (stopEvent_) {
        ::SetEvent(stopEvent_.get());
    }
    primaryThread_.request_stop();
    secondaryThread_.request_stop();

    if (primaryThread_.joinable()) {
        primaryThread_.join();
    }
    if (secondaryThread_.joinable()) {
        secondaryThread_.join();
    }

    StopRpcServer();
    g_rpcCallbacks.store(nullptr, std::memory_order_release);

    {
        std::lock_guard<std::mutex> lock(primaryPipeMutex_);
        primaryPipe_.reset();
    }
    companionConnected_.store(false, std::memory_order_release);

    stopEvent_.reset();
    replyEvent_.reset();
    reconnectEvent_.reset();
    writeEvent_.reset();
}

bool PipeRpcServers::StartRpcServer() {
    PSECURITY_DESCRIPTOR rawSd = nullptr;
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wire::kRpcSddl, SDDL_REVISION_1, &rawSd, nullptr)) {
        log::Write(log::Level::Error, L"rpc", L"SDDL conversion failed gle=%lu", ::GetLastError());
        return false;
    }
    UniqueLocalMem sd(rawSd);

    RPC_STATUS st = ::RpcServerUseProtseqEpW(
        reinterpret_cast<RPC_WSTR>(const_cast<wchar_t*>(wire::kRpcProtseq)),
        wire::kRpcMaxCalls,
        reinterpret_cast<RPC_WSTR>(const_cast<wchar_t*>(wire::kRpcEndpoint)),
        sd.get());
    if (st != RPC_S_OK && st != RPC_S_DUPLICATE_ENDPOINT) {
        log::Write(log::Level::Error, L"rpc", L"RpcServerUseProtseqEpW failed st=%ld", st);
        return false;
    }

    // Register WINNT auth provider BEFORE RPC_IF_AUTOLISTEN exposes the interface.
    st = ::RpcServerRegisterAuthInfoW(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr);
    if (st != RPC_S_OK) {
        log::Write(log::Level::Error, L"rpc", L"RpcServerRegisterAuthInfoW failed st=%ld", st);
        return false;
    }

    st = ::RpcServerRegisterIf3(
        LenovoProcessManager_v1_0_s_ifspec,
        nullptr,
        nullptr,
        RPC_IF_AUTOLISTEN | RPC_IF_ALLOW_SECURE_ONLY,
        wire::kRpcMaxCalls,
        wire::kRpcMaxSize,
        &RpcSecurityCallback,
        sd.get());
    if (st != RPC_S_OK) {
        log::Write(log::Level::Error, L"rpc", L"RpcServerRegisterIf3 failed st=%ld", st);
        return false;
    }
    rpcRegistered_ = true;

    RPC_BINDING_VECTOR* rawVec = nullptr;
    if (::RpcServerInqBindings(&rawVec) == RPC_S_OK && rawVec != nullptr) {
        rpcBindings_.reset(rawVec);
        const RPC_STATUS epSt = ::RpcEpRegisterW(
            LenovoProcessManager_v1_0_s_ifspec, rpcBindings_.get(), nullptr, nullptr);
        if (epSt != RPC_S_OK) {
            log::Write(log::Level::Warn, L"rpc", L"RpcEpRegisterW returned st=%ld", epSt);
        }
    }

    log::Write(log::Level::Info, L"rpc", L"Listening on %s %s (MaxRpcSize=%lu)",
               wire::kRpcProtseq, wire::kRpcEndpoint, wire::kRpcMaxSize);
    return true;
}

void PipeRpcServers::StopRpcServer() {
    if (rpcBindings_) {
        ::RpcEpUnregister(LenovoProcessManager_v1_0_s_ifspec, rpcBindings_.get(), nullptr);
        rpcBindings_.reset();
    }
    if (rpcRegistered_) {
        ::RpcServerUnregisterIf(LenovoProcessManager_v1_0_s_ifspec, nullptr, 1u);
        rpcRegistered_ = false;
    }
}

std::uint8_t PipeRpcServers::NextSeq() noexcept {
    const std::uint8_t s = seq_;
    seq_ = static_cast<std::uint8_t>((seq_ + 1u) & 0x7Fu);
    return s;
}

void PipeRpcServers::PrimaryPipeThread(std::stop_token st) {
    UniqueNullHandle connectEvent(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    UniqueNullHandle readEvent(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!connectEvent || !readEvent) {
        return;
    }

    while (!st.stop_requested()) {
        HANDLE startWaits[2] = {reconnectEvent_.get(), stopEvent_.get()};
        const DWORD swr = ::WaitForMultipleObjects(2, startWaits, FALSE, INFINITE);
        if (swr == WAIT_OBJECT_0 + 1 || st.stop_requested()) {
            break;
        }
        if (swr != WAIT_OBJECT_0) {
            break;
        }

        UniqueFileHandle hPipe;
        if (!CreatePipeInstanceWithSddl(wire::kPrimaryPipeName, wire::kPrimaryPipeSddl, 128u, 128u, hPipe)) {
            if (::WaitForSingleObject(stopEvent_.get(), 5000u) == WAIT_OBJECT_0) {
                break;
            }
            ::SetEvent(reconnectEvent_.get());
            continue;
        }

        if (!ConnectPipeOverlapped(hPipe.get(), connectEvent.get(), stopEvent_.get())) {
            if (st.stop_requested() || ::WaitForSingleObject(stopEvent_.get(), 0) == WAIT_OBJECT_0) {
                break;
            }
            ::DisconnectNamedPipe(hPipe.get());
            if (::WaitForSingleObject(stopEvent_.get(), 5000u) == WAIT_OBJECT_0) {
                break;
            }
            ::SetEvent(reconnectEvent_.get());
            continue;
        }

        const bool valid = certValidator_ &&
                           certValidator_->ValidateCompanionPipeClient(hPipe.get(), companionExePath_);
        if (!valid) {
            log::Write(log::Level::Warn, L"ipc", L"Rejected unauthorized client on 041978ea");
            ::DisconnectNamedPipe(hPipe.get());
            if (::WaitForSingleObject(stopEvent_.get(), 5000u) == WAIT_OBJECT_0) {
                break;
            }
            ::SetEvent(reconnectEvent_.get());
            continue;
        }

        {
            std::lock_guard<std::mutex> lock(primaryPipeMutex_);
            primaryPipe_.reset(hPipe.release());
        }
        companionConnected_.store(true, std::memory_order_release);
        log::Write(log::Level::Info, L"ipc", L"Companion connected on 041978ea");

        // Persistent read buffer and OVERLAPPED remain valid until CancelIoEx drain completes.
        std::uint8_t readBuf[256]{};
        OVERLAPPED readOv{};

        HANDLE activePipe = nullptr;
        {
            std::lock_guard<std::mutex> lock(primaryPipeMutex_);
            activePipe = primaryPipe_.get();
        }

        while (!st.stop_requested() && activePipe != nullptr) {
            std::memset(readBuf, 0, sizeof(readBuf));
            std::memset(&readOv, 0, sizeof(readOv));
            ::ResetEvent(readEvent.get());
            readOv.hEvent = readEvent.get();

            DWORD readBytes = 0;
            BOOL ok = ::ReadFile(activePipe, readBuf, static_cast<DWORD>(sizeof(readBuf)), &readBytes, &readOv);
            if (!ok) {
                const DWORD gle = ::GetLastError();
                if (gle == ERROR_IO_PENDING) {
                    HANDLE rwaits[2] = {readEvent.get(), stopEvent_.get()};
                    const DWORD rwr = ::WaitForMultipleObjects(2, rwaits, FALSE, INFINITE);
                    if (rwr != WAIT_OBJECT_0) {
                        ::CancelIoEx(activePipe, &readOv);
                        DWORD drained = 0;
                        ::GetOverlappedResult(activePipe, &readOv, &drained, TRUE);
                        break;
                    }
                    ok = ::GetOverlappedResult(activePipe, &readOv, &readBytes, FALSE);
                }
            }
            if (!ok || readBytes < sizeof(wire::DispatcherPipeHeader)) {
                break;
            }

            wire::DispatcherPipeHeader reply{};
            std::memcpy(&reply, readBuf, sizeof(reply));
            {
                std::lock_guard<std::mutex> rlock(replyMutex_);
                if (hasPendingReply_ && reply.cmd == pendingCmd_ && reply.seq == pendingSeq_) {
                    lastReply_ = reply;
                    hasPendingReply_ = false;
                    ::SetEvent(replyEvent_.get());
                }
            }
        }

        companionConnected_.store(false, std::memory_order_release);
        {
            std::lock_guard<std::mutex> rlock(replyMutex_);
            hasPendingReply_ = false;
            ::SetEvent(replyEvent_.get());
        }
        {
            std::lock_guard<std::mutex> wlock(writeMutex_);
            std::lock_guard<std::mutex> lock(primaryPipeMutex_);
            if (primaryPipe_) {
                ::DisconnectNamedPipe(primaryPipe_.get());
                primaryPipe_.reset();
            }
        }
        if (!st.stop_requested() && ::WaitForSingleObject(stopEvent_.get(), 0) != WAIT_OBJECT_0) {
            ::SetEvent(reconnectEvent_.get());
        }
    }
}

void PipeRpcServers::SecondaryPipeThread(std::stop_token st) {
    UniqueNullHandle connectEvent(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    UniqueNullHandle readEvent(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!connectEvent || !readEvent) {
        return;
    }

    while (!st.stop_requested()) {
        UniqueFileHandle hPipe;
        if (!CreatePipeInstanceWithSddl(wire::kSecondaryPipeName, wire::kSecondaryPipeSddl, 128u, 128u, hPipe)) {
            if (::WaitForSingleObject(stopEvent_.get(), 5000u) == WAIT_OBJECT_0) {
                break;
            }
            continue;
        }

        if (!ConnectPipeOverlapped(hPipe.get(), connectEvent.get(), stopEvent_.get())) {
            if (st.stop_requested() || ::WaitForSingleObject(stopEvent_.get(), 0) == WAIT_OBJECT_0) {
                break;
            }
            ::DisconnectNamedPipe(hPipe.get());
            if (::WaitForSingleObject(stopEvent_.get(), 5000u) == WAIT_OBJECT_0) {
                break;
            }
            continue;
        }

        const bool valid = certValidator_ &&
                           certValidator_->ValidateSignedPipeClient(hPipe.get(), cfg_.aiPerfSvcImagePath);
        if (!valid) {
            log::Write(log::Level::Warn, L"ipc", L"Rejected unauthorized client on 77320edf");
            ::DisconnectNamedPipe(hPipe.get());
            if (::WaitForSingleObject(stopEvent_.get(), 5000u) == WAIT_OBJECT_0) {
                break;
            }
            continue;
        }

        log::Write(log::Level::Info, L"ipc", L"AiPerfSvc connected on 77320edf");

        std::uint8_t buf[sizeof(wire::SeTurboCmd1001)]{};
        OVERLAPPED ov{};

        while (!st.stop_requested()) {
            std::memset(buf, 0, sizeof(buf));
            std::memset(&ov, 0, sizeof(ov));
            ::ResetEvent(readEvent.get());
            ov.hEvent = readEvent.get();

            DWORD readBytes = 0;
            BOOL ok = ::ReadFile(hPipe.get(), buf, static_cast<DWORD>(sizeof(buf)), &readBytes, &ov);
            if (!ok) {
                const DWORD gle = ::GetLastError();
                if (gle == ERROR_IO_PENDING) {
                    HANDLE rwaits[2] = {readEvent.get(), stopEvent_.get()};
                    const DWORD rwr = ::WaitForMultipleObjects(2, rwaits, FALSE, INFINITE);
                    if (rwr != WAIT_OBJECT_0) {
                        ::CancelIoEx(hPipe.get(), &ov);
                        DWORD drained = 0;
                        ::GetOverlappedResult(hPipe.get(), &ov, &drained, TRUE);
                        break;
                    }
                    ok = ::GetOverlappedResult(hPipe.get(), &ov, &readBytes, FALSE);
                }
            }
            if (!ok || readBytes < sizeof(wire::SeTurboPipeHeader)) {
                break;
            }

            wire::SeTurboPipeHeader hdr{};
            std::memcpy(&hdr, buf, sizeof(hdr));
            if (hdr.cmd_id == wire::kSeTurboCmdId1000 && readBytes >= sizeof(wire::SeTurboCmd1000)) {
                wire::SeTurboCmd1000 cmd{};
                std::memcpy(&cmd, buf, sizeof(cmd));
                if (callbacks_.onSeTurbo1000) {
                    callbacks_.onSeTurbo1000(cmd.process_id, cmd.turbo_time);
                }
            } else if (hdr.cmd_id == wire::kSeTurboCmdId1001 && readBytes >= sizeof(wire::SeTurboCmd1001)) {
                wire::SeTurboCmd1001 cmd{};
                std::memcpy(&cmd, buf, sizeof(cmd));
                cmd.app_name[_countof(cmd.app_name) - 1] = L'\0';
                if (callbacks_.onSeTurbo1001) {
                    callbacks_.onSeTurbo1001(cmd.app_name);
                }
            }
        }
        ::DisconnectNamedPipe(hPipe.get());
    }
}

bool PipeRpcServers::SendPrimaryFrame(std::uint16_t cmd, const void* payload, std::uint16_t payloadLen, DWORD timeoutMs) {
    if (!companionConnected_.load(std::memory_order_acquire)) {
        return false;
    }

    std::lock_guard<std::mutex> wlock(writeMutex_);
    if (!companionConnected_.load(std::memory_order_acquire)) {
        return false;
    }
    HANDLE hPipe = nullptr;
    {
        std::lock_guard<std::mutex> plock(primaryPipeMutex_);
        hPipe = primaryPipe_.get();
    }
    if (!hPipe) {
        return false;
    }

    const std::size_t frameSize = sizeof(wire::DispatcherPipeHeader) + static_cast<std::size_t>(payloadLen);
    if (frameSize > 64u || !writeEvent_) {
        return false;
    }

    const std::uint8_t seq = NextSeq();
    std::array<std::uint8_t, 64> frame{};
    wire::DispatcherPipeHeader hdr{};
    hdr.seq = seq;
    hdr.reserved0 = 0u;
    hdr.cmd = cmd;
    hdr.reserved1 = 0u;
    hdr.status = 0u;
    hdr.payload_len = payloadLen;
    std::memcpy(frame.data(), &hdr, sizeof(hdr));
    if (payload && payloadLen > 0u) {
        std::memcpy(frame.data() + sizeof(hdr), payload, payloadLen);
    }

    {
        std::lock_guard<std::mutex> rlock(replyMutex_);
        ::ResetEvent(replyEvent_.get());
        hasPendingReply_ = true;
        pendingCmd_ = cmd;
        pendingSeq_ = seq;
        lastReply_ = {};
    }

    const bool wrote = WritePipeOverlapped(
        hPipe, frame.data(), static_cast<DWORD>(frameSize), writeEvent_.get(), stopEvent_.get(), timeoutMs);
    if (!wrote) {
        std::lock_guard<std::mutex> rlock(replyMutex_);
        hasPendingReply_ = false;
        if (cmd != wire::kCmdStop) {
            companionConnected_.store(false, std::memory_order_release);
            ::SetEvent(reconnectEvent_.get());
        }
        return false;
    }

    HANDLE waits[2] = {replyEvent_.get(), stopEvent_.get()};
    const DWORD wr = ::WaitForMultipleObjects(2, waits, FALSE, timeoutMs);
    bool ok = false;
    {
        std::lock_guard<std::mutex> rlock(replyMutex_);
        if (wr == WAIT_OBJECT_0 && !hasPendingReply_) {
            ok = (lastReply_.status == wire::kReplyOk);
        }
        hasPendingReply_ = false;
    }
    return ok;
}

bool PipeRpcServers::SendStopCommand() {
    return SendPrimaryFrame(wire::kCmdStop, nullptr, 0u, 1000u);
}

bool PipeRpcServers::SendOpstCommand(std::uint8_t itsMode, std::uint8_t enable, std::uint8_t arg2, std::uint8_t arg3, std::uint16_t extra) {
    wire::CmdOpstPayload p{itsMode, enable, arg2, arg3, extra};
    return SendPrimaryFrame(wire::kCmdIntelOpstGfx, &p, sizeof(p));
}

bool PipeRpcServers::SendMiniWinCommand(std::uint8_t enable) {
    wire::CmdMiniWinPayload p{enable};
    return SendPrimaryFrame(wire::kCmdMiniWin, &p, sizeof(p));
}

bool PipeRpcServers::SendThermalGateCommand(std::uint8_t level) {
    wire::CmdThermalGatePayload p{level};
    return SendPrimaryFrame(wire::kCmdThermalHookGate, &p, sizeof(p));
}

bool PipeRpcServers::SendSwOemvCommand(std::uint16_t p0, std::uint16_t p1, std::uint16_t p2) {
    wire::CmdSwOemvPayload p{p0, p1, p2};
    return SendPrimaryFrame(wire::kCmdSwOemv, &p, sizeof(p));
}

bool PipeRpcServers::SendProcExitBatch(const std::array<std::uint32_t, 8>& pids) {
    wire::CmdProcExitPayload p{};
    for (std::size_t i = 0; i < 8u; ++i) {
        p.pids[i] = pids[i];
    }
    return SendPrimaryFrame(wire::kCmdProcExit, &p, sizeof(p));
}

} // namespace tbm
