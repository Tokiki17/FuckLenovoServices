#include "des_launcher.hpp"
#include "logging.hpp"

#include <userenv.h>
#include <wtsapi32.h>

#include <utility>

namespace tbm {

namespace {

constexpr DWORD kRespawnDebounceMs = 500u;
constexpr ULONGLONG kRespawnRateWindowMs = 60000ull;

void UnregisterWaitUnlocked(HANDLE waitHandle, bool blocking) noexcept {
    if (waitHandle != nullptr) {
        ::UnregisterWaitEx(waitHandle, blocking ? INVALID_HANDLE_VALUE : nullptr);
    }
}

} // namespace

DesLauncher::~DesLauncher() {
    Shutdown();
}

void DesLauncher::Configure(CertValidator& certValidator,
                            PipeRpcServers& ipc,
                            const std::wstring& companionExePath,
                            HANDLE serviceStopEvent) {
    std::lock_guard<std::mutex> lock(mutex_);
    certValidator_ = &certValidator;
    ipc_ = &ipc;
    companionExePath_ = companionExePath;
    serviceStopEvent_ = serviceStopEvent;
    shuttingDown_ = false;
}

bool DesLauncher::IsRunningLocked() const noexcept {
    if (!processHandle_) {
        return false;
    }
    return ::WaitForSingleObject(processHandle_.get(), 0u) == WAIT_TIMEOUT;
}

VOID CALLBACK DesLauncher::OnCompanionProcessExitedStatic(PVOID context, BOOLEAN /*timerOrWaitFired*/) noexcept {
    auto* self = static_cast<DesLauncher*>(context);
    if (self) {
        self->OnCompanionProcessExited();
    }
}

void DesLauncher::OnCompanionProcessExited() {
    // Absorb normal logoff/shutdown races without polling.
    if (serviceStopEvent_) {
        if (::WaitForSingleObject(serviceStopEvent_, kRespawnDebounceMs) == WAIT_OBJECT_0) {
            return;
        }
    }

    HANDLE exitedWait = nullptr;
    bool shouldRespawn = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (shuttingDown_ || !processHandle_) {
            return;
        }
        // If already replaced by a newer launch, ignore this stale callback.
        if (::WaitForSingleObject(processHandle_.get(), 0u) == WAIT_TIMEOUT) {
            return;
        }

        const DWORD exitedPid = processPid_;
        const DWORD launchedSid = launchedSessionId_;
        exitedWait = std::exchange(processWaitHandle_, nullptr);
        ++launchGeneration_;
        if (certValidator_) {
            certValidator_->ClearCompanionLaunch();
        }
        processHandle_.reset();
        processPid_ = 0u;
        launchedSessionId_ = 0xFFFFFFFFu;

        const DWORD activeSid = ::WTSGetActiveConsoleSessionId();
        if (activeSid == 0u || activeSid == 0xFFFFFFFFu || activeSid != launchedSid) {
            log::Write(log::Level::Info, L"des", L"Companion pid=%lu exited during session change (sid=%lu active=%lu)",
                       exitedPid, launchedSid, activeSid);
        } else {
            const ULONGLONG now = ::GetTickCount64();
            const std::size_t slot = unexpectedExitIdx_ % recentUnexpectedExitTicks_.size();
            recentUnexpectedExitTicks_[slot] = now;
            ++unexpectedExitIdx_;
            const ULONGLONG oldest = recentUnexpectedExitTicks_[unexpectedExitIdx_ % recentUnexpectedExitTicks_.size()];
            if (unexpectedExitIdx_ >= recentUnexpectedExitTicks_.size() &&
                (now - oldest) < kRespawnRateWindowMs) {
                log::Write(log::Level::Warn, L"des",
                           L"Companion pid=%lu exited repeatedly (>=3 in 60s); suppressing auto-respawn",
                           exitedPid);
            } else {
                log::Write(log::Level::Info, L"des", L"Companion pid=%lu exited unexpectedly; respawning in sid=%lu",
                           exitedPid, launchedSid);
                shouldRespawn = true;
            }
        }
    }

    // Never pass INVALID_HANDLE_VALUE from inside the wait callback itself.
    UnregisterWaitUnlocked(exitedWait, false);

    if (shouldRespawn) {
        EnsureLaunchedInActiveSession();
    }
}

bool DesLauncher::EnsureLaunchedInActiveSession() {
    std::unique_lock<std::mutex> lock(mutex_);
    if (shuttingDown_ || !certValidator_ || companionExePath_.empty()) {
        return false;
    }

    const DWORD sessionId = ::WTSGetActiveConsoleSessionId();
    if (sessionId == 0u || sessionId == 0xFFFFFFFFu) {
        log::Write(log::Level::Info, L"des", L"No interactive console session active (sid=%lu)", sessionId);
        return false;
    }

    if (IsRunningLocked() && launchedSessionId_ == sessionId) {
        return true;
    }
    if (processHandle_ || processWaitHandle_) {
        ++launchGeneration_;
        HANDLE oldWait = std::exchange(processWaitHandle_, nullptr);
        lock.unlock();
        UnregisterWaitUnlocked(oldWait, true);
        lock.lock();
        if (shuttingDown_) {
            return false;
        }
        StopLocked();
    }

    // Lock and hash ThinkBookDES.exe with FILE_SHARE_READ across launch so it cannot be swapped.
    UniqueFileHandle fileLock;
    VerifiedFileIdentity fileId{};
    if (!CertValidator::LockAndHashCompanionFile(companionExePath_, fileLock, fileId)) {
        log::Write(log::Level::Warn, L"des", L"Companion missing or unreadable: %s gle=%lu",
                   companionExePath_.c_str(), ::GetLastError());
        return false;
    }

    HANDLE rawToken = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, &rawToken)) {
        log::Write(log::Level::Error, L"des", L"OpenProcessToken failed gle=%lu", ::GetLastError());
        return false;
    }
    UniqueNullHandle selfToken(rawToken);

    HANDLE rawDup = nullptr;
    if (!::DuplicateTokenEx(
            selfToken.get(),
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
            nullptr,
            SecurityIdentification,
            TokenPrimary,
            &rawDup)) {
        log::Write(log::Level::Error, L"des", L"DuplicateTokenEx failed gle=%lu", ::GetLastError());
        return false;
    }
    UniqueNullHandle dupToken(rawDup);

    DWORD targetSid = sessionId;
    if (!::SetTokenInformation(dupToken.get(), TokenSessionId, &targetSid, sizeof(targetSid))) {
        log::Write(log::Level::Error, L"des", L"SetTokenInformation(TokenSessionId=%lu) failed gle=%lu",
                   targetSid, ::GetLastError());
        return false;
    }

    LPVOID rawEnv = nullptr;
    if (!::CreateEnvironmentBlock(&rawEnv, dupToken.get(), FALSE)) {
        log::Write(log::Level::Warn, L"des", L"CreateEnvironmentBlock failed gle=%lu", ::GetLastError());
    }
    UniqueEnvBlock env(rawEnv);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.lpDesktop = const_cast<wchar_t*>(L"WinSta0\\Default");
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;

    PROCESS_INFORMATION pi{};
    std::wstring cmdLine = L"\"" + companionExePath_ + L"\"";
    const BOOL created = ::CreateProcessAsUserW(
        dupToken.get(),
        companionExePath_.c_str(),
        cmdLine.data(),
        nullptr,
        nullptr,
        FALSE,
        CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | NORMAL_PRIORITY_CLASS | CREATE_SUSPENDED,
        env.get(),
        nullptr,
        &si,
        &pi);
    if (!created) {
        log::Write(log::Level::Error, L"des", L"CreateProcessAsUserW failed gle=%lu", ::GetLastError());
        return false;
    }

    UniqueNullHandle hThread(pi.hThread);
    UniqueNullHandle hProc(pi.hProcess);

    // Register verified identity BEFORE resuming so an immediate 041978ea connect never races.
    std::uint64_t creationTime = 0;
    if (!QueryProcessCreationTime(hProc.get(), creationTime)) {
        log::Write(log::Level::Error, L"des", L"QueryProcessCreationTime failed gle=%lu", ::GetLastError());
        ::TerminateProcess(hProc.get(), 1u);
        ::WaitForSingleObject(hProc.get(), 1000u);
        return false;
    }
    certValidator_->RegisterCompanionLaunch(pi.dwProcessId, creationTime, companionExePath_, fileId);

    if (::ResumeThread(hThread.get()) == static_cast<DWORD>(-1)) {
        log::Write(log::Level::Error, L"des", L"ResumeThread failed gle=%lu", ::GetLastError());
        certValidator_->ClearCompanionLaunch();
        ::TerminateProcess(hProc.get(), 1u);
        ::WaitForSingleObject(hProc.get(), 1000u);
        return false;
    }
    hThread.reset();

    processHandle_ = std::move(hProc);
    processPid_ = pi.dwProcessId;
    launchedSessionId_ = sessionId;
    ++launchGeneration_;

    HANDLE rawWait = nullptr;
    if (::RegisterWaitForSingleObject(
            &rawWait,
            processHandle_.get(),
            &DesLauncher::OnCompanionProcessExitedStatic,
            this,
            INFINITE,
            WT_EXECUTEONLYONCE)) {
        processWaitHandle_ = rawWait;
    } else {
        log::Write(log::Level::Warn, L"des", L"RegisterWaitForSingleObject(companion) failed gle=%lu", ::GetLastError());
    }

    log::Write(log::Level::Info, L"des", L"Launched %s pid=%lu sid=%lu",
               companionExePath_.c_str(), processPid_, launchedSessionId_);
    return true;
}

void DesLauncher::StopLocked() {
    if (!processHandle_) {
        return;
    }
    if (ipc_ && ipc_->IsCompanionConnected()) {
        ipc_->SendStopCommand();
    }
    const DWORD wr = ::WaitForSingleObject(processHandle_.get(), 2000u);
    if (wr == WAIT_TIMEOUT) {
        log::Write(log::Level::Warn, L"des", L"Companion pid=%lu did not exit in 2s; terminating owned handle", processPid_);
        ::TerminateProcess(processHandle_.get(), 0u);
        ::WaitForSingleObject(processHandle_.get(), 1000u);
    }
    if (certValidator_) {
        certValidator_->ClearCompanionLaunch();
    }
    processHandle_.reset();
    processPid_ = 0u;
    launchedSessionId_ = 0xFFFFFFFFu;
}

void DesLauncher::OnSessionChange(DWORD eventType, DWORD sessionId) {
    if (eventType == WTS_SESSION_LOGOFF) {
        HANDLE oldWait = nullptr;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            if (sessionId == launchedSessionId_) {
                log::Write(log::Level::Info, L"des", L"Session logoff sid=%lu; stopping companion", sessionId);
                ++launchGeneration_;
                oldWait = std::exchange(processWaitHandle_, nullptr);
                lock.unlock();
                UnregisterWaitUnlocked(oldWait, true);
                lock.lock();
                if (sessionId == launchedSessionId_) {
                    StopLocked();
                }
            }
        }
    } else if (eventType == WTS_SESSION_LOGON || eventType == WTS_CONSOLE_CONNECT) {
        log::Write(log::Level::Info, L"des", L"Session logon/connect sid=%lu; launching companion", sessionId);
        EnsureLaunchedInActiveSession();
    }
}

void DesLauncher::Shutdown() {
    HANDLE oldWait = nullptr;
    {
        std::unique_lock<std::mutex> lock(mutex_);
        shuttingDown_ = true;
        ++launchGeneration_;
        oldWait = std::exchange(processWaitHandle_, nullptr);
        lock.unlock();
        UnregisterWaitUnlocked(oldWait, true);
        lock.lock();
        StopLocked();
    }
}

} // namespace tbm
