#include "des_launcher.hpp"
#include "logging.hpp"

#include <userenv.h>
#include <wtsapi32.h>

namespace tbm {

DesLauncher::~DesLauncher() {
    Shutdown();
}

void DesLauncher::Configure(CertValidator& certValidator, PipeRpcServers& ipc, const std::wstring& companionExePath) {
    std::lock_guard<std::mutex> lock(mutex_);
    certValidator_ = &certValidator;
    ipc_ = &ipc;
    companionExePath_ = companionExePath;
}

bool DesLauncher::IsRunningLocked() const noexcept {
    if (!processHandle_) {
        return false;
    }
    return ::WaitForSingleObject(processHandle_.get(), 0u) == WAIT_TIMEOUT;
}

bool DesLauncher::EnsureLaunchedInActiveSession() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!certValidator_ || companionExePath_.empty()) {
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
    if (IsRunningLocked()) {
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
        std::lock_guard<std::mutex> lock(mutex_);
        if (sessionId == launchedSessionId_) {
            log::Write(log::Level::Info, L"des", L"Session logoff sid=%lu; stopping companion", sessionId);
            StopLocked();
        }
    } else if (eventType == WTS_SESSION_LOGON || eventType == WTS_CONSOLE_CONNECT) {
        log::Write(log::Level::Info, L"des", L"Session logon/connect sid=%lu; launching companion", sessionId);
        EnsureLaunchedInActiveSession();
    }
}

void DesLauncher::Shutdown() {
    std::lock_guard<std::mutex> lock(mutex_);
    StopLocked();
}

} // namespace tbm
