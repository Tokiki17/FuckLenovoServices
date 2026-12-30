#include "msrio_minifilter.hpp"
#include "logging.hpp"

#include <fltuser.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstring>

namespace tbm {

namespace {

constexpr DWORD kConnectMaxRetries = 3u;
constexpr DWORD kConnectRetryDelayMs = 1500u;
constexpr DWORD kProcMonitorIntervalMs = 30000u;
constexpr ULONG kProcessPowerThrottlingStateInfoClass = 0x4Du;

struct PowerThrottlingState {
    ULONG version;
    ULONG controlMask;
    ULONG stateMask;
};
static_assert(sizeof(PowerThrottlingState) == 12);

std::uint64_t FileTimeToU64(const FILETIME& ft) noexcept {
    ULARGE_INTEGER u{};
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return u.QuadPart;
}

std::uint64_t GetSystemTime100ns() noexcept {
    FILETIME ft{};
    ::GetSystemTimeAsFileTime(&ft);
    return FileTimeToU64(ft);
}

void SafeCopyWide(wchar_t* dst, std::size_t dstCount, const wchar_t* src, std::size_t srcCount) noexcept {
    if (dstCount == 0) {
        return;
    }
    std::size_t len = 0;
    while (len < srcCount && len + 1 < dstCount && src[len] != L'\0') {
        dst[len] = src[len];
        ++len;
    }
    dst[len] = L'\0';
}

bool ContainsAsciiInsensitive(const std::wstring& haystack, const wchar_t* needleLower) noexcept {
    std::wstring h = AsciiLowerCopy(haystack);
    return h.find(needleLower) != std::wstring::npos;
}

} // namespace

MinifilterEngine::~MinifilterEngine() {
    Stop();
}

bool MinifilterEngine::Start(const policy::PolicyConfig& cfg,
                             const policy::CpuTopology& topo,
                             ProcExitBatchCallback onExitBatch,
                             DisplayStateCallback onDisplayState) {
    Stop();
    cfg_ = cfg;
    topo_ = topo;
    onExitBatch_ = std::move(onExitBatch);
    onDisplayState_ = std::move(onDisplayState);
    stopping_ = false;
    droppedEvents_.store(0, std::memory_order_relaxed);

    stopEvent_.reset(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!stopEvent_) {
        log::Write(log::Level::Error, L"flt", L"CreateEventW(stopEvent) failed gle=%lu", ::GetLastError());
        return false;
    }

    consumerThread_ = std::jthread([this](std::stop_token st) { ConsumerThread(st); });
    listenerThread_ = std::jthread([this](std::stop_token st) { PortListenerThread(st); });
    procMonitorThread_ = std::jthread([this](std::stop_token st) { CreateProcMonitorThread(st); });
    return true;
}

void MinifilterEngine::Stop() {
    if (stopEvent_) {
        ::SetEvent(stopEvent_.get());
    }
    {
        std::lock_guard<std::mutex> lock(queueMutex_);
        stopping_ = true;
    }
    queueCv_.notify_all();

    listenerThread_.request_stop();
    consumerThread_.request_stop();
    procMonitorThread_.request_stop();

    if (listenerThread_.joinable()) {
        listenerThread_.join();
    }
    if (consumerThread_.joinable()) {
        consumerThread_.join();
    }
    if (procMonitorThread_.joinable()) {
        procMonitorThread_.join();
    }

    stopEvent_.reset();
    {
        std::lock_guard<std::mutex> lock(queueMutex_);
        createQueue_.clear();
        exitPidSet_.clear();
    }
    {
        std::lock_guard<std::mutex> lock(procMapMutex_);
        procMaps_[0].clear();
        procMaps_[1].clear();
        activeMapIdx_ = 0;
    }
}

void MinifilterEngine::PortListenerThread(std::stop_token st) {
    HANDLE rawPort = INVALID_HANDLE_VALUE;
    HRESULT hr = E_FAIL;

    for (DWORD attempt = 0; attempt < kConnectMaxRetries; ++attempt) {
        if (st.stop_requested() || ::WaitForSingleObject(stopEvent_.get(), 0) == WAIT_OBJECT_0) {
            return;
        }
        hr = ::FilterConnectCommunicationPort(
            wire::kMinifilterPortName, 0, nullptr, 0, nullptr, &rawPort);
        if (SUCCEEDED(hr) && rawPort != INVALID_HANDLE_VALUE && rawPort != nullptr) {
            break;
        }
        rawPort = INVALID_HANDLE_VALUE;
        log::Write(log::Level::Warn, L"flt", L"FilterConnectCommunicationPort attempt %lu failed hr=0x%08lX",
                   attempt + 1u, static_cast<unsigned long>(hr));
        if (attempt + 1u < kConnectMaxRetries) {
            if (::WaitForSingleObject(stopEvent_.get(), kConnectRetryDelayMs) == WAIT_OBJECT_0) {
                return;
            }
        }
    }

    if (rawPort == INVALID_HANDLE_VALUE || rawPort == nullptr) {
        log::Write(log::Level::Warn, L"flt", L"Minifilter port unavailable; listener idling until stop");
        return;
    }

    UniqueFileHandle hPort(rawPort);
    UniqueNullHandle ovEvent(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!ovEvent) {
        log::Write(log::Level::Error, L"flt", L"CreateEventW(ovEvent) failed gle=%lu", ::GetLastError());
        return;
    }

    log::Write(log::Level::Info, L"flt", L"Connected to %s", wire::kMinifilterPortName);

    // Persistent message and OVERLAPPED remain valid until CancelIoEx + GetOverlappedResult drain.
    wire::LnvFilterMessage msg{};
    OVERLAPPED ov{};

    while (!st.stop_requested()) {
        std::memset(&msg, 0, sizeof(msg));
        std::memset(&ov, 0, sizeof(ov));
        ::ResetEvent(ovEvent.get());
        ov.hEvent = ovEvent.get();

        const HRESULT getHr = ::FilterGetMessage(
            hPort.get(), &msg.header, static_cast<DWORD>(sizeof(msg)), &ov);

        if (getHr == HRESULT_FROM_WIN32(ERROR_IO_PENDING)) {
            HANDLE waits[2] = {ovEvent.get(), stopEvent_.get()};
            const DWORD wr = ::WaitForMultipleObjects(2, waits, FALSE, INFINITE);
            if (wr == WAIT_OBJECT_0 + 1 || st.stop_requested()) {
                ::CancelIoEx(hPort.get(), &ov);
                DWORD drained = 0;
                ::GetOverlappedResult(hPort.get(), &ov, &drained, TRUE);
                break;
            }
            if (wr != WAIT_OBJECT_0) {
                ::CancelIoEx(hPort.get(), &ov);
                DWORD drained = 0;
                ::GetOverlappedResult(hPort.get(), &ov, &drained, TRUE);
                log::Write(log::Level::Warn, L"flt", L"WaitForMultipleObjects unexpected wr=%lu", wr);
                break;
            }
            DWORD bytes = 0;
            if (!::GetOverlappedResult(hPort.get(), &ov, &bytes, FALSE)) {
                const DWORD gle = ::GetLastError();
                if (gle == ERROR_OPERATION_ABORTED) {
                    break;
                }
                log::Write(log::Level::Warn, L"flt", L"GetOverlappedResult failed gle=%lu", gle);
                break;
            }
        } else if (getHr != S_OK) {
            log::Write(log::Level::Warn, L"flt", L"FilterGetMessage failed hr=0x%08lX", static_cast<unsigned long>(getHr));
            break;
        }
        // Both S_OK (immediate) and completed ERROR_IO_PENDING land here.
        const auto& p = msg.payload;
        switch (p.eventType) {
        case wire::LnvFilterEventType::ProcessCreate: {
            wire::ProcQueueEntry entry{};
            entry.pid = p.pidOrDisplayState;
            entry.parentPid = p.parentPid;
            SafeCopyWide(entry.imageFileName, _countof(entry.imageFileName),
                         p.imageFileName, _countof(p.imageFileName));
            SafeCopyWide(entry.commandLine, _countof(entry.commandLine),
                         p.commandLine, _countof(p.commandLine));
            {
                std::lock_guard<std::mutex> lock(queueMutex_);
                if (createQueue_.size() >= kMaxQueueCapacity) {
                    createQueue_.pop_front();
                    droppedEvents_.fetch_add(1u, std::memory_order_relaxed);
                }
                createQueue_.push_back(entry);
            }
            queueCv_.notify_one();
            break;
        }
        case wire::LnvFilterEventType::ProcessExit:
            EnqueueProcessExit(p.pidOrDisplayState);
            break;
        case wire::LnvFilterEventType::ConsoleDisplayState:
            if (onDisplayState_) {
                onDisplayState_(p.pidOrDisplayState);
            }
            break;
        default:
            break;
        }
    }

    log::Write(log::Level::Info, L"flt", L"Listener thread exiting cleanly");
}

void MinifilterEngine::EnqueueProcessExit(std::uint32_t pid) {
    if (pid == 0) {
        return;
    }
    bool notify = false;
    {
        std::lock_guard<std::mutex> lock(queueMutex_);
        exitPidSet_.insert(pid);
        notify = (exitPidSet_.size() >= 8u);
    }
    if (notify) {
        queueCv_.notify_one();
    }
}

void MinifilterEngine::ConsumerThread(std::stop_token st) {
    while (!st.stop_requested()) {
        std::vector<wire::ProcQueueEntry> creates;
        std::vector<std::array<std::uint32_t, 8>> exitBatches;

        {
            std::unique_lock<std::mutex> lock(queueMutex_);
            queueCv_.wait(lock, [this, &st]() {
                return stopping_ || st.stop_requested() || !createQueue_.empty() || exitPidSet_.size() >= 8u;
            });

            while (!createQueue_.empty()) {
                creates.push_back(createQueue_.front()); // copy-by-value out of queue
                createQueue_.pop_front();
            }
            while (exitPidSet_.size() >= 8u || ((stopping_ || st.stop_requested()) && !exitPidSet_.empty())) {
                std::array<std::uint32_t, 8> batch{};
                std::size_t n = 0;
                for (auto it = exitPidSet_.begin(); it != exitPidSet_.end() && n < 8u;) {
                    batch[n++] = *it;
                    it = exitPidSet_.erase(it);
                }
                exitBatches.push_back(batch);
            }

            if ((stopping_ || st.stop_requested()) && createQueue_.empty() && exitPidSet_.empty()) {
                break;
            }
        }

        for (const auto& entry : creates) {
            HandleProcessCreate(entry);
        }
        if (onExitBatch_) {
            for (const auto& batch : exitBatches) {
                onExitBatch_(batch);
            }
        }
    }
}

bool MinifilterEngine::IsProtectedAntivirusProcess(const std::wstring& stemLower) const {
    return stemLower == L"msmpeng" ||
           stemLower == L"securityhealthservice" ||
           stemLower == L"nissrv" ||
           stemLower == L"avp" ||
           stemLower == L"bdagent" ||
           stemLower == L"ekrn" ||
           stemLower == L"mbamservice";
}

void MinifilterEngine::HandleProcessCreate(const wire::ProcQueueEntry& entry) {
    if (entry.pid == 0) {
        return;
    }
    const std::wstring stemLower = policy::ExtractExeStemLower(entry.imageFileName);
    {
        std::lock_guard<std::mutex> lock(procMapMutex_);
        procMaps_[activeMapIdx_][entry.pid] = stemLower;
    }

    if (IsProtectedAntivirusProcess(stemLower)) {
        return;
    }

    // EcoQoS + affinity when Policy_BenchWA & 0x8000 is enabled.
    if (cfg_.benchWaEcoQoS && stemLower.find(L"benchmark") != std::wstring::npos) {
        const std::uint64_t mask = topo_.last2LittleCoreMask != 0u
            ? topo_.last2LittleCoreMask
            : topo_.littleCoreMask;
        ApplyEcoQoSAndAffinity(entry.pid, mask);
    }

    // ironcad / cdraft_m affinity pin when launched from explorer.exe (spec-power-policy.md Section 5.4).
    if (stemLower.find(L"ironcad") != std::wstring::npos || stemLower.find(L"cdraft_m") != std::wstring::npos) {
        UniqueNullHandle hParent = OpenProcessQueryLimited(entry.parentPid);
        if (hParent) {
            const std::wstring parentPath = QueryProcessImagePath(hParent.get());
            if (ContainsAsciiInsensitive(parentPath, L"explorer.exe")) {
                ApplyProcessAffinity(entry.pid, 0x3ull);
            }
        }
    }

    // Optional ms-teams / msedge pinning when Policy_EnableFunc bit 21 is set.
    if (cfg_.pinTeamsEdgeLittleCores && topo_.littleCoreMask != 0u &&
        (stemLower == L"ms-teams" || stemLower == L"msedge")) {
        ApplyProcessAffinity(entry.pid, topo_.littleCoreMask);
    }
}

void MinifilterEngine::ApplyProcessAffinity(DWORD pid, std::uint64_t affinityMask) {
    if (pid == 0 || affinityMask == 0u) {
        return;
    }
    UniqueNullHandle hProc(::OpenProcess(PROCESS_SET_INFORMATION | PROCESS_SET_QUOTA, FALSE, pid));
    if (!hProc) {
        return;
    }
    ::SetProcessAffinityMask(hProc.get(), static_cast<DWORD_PTR>(affinityMask));
}

void MinifilterEngine::ApplyEcoQoSAndAffinity(DWORD pid, std::uint64_t affinityMask) {
    if (pid == 0) {
        return;
    }
    UniqueNullHandle hProc(::OpenProcess(PROCESS_SET_INFORMATION | PROCESS_SET_QUOTA, FALSE, pid));
    if (!hProc) {
        return;
    }
    if (affinityMask != 0u) {
        ::SetProcessAffinityMask(hProc.get(), static_cast<DWORD_PTR>(affinityMask));
    }
    ::SetPriorityClass(hProc.get(), IDLE_PRIORITY_CLASS);

    PROCESS_POWER_THROTTLING_STATE state{};
    state.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
    state.ControlMask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
    state.StateMask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
    if (::SetProcessInformation(hProc.get(), ProcessPowerThrottling, &state, sizeof(state))) {
        using FnNtQueryInfoProc = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
        if (ntdll) {
            auto ntq = reinterpret_cast<FnNtQueryInfoProc>(::GetProcAddress(ntdll, "NtQueryInformationProcess"));
            if (ntq) {
                PowerThrottlingState verify{};
                ULONG retLen = 0;
                if (ntq(hProc.get(), kProcessPowerThrottlingStateInfoClass, &verify, sizeof(verify), &retLen) >= 0) {
                    log::Write(log::Level::Info, L"flt", L"EcoQoS pid=%lu control=0x%lX state=0x%lX",
                               pid, verify.controlMask, verify.stateMask);
                }
            }
        }
    }
}

void MinifilterEngine::CreateProcMonitorThread(std::stop_token st) {
    while (!st.stop_requested()) {
        const DWORD wr = ::WaitForSingleObject(stopEvent_.get(), kProcMonitorIntervalMs);
        if (wr == WAIT_OBJECT_0 || st.stop_requested()) {
            break;
        }
        std::lock_guard<std::mutex> lock(procMapMutex_);
        const std::size_t oldIdx = activeMapIdx_;
        procMaps_[oldIdx].clear();
        activeMapIdx_ = 1u - activeMapIdx_;
    }
}

void MinifilterEngine::TrackAqmProcess(DWORD pid) {
    if (pid == 0) {
        return;
    }
    UniqueNullHandle hProc = OpenProcessQueryLimited(pid);
    if (!hProc) {
        return;
    }
    FILETIME createFt{}, exitFt{}, kernelFt{}, userFt{};
    if (!::GetProcessTimes(hProc.get(), &createFt, &exitFt, &kernelFt, &userFt)) {
        return;
    }
    TrackedCpuSample sample{};
    sample.creationTime = FileTimeToU64(createFt);
    sample.lastKernelUser100ns = FileTimeToU64(kernelFt) + FileTimeToU64(userFt);
    sample.lastSampleTime100ns = GetSystemTime100ns();

    std::lock_guard<std::mutex> lock(bgMutex_);
    aqmProcesses_[pid] = sample;
}

void MinifilterEngine::TrackApmBenchProcess(DWORD /*pid*/, float cpuPct) {
    CheckBackground_APMBench(cpuPct);
}

void MinifilterEngine::TrackDccProcess(DWORD /*pid*/, float cpuPct) {
    CheckBackground_DCC(cpuPct, false);
}

void MinifilterEngine::OnForegroundProcessChange(DWORD pid, const std::wstring& exeStemLower) {
    if (cfg_.enableAqmBackground) {
        CheckBackground_AQM();
    }
    // Check policy rule category for foreground process.
    const auto it = cfg_.appRules.find(exeStemLower);
    if (it != cfg_.appRules.end() && it->second.appCategory() == 3u) {
        TrackAqmProcess(pid);
    }
}

BackgroundMetrics MinifilterEngine::CheckBackground_AQM() {
    std::lock_guard<std::mutex> lock(bgMutex_);
    const std::uint64_t now = GetSystemTime100ns();
    const double coreCount = static_cast<double>(std::max<std::uint32_t>(1u, topo_.logicalCoreCount));
    float totalPct = 0.0f;

    for (auto it = aqmProcesses_.begin(); it != aqmProcesses_.end();) {
        UniqueNullHandle hProc = OpenProcessQueryLimited(it->first);
        if (!hProc) {
            it = aqmProcesses_.erase(it);
            continue;
        }
        DWORD exitCode = 0;
        if (!::GetExitCodeProcess(hProc.get(), &exitCode) || exitCode != STILL_ACTIVE) {
            it = aqmProcesses_.erase(it);
            continue;
        }
        FILETIME createFt{}, exitFt{}, kernelFt{}, userFt{};
        if (!::GetProcessTimes(hProc.get(), &createFt, &exitFt, &kernelFt, &userFt)) {
            ++it;
            continue;
        }
        const std::uint64_t ct = FileTimeToU64(createFt);
        if (ct != it->second.creationTime) {
            it = aqmProcesses_.erase(it);
            continue;
        }
        const std::uint64_t ku = FileTimeToU64(kernelFt) + FileTimeToU64(userFt);
        if (now > it->second.lastSampleTime100ns && ku >= it->second.lastKernelUser100ns) {
            const double wallDelta = static_cast<double>(now - it->second.lastSampleTime100ns);
            const double cpuDelta = static_cast<double>(ku - it->second.lastKernelUser100ns);
            it->second.lastCpuPct = static_cast<float>((cpuDelta / (wallDelta * coreCount)) * 100.0);
        }
        it->second.lastKernelUser100ns = ku;
        it->second.lastSampleTime100ns = now;
        totalPct += it->second.lastCpuPct;
        ++it;
    }

    metrics_.aqmTotalCpuPct = totalPct;
    return metrics_;
}

bool MinifilterEngine::CheckBackground_APMBench(float cpuPct) {
    std::lock_guard<std::mutex> lock(bgMutex_);
    metrics_.apmBenchCpuPct = cpuPct;
    metrics_.apmBenchActive = (cpuPct > 50.0f);
    return metrics_.apmBenchActive;
}

int MinifilterEngine::CheckBackground_DCC(float cpuPct, bool zwBackgroundActive) {
    std::lock_guard<std::mutex> lock(bgMutex_);
    metrics_.dccCpuPct = cpuPct;
    metrics_.dccActive = (cpuPct > 15.0f);
    if (zwBackgroundActive) {
        if (cpuPct <= 30.0f) {
            metrics_.dccLevel = 0;
        } else if (cpuPct <= 60.0f) {
            metrics_.dccLevel = 1;
        } else {
            metrics_.dccLevel = 2;
        }
    } else {
        metrics_.dccLevel = metrics_.dccActive ? 1 : 0;
    }
    return metrics_.dccLevel;
}

} // namespace tbm
