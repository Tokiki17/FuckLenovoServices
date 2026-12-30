#include "ipf_pdh_engine.hpp"
#include "cert_validator.hpp"
#include "logging.hpp"

#include <pdhmsg.h>

#include <algorithm>
#include <array>
#include <vector>

namespace tbm {

namespace {

constexpr const wchar_t* kIpfDllName = L"LenovoIPF.dll";

constexpr std::int32_t kEsifErrInvalidHandle = 0x3EC;
constexpr std::int32_t kEsifErrCallbackNull  = 0x578;
constexpr std::int32_t kEsifErrParamNull     = 0x8FC;

// Exact 13 English PDH counter paths from spec-ipf-focus.md Section 2.3.
constexpr const wchar_t* kPdhCounterPaths[13] = {
    L"\\Processor Information(_Total)\\% Processor Utility",
    L"\\Processor Information(_Total)\\Processor Frequency",
    L"\\Processor Information(_Total)\\% Processor Performance",
    L"\\GPU Engine(*)\\Utilization Percentage",
    L"\\GPU Adapter Memory(*)\\Dedicated Usage",
    L"\\GPU Adapter Memory(*)\\Total Committed",
    L"\\GPU Adapter Memory(*)\\Shared Usage",
    L"\\Energy Meter(*)\\Power",
    L"\\User Input Delay per Session(*)\\Max Input Delay",
    L"\\PhysicalDisk(_Total)\\Avg. Disk sec/Read",
    L"\\PhysicalDisk(_Total)\\Avg. Disk sec/Write",
    L"\\PhysicalDisk(_Total)\\% Disk Time",
    L"\\PhysicalDisk(_Total)\\Disk Bytes/sec",
};

std::atomic<IpfPdhEngine*> g_activeIpfInstance{nullptr};

bool IsReconnectableEsifError(std::int32_t rc) noexcept {
    return rc == kEsifErrCallbackNull || rc == kEsifErrParamNull || rc == kEsifErrInvalidHandle;
}

} // namespace

IpfPdhEngine::~IpfPdhEngine() {
    Stop();
}

void __cdecl IpfPdhEngine::StaticIpfCallback(std::int32_t eventId, std::int32_t value) {
    IpfPdhEngine* self = g_activeIpfInstance.load(std::memory_order_acquire);
    if (!self) {
        return;
    }
    log::Write(log::Level::Info, L"ipf", L"ESIF event id=0x%X val=%d", eventId, value);
    if (eventId == 0x10 || eventId == 0x6B || eventId == 0xAE) {
        self->RequestTelemetryRefresh();
    }
}

bool IpfPdhEngine::LoadAndConnectIpf() {
    std::lock_guard<std::mutex> lock(ipfMutex_);
    if (ipfConnected_) {
        return true;
    }
    if (!ipfDll_) {
        const std::wstring path = CertValidator::ResolveSupportDllPath(kIpfDllName);
        if (path.empty()) {
            log::Write(log::Level::Warn, L"ipf", L"%s not found; IPF disabled until available", kIpfDllName);
            return false;
        }
        UniqueModule mod(::LoadLibraryExW(path.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH));
        if (!mod) {
            log::Write(log::Level::Warn, L"ipf", L"LoadLibraryExW failed for %s gle=%lu", path.c_str(), ::GetLastError());
            return false;
        }
        fnSetCallback_       = reinterpret_cast<FnSetCallBackFuntion>(::GetProcAddress(mod.get(), "setCallBackFuntion"));
        fnCheckConn_         = reinterpret_cast<FnCheckConnection>(::GetProcAddress(mod.get(), "CheckConnection"));
        fnDisconnect_        = reinterpret_cast<FnDisConnection>(::GetProcAddress(mod.get(), "DisConnection"));
        fnInitConn_          = reinterpret_cast<FnInitialConnection>(::GetProcAddress(mod.get(), "InitialConnection"));
        fnSendOemvUpdate_    = reinterpret_cast<FnSendOEMVUpdate>(::GetProcAddress(mod.get(), "SendOEMVUpdate"));
        fnGetDefaultPlx_     = reinterpret_cast<FnGetDefaultPLX>(::GetProcAddress(mod.get(), "GetDefaultPLX"));
        fnRestoreDefaultPlx_ = reinterpret_cast<FnRestoreDefaultPLX>(::GetProcAddress(mod.get(), "RestoreDefaultPLX"));
        fnUpdatePl4_         = reinterpret_cast<FnUpdtePowerLevel4>(::GetProcAddress(mod.get(), "UpdtePowerLevel4"));
        fnUpdatePlNoTau_     = reinterpret_cast<FnUpdtePowerLevelNoTAU>(::GetProcAddress(mod.get(), "UpdtePowerLevelNoTAU"));
        fnGetSysPower_       = reinterpret_cast<FnGetSystemPowerValue>(::GetProcAddress(mod.get(), "GetSystemPowerValue"));
        fnGetCpuTemp_        = reinterpret_cast<FnGetCpuTempValue>(::GetProcAddress(mod.get(), "GetCpuTempValue"));
        if (!fnSetCallback_ || !fnCheckConn_ || !fnDisconnect_ || !fnInitConn_ || !fnSendOemvUpdate_) {
            log::Write(log::Level::Error, L"ipf", L"Missing required exports in %s", path.c_str());
            return false;
        }
        ipfDll_ = std::move(mod);
    }

    g_activeIpfInstance.store(this, std::memory_order_release);
    // Callback MUST be registered before InitialConnection().
    fnSetCallback_(&IpfPdhEngine::StaticIpfCallback);

    const std::int32_t rc = fnInitConn_();
    if (rc != 0) {
        log::Write(log::Level::Warn, L"ipf", L"InitialConnection returned 0x%X (ESIF may be starting)", rc);
        ipfConnected_ = false;
        return false;
    }

    std::uint32_t baseline[3]{};
    if (fnGetDefaultPlx_ && fnGetDefaultPlx_(baseline) == 0) {
        std::lock_guard<std::mutex> slock(snapMutex_);
        snapshot_.baselinePl[0] = baseline[0];
        snapshot_.baselinePl[1] = baseline[1];
        snapshot_.baselinePl[2] = baseline[2];
    }

    const std::int32_t status = fnCheckConn_();
    ipfConnected_ = (status == 0);
    log::Write(log::Level::Info, L"ipf", L"CheckConnection=%d baseline=[%u,%u,%u]",
               status, baseline[0], baseline[1], baseline[2]);
    return ipfConnected_;
}

void IpfPdhEngine::DisconnectAndUnloadIpf() {
    std::lock_guard<std::mutex> lock(ipfMutex_);
    if (ipfDll_) {
        if (plModified_ && fnRestoreDefaultPlx_) {
            fnRestoreDefaultPlx_();
            plModified_ = false;
        }
        if (fnDisconnect_) {
            fnDisconnect_();
        }
        if (fnSetCallback_) {
            fnSetCallback_(nullptr);
        }
    }
    g_activeIpfInstance.store(nullptr, std::memory_order_release);
    ipfConnected_ = false;
    fnSetCallback_ = nullptr;
    fnCheckConn_ = nullptr;
    fnDisconnect_ = nullptr;
    fnInitConn_ = nullptr;
    fnSendOemvUpdate_ = nullptr;
    fnGetDefaultPlx_ = nullptr;
    fnRestoreDefaultPlx_ = nullptr;
    fnUpdatePl4_ = nullptr;
    fnUpdatePlNoTau_ = nullptr;
    fnGetSysPower_ = nullptr;
    fnGetCpuTemp_ = nullptr;
    ipfDll_.reset();
}

bool IpfPdhEngine::SendOemVarWithRetry(std::uint32_t id, std::uint32_t value) {
    if (!LoadAndConnectIpf()) {
        return false;
    }
    std::lock_guard<std::mutex> lock(ipfMutex_);
    if (!fnSendOemvUpdate_) {
        return false;
    }
    std::int32_t rc = fnSendOemvUpdate_(id, value);
    if (IsReconnectableEsifError(rc)) {
        log::Write(log::Level::Warn, L"ipf", L"SendOEMVUpdate(id=%u) rc=0x%X; reconnecting ESIF", id, rc);
        if (fnDisconnect_) {
            fnDisconnect_();
        }
        ipfConnected_ = false;
        if (fnSetCallback_) {
            fnSetCallback_(&IpfPdhEngine::StaticIpfCallback);
        }
        if (fnInitConn_ && fnInitConn_() == 0 && fnCheckConn_ && fnCheckConn_() == 0) {
            ipfConnected_ = true;
            fnSendOemvUpdate_(0x11u, 1u);
            rc = fnSendOemvUpdate_(id, value);
        }
    }
    return rc == 0;
}

bool IpfPdhEngine::InitPdhCounters() {
    ClosePdhCounters();
    PDH_HQUERY q = nullptr;
    if (::PdhOpenQueryW(nullptr, 0, &q) != ERROR_SUCCESS) {
        return false;
    }
    pdhQuery_.reset(q);

    bool anyAdded = false;
    for (std::size_t i = 0; i < pdhCounters_.size(); ++i) {
        PDH_HCOUNTER c = nullptr;
        if (::PdhAddEnglishCounterW(pdhQuery_.get(), kPdhCounterPaths[i], 0, &c) == ERROR_SUCCESS) {
            pdhCounters_[i] = c;
            anyAdded = true;
        } else {
            pdhCounters_[i] = nullptr;
        }
    }
    if (!anyAdded) {
        ClosePdhCounters();
        return false;
    }
    ::PdhCollectQueryData(pdhQuery_.get());
    pdhReady_ = true;
    pdhFailCount_ = 0;
    return true;
}

void IpfPdhEngine::ClosePdhCounters() {
    if (pdhQuery_) {
        for (PDH_HCOUNTER& c : pdhCounters_) {
            if (c) {
                ::PdhRemoveCounter(c);
                c = nullptr;
            }
        }
        pdhQuery_.reset();
    }
    pdhReady_ = false;
}

bool IpfPdhEngine::SamplePdhCounters(double& outCpuUtil, double& outGpuUtil) {
    outCpuUtil = 0.0;
    outGpuUtil = 0.0;
    if (!pdhReady_ || !pdhQuery_) {
        if (!InitPdhCounters()) {
            return false;
        }
    }
    if (::PdhCollectQueryData(pdhQuery_.get()) != ERROR_SUCCESS) {
        ++pdhFailCount_;
        if (pdhFailCount_ >= 5u) {
            log::Write(log::Level::Warn, L"pdh", L"5 consecutive PDH failures; reinitializing counters");
            ClosePdhCounters();
            pdhFailCount_ = 0;
        }
        return false;
    }
    pdhFailCount_ = 0;

    if (pdhCounters_[0]) {
        PDH_FMT_COUNTERVALUE cv{};
        if (::PdhGetFormattedCounterValue(pdhCounters_[0], PDH_FMT_DOUBLE, nullptr, &cv) == ERROR_SUCCESS &&
            (cv.CStatus == PDH_CSTATUS_VALID_DATA || cv.CStatus == PDH_CSTATUS_NEW_DATA)) {
            outCpuUtil = cv.doubleValue;
        }
    }
    if (pdhCounters_[3]) {
        DWORD bufBytes = 0;
        DWORD itemCount = 0;
        const PDH_STATUS st = ::PdhGetFormattedCounterArrayW(
            pdhCounters_[3], PDH_FMT_DOUBLE, &bufBytes, &itemCount, nullptr);
        if (st == PDH_MORE_DATA && bufBytes > 0) {
            std::vector<BYTE> buf(bufBytes);
            auto* items = reinterpret_cast<PDH_FMT_COUNTERVALUE_ITEM_W*>(buf.data());
            if (::PdhGetFormattedCounterArrayW(
                    pdhCounters_[3], PDH_FMT_DOUBLE, &bufBytes, &itemCount, items) == ERROR_SUCCESS) {
                double maxGpu = 0.0;
                for (DWORD i = 0; i < itemCount; ++i) {
                    if (items[i].FmtValue.doubleValue > maxGpu) {
                        maxGpu = items[i].FmtValue.doubleValue;
                    }
                }
                outGpuUtil = maxGpu;
            }
        }
    }
    return true;
}

bool IpfPdhEngine::Start(const policy::PolicyConfig& cfg) {
    Stop();
    cfg_ = cfg;

    ipfWakeEvent_.reset(::CreateEventW(nullptr, FALSE, FALSE, nullptr));
    stopEvent_.reset(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!ipfWakeEvent_ || !stopEvent_) {
        stopEvent_.reset();
        ipfWakeEvent_.reset();
        return false;
    }

    // Attempt initial IPF connection non-fatally; retries lazily on wake/events if ESIF is unavailable.
    LoadAndConnectIpf();

    started_.store(true, std::memory_order_release);
    ipfThread_ = std::jthread([this](std::stop_token st) { IpfProcessThread(st); });
    if (cfg_.initMlScenario) {
        mlThread_ = std::jthread([this](std::stop_token st) { MlScenarioWorkerThread(st); });
    }
    return true;
}

void IpfPdhEngine::Stop() {
    if (!started_.exchange(false, std::memory_order_acq_rel)) {
        ClosePdhCounters();
        DisconnectAndUnloadIpf();
        stopEvent_.reset();
        ipfWakeEvent_.reset();
        return;
    }
    if (stopEvent_) {
        ::SetEvent(stopEvent_.get());
    }
    ipfThread_.request_stop();
    mlThread_.request_stop();
    if (ipfThread_.joinable()) {
        ipfThread_.join();
    }
    if (mlThread_.joinable()) {
        mlThread_.join();
    }
    ClosePdhCounters();
    DisconnectAndUnloadIpf();
    stopEvent_.reset();
    ipfWakeEvent_.reset();
}

void IpfPdhEngine::PostOemVar(std::uint32_t id, std::uint32_t value) {
    {
        std::lock_guard<std::mutex> lock(pendingMutex_);
        switch (id) {
        case 1u:    pending1_  = {true, value}; break;
        case 2u:    pending2_  = {true, value}; break;
        case 3u:    pending3_  = {true, value}; break;
        case 5u:    pending5_  = {true, value}; break;
        case 0x11u: pending11_ = {true, value}; break;
        case 0x12u: pending12_ = {true, value}; break;
        case 0x13u: pending13_ = {true, value}; break;
        default:    return;
        }
    }
    if (ipfWakeEvent_) {
        ::SetEvent(ipfWakeEvent_.get());
    }
}

void IpfPdhEngine::RequestTelemetryRefresh() {
    {
        std::lock_guard<std::mutex> lock(pendingMutex_);
        telemetryDirty_ = true;
    }
    if (ipfWakeEvent_) {
        ::SetEvent(ipfWakeEvent_.get());
    }
}

bool IpfPdhEngine::UpdatePowerLimit4(std::int32_t pl4W) {
    if (pl4W <= 0) {
        return false;
    }
    if (!LoadAndConnectIpf()) {
        return false;
    }
    std::lock_guard<std::mutex> lock(ipfMutex_);
    if (!fnUpdatePl4_ || pl4W == lastPl4W_) {
        return false;
    }
    const std::int32_t rc = fnUpdatePl4_(pl4W);
    if (rc == 0) {
        lastPl4W_ = pl4W;
        plModified_ = true;
        return true;
    }
    return false;
}

bool IpfPdhEngine::UpdatePowerLimitNoTau(std::int32_t pl1W, std::int32_t pl2W) {
    if (pl1W <= 0 || pl2W <= 0) {
        return false;
    }
    if (!LoadAndConnectIpf()) {
        return false;
    }
    std::lock_guard<std::mutex> lock(ipfMutex_);
    if (!fnUpdatePlNoTau_ || !ipfConnected_) {
        return false;
    }
    const std::int32_t rc = fnUpdatePlNoTau_(pl1W, pl2W);
    if (rc == 0) {
        plModified_ = true;
        return true;
    }
    return false;
}

IpfTelemetrySnapshot IpfPdhEngine::GetSnapshot() const {
    std::lock_guard<std::mutex> lock(snapMutex_);
    return snapshot_;
}

void IpfPdhEngine::IpfProcessThread(std::stop_token st) {
    HANDLE waits[2] = {ipfWakeEvent_.get(), stopEvent_.get()};
    while (!st.stop_requested()) {
        const DWORD wr = ::WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (wr == WAIT_OBJECT_0 + 1 || st.stop_requested()) {
            break;
        }
        if (wr != WAIT_OBJECT_0) {
            break;
        }

        std::array<std::pair<std::uint32_t, PendingOem>, 7> batch{};
        bool doTelemetry = false;
        {
            std::lock_guard<std::mutex> lock(pendingMutex_);
            batch[0] = {1u, pending1_};   pending1_.dirty = false;
            batch[1] = {2u, pending2_};   pending2_.dirty = false;
            batch[2] = {3u, pending3_};   pending3_.dirty = false;
            batch[3] = {5u, pending5_};   pending5_.dirty = false;
            batch[4] = {0x11u, pending11_}; pending11_.dirty = false;
            batch[5] = {0x12u, pending12_}; pending12_.dirty = false;
            batch[6] = {0x13u, pending13_}; pending13_.dirty = false;
            doTelemetry = telemetryDirty_;
            telemetryDirty_ = false;
        }

        for (const auto& [id, p] : batch) {
            if (p.dirty) {
                SendOemVarWithRetry(id, p.value);
            }
        }

        if (doTelemetry && LoadAndConnectIpf()) {
            std::uint32_t pwr = 0;
            std::uint32_t tempDk = 0;
            std::uint32_t pl[3]{};
            {
                std::lock_guard<std::mutex> lock(ipfMutex_);
                if (fnGetSysPower_) {
                    pwr = fnGetSysPower_();
                }
                if (fnGetCpuTemp_) {
                    tempDk = fnGetCpuTemp_();
                }
                if (fnGetDefaultPlx_) {
                    fnGetDefaultPlx_(pl);
                }
            }
            const double tempC = tempDk > 0 ? (static_cast<double>(tempDk / 10u) - 273.15) : 0.0;
            std::lock_guard<std::mutex> slock(snapMutex_);
            snapshot_.systemPowerMw = pwr;
            snapshot_.cpuTempDeciKelvin = tempDk;
            snapshot_.cpuTempCelsius = tempC;
            if (pl[0] != 0u || pl[1] != 0u || pl[2] != 0u) {
                snapshot_.baselinePl[0] = pl[0];
                snapshot_.baselinePl[1] = pl[1];
                snapshot_.baselinePl[2] = pl[2];
            }
        }
    }
}

void IpfPdhEngine::MlScenarioWorkerThread(std::stop_token st) {
    InitPdhCounters();

    // First sample waits slightly to mirror boot delay reset without blocking shutdown.
    DWORD intervalMs = 1000u;
    bool firstTick = true;
    std::array<double, 5> cpuRing{};
    std::size_t cpuIdx = 0;

    while (!st.stop_requested()) {
        const DWORD waitMs = firstTick ? 2000u : intervalMs;
        if (::WaitForSingleObject(stopEvent_.get(), waitMs) == WAIT_OBJECT_0 || st.stop_requested()) {
            break;
        }
        firstTick = false;

        double cpuUtil = 0.0;
        double gpuUtil = 0.0;
        if (!SamplePdhCounters(cpuUtil, gpuUtil)) {
            continue;
        }

        cpuRing[cpuIdx % cpuRing.size()] = cpuUtil;
        ++cpuIdx;

        std::lock_guard<std::mutex> slock(snapMutex_);
        snapshot_.cpuUtilityPct = cpuUtil;
        snapshot_.gpuMaxUtilPct = gpuUtil;
    }
}

} // namespace tbm
