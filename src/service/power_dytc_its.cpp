#include "power_dytc_its.hpp"
#include "ipc_wire.hpp"
#include "logging.hpp"

#include <powrprof.h>

namespace tbm {

namespace {

constexpr const wchar_t* kFouceUiDllName = L"LenovoFouceUI.dll";

// Windows 11 Power Mode overlay GUIDs (spec-power-policy.md Section 1.4).
constexpr GUID kOverlayBestEfficiency =
    {0x961cc777, 0x2547, 0x4f9d, {0x81, 0x74, 0x7d, 0x86, 0x18, 0x1b, 0x8a, 0x7a}};
constexpr GUID kOverlayBalanced =
    {0x00000000, 0x0000, 0x0000, {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}};
constexpr GUID kOverlayBestPerformance =
    {0xded574b5, 0x45a0, 0x4f42, {0x87, 0x37, 0x46, 0x34, 0x5c, 0x09, 0xc2, 0x38}};
constexpr GUID kSchemeBalanced =
    {0x381b4222, 0xf694, 0x41f0, {0x96, 0x85, 0xff, 0x5b, 0xb2, 0x60, 0xdf, 0x2e}};
constexpr GUID kSubgroupProcessor =
    {0x54533251, 0x82be, 0x4824, {0x96, 0xc1, 0x47, 0xb6, 0x0b, 0x74, 0x0d, 0x00}};
constexpr GUID kSettingEppClass0 =
    {0x36687f9e, 0xe3a5, 0x4dbf, {0xb1, 0xdc, 0x15, 0xeb, 0x38, 0x1c, 0x68, 0x63}};

bool QueryRegDwordLocal(HKEY hKey, const wchar_t* name, std::uint32_t& outVal) noexcept {
    DWORD type = 0;
    DWORD val = 0;
    DWORD sz = sizeof(val);
    if (::RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<LPBYTE>(&val), &sz) != ERROR_SUCCESS ||
        type != REG_DWORD || sz != sizeof(DWORD)) {
        return false;
    }
    outVal = val;
    return true;
}

} // namespace

PowerDytcIts::~PowerDytcIts() {
    Stop();
}

bool PowerDytcIts::LoadPowerModeHelper(CertValidator& certValidator) {
    std::lock_guard<std::mutex> lock(powerHelperMutex_);

    // On Windows 11 24H2+ (build >= 26100), load validated LenovoFouceUI.dll (spec-ipf-focus.md Section 3.4).
    if (cfg_.osBuildNumber >= 26100u) {
        const std::wstring dllPath = CertValidator::ResolveSupportDllPath(kFouceUiDllName);
        if (!dllPath.empty()) {
            const unsigned int vrc = certValidator.ValidateAssemblyFile(dllPath);
            if (vrc == 0u) {
                UniqueModule mod(::LoadLibraryExW(dllPath.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH));
                if (mod) {
                    fnFouceSetPowerMode_   = reinterpret_cast<FnPowerSetMode>(::GetProcAddress(mod.get(), "PowerSetUserConfigPowerMode"));
                    fnFouceSetAcPowerMode_ = reinterpret_cast<FnPowerSetMode>(::GetProcAddress(mod.get(), "PowerSetUserConfigACPowerMode"));
                    fnFouceSetDcPowerMode_ = reinterpret_cast<FnPowerSetMode>(::GetProcAddress(mod.get(), "PowerSetUserConfigDCPowerMode"));
                    if (fnFouceSetPowerMode_ || (fnFouceSetAcPowerMode_ && fnFouceSetDcPowerMode_)) {
                        fouceUiDll_ = std::move(mod);
                        log::Write(log::Level::Info, L"pwr", L"Loaded validated %s", dllPath.c_str());
                        return true;
                    }
                }
            } else {
                log::Write(log::Level::Warn, L"pwr", L"%s ValidateAssembly rejected rc=%u; falling back to powrprof",
                           kFouceUiDllName, vrc);
            }
        }
    }

    // Fallback to POWRPROF.dll PowerSetUserConfigured{AC,DC}PowerMode.
    UniqueModule pp(::LoadLibraryExW(L"powrprof.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32));
    if (!pp) {
        return false;
    }
    fnPowrSetAc_ = reinterpret_cast<FnPowrProfSetAcDc>(::GetProcAddress(pp.get(), "PowerSetUserConfiguredACPowerMode"));
    fnPowrSetDc_ = reinterpret_cast<FnPowrProfSetAcDc>(::GetProcAddress(pp.get(), "PowerSetUserConfiguredDCPowerMode"));
    if (fnPowrSetAc_ || fnPowrSetDc_) {
        powrProfDll_ = std::move(pp);
        return true;
    }
    return false;
}

void PowerDytcIts::UnloadPowerModeHelper() {
    std::lock_guard<std::mutex> lock(powerHelperMutex_);
    fnFouceSetPowerMode_ = nullptr;
    fnFouceSetAcPowerMode_ = nullptr;
    fnFouceSetDcPowerMode_ = nullptr;
    fouceUiDll_.reset();
    fnPowrSetAc_ = nullptr;
    fnPowrSetDc_ = nullptr;
    powrProfDll_.reset();
}

bool PowerDytcIts::Start(const policy::PolicyConfig& cfg,
                         CertValidator& certValidator,
                         NotifyOpstFn onOpst,
                         NotifyThermalGateFn onThermalGate,
                         NotifySwOemvFn onSwOemv,
                         OnModeChangedFn onModeChanged) {
    Stop();
    cfg_ = cfg;
    onOpst_ = std::move(onOpst);
    onThermalGate_ = std::move(onThermalGate);
    onSwOemv_ = std::move(onSwOemv);
    onModeChanged_ = std::move(onModeChanged);

    currentMode_.store(cfg_.itsCurrentSetting, std::memory_order_relaxed);
    vantageSetting_.store(cfg_.itsSeVantageSetting, std::memory_order_relaxed);
    specialPowerMode_.store(cfg_.peSpecialPowerMode, std::memory_order_relaxed);

    LoadPowerModeHelper(certValidator);

    stopEvent_.reset(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    asyncModeEvent_.reset(::CreateEventW(nullptr, FALSE, FALSE, nullptr));
    if (!stopEvent_ || !asyncModeEvent_) {
        Stop();
        return false;
    }

    ecoThread_ = std::jthread([this](std::stop_token st) { EcoWorkerThread(st); });
    asyncModeThread_ = std::jthread([this](std::stop_token st) { AsyncSetModeWatchThread(st); });

    // Only spawn OobeWatchThread when OOBE is actually in progress.
    bool needOobeWatch = false;
    {
        UniqueRegKey oobeKey;
        if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, policy::kRegOobe, 0, KEY_READ, oobeKey.put()) == ERROR_SUCCESS) {
            std::uint32_t status = 0;
            if (QueryRegDwordLocal(oobeKey.get(), L"DefaultAccountAction", status)) {
                needOobeWatch = (status != 0u && status != 2u);
            }
        }
    }
    oobeActive_.store(needOobeWatch, std::memory_order_relaxed);
    if (needOobeWatch) {
        oobeThread_ = std::jthread([this](std::stop_token st) { OobeWatchThread(st); });
    }
    return true;
}

void PowerDytcIts::Stop() {
    if (stopEvent_) {
        ::SetEvent(stopEvent_.get());
    }
    ecoThread_.request_stop();
    asyncModeThread_.request_stop();
    oobeThread_.request_stop();
    if (ecoThread_.joinable()) {
        ecoThread_.join();
    }
    if (asyncModeThread_.joinable()) {
        asyncModeThread_.join();
    }
    if (oobeThread_.joinable()) {
        oobeThread_.join();
    }
    stopEvent_.reset();
    asyncModeEvent_.reset();
    {
        std::lock_guard<std::mutex> lock(dytcMutex_);
        energyDrv_.reset();
    }
    UnloadPowerModeHelper();
}

bool PowerDytcIts::SendDytcCommand(std::uint32_t cmd, std::uint32_t& outResult) {
    outResult = 0;
    std::lock_guard<std::mutex> lock(dytcMutex_);
    if (!energyDrv_) {
        energyDrv_.reset(::CreateFileW(
            wire::kEnergyDrvPath,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            nullptr));
        if (!energyDrv_) {
            log::Write(log::Level::Warn, L"dytc", L"Open %s failed gle=%lu", wire::kEnergyDrvPath, ::GetLastError());
            return false;
        }
    }
    DWORD bytes = 0;
    const BOOL ok = ::DeviceIoControl(
        energyDrv_.get(),
        kEnergyDrvDytcIoctl,
        &cmd, sizeof(cmd),
        &outResult, sizeof(outResult),
        &bytes,
        nullptr);
    if (!ok) {
        log::Write(log::Level::Warn, L"dytc", L"IOCTL 0x%lX cmd=0x%X failed gle=%lu",
                   kEnergyDrvDytcIoctl, cmd, ::GetLastError());
        return false;
    }
    return true;
}

bool PowerDytcIts::GetFuncCap(std::uint32_t& outVal) {
    return SendDytcCommand(0x03u, outVal);
}

bool PowerDytcIts::Get60Nit(std::uint32_t& outVal) {
    return SendDytcCommand(0x09u, outVal);
}

bool PowerDytcIts::GetFuncCapExt(std::uint32_t& outVal) {
    return SendDytcCommand(0x0Au, outVal);
}

bool PowerDytcIts::SetFanTable(std::uint32_t fanMode, std::uint32_t& outVal) {
    const std::uint32_t cmd = 0x0Du | ((fanMode & 0xFu) << 12) | (1u << 16) | (1u << 20);
    return SendDytcCommand(cmd, outVal);
}

bool PowerDytcIts::GetDispatcherFunction(std::uint32_t& outVal) {
    return SendDytcCommand(0x0Eu, outVal);
}

bool PowerDytcIts::GetNitDispatcherThreshold(std::uint32_t& outVal) {
    return SendDytcCommand(0x0Fu, outVal);
}

bool PowerDytcIts::ClearManuMode(std::uint32_t mode, std::uint32_t& outVal) {
    const std::uint32_t mapped = MapClearManuCode(mode);
    const std::uint32_t cmd = 0xF0001u | ((mapped & 0xFu) << 12);
    return SendDytcCommand(cmd, outVal);
}

void PowerDytcIts::EnqueueAsyncMode(std::uint32_t mode) {
    {
        std::lock_guard<std::mutex> lock(asyncQueueMutex_);
        asyncModeQueue_.push_back(mode);
    }
    if (asyncModeEvent_) {
        ::SetEvent(asyncModeEvent_.get());
    }
}

void PowerDytcIts::ApplyOverlayPowerMode(std::uint32_t itsMode) {
    const GUID* target = &kOverlayBalanced;
    if (itsMode == 1u) {
        target = &kOverlayBestEfficiency;
    } else if (itsMode == 3u) {
        target = &kOverlayBestPerformance;
    }

    std::lock_guard<std::mutex> lock(powerHelperMutex_);
    if (fnFouceSetPowerMode_) {
        fnFouceSetPowerMode_(target);
        return;
    }
    if (fnFouceSetAcPowerMode_ && fnFouceSetDcPowerMode_) {
        fnFouceSetAcPowerMode_(target);
        fnFouceSetDcPowerMode_(target);
        return;
    }
    if (fnPowrSetAc_) {
        fnPowrSetAc_(target);
    }
    if (fnPowrSetDc_) {
        fnPowrSetDc_(target);
    }
}

void PowerDytcIts::UpdateDefaultAcEpp(std::uint32_t eppValue) {
    // spec-power-policy.md Section 1.4: skipped on Windows 11 25H2+ (build >= 26200).
    if (cfg_.osBuildNumber >= 26200u) {
        return;
    }
    ::PowerWriteACValueIndex(nullptr, &kSchemeBalanced, &kSubgroupProcessor, &kSettingEppClass0, eppValue);
}

void PowerDytcIts::ApplyItsMode(std::uint32_t newMode, bool fromSliderChange) {
    const std::uint32_t prev = currentMode_.exchange(newMode, std::memory_order_relaxed);
    if (fromSliderChange && prev == newMode) {
        return;
    }
    log::Write(log::Level::Info, L"pwr", L"ITS mode %u -> %u", prev, newMode);

    ApplyOverlayPowerMode(newMode);

    if (onThermalGate_) {
        onThermalGate_(static_cast<std::uint8_t>(newMode & 0xFFu));
    }
    if (onOpst_ && cfg_.enableDccOpstControl) {
        onOpst_(static_cast<std::uint8_t>(newMode & 0xFFu), 1u, 0u);
    }
    if (onSwOemv_ && cfg_.policySWOEMV != 0u) {
        onSwOemv_(static_cast<std::uint16_t>(newMode & 0xFFu), 0u, 0u);
    }
    if (onModeChanged_) {
        onModeChanged_(newMode);
    }
}

void PowerDytcIts::UpdateVantageSettingBits(std::uint32_t setMask, std::uint32_t clearMask) {
    std::uint32_t cur = vantageSetting_.load(std::memory_order_relaxed);
    for (;;) {
        const std::uint32_t next = (cur & ~clearMask) | setMask;
        if (vantageSetting_.compare_exchange_weak(cur, next, std::memory_order_relaxed)) {
            policy::WritePowerSliderDword(L"ITS_SE_VantageSetting", next);
            break;
        }
    }
}

void PowerDytcIts::UpdateSpecialPowerModeBits(std::uint32_t setMask, std::uint32_t clearMask) {
    std::uint32_t cur = specialPowerMode_.load(std::memory_order_relaxed);
    for (;;) {
        const std::uint32_t next = (cur & ~clearMask) | setMask;
        if (specialPowerMode_.compare_exchange_weak(cur, next, std::memory_order_relaxed)) {
            policy::WritePowerSliderDword(L"PE_SpecialPowerMode", next);
            break;
        }
    }
}

void PowerDytcIts::EcoWorkerThread(std::stop_token st) {
    const wchar_t* subkey = (cfg_.policyModernITS == 1u)
        ? policy::kRegPowerSlider
        : L"SYSTEM\\CurrentControlSet\\Services\\LITSSVC\\LNBITS\\IC\\MMC";
    const wchar_t* valueName = (cfg_.policyModernITS == 1u)
        ? L"ITS_CurrentSetting"
        : L"CurrentSetting";

    UniqueRegKey key;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ | KEY_NOTIFY, key.put()) != ERROR_SUCCESS) {
        log::Write(log::Level::Warn, L"pwr", L"EcoWorkerThread could not open %s", subkey);
        return;
    }

    UniqueNullHandle notifyEvent(::CreateEventW(nullptr, FALSE, FALSE, nullptr));
    if (!notifyEvent) {
        return;
    }

    while (!st.stop_requested()) {
        const LSTATUS nst = ::RegNotifyChangeKeyValue(
            key.get(), FALSE, REG_NOTIFY_CHANGE_LAST_SET, notifyEvent.get(), TRUE);
        if (nst != ERROR_SUCCESS) {
            log::Write(log::Level::Warn, L"pwr", L"RegNotifyChangeKeyValue(PowerSlider) failed st=%ld", nst);
            break;
        }
        HANDLE waits[2] = {notifyEvent.get(), stopEvent_.get()};
        const DWORD wr = ::WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (wr == WAIT_OBJECT_0 + 1 || st.stop_requested()) {
            break;
        }
        if (wr != WAIT_OBJECT_0) {
            break;
        }
        // Short stop-aware debounce for batched registry writes.
        if (::WaitForSingleObject(stopEvent_.get(), 50u) == WAIT_OBJECT_0) {
            break;
        }
        std::uint32_t newMode = 0;
        if (QueryRegDwordLocal(key.get(), valueName, newMode)) {
            ApplyItsMode(newMode, true);
        }
    }
}

void PowerDytcIts::AsyncSetModeWatchThread(std::stop_token st) {
    HANDLE waits[2] = {asyncModeEvent_.get(), stopEvent_.get()};
    while (!st.stop_requested()) {
        const DWORD wr = ::WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (wr == WAIT_OBJECT_0 + 1 || st.stop_requested()) {
            break;
        }
        if (wr != WAIT_OBJECT_0) {
            break;
        }
        std::deque<std::uint32_t> batch;
        {
            std::lock_guard<std::mutex> lock(asyncQueueMutex_);
            batch.swap(asyncModeQueue_);
        }
        for (std::uint32_t mode : batch) {
            ApplyItsMode(mode, false);
        }
    }
}

void PowerDytcIts::OobeWatchThread(std::stop_token st) {
    UniqueRegKey key;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, policy::kRegOobe, 0, KEY_READ | KEY_NOTIFY, key.put()) != ERROR_SUCCESS) {
        return;
    }
    UniqueNullHandle notifyEvent(::CreateEventW(nullptr, FALSE, FALSE, nullptr));
    if (!notifyEvent) {
        return;
    }

    auto evaluateOobe = [this, &key]() -> bool {
        std::uint32_t status = 0;
        if (QueryRegDwordLocal(key.get(), L"DefaultAccountAction", status)) {
            const bool active = (status != 0u && status != 2u);
            const bool prev = oobeActive_.exchange(active, std::memory_order_relaxed);
            if (prev != active) {
                log::Write(log::Level::Info, L"pwr", L"OOBE active=%d (DefaultAccountAction=%u)", active ? 1 : 0, status);
            }
            return active;
        }
        return false;
    };
    if (!evaluateOobe()) {
        return;
    }

    while (!st.stop_requested()) {
        const LSTATUS nst = ::RegNotifyChangeKeyValue(
            key.get(), FALSE, REG_NOTIFY_CHANGE_LAST_SET, notifyEvent.get(), TRUE);
        if (nst != ERROR_SUCCESS) {
            break;
        }
        HANDLE waits[2] = {notifyEvent.get(), stopEvent_.get()};
        const DWORD wr = ::WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (wr == WAIT_OBJECT_0 + 1 || st.stop_requested()) {
            break;
        }
        if (wr != WAIT_OBJECT_0) {
            break;
        }
        if (!evaluateOobe()) {
            break;
        }
    }
}

} // namespace tbm
