#pragma once

#include "cert_validator.hpp"
#include "config_policy.hpp"
#include "raii.hpp"

#include <windows.h>

#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>

namespace tbm {

// DYTC IOCTL on \\.\EnergyDrv (spec-power-policy.md Section 2.3).
inline constexpr DWORD kEnergyDrvDytcIoctl = 0x8310213Cu;

class PowerDytcIts {
public:
    using NotifyOpstFn        = std::function<void(std::uint8_t itsMode, std::uint8_t enable, std::uint8_t arg2)>;
    using NotifyThermalGateFn = std::function<void(std::uint8_t level)>;
    using NotifySwOemvFn      = std::function<void(std::uint16_t p0, std::uint16_t p1, std::uint16_t p2)>;
    using OnModeChangedFn     = std::function<void(std::uint32_t newMode)>;

    PowerDytcIts() = default;
    ~PowerDytcIts();

    PowerDytcIts(const PowerDytcIts&) = delete;
    PowerDytcIts& operator=(const PowerDytcIts&) = delete;

    bool Start(const policy::PolicyConfig& cfg,
               CertValidator& certValidator,
               NotifyOpstFn onOpst,
               NotifyThermalGateFn onThermalGate,
               NotifySwOemvFn onSwOemv,
               OnModeChangedFn onModeChanged);
    void Stop();

    // DYTC IOCTL 0x8310213C helpers.
    bool SendDytcCommand(std::uint32_t cmd, std::uint32_t& outResult);
    bool GetFuncCap(std::uint32_t& outVal);
    bool Get60Nit(std::uint32_t& outVal);
    bool GetFuncCapExt(std::uint32_t& outVal);
    bool SetFanTable(std::uint32_t fanMode, std::uint32_t& outVal);
    bool GetDispatcherFunction(std::uint32_t& outVal);
    bool GetNitDispatcherThreshold(std::uint32_t& outVal);
    bool ClearManuMode(std::uint32_t mode, std::uint32_t& outVal);

    // State & registry write-back helpers.
    static constexpr std::uint32_t MapAutoModeSetting(std::uint32_t rawSetting) noexcept {
        constexpr std::uint32_t kTable[20] = {
            0, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0
        };
        return rawSetting < 20u ? kTable[rawSetting] : 0u;
    }
    static constexpr std::uint32_t MapClearManuCode(std::uint32_t mode) noexcept {
        switch (mode) {
        case 1u: return 8u;
        case 2u: return 6u;
        case 3u: return 5u;
        case 4u: return 0xFu;
        case 5u: return 7u;
        case 6u: return 0xBu;
        default: return 0u;
        }
    }
    static constexpr std::uint32_t MapFanTableValue(std::uint32_t manuMode) noexcept {
        switch (manuMode) {
        case 1u: return 0x0000u;
        case 2u: return 0x0500u;
        case 3u: return 0x0600u;
        case 4u: return 0x0700u;
        case 5u: return 0x0800u;
        case 6u: return 0x3000u;
        case 7u: return 0x2000u;
        default: return 0x0000u;
        }
    }

    void EnqueueAsyncMode(std::uint32_t mode);
    void ApplyItsMode(std::uint32_t newMode, bool fromSliderChange);
    void UpdateVantageSettingBits(std::uint32_t setMask, std::uint32_t clearMask);
    void UpdateSpecialPowerModeBits(std::uint32_t setMask, std::uint32_t clearMask);
    std::uint32_t GetVantageSetting() const noexcept { return vantageSetting_.load(std::memory_order_relaxed); }
    std::uint32_t GetSpecialPowerMode() const noexcept { return specialPowerMode_.load(std::memory_order_relaxed); }
    std::uint32_t GetCurrentItsMode() const noexcept { return currentMode_.load(std::memory_order_relaxed); }
    bool IsOobeActive() const noexcept { return oobeActive_.load(std::memory_order_relaxed); }

    void ApplyOverlayPowerMode(std::uint32_t itsMode);
    void UpdateDefaultAcEpp(std::uint32_t eppValue);

private:
    using FnPowerSetMode = DWORD(__cdecl*)(const GUID* powerModeGuid);
    using FnPowrProfSetAcDc = DWORD(WINAPI*)(const GUID* powerModeGuid);

    bool LoadPowerModeHelper(CertValidator& certValidator);
    void UnloadPowerModeHelper();
    void EcoWorkerThread(std::stop_token st);
    void AsyncSetModeWatchThread(std::stop_token st);
    void OobeWatchThread(std::stop_token st);

    policy::PolicyConfig cfg_{};
    NotifyOpstFn onOpst_;
    NotifyThermalGateFn onThermalGate_;
    NotifySwOemvFn onSwOemv_;
    OnModeChangedFn onModeChanged_;

    std::mutex dytcMutex_;
    UniqueFileHandle energyDrv_;

    std::mutex powerHelperMutex_;
    UniqueModule fouceUiDll_;
    FnPowerSetMode fnFouceSetPowerMode_ = nullptr;
    FnPowerSetMode fnFouceSetAcPowerMode_ = nullptr;
    FnPowerSetMode fnFouceSetDcPowerMode_ = nullptr;
    UniqueModule powrProfDll_;
    FnPowrProfSetAcDc fnPowrSetAc_ = nullptr;
    FnPowrProfSetAcDc fnPowrSetDc_ = nullptr;

    std::atomic<std::uint32_t> currentMode_{0};
    std::atomic<std::uint32_t> vantageSetting_{1};
    std::atomic<std::uint32_t> specialPowerMode_{0};
    std::atomic<bool> oobeActive_{false};

    UniqueNullHandle stopEvent_;
    UniqueNullHandle asyncModeEvent_;
    std::mutex asyncQueueMutex_;
    std::deque<std::uint32_t> asyncModeQueue_;

    std::jthread ecoThread_;
    std::jthread asyncModeThread_;
    std::jthread oobeThread_;
};

} // namespace tbm
