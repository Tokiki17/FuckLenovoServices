#pragma once

#include "config_policy.hpp"
#include "ipc_wire.hpp"
#include "raii.hpp"

#include <windows.h>
#include <pdh.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <thread>

namespace tbm {

struct IpfTelemetrySnapshot {
    std::uint32_t systemPowerMw = 0;
    std::uint32_t cpuTempDeciKelvin = 0;
    double        cpuTempCelsius = 0.0;
    std::uint32_t baselinePl[3]{};
    double        cpuUtilityPct = 0.0;
    double        gpuMaxUtilPct = 0.0;
};

class IpfPdhEngine {
public:
    IpfPdhEngine() = default;
    ~IpfPdhEngine();

    IpfPdhEngine(const IpfPdhEngine&) = delete;
    IpfPdhEngine& operator=(const IpfPdhEngine&) = delete;

    bool Start(const policy::PolicyConfig& cfg);
    void Stop();

    void PostOemVar(std::uint32_t id, std::uint32_t value);
    void RequestTelemetryRefresh();
    bool UpdatePowerLimit4(std::int32_t pl4W);
    bool UpdatePowerLimitNoTau(std::int32_t pl1W, std::int32_t pl2W);
    IpfTelemetrySnapshot GetSnapshot() const;

private:
    using IpFEventCallback = void(__cdecl*)(std::int32_t eventId, std::int32_t value);
    using FnSetCallBackFuntion = void(__cdecl*)(IpFEventCallback);
    using FnCheckConnection = std::int32_t(__cdecl*)();
    using FnDisConnection = void(__cdecl*)();
    using FnInitialConnection = std::int32_t(__cdecl*)();
    using FnSendOEMVUpdate = std::int32_t(__cdecl*)(std::uint32_t, std::uint32_t);
    using FnGetDefaultPLX = std::int32_t(__cdecl*)(std::uint32_t[3]);
    using FnRestoreDefaultPLX = std::int32_t(__cdecl*)();
    using FnUpdtePowerLevel4 = std::int32_t(__cdecl*)(std::int32_t);
    using FnUpdtePowerLevelNoTAU = std::int32_t(__cdecl*)(std::int32_t, std::int32_t);
    using FnGetSystemPowerValue = std::uint32_t(__cdecl*)();
    using FnGetCpuTempValue = std::uint32_t(__cdecl*)();

    static void __cdecl StaticIpfCallback(std::int32_t eventId, std::int32_t value);
    bool LoadAndConnectIpf();
    void DisconnectAndUnloadIpf();
    bool SendOemVarWithRetry(std::uint32_t id, std::uint32_t value);
    bool InitPdhCounters();
    void ClosePdhCounters();
    bool SamplePdhCounters(double& outCpuUtil, double& outGpuUtil);

    void IpfProcessThread(std::stop_token st);
    void MlScenarioWorkerThread(std::stop_token st);

    policy::PolicyConfig cfg_{};

    std::mutex ipfMutex_;
    UniqueModule ipfDll_;
    FnSetCallBackFuntion   fnSetCallback_ = nullptr;
    FnCheckConnection      fnCheckConn_ = nullptr;
    FnDisConnection        fnDisconnect_ = nullptr;
    FnInitialConnection    fnInitConn_ = nullptr;
    FnSendOEMVUpdate       fnSendOemvUpdate_ = nullptr;
    FnGetDefaultPLX        fnGetDefaultPlx_ = nullptr;
    FnRestoreDefaultPLX    fnRestoreDefaultPlx_ = nullptr;
    FnUpdtePowerLevel4     fnUpdatePl4_ = nullptr;
    FnUpdtePowerLevelNoTAU fnUpdatePlNoTau_ = nullptr;
    FnGetSystemPowerValue  fnGetSysPower_ = nullptr;
    FnGetCpuTempValue      fnGetCpuTemp_ = nullptr;
    bool ipfConnected_ = false;
    bool plModified_ = false;
    std::int32_t lastPl4W_ = 0;

    // Pending OEM variables: 1, 2, 3, 5, 0x11, 0x12, 0x13.
    std::mutex pendingMutex_;
    struct PendingOem {
        bool dirty = false;
        std::uint32_t value = 0;
    };
    PendingOem pending1_{}, pending2_{}, pending3_{}, pending5_{}, pending11_{}, pending12_{}, pending13_{};
    bool telemetryDirty_ = false;

    UniqueNullHandle ipfWakeEvent_;
    UniqueNullHandle stopEvent_;
    std::jthread ipfThread_;
    std::jthread mlThread_;

    UniquePdhQuery pdhQuery_;
    std::array<PDH_HCOUNTER, 13> pdhCounters_{};
    bool pdhReady_ = false;
    std::uint32_t pdhFailCount_ = 0;

    mutable std::mutex snapMutex_;
    IpfTelemetrySnapshot snapshot_{};
    std::atomic<bool> started_{false};
};

} // namespace tbm
