#include "cert_validator.hpp"
#include "config_policy.hpp"
#include "des_launcher.hpp"
#include "ipc_wire.hpp"
#include "ipf_pdh_engine.hpp"
#include "logging.hpp"
#include "msrio_minifilter.hpp"
#include "pipe_rpc_servers.hpp"
#include "power_dytc_its.hpp"
#include "raii.hpp"
#include "wmi_bridge.hpp"

#include <windows.h>
#include <powrprof.h>

#include <array>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

// All 9 unique RegisterPowerSettingNotification GUIDs (spec-power-policy.md Section 1.3).
constexpr GUID kGuidEpp =
    {0x36687f9e, 0xe3a5, 0x4dbf, {0xb1, 0xdc, 0x15, 0xeb, 0x38, 0x1c, 0x68, 0x63}};
constexpr GUID kGuidProcFreqMax =
    {0x75b0ae3f, 0xbce0, 0x45a7, {0x8c, 0x89, 0xc9, 0x61, 0x1c, 0x25, 0xe1, 0x00}};
constexpr GUID kGuidEnergySaver =
    {0x550e8400, 0xe29b, 0x41d4, {0xa7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00, 0x00}};
constexpr GUID kGuidActivePowerScheme =
    {0x31f9f286, 0x5084, 0x42fe, {0xb7, 0x20, 0x2b, 0x02, 0x64, 0x99, 0x37, 0x63}};
constexpr GUID kGuidAcDcPowerSource =
    {0x5d3e9a59, 0xe9d5, 0x4b00, {0xa6, 0xbd, 0xff, 0x34, 0xff, 0x51, 0x65, 0x48}};
constexpr GUID kGuidScreenState =
    {0xba3e0f4d, 0xb817, 0x4094, {0xa2, 0xd1, 0xd5, 0x63, 0x79, 0xe6, 0xa0, 0xf3}};
constexpr GUID kGuidDispatcherEnable =
    {0x6475d9c7, 0x367e, 0x4832, {0xbc, 0xe2, 0x4c, 0x28, 0xb9, 0xd7, 0xe1, 0x26}};
constexpr GUID kGuidReservedNotify =
    {0x437b336c, 0x5aaf, 0x4049, {0xa6, 0x8e, 0x7f, 0x1d, 0x19, 0x3a, 0x7b, 0x6c}};
constexpr GUID kGuidBatteryPercent =
    {0xa7ad8041, 0xb45a, 0x4cae, {0x87, 0xa3, 0xee, 0xcb, 0xb4, 0x68, 0xa9, 0xe1}};
// Unregistered diagnostic GUID handled if delivered.
constexpr GUID kGuidUserPresence =
    {0x786e8a1d, 0xb427, 0x4344, {0x92, 0x07, 0x09, 0xe7, 0x0b, 0xdc, 0xbe, 0xa9}};

constexpr const wchar_t* kDefaultLogFile = L"C:\\ProgramData\\ThinkBookManager\\ThinkBookDispatcher.log";

bool GuidEquals(const GUID& a, const GUID& b) noexcept {
    return std::memcmp(&a, &b, sizeof(GUID)) == 0;
}

struct ServiceContext {
    SERVICE_STATUS_HANDLE statusHandle = nullptr;
    SERVICE_STATUS        status{};
    tbm::UniqueNullHandle stopEvent;

    tbm::policy::PolicyConfig cfg{};
    tbm::policy::CpuTopology  topo{};
    tbm::CertValidator        certValidator;
    tbm::IpfPdhEngine         ipf;
    tbm::MinifilterEngine     minifilter;
    tbm::PowerDytcIts         power;
    tbm::WmiBridge            wmi;
    tbm::PipeRpcServers       ipc;
    tbm::DesLauncher          des;

    std::array<tbm::UniquePowerNotify, 9> powerNotifies{};
    tbm::UniqueSuspendNotify              suspendNotify;

    std::atomic<bool>          acPowerOnline{true};
    std::atomic<std::uint32_t> batteryPercent{100};
    std::atomic<std::uint32_t> lastEpp{0};
    std::atomic<std::uint32_t> lastFreqMax{0};
    std::atomic<bool>          dispatcherSkipInitial{true};
    std::atomic<bool>          audioMicInUse{false};
    std::atomic<bool>          geekActive{false};
    std::atomic<bool>          iepmActive{false};
    std::atomic<bool>          maxPerfActive{false};
    std::atomic<bool>          maxBatteryActive{false};
};

ServiceContext* g_svc = nullptr;

void SetSvcStatus(ServiceContext& ctx, DWORD state, DWORD win32ExitCode = NO_ERROR, DWORD waitHintMs = 0) noexcept {
    ctx.status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    ctx.status.dwCurrentState = state;
    ctx.status.dwControlsAccepted = (state == SERVICE_RUNNING)
        ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE | SERVICE_ACCEPT_POWEREVENT)
        : 0u;
    ctx.status.dwWin32ExitCode = win32ExitCode;
    ctx.status.dwServiceSpecificExitCode = 0u;
    ctx.status.dwCheckPoint = 0u;
    ctx.status.dwWaitHint = waitHintMs;
    if (ctx.statusHandle) {
        ::SetServiceStatus(ctx.statusHandle, &ctx.status);
    }
}

ULONG CALLBACK SuspendResumeCallback(PVOID context, ULONG type, PVOID /*setting*/) {
    auto* ctx = static_cast<ServiceContext*>(context);
    if (!ctx) {
        return ERROR_SUCCESS;
    }
    tbm::log::Write(tbm::log::Level::Info, L"svc", L"SuspendResume event type=0x%lX", type);
    if (type == PBT_APMRESUMEAUTOMATIC || type == PBT_APMRESUMESUSPEND) {
        ctx->ipf.RequestTelemetryRefresh();
        ctx->des.EnsureLaunchedInActiveSession();
    }
    return ERROR_SUCCESS;
}

void HandleActivePowerSchemeChange(ServiceContext& ctx) {
    GUID* rawScheme = nullptr;
    if (::PowerGetActiveScheme(nullptr, &rawScheme) != ERROR_SUCCESS || !rawScheme) {
        return;
    }
    tbm::UniqueLocalMem schemeMem(rawScheme);

    DWORD nameBytes = 0;
    ::PowerReadFriendlyName(nullptr, rawScheme, nullptr, nullptr, nullptr, &nameBytes);
    if (nameBytes == 0) {
        return;
    }
    tbm::UniqueLocalMem nameMem(::LocalAlloc(LMEM_ZEROINIT, nameBytes + sizeof(wchar_t)));
    if (!nameMem) {
        return;
    }
    if (::PowerReadFriendlyName(nullptr, rawScheme, nullptr, nullptr, static_cast<PUCHAR>(nameMem.get()), &nameBytes) != ERROR_SUCCESS) {
        return;
    }
    const std::wstring friendlyName(static_cast<const wchar_t*>(nameMem.get()));
    tbm::log::Write(tbm::log::Level::Info, L"pwr", L"Active scheme changed: %s", friendlyName.c_str());

    if (ctx.cfg.mobileMarkDetect) {
        const bool isMobileMark =
            friendlyName.find(L"BAPCo MobileMark 25") != std::wstring::npos ||
            friendlyName.find(L"BAPCo MobileMark 18") != std::wstring::npos ||
            friendlyName.find(L"BAPCo MobileMark 30") != std::wstring::npos;
        if (isMobileMark) {
            ctx.ipf.PostOemVar(0x11u, 8u);
        }
    }
}

void HandlePowerSettingEvent(ServiceContext& ctx, const POWERBROADCAST_SETTING* pbs) {
    if (!pbs) {
        return;
    }
    const GUID& g = pbs->PowerSetting;
    std::uint32_t dataVal = 0;
    if (pbs->DataLength >= sizeof(std::uint32_t)) {
        std::memcpy(&dataVal, pbs->Data, sizeof(std::uint32_t));
    } else if (pbs->DataLength >= 1u) {
        dataVal = pbs->Data[0];
    }

    if (GuidEquals(g, kGuidEpp)) {
        ctx.lastEpp.store(dataVal, std::memory_order_relaxed);
    } else if (GuidEquals(g, kGuidProcFreqMax)) {
        ctx.lastFreqMax.store(dataVal, std::memory_order_relaxed);
    } else if (GuidEquals(g, kGuidEnergySaver)) {
        std::uint32_t curV = 0;
        tbm::policy::ReadPowerSliderDword(L"ITS_CurrentSettingV", curV);
        tbm::log::Write(tbm::log::Level::Info, L"pwr", L"EnergySaver event val=%u ITS_CurrentSettingV=%u", dataVal, curV);
        if (dataVal != 0u) {
            ctx.power.UpdateVantageSettingBits(0x01u, 0u);
        }
    } else if (GuidEquals(g, kGuidActivePowerScheme)) {
        HandleActivePowerSchemeChange(ctx);
    } else if (GuidEquals(g, kGuidAcDcPowerSource)) {
        // PoAc (0) = AC online, PoDc (1) / PoHot (2) = DC.
        const bool isAc = (dataVal == 0u);
        ctx.acPowerOnline.store(isAc, std::memory_order_relaxed);
        tbm::log::Write(tbm::log::Level::Info, L"pwr", L"Power source changed isAc=%d", isAc ? 1 : 0);
        ctx.ipf.RequestTelemetryRefresh();
    } else if (GuidEquals(g, kGuidScreenState)) {
        tbm::log::Write(tbm::log::Level::Info, L"pwr", L"Screen state=%u", dataVal);
        if (dataVal != 0u) {
            ctx.ipf.RequestTelemetryRefresh();
        }
    } else if (GuidEquals(g, kGuidDispatcherEnable)) {
        if (ctx.dispatcherSkipInitial.exchange(false, std::memory_order_relaxed)) {
            return;
        }
        tbm::log::Write(tbm::log::Level::Info, L"pwr", L"Dispatcher enable state=%u", dataVal);
        if (dataVal == 1u) {
            ctx.des.EnsureLaunchedInActiveSession();
        } else if (dataVal == 0u) {
            ctx.des.Shutdown();
        }
    } else if (GuidEquals(g, kGuidReservedNotify)) {
        // Registered per spec-power-policy.md Section 1.3 #8.
    } else if (GuidEquals(g, kGuidBatteryPercent)) {
        ctx.batteryPercent.store(dataVal, std::memory_order_relaxed);
    } else if (GuidEquals(g, kGuidUserPresence)) {
        tbm::log::Write(tbm::log::Level::Info, L"pwr", L"UserPresence=%u", dataVal);
    }
}

void HandleOemControl(ServiceContext& ctx, DWORD control) {
    const bool isAc = ctx.acPowerOnline.load(std::memory_order_relaxed);
    switch (control) {
    case 0x94u: // OEM extreme perf / FG app info
        ctx.ipf.RequestTelemetryRefresh();
        break;
    case 0xA3u: // New ITS Intelligent
        if (isAc && ctx.geekActive.exchange(false, std::memory_order_relaxed)) {
            ctx.power.UpdateVantageSettingBits(0u, 0x04u);
        }
        ctx.power.EnqueueAsyncMode(0u);
        break;
    case 0xA4u: // New ITS BSM
        if (isAc && ctx.geekActive.exchange(false, std::memory_order_relaxed)) {
            ctx.power.UpdateVantageSettingBits(0u, 0x04u);
        }
        ctx.power.EnqueueAsyncMode(1u);
        break;
    case 0xA5u: // New ITS EPM
        if (isAc && ctx.geekActive.exchange(false, std::memory_order_relaxed)) {
            ctx.power.UpdateVantageSettingBits(0u, 0x04u);
        }
        ctx.power.EnqueueAsyncMode(3u);
        break;
    case 0xA6u: // SE Max Battery UnCheck
        ctx.maxBatteryActive.store(false, std::memory_order_relaxed);
        ctx.power.UpdateVantageSettingBits(0u, 0x12u);
        break;
    case 0xAAu: // IEPM Check
        if (ctx.cfg.blockIepmMaxPerf) {
            ctx.iepmActive.store(false, std::memory_order_relaxed);
            ctx.power.UpdateVantageSettingBits(0u, 0x02u);
        } else {
            ctx.iepmActive.store(true, std::memory_order_relaxed);
            ctx.power.UpdateVantageSettingBits(0x02u, 0u);
        }
        break;
    case 0xABu: // IEPM UnCheck
        ctx.iepmActive.store(false, std::memory_order_relaxed);
        ctx.power.UpdateVantageSettingBits(0u, 0x02u);
        break;
    case 0xACu: // GEEK on
        ctx.geekActive.store(true, std::memory_order_relaxed);
        ctx.power.UpdateVantageSettingBits(0x04u, 0u);
        break;
    case 0xADu: // SE Max Perf Check
        if (ctx.cfg.blockIepmMaxPerf) {
            ctx.iepmActive.store(false, std::memory_order_relaxed);
            ctx.maxPerfActive.store(false, std::memory_order_relaxed);
            ctx.maxBatteryActive.store(false, std::memory_order_relaxed);
            ctx.power.UpdateVantageSettingBits(0u, 0x0Au);
        } else {
            ctx.maxPerfActive.store(true, std::memory_order_relaxed);
            ctx.power.UpdateVantageSettingBits(0x08u, 0x02u);
        }
        break;
    case 0xAEu: // SE Max Perf UnCheck
        ctx.maxPerfActive.store(false, std::memory_order_relaxed);
        ctx.power.UpdateVantageSettingBits(0u, 0x0Au);
        break;
    case 0xAFu: // SE Max Battery Check
        if (ctx.cfg.blockIepmMaxPerf) {
            ctx.maxBatteryActive.store(false, std::memory_order_relaxed);
            ctx.power.UpdateVantageSettingBits(0u, 0x02u);
        } else {
            ctx.maxBatteryActive.store(true, std::memory_order_relaxed);
            ctx.power.UpdateVantageSettingBits(0x10u, 0x02u);
        }
        break;
    case 0xB2u: // FG change
        ctx.ipf.RequestTelemetryRefresh();
        break;
    case 0xB3u: // FocusUI change
        ctx.ipf.RequestTelemetryRefresh();
        break;
    case 0xB4u: // AQM background
        ctx.minifilter.CheckBackground_AQM();
        break;
    case 0xB9u: // Audio mic using
        ctx.audioMicInUse.store(true, std::memory_order_relaxed);
        break;
    case 0xBAu: // Audio mic not using
        ctx.audioMicInUse.store(false, std::memory_order_relaxed);
        break;
    case 0xBBu: // PE_SpecialPowerMode set bit 1
        ctx.power.UpdateSpecialPowerModeBits(0x02u, 0u);
        break;
    case 0xBCu: // PE_SpecialPowerMode clear bit 1
        ctx.power.UpdateSpecialPowerModeBits(0u, 0x02u);
        break;
    default:
        // Explicitly exclude Camera (0xB7..0xB8) and dGPU (0xBD..0xC3).
        break;
    }
}

DWORD WINAPI ServiceHandlerEx(DWORD control, DWORD eventType, LPVOID eventData, LPVOID context) {
    auto* ctx = static_cast<ServiceContext*>(context);
    if (!ctx) {
        return ERROR_CALL_NOT_IMPLEMENTED;
    }

    switch (control) {
    case SERVICE_CONTROL_INTERROGATE:
        return NO_ERROR;
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        tbm::log::Write(tbm::log::Level::Info, L"svc", L"Stop/Shutdown control=0x%lX", control);
        SetSvcStatus(*ctx, SERVICE_STOP_PENDING, NO_ERROR, 5000u);
        if (ctx->stopEvent) {
            ::SetEvent(ctx->stopEvent.get());
        }
        return NO_ERROR;
    case SERVICE_CONTROL_POWEREVENT:
        if (eventType == PBT_POWERSETTINGCHANGE && eventData != nullptr) {
            HandlePowerSettingEvent(*ctx, static_cast<const POWERBROADCAST_SETTING*>(eventData));
        }
        return NO_ERROR;
    case SERVICE_CONTROL_SESSIONCHANGE:
        if (eventData != nullptr) {
            const auto* sn = static_cast<const WTSSESSION_NOTIFICATION*>(eventData);
            ctx->des.OnSessionChange(eventType, sn->dwSessionId);
        }
        return NO_ERROR;
    default:
        HandleOemControl(*ctx, control);
        return NO_ERROR;
    }
}

void RegisterPowerNotifications(ServiceContext& ctx) {
    if (!ctx.statusHandle) {
        return;
    }
    const GUID* guids[9] = {
        &kGuidEpp,
        &kGuidProcFreqMax,
        &kGuidEnergySaver,
        &kGuidActivePowerScheme,
        &kGuidAcDcPowerSource,
        &kGuidScreenState,
        &kGuidDispatcherEnable,
        &kGuidReservedNotify,
        &kGuidBatteryPercent,
    };
    for (std::size_t i = 0; i < 9u; ++i) {
        HPOWERNOTIFY h = ::RegisterPowerSettingNotification(
            ctx.statusHandle, guids[i], DEVICE_NOTIFY_SERVICE_HANDLE);
        if (h) {
            ctx.powerNotifies[i].reset(h);
        } else {
            tbm::log::Write(tbm::log::Level::Warn, L"svc",
                            L"RegisterPowerSettingNotification[%zu] failed gle=%lu", i, ::GetLastError());
        }
    }

    DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS params{};
    params.Callback = &SuspendResumeCallback;
    params.Context = &ctx;
    HPOWERNOTIFY suspendHandle = nullptr;
    if (::PowerRegisterSuspendResumeNotification(DEVICE_NOTIFY_CALLBACK, &params, &suspendHandle) == ERROR_SUCCESS &&
        suspendHandle) {
        ctx.suspendNotify.reset(suspendHandle);
    } else {
        tbm::log::Write(tbm::log::Level::Warn, L"svc", L"PowerRegisterSuspendResumeNotification failed");
    }
}

void UnregisterPowerNotifications(ServiceContext& ctx) noexcept {
    ctx.suspendNotify.reset();
    for (auto& n : ctx.powerNotifies) {
        n.reset();
    }
}

void WINAPI ServiceMain(DWORD /*argc*/, LPWSTR* /*argv*/) {
    ServiceContext ctx;
    g_svc = &ctx;

    tbm::log::Initialize(kDefaultLogFile, false, true);
    tbm::log::Write(tbm::log::Level::Info, L"svc", L"ThinkBookDispatcher starting");

    ctx.statusHandle = ::RegisterServiceCtrlHandlerExW(
        tbm::wire::kServiceName, &ServiceHandlerEx, &ctx);
    if (!ctx.statusHandle) {
        tbm::log::Write(tbm::log::Level::Error, L"svc", L"RegisterServiceCtrlHandlerExW failed gle=%lu", ::GetLastError());
        tbm::log::Shutdown();
        g_svc = nullptr;
        return;
    }

    SetSvcStatus(ctx, SERVICE_START_PENDING, NO_ERROR, 5000u);

    ctx.stopEvent.reset(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!ctx.stopEvent) {
        SetSvcStatus(ctx, SERVICE_STOPPED, ::GetLastError());
        tbm::log::Shutdown();
        g_svc = nullptr;
        return;
    }

    tbm::ScopedComInit com(COINIT_MULTITHREADED);
    if (com.ok()) {
        const HRESULT secHr = ::CoInitializeSecurity(
            nullptr,
            -1,
            nullptr,
            nullptr,
            RPC_C_AUTHN_LEVEL_DEFAULT,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            nullptr,
            EOAC_NONE,
            nullptr);
        if (FAILED(secHr) && secHr != RPC_E_TOO_LATE) {
            tbm::log::Write(tbm::log::Level::Warn, L"svc",
                            L"CoInitializeSecurity failed hr=0x%08lX", static_cast<unsigned long>(secHr));
        }
    }

    tbm::policy::LoadPolicyConfigReadOnly(ctx.cfg);
    ctx.topo = tbm::policy::DetectHybridCpuTopology();

    SYSTEM_POWER_STATUS sps{};
    if (::GetSystemPowerStatus(&sps)) {
        ctx.acPowerOnline.store(sps.ACLineStatus != 0, std::memory_order_relaxed);
        if (sps.BatteryLifePercent <= 100) {
            ctx.batteryPercent.store(sps.BatteryLifePercent, std::memory_order_relaxed);
        }
    }

    ctx.certValidator.InitializeResident();
    RegisterPowerNotifications(ctx);

    const std::wstring svcDir = tbm::GetOwnDirectory();
    const std::wstring companionPath = svcDir.empty()
        ? std::wstring(tbm::wire::kCompanionExeName)
        : (svcDir + L"\\" + tbm::wire::kCompanionExeName);

    // Init order: IPF/PDH -> Minifilter -> Power/DYTC -> WMI -> IPC servers -> DES launcher.
    ctx.ipf.Start(ctx.cfg);

    ctx.minifilter.Start(
        ctx.cfg,
        ctx.topo,
        [&ctx](const std::array<std::uint32_t, 8>& pids) {
            ctx.ipc.SendProcExitBatch(pids);
        },
        [&ctx](std::uint32_t state) {
            tbm::log::Write(tbm::log::Level::Info, L"flt", L"ConsoleDisplayState=%u", state);
            if (state == 1u) {
                ctx.ipf.RequestTelemetryRefresh();
            }
        });

    ctx.power.Start(
        ctx.cfg,
        ctx.certValidator,
        [&ctx](std::uint8_t itsMode, std::uint8_t enable, std::uint8_t arg2) {
            ctx.ipc.SendOpstCommand(itsMode, enable, arg2);
        },
        [&ctx](std::uint8_t level) {
            ctx.ipc.SendThermalGateCommand(level);
        },
        [&ctx](std::uint16_t p0, std::uint16_t p1, std::uint16_t p2) {
            ctx.ipc.SendSwOemvCommand(p0, p1, p2);
        },
        [&ctx](std::uint32_t newMode) {
            ctx.ipf.PostOemVar(2u, newMode);
            ctx.ipf.RequestTelemetryRefresh();
        });

    ctx.wmi.Start(
        [&ctx](std::int32_t powerLevel) {
            tbm::log::Write(tbm::log::Level::Info, L"wmi", L"Lenovo_Dispatcher_Event powerlevel=%d", powerLevel);
            if (powerLevel >= 0) {
                ctx.power.EnqueueAsyncMode(static_cast<std::uint32_t>(powerLevel));
            }
        },
        [&ctx](std::int32_t pressType) {
            tbm::log::Write(tbm::log::Level::Info, L"wmi", L"LENOVO_UTILITY_EVENT PressTypeDataVal=%d", pressType);
        },
        [&ctx](std::int32_t type, std::int32_t value) {
            tbm::log::Write(tbm::log::Level::Info, L"wmi", L"LENOVO_REPORT_STATUS type=%d val=%d", type, value);
        });

    tbm::IpcCallbacks cbs{};
    cbs.onRpcMessage = [&ctx](std::uint32_t flag, std::uint32_t pid, const std::wstring& imageName, std::uint32_t /*appInfo2Ai*/) {
        if (flag == tbm::wire::kRpcFlagFgChange || flag == tbm::wire::kRpcFlagFgChangeApp) {
            ctx.minifilter.OnForegroundProcessChange(pid, tbm::policy::ExtractExeStemLower(imageName));
            ctx.ipf.RequestTelemetryRefresh();
        } else if (flag == tbm::wire::kRpcFlagFocusUi) {
            ctx.ipf.RequestTelemetryRefresh();
        } else if (flag == tbm::wire::kRpcFlagAqmBackground) {
            ctx.minifilter.TrackAqmProcess(pid);
        }
    };
    cbs.onRpcDesActive = []() {
        tbm::log::Write(tbm::log::Level::Info, L"rpc", L"SetLNVDESActive called");
    };
    cbs.onSeTurbo1000 = [&ctx](std::uint32_t pid, std::uint32_t turboTime) {
        tbm::log::Write(tbm::log::Level::Info, L"ipc", L"SeTurbo1000 pid=%u time=%u", pid, turboTime);
        ctx.ipf.PostOemVar(0x11u, 1u);
    };
    cbs.onSeTurbo1001 = [](const std::wstring& appName) {
        tbm::log::Write(tbm::log::Level::Info, L"ipc", L"SeTurbo1001 prelaunch=%s", appName.c_str());
    };

    ctx.ipc.Start(ctx.cfg, ctx.certValidator, companionPath, std::move(cbs));
    ctx.des.Configure(ctx.certValidator, ctx.ipc, companionPath);

    SetSvcStatus(ctx, SERVICE_RUNNING);
    tbm::log::Write(tbm::log::Level::Info, L"svc", L"Service running (build=%u hybrid=%d)",
                    ctx.cfg.osBuildNumber, ctx.topo.isHybrid ? 1 : 0);

    if (ctx.cfg.policyNamedPipe != 0u) {
        ctx.des.EnsureLaunchedInActiveSession();
    }

    ::WaitForSingleObject(ctx.stopEvent.get(), INFINITE);

    // Reverse-order graceful teardown (zero TerminateThread).
    ctx.des.Shutdown();
    ctx.ipc.Stop();
    ctx.wmi.Stop();
    ctx.power.Stop();
    ctx.minifilter.Stop();
    ctx.ipf.Stop();
    UnregisterPowerNotifications(ctx);
    ctx.certValidator.Shutdown();

    SetSvcStatus(ctx, SERVICE_STOPPED);
    tbm::log::Write(tbm::log::Level::Info, L"svc", L"Service stopped cleanly");
    tbm::log::Shutdown();
    g_svc = nullptr;
}

int RunSelfTest(bool requireLenovoHost) {
    tbm::log::Initialize({}, true, false);
    int failures = 0;

    auto check = [&failures](bool cond, const char* label) {
        std::printf("[%s] %s\n", cond ? "PASS" : "FAIL", label);
        if (!cond) {
            ++failures;
        }
    };

    // 1. Struct sizeof/offsetof static_asserts (already enforced at compile time).
    check(sizeof(tbm::wire::DispatcherPipeHeader) == 8u, "DispatcherPipeHeader sizeof == 8");
    check(sizeof(tbm::wire::CmdOpstFrame) == 14u, "CmdOpstFrame sizeof == 14");
    check(sizeof(tbm::wire::CmdMiniWinFrame) == 9u, "CmdMiniWinFrame sizeof == 9");
    check(sizeof(tbm::wire::CmdThermalGateFrame) == 9u, "CmdThermalGateFrame sizeof == 9");
    check(sizeof(tbm::wire::CmdSwOemvFrame) == 14u, "CmdSwOemvFrame sizeof == 14");
    check(sizeof(tbm::wire::CmdVbFrame) == 10u, "CmdVbFrame sizeof == 10");
    check(sizeof(tbm::wire::CmdProcExitFrame) == 40u, "CmdProcExitFrame sizeof == 40");
    check(sizeof(tbm::wire::SeTurboCmd1000) == 12u, "SeTurboCmd1000 sizeof == 12");
    check(sizeof(tbm::wire::SeTurboCmd1001) == 104u, "SeTurboCmd1001 sizeof == 104");
    check(sizeof(tbm::wire::RpcForegroundPayload) == 0x88u, "RpcForegroundPayload sizeof == 0x88");
    check(sizeof(tbm::wire::LnvFilterMessage) == 0xA38u, "LnvFilterMessage sizeof == 0xA38");
    check(sizeof(tbm::wire::LnvFilterEventPayload) == 0xA28u, "LnvFilterEventPayload sizeof == 0xA28");
    check(sizeof(tbm::wire::ProcQueueEntry) == 0xA10u, "ProcQueueEntry sizeof == 0xA10");

    // 2. AppRuleWord decoding for requested Parameters DWORD samples.
    struct SampleCase {
        std::uint32_t raw;
        std::uint32_t n0, n1, n2, n3;
        std::uint8_t  sec, cat;
        bool          b28, b29;
        std::uint8_t  sagvIdx;
        std::int32_t  sagvVal;
    };
    const SampleCase samples[] = {
        {0x02002F4Fu, 150, 40, 150, 20,  0, 2, false, false, 0, 0},
        {0x42002F4Fu, 150, 40, 150, 20,  0, 2, false, false, 1, 3},
        {0x15045F5Fu, 150, 50, 150, 50,  4, 5, true,  false, 0, 0},
        {0x830F0F4Fu, 150, 40, 150,  0, 15, 3, false, false, 2, 4},
        {0x21045F8Fu, 150, 80, 150, 50,  4, 1, false, true,  0, 0},
    };
    for (const auto& s : samples) {
        const tbm::policy::AppRuleWord w{s.raw};
        const bool ok =
            w.eppIdleOrBase0() == s.n0 &&
            w.eppIdleOrBase1() == s.n1 &&
            w.eppTurbo0() == s.n2 &&
            w.eppTurbo1() == s.n3 &&
            w.turboSeconds() == s.sec &&
            w.appCategory() == s.cat &&
            w.noTurboToApm() == s.b28 &&
            w.openByUserHint() == s.b29 &&
            w.sagvIndex() == s.sagvIdx &&
            w.sagvValue() == s.sagvVal;
        char label[128]{};
        std::snprintf(label, sizeof(label),
                      "AppRuleWord 0x%08X -> n=[%u,%u,%u,%u] sec=%u cat=%u b28=%d b29=%d sagv=%u->%d",
                      s.raw, w.eppIdleOrBase0(), w.eppIdleOrBase1(), w.eppTurbo0(), w.eppTurbo1(),
                      w.turboSeconds(), w.appCategory(), w.noTurboToApm() ? 1 : 0, w.openByUserHint() ? 1 : 0,
                      w.sagvIndex(), w.sagvValue());
        check(ok, label);
    }

    // 3. Hybrid CPU topology detection.
    const tbm::policy::CpuTopology topo = tbm::policy::DetectHybridCpuTopology();
    std::printf("[INFO] CpuTopology cores=%u hybrid=%d BigCoreMask=0x%llX LittleCoreMask=0x%llX Last2LittleCoreMask=0x%llX\n",
                topo.logicalCoreCount,
                topo.isHybrid ? 1 : 0,
                static_cast<unsigned long long>(topo.bigCoreMask),
                static_cast<unsigned long long>(topo.littleCoreMask),
                static_cast<unsigned long long>(topo.last2LittleCoreMask));
    check(topo.logicalCoreCount > 0u && (topo.bigCoreMask != 0u || topo.littleCoreMask != 0u),
          "Hybrid CPU topology detected");

    // 4-5. DriverStore cert DLL + ValidateAssembly (skipped cleanly on CI hosts without Lenovo driver package).
    const std::wstring pkgDir = tbm::CertValidator::FindDriverStorePackageDir();
    if (pkgDir.empty() && !requireLenovoHost) {
        std::printf("[SKIP] LenovoProcessManagement DriverStore package not installed on this host\n");
    } else {
        const std::wstring certDllPath = pkgDir.empty() ? std::wstring() : (pkgDir + L"\\" + tbm::kCertDllName);
        std::string peHash;
        std::string fileHash;
        const bool peOk = !certDllPath.empty() && tbm::CertValidator::ComputePeAuthenticodeStrippedSha256Path(certDllPath, peHash);
        const bool fileOk = !certDllPath.empty() && tbm::CertValidator::ComputeFileSha256Path(certDllPath, fileHash);
        std::printf("[INFO] CertDLL path: %ls\n", certDllPath.c_str());
        std::printf("[INFO] CertDLL PE-stripped SHA-256: %s\n", peHash.c_str());
        std::printf("[INFO] CertDLL full-file   SHA-256: %s\n", fileHash.c_str());
        const bool knownMatch =
            (peHash == tbm::kExpectedCertDllPeSha256Hex) ||
            (fileHash == tbm::kExpectedCertDllFileSha256Hex);
        const bool trustOk = peOk && fileOk &&
            (knownMatch || (!certDllPath.empty() && tbm::CertValidator::VerifyAuthenticodeTrustedLenovoOrWhql(certDllPath)));
        check(trustOk, "CertDLL known SHA-256 or Authenticode Lenovo/WHQL verified");

        tbm::CertValidator validator;
        const bool initOk = !certDllPath.empty() && validator.InitializeResident(certDllPath);
        check(initOk, "Resident CertValidator InitializeResident");
        const std::wstring fouceUiPath = pkgDir.empty() ? std::wstring() : (pkgDir + L"\\LenovoFouceUI.dll");
        const DWORD fouceAttr = fouceUiPath.empty() ? INVALID_FILE_ATTRIBUTES : ::GetFileAttributesW(fouceUiPath.c_str());
        if (fouceAttr != INVALID_FILE_ATTRIBUTES && (fouceAttr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            const unsigned int vrc = initOk ? validator.ValidateAssemblyFile(fouceUiPath) : 0xFFFFFFFFu;
            std::printf("[INFO] ValidateAssembly(LenovoFouceUI.dll) rc=%u\n", vrc);
            check(vrc == 0u, "Resident ValidateAssembly(LenovoFouceUI.dll) == 0");
        } else {
            std::printf("[SKIP] LenovoFouceUI.dll not present in %ls\n", pkgDir.c_str());
        }
        validator.Shutdown();
    }

    // 6. Read-only config loader smoke test (skipped cleanly on CI hosts without service key).
    tbm::UniqueRegKey svcKeyProbe;
    const bool hasServiceKey =
        ::RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Services\\LenovoProcessManagement",
            0,
            KEY_READ,
            svcKeyProbe.put()) == ERROR_SUCCESS;
    svcKeyProbe.reset();
    if (!hasServiceKey && !requireLenovoHost) {
        std::printf("[SKIP] LenovoProcessManagement registry key not present on this host\n");
    } else {
        tbm::policy::PolicyConfig cfg{};
        const bool cfgOk = tbm::policy::LoadPolicyConfigReadOnly(cfg);
        std::printf("[INFO] PolicyConfig DispatcherFunc=0x%08X EnableFunc=0x%08X BenchWA=0x%08X DynamicPLx=%u AppRules=%zu AiPerfSvc=%d Build=%u\n",
                    cfg.policyDispatcherFunc, cfg.policyEnableFunc, cfg.policyBenchWA,
                    cfg.policyDynamicPLx, cfg.appRules.size(), cfg.hasAiPerfSvc ? 1 : 0, cfg.osBuildNumber);
        check(cfgOk && cfg.policyDispatcherFunc != 0u, "Config loader read-only smoke test");
    }

    tbm::log::Shutdown();
    std::printf("[SUMMARY] failures=%d\n", failures);
    return failures == 0 ? 0 : 1;
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    bool runSelfTest = false;
    bool requireLenovoHost = false;
    for (int i = 1; i < argc; ++i) {
        if (std::wcscmp(argv[i], L"--self-test") == 0) {
            runSelfTest = true;
        } else if (std::wcscmp(argv[i], L"--require-lenovo-host") == 0) {
            requireLenovoHost = true;
        }
    }
    if (runSelfTest) {
        return RunSelfTest(requireLenovoHost);
    }

    SERVICE_TABLE_ENTRYW table[2]{};
    table[0].lpServiceName = const_cast<wchar_t*>(tbm::wire::kServiceName);
    table[0].lpServiceProc = &ServiceMain;
    table[1].lpServiceName = nullptr;
    table[1].lpServiceProc = nullptr;

    if (!::StartServiceCtrlDispatcherW(table)) {
        const DWORD gle = ::GetLastError();
        if (gle == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            std::fwprintf(stderr, L"ThinkBookDispatcher must run as a Windows service or with --self-test.\n");
        }
        return static_cast<int>(gle);
    }
    return 0;
}
