#include "igcl_opst.hpp"
#include "des_raii.hpp"

#include <windows.h>

#include <algorithm>
#include <vector>

namespace igcl {
namespace {

using FnCtlInit = ctl_result_t(__cdecl*)(ctl_init_args_t*, ctl_api_handle_t*);
using FnCtlClose = ctl_result_t(__cdecl*)(ctl_api_handle_t);
using FnCtlEnumerateDevices =
    ctl_result_t(__cdecl*)(ctl_api_handle_t, std::uint32_t*, ctl_device_adapter_handle_t*);
using FnCtlEnumerateDisplayOutputs =
    ctl_result_t(__cdecl*)(ctl_device_adapter_handle_t, std::uint32_t*,
                           ctl_display_output_handle_t*);
using FnCtlGetDisplayProperties =
    ctl_result_t(__cdecl*)(ctl_display_output_handle_t, ctl_display_properties_t*);
using FnCtlGetPowerOptimizationCaps =
    ctl_result_t(__cdecl*)(ctl_display_output_handle_t, ctl_power_optimization_caps_t*);
using FnCtlGetPowerOptimizationSetting =
    ctl_result_t(__cdecl*)(ctl_display_output_handle_t, ctl_power_optimization_settings_t*);
using FnCtlSetPowerOptimizationSetting =
    ctl_result_t(__cdecl*)(ctl_display_output_handle_t, ctl_power_optimization_settings_t*);

struct ControlLibApi {
    des::UniqueModule module;
    FnCtlInit init = nullptr;
    FnCtlClose close = nullptr;
    FnCtlEnumerateDevices enum_devices = nullptr;
    FnCtlEnumerateDisplayOutputs enum_displays = nullptr;
    FnCtlGetDisplayProperties get_display_props = nullptr;
    FnCtlGetPowerOptimizationCaps get_power_caps = nullptr;
    FnCtlGetPowerOptimizationSetting get_power_setting = nullptr;
    FnCtlSetPowerOptimizationSetting set_power_setting = nullptr;
};

template <typename Fn>
bool ResolveExport(HMODULE module, const char* name, Fn& out) noexcept {
    FARPROC proc = GetProcAddress(module, name);
    if (!proc) {
        out = nullptr;
        return false;
    }
    out = reinterpret_cast<Fn>(proc);
    return true;
}

bool LoadControlLib(ControlLibApi& api, DWORD& outLoadError) noexcept {
    outLoadError = 0;
    HMODULE mod = LoadLibraryExW(L"ControlLib.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!mod) {
        outLoadError = GetLastError();
        return false;
    }
    api.module.reset(mod);
    const bool ok =
        ResolveExport(mod, "ctlInit", api.init) &&
        ResolveExport(mod, "ctlClose", api.close) &&
        ResolveExport(mod, "ctlEnumerateDevices", api.enum_devices) &&
        ResolveExport(mod, "ctlEnumerateDisplayOutputs", api.enum_displays) &&
        ResolveExport(mod, "ctlGetDisplayProperties", api.get_display_props) &&
        ResolveExport(mod, "ctlGetPowerOptimizationCaps", api.get_power_caps) &&
        ResolveExport(mod, "ctlGetPowerOptimizationSetting", api.get_power_setting) &&
        ResolveExport(mod, "ctlSetPowerOptimizationSetting", api.set_power_setting);
    return ok;
}

class ScopedCtlApi {
public:
    ScopedCtlApi(const ControlLibApi& api, ctl_api_handle_t handle) noexcept
        : api_(api), handle_(handle) {}
    ~ScopedCtlApi() noexcept { close(); }

    ScopedCtlApi(const ScopedCtlApi&) = delete;
    ScopedCtlApi& operator=(const ScopedCtlApi&) = delete;

    ctl_api_handle_t get() const noexcept { return handle_; }
    ctl_result_t close_result() const noexcept { return close_result_; }
    bool closed() const noexcept { return closed_; }

    ctl_result_t close() noexcept {
        if (!closed_ && handle_ != nullptr && api_.close != nullptr) {
            close_result_ = api_.close(handle_);
            closed_ = true;
            handle_ = nullptr;
        }
        return close_result_;
    }

private:
    const ControlLibApi& api_;
    ctl_api_handle_t handle_ = nullptr;
    ctl_result_t close_result_ = CTL_RESULT_SUCCESS;
    bool closed_ = false;
};

DWORD ReadDpstPowerLevelOrDefault() noexcept {
    const wchar_t* const paths[2] = {des::kParamsRegPath, des::kPowerSliderRegPath};
    for (const wchar_t* path : paths) {
        des::UniqueRegKey key;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, key.put()) != ERROR_SUCCESS) {
            continue;
        }
        DWORD val = 0u;
        DWORD type = 0;
        DWORD size = sizeof(val);
        const LSTATUS st =
            RegQueryValueExW(key.get(), L"Policy_DPSTPowerLevel", nullptr, &type,
                             reinterpret_cast<LPBYTE>(&val), &size);
        if (st == ERROR_SUCCESS && type == REG_DWORD && size == sizeof(DWORD)) {
            return val;
        }
    }
    return 2u;
}

void TrySaveDpstPowerLevel(DWORD level) noexcept {
    des::UniqueRegKey key;
    LSTATUS st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, des::kParamsRegPath, 0, KEY_SET_VALUE, key.put());
    if (st == ERROR_FILE_NOT_FOUND || st == ERROR_PATH_NOT_FOUND) {
        st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, des::kPowerSliderRegPath, 0, KEY_SET_VALUE,
                           key.put());
    }
    if (st != ERROR_SUCCESS) {
        return;
    }
    RegSetValueExW(key.get(), L"Policy_DPSTPowerLevel", 0, REG_DWORD,
                   reinterpret_cast<const BYTE*>(&level), sizeof(level));
}

ctl_init_args_t MakeInitArgs() noexcept {
    ctl_init_args_t args{};
    args.Size = sizeof(ctl_init_args_t);
    args.Version = 0;
    args.AppVersion = CTL_IMPL_VERSION_1_1;
    args.flags = 0;
    args.SupportedVersion = 0;
    return args;
}

ctl_power_optimization_settings_t MakeDpstBaseSettings(std::uint8_t enable) noexcept {
    ctl_power_optimization_settings_t s{};
    s.Size = sizeof(ctl_power_optimization_settings_t);
    s.Version = 0;
    s.PowerOptimizationPlan = CTL_POWER_OPTIMIZATION_PLAN_BALANCED;
    s.PowerOptimizationFeature = CTL_POWER_OPTIMIZATION_FLAG_DPST;
    s.Enable = enable;
    s.PowerSource = CTL_POWER_SOURCE_DC;
    return s;
}

ctl_result_t ApplyOpstToDisplay(const ControlLibApi& api, ctl_display_output_handle_t display,
                                std::uint8_t itsMode, std::uint8_t arg2,
                                std::uint8_t& lastItsMode) noexcept {
    ctl_power_optimization_caps_t caps{};
    caps.Size = sizeof(caps);
    caps.Version = 0;
    ctl_result_t ret = api.get_power_caps(display, &caps);
    if (ret != CTL_RESULT_SUCCESS) {
        return ret;
    }
    if ((caps.SupportedFeatures & CTL_POWER_OPTIMIZATION_FLAG_DPST) == 0u) {
        return CTL_RESULT_SUCCESS;
    }

    ctl_power_optimization_settings_t current = MakeDpstBaseSettings(0);
    ret = api.get_power_setting(display, &current);
    if (ret != CTL_RESULT_SUCCESS) {
        return ret;
    }
    if (current.Enable == 0u) {
        return CTL_RESULT_SUCCESS;
    }

    if (itsMode == 0xFFu && lastItsMode != 0u) {
        return CTL_RESULT_SUCCESS;
    }
    if (lastItsMode == 0u && current.FeatureSpecificData.DPSTInfo.Level != 0u) {
        TrySaveDpstPowerLevel(current.FeatureSpecificData.DPSTInfo.Level);
    }

    std::uint8_t targetLevel = 0;
    if (itsMode == 0xFFu) {
        targetLevel = arg2;
    } else if (itsMode == 0u) {
        targetLevel = static_cast<std::uint8_t>(ReadDpstPowerLevelOrDefault() & 0xFFu);
    } else if (itsMode == 1u) {
        targetLevel = current.FeatureSpecificData.DPSTInfo.MaxLevel;
    } else if (itsMode == 3u) {
        targetLevel = current.FeatureSpecificData.DPSTInfo.MinLevel;
    } else {
        targetLevel = 0u;
    }

    lastItsMode = itsMode;

    if (targetLevel == current.FeatureSpecificData.DPSTInfo.Level) {
        return CTL_RESULT_SUCCESS;
    }

    const std::uint32_t dpstSupported = current.FeatureSpecificData.DPSTInfo.SupportedFeatures;
    const bool hasOpst = (dpstSupported & CTL_POWER_OPTIMIZATION_DPST_FLAG_OPST) != 0u;
    const bool hasBklt = (dpstSupported & CTL_POWER_OPTIMIZATION_DPST_FLAG_BKLT) != 0u;
    if (!hasOpst && !hasBklt) {
        return CTL_RESULT_SUCCESS;
    }

    const std::uint8_t minLevel = current.FeatureSpecificData.DPSTInfo.MinLevel;
    const std::uint8_t maxLevel = current.FeatureSpecificData.DPSTInfo.MaxLevel;
    targetLevel = std::clamp(targetLevel, minLevel, maxLevel);

    ctl_power_optimization_settings_t update = MakeDpstBaseSettings(1);
    update.FeatureSpecificData.DPSTInfo.Level = targetLevel;
    update.FeatureSpecificData.DPSTInfo.EnabledFeatures =
        hasOpst ? CTL_POWER_OPTIMIZATION_DPST_FLAG_OPST : CTL_POWER_OPTIMIZATION_DPST_FLAG_BKLT;

    ret = api.set_power_setting(display, &update);
    if (ret != CTL_RESULT_SUCCESS) {
        return ret;
    }

    ctl_power_optimization_settings_t verify = MakeDpstBaseSettings(0);
    (void)api.get_power_setting(display, &verify);
    return CTL_RESULT_SUCCESS;
}

} // namespace

void IgclOpstController::SetInitialItsMode(std::uint8_t itsMode) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    last_its_mode_ = itsMode;
}

IgclProbeReport IgclOpstController::ProbeReadOnly() const {
    IgclProbeReport report{};
    ControlLibApi api{};
    DWORD loadError = 0;
    const bool loaded = LoadControlLib(api, loadError);
    report.dll_loaded = (api.module.get() != nullptr);
    report.win32_load_error = loadError;
    if (!report.dll_loaded) {
        report.note = "ControlLib.dll not loaded from System32";
        return report;
    }
    report.exports_resolved = loaded;
    if (!loaded) {
        report.note = "Missing one or more required ctl* exports";
        return report;
    }

    ctl_init_args_t initArgs = MakeInitArgs();
    ctl_api_handle_t hApi = nullptr;
    report.init_attempted = true;
    report.init_result = api.init(&initArgs, &hApi);
    report.supported_version = initArgs.SupportedVersion;

    if (report.init_result != CTL_RESULT_SUCCESS || hApi == nullptr) {
        report.note = "ctlInit returned non-zero or null handle";
        return report;
    }

    bool capturedCaps = false;
    bool capturedGet = false;
    ctl_result_t closeResult = CTL_RESULT_SUCCESS;
    {
        ScopedCtlApi scoped(api, hApi);

        std::uint32_t devCount = 0;
        ctl_result_t ret = api.enum_devices(scoped.get(), &devCount, nullptr);
        if (ret == CTL_RESULT_SUCCESS && devCount > 0) {
            std::vector<ctl_device_adapter_handle_t> devices(devCount, nullptr);
            ret = api.enum_devices(scoped.get(), &devCount, devices.data());
            if (ret == CTL_RESULT_SUCCESS) {
                report.adapter_count = devCount;
                for (std::uint32_t i = 0; i < devCount; ++i) {
                    if (devices[i] == nullptr) {
                        continue;
                    }
                    std::uint32_t dispCount = 0;
                    if (api.enum_displays(devices[i], &dispCount, nullptr) != CTL_RESULT_SUCCESS ||
                        dispCount == 0) {
                        continue;
                    }
                    std::vector<ctl_display_output_handle_t> displays(dispCount, nullptr);
                    if (api.enum_displays(devices[i], &dispCount, displays.data()) !=
                        CTL_RESULT_SUCCESS) {
                        continue;
                    }
                    report.total_displays += dispCount;
                    for (std::uint32_t j = 0; j < dispCount; ++j) {
                        if (displays[j] == nullptr) {
                            continue;
                        }
                        ctl_display_properties_t props{};
                        props.Size = sizeof(props);
                        props.Version = 0;
                        if (api.get_display_props(displays[j], &props) != CTL_RESULT_SUCCESS) {
                            continue;
                        }
                        if ((props.DisplayConfigFlags &
                             CTL_DISPLAY_CONFIG_FLAG_DISPLAY_ATTACHED) == 0u) {
                            continue;
                        }
                        ++report.attached_displays;

                        ctl_power_optimization_caps_t caps{};
                        caps.Size = sizeof(caps);
                        caps.Version = 0;
                        const ctl_result_t capsRet = api.get_power_caps(displays[j], &caps);
                        if (!capturedCaps) {
                            capturedCaps = true;
                            report.first_caps_result = capsRet;
                            report.first_caps_features = caps.SupportedFeatures;
                        }
                        if (capsRet != CTL_RESULT_SUCCESS) {
                            continue;
                        }
                        if ((caps.SupportedFeatures & CTL_POWER_OPTIMIZATION_FLAG_DPST) == 0u) {
                            continue;
                        }
                        ++report.dpst_supported_displays;

                        ctl_power_optimization_settings_t current = MakeDpstBaseSettings(0);
                        const ctl_result_t getRet = api.get_power_setting(displays[j], &current);
                        if (!capturedGet) {
                            capturedGet = true;
                            report.first_get_result = getRet;
                            report.first_dpst_enable = current.Enable;
                            report.first_dpst_level = current.FeatureSpecificData.DPSTInfo.Level;
                            report.first_dpst_min = current.FeatureSpecificData.DPSTInfo.MinLevel;
                            report.first_dpst_max = current.FeatureSpecificData.DPSTInfo.MaxLevel;
                            report.first_dpst_supported =
                                current.FeatureSpecificData.DPSTInfo.SupportedFeatures;
                            report.first_dpst_enabled =
                                current.FeatureSpecificData.DPSTInfo.EnabledFeatures;
                        }
                    }
                }
            } else {
                report.note = "ctlEnumerateDevices data call failed";
            }
        } else if (ret != CTL_RESULT_SUCCESS) {
            report.note = "ctlEnumerateDevices count call failed";
        }

        closeResult = scoped.close();
    }

    report.close_result = closeResult;
    if (closeResult != CTL_RESULT_SUCCESS) {
        // Per spec-lnvdes.md section 2.1, only unload ControlLib.dll if ctlClose succeeded.
        (void)api.module.release();
        if (report.note.empty()) {
            report.note = "ctlClose returned non-zero; skipped FreeLibrary";
        }
    } else if (report.note.empty()) {
        report.note = "Read-only IGCL probe completed cleanly";
    }
    return report;
}

ctl_result_t IgclOpstController::ApplyOpst(std::uint8_t itsMode, std::uint8_t arg2) {
    std::lock_guard<std::mutex> lock(mutex_);

    ControlLibApi api{};
    DWORD loadError = 0;
    if (!LoadControlLib(api, loadError) || !api.module) {
        return CTL_RESULT_ERROR_LOAD;
    }

    ctl_init_args_t initArgs = MakeInitArgs();
    ctl_api_handle_t hApi = nullptr;
    ctl_result_t ret = api.init(&initArgs, &hApi);
    if (ret != CTL_RESULT_SUCCESS || hApi == nullptr) {
        return (ret != CTL_RESULT_SUCCESS) ? ret : CTL_RESULT_ERROR_INVALID_NULL_HANDLE;
    }

    ctl_result_t finalResult = CTL_RESULT_SUCCESS;
    ctl_result_t closeResult = CTL_RESULT_SUCCESS;
    {
        ScopedCtlApi scoped(api, hApi);

        std::uint32_t devCount = 0;
        ret = api.enum_devices(scoped.get(), &devCount, nullptr);
        if (ret != CTL_RESULT_SUCCESS) {
            finalResult = ret;
        } else if (devCount > 0) {
            std::vector<ctl_device_adapter_handle_t> devices(devCount, nullptr);
            ret = api.enum_devices(scoped.get(), &devCount, devices.data());
            if (ret != CTL_RESULT_SUCCESS) {
                finalResult = ret;
            } else {
                for (std::uint32_t i = 0; i < devCount; ++i) {
                    if (devices[i] == nullptr) {
                        continue;
                    }
                    std::uint32_t dispCount = 0;
                    ret = api.enum_displays(devices[i], &dispCount, nullptr);
                    if (ret != CTL_RESULT_SUCCESS) {
                        finalResult = ret;
                        continue;
                    }
                    if (dispCount == 0) {
                        continue;
                    }
                    std::vector<ctl_display_output_handle_t> displays(dispCount, nullptr);
                    ret = api.enum_displays(devices[i], &dispCount, displays.data());
                    if (ret != CTL_RESULT_SUCCESS) {
                        finalResult = ret;
                        continue;
                    }
                    for (std::uint32_t j = 0; j < dispCount; ++j) {
                        if (displays[j] == nullptr) {
                            continue;
                        }
                        ctl_display_properties_t props{};
                        props.Size = sizeof(props);
                        props.Version = 0;
                        ret = api.get_display_props(displays[j], &props);
                        if (ret != CTL_RESULT_SUCCESS) {
                            finalResult = ret;
                            continue;
                        }
                        if ((props.DisplayConfigFlags &
                             CTL_DISPLAY_CONFIG_FLAG_DISPLAY_ATTACHED) == 0u) {
                            continue;
                        }
                        ret = ApplyOpstToDisplay(api, displays[j], itsMode, arg2, last_its_mode_);
                        if (ret != CTL_RESULT_SUCCESS) {
                            finalResult = ret;
                        }
                    }
                }
            }
        }

        closeResult = scoped.close();
    }

    if (closeResult != CTL_RESULT_SUCCESS) {
        (void)api.module.release();
        if (finalResult == CTL_RESULT_SUCCESS) {
            finalResult = closeResult;
        }
    }

    return finalResult;
}

} // namespace igcl
