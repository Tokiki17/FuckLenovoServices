#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>

namespace igcl {

using ctl_result_t = std::uint32_t;
using ctl_api_handle_t = void*;
using ctl_device_adapter_handle_t = void*;
using ctl_display_output_handle_t = void*;

inline constexpr ctl_result_t CTL_RESULT_SUCCESS = 0x00000000u;
inline constexpr ctl_result_t CTL_RESULT_ERROR_NOT_INITIALIZED = 0x40000001u;
inline constexpr ctl_result_t CTL_RESULT_ERROR_UNSUPPORTED_VERSION = 0x40000009u;
inline constexpr ctl_result_t CTL_RESULT_ERROR_INVALID_NULL_HANDLE = 0x4000000Du;
inline constexpr ctl_result_t CTL_RESULT_ERROR_INVALID_NULL_POINTER = 0x4000000Eu;
inline constexpr ctl_result_t CTL_RESULT_ERROR_LOAD = 0x40000026u;

inline constexpr std::uint32_t CTL_IMPL_VERSION_1_1 = 0x00010001u;
inline constexpr std::uint32_t CTL_DISPLAY_CONFIG_FLAG_DISPLAY_ATTACHED = 0x00000002u;
inline constexpr std::uint32_t CTL_POWER_OPTIMIZATION_PLAN_BALANCED = 0u;
inline constexpr std::uint32_t CTL_POWER_OPTIMIZATION_FLAG_DPST = 0x00000004u;
inline constexpr std::uint32_t CTL_POWER_OPTIMIZATION_DPST_FLAG_BKLT = 0x00000001u;
inline constexpr std::uint32_t CTL_POWER_OPTIMIZATION_DPST_FLAG_OPST = 0x00000004u;
inline constexpr std::uint32_t CTL_POWER_SOURCE_DC = 1u;

struct ctl_application_id_t {
    std::uint32_t Data1;
    std::uint16_t Data2;
    std::uint16_t Data3;
    std::uint8_t Data4[8];
};
static_assert(sizeof(ctl_application_id_t) == 0x10);

struct ctl_init_args_t {
    std::uint32_t Size;
    std::uint8_t Version;
    std::uint8_t pad0[3];
    std::uint32_t AppVersion;
    std::uint32_t flags;
    std::uint32_t SupportedVersion;
    ctl_application_id_t ApplicationUID;
};
static_assert(sizeof(ctl_init_args_t) == 0x24);
static_assert(offsetof(ctl_init_args_t, Size) == 0x00);
static_assert(offsetof(ctl_init_args_t, Version) == 0x04);
static_assert(offsetof(ctl_init_args_t, AppVersion) == 0x08);
static_assert(offsetof(ctl_init_args_t, flags) == 0x0C);
static_assert(offsetof(ctl_init_args_t, SupportedVersion) == 0x10);
static_assert(offsetof(ctl_init_args_t, ApplicationUID) == 0x14);

struct ctl_display_properties_t {
    std::uint32_t Size;
    std::uint8_t Version;
    std::uint8_t opaque_05[0x2B];
    std::uint32_t DisplayConfigFlags;
    std::uint8_t opaque_34[0x94];
};
static_assert(sizeof(ctl_display_properties_t) == 0xC8);
static_assert(offsetof(ctl_display_properties_t, DisplayConfigFlags) == 0x30);

struct ctl_power_optimization_caps_t {
    std::uint32_t Size;
    std::uint8_t Version;
    std::uint8_t pad0[3];
    std::uint32_t SupportedFeatures;
};
static_assert(sizeof(ctl_power_optimization_caps_t) == 0x0C);
static_assert(offsetof(ctl_power_optimization_caps_t, SupportedFeatures) == 0x08);

struct ctl_power_optimization_dpst_t {
    std::uint8_t header_zeroed[5];
    std::uint8_t MinLevel;
    std::uint8_t MaxLevel;
    std::uint8_t Level;
    std::uint32_t SupportedFeatures;
    std::uint32_t EnabledFeatures;
};
static_assert(sizeof(ctl_power_optimization_dpst_t) == 0x10);
static_assert(offsetof(ctl_power_optimization_dpst_t, MinLevel) == 0x05);
static_assert(offsetof(ctl_power_optimization_dpst_t, MaxLevel) == 0x06);
static_assert(offsetof(ctl_power_optimization_dpst_t, Level) == 0x07);
static_assert(offsetof(ctl_power_optimization_dpst_t, SupportedFeatures) == 0x08);
static_assert(offsetof(ctl_power_optimization_dpst_t, EnabledFeatures) == 0x0C);

struct ctl_power_optimization_settings_t {
    std::uint32_t Size;
    std::uint8_t Version;
    std::uint8_t pad0[3];
    std::uint32_t PowerOptimizationPlan;
    std::uint32_t PowerOptimizationFeature;
    std::uint8_t Enable;
    std::uint8_t pad1[3];
    union {
        ctl_power_optimization_dpst_t DPSTInfo;
        std::uint8_t raw[0x14];
    } FeatureSpecificData;
    std::uint32_t PowerSource;
};
static_assert(sizeof(ctl_power_optimization_settings_t) == 0x2C);
static_assert(offsetof(ctl_power_optimization_settings_t, Size) == 0x00);
static_assert(offsetof(ctl_power_optimization_settings_t, Version) == 0x04);
static_assert(offsetof(ctl_power_optimization_settings_t, PowerOptimizationPlan) == 0x08);
static_assert(offsetof(ctl_power_optimization_settings_t, PowerOptimizationFeature) == 0x0C);
static_assert(offsetof(ctl_power_optimization_settings_t, Enable) == 0x10);
static_assert(offsetof(ctl_power_optimization_settings_t, FeatureSpecificData) == 0x14);
static_assert(offsetof(ctl_power_optimization_settings_t, PowerSource) == 0x28);

struct IgclProbeReport {
    bool dll_loaded = false;
    bool exports_resolved = false;
    bool init_attempted = false;
    ctl_result_t init_result = CTL_RESULT_ERROR_NOT_INITIALIZED;
    ctl_result_t close_result = CTL_RESULT_ERROR_NOT_INITIALIZED;
    std::uint32_t supported_version = 0;
    std::uint32_t adapter_count = 0;
    std::uint32_t total_displays = 0;
    std::uint32_t attached_displays = 0;
    std::uint32_t dpst_supported_displays = 0;
    ctl_result_t first_caps_result = CTL_RESULT_SUCCESS;
    std::uint32_t first_caps_features = 0;
    ctl_result_t first_get_result = CTL_RESULT_SUCCESS;
    std::uint8_t first_dpst_enable = 0;
    std::uint8_t first_dpst_level = 0;
    std::uint8_t first_dpst_min = 0;
    std::uint8_t first_dpst_max = 0;
    std::uint32_t first_dpst_supported = 0;
    std::uint32_t first_dpst_enabled = 0;
    std::uint32_t win32_load_error = 0;
    std::string note;
};

class IgclOpstController {
public:
    IgclOpstController() = default;

    // Read-only probe for --self-test. Never mutates display power settings or Registry.
    IgclProbeReport ProbeReadOnly() const;

    // Applies opcode 0x1001 OPST/DPST sequence. Returns CTL_RESULT_SUCCESS on success or no-op.
    ctl_result_t ApplyOpst(std::uint8_t itsMode, std::uint8_t arg2);

    void SetInitialItsMode(std::uint8_t itsMode) noexcept;

private:
    std::mutex mutex_;
    std::uint8_t last_its_mode_ = 0;
};

} // namespace igcl
