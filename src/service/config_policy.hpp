#pragma once

#include <windows.h>

#include <array>
#include <cstdint>
#include <string>
#include <unordered_map>

namespace tbm::policy {

inline constexpr const wchar_t* kRegSvcRoot     = L"SYSTEM\\CurrentControlSet\\Services\\LenovoProcessManagement";
inline constexpr const wchar_t* kRegParameters  = L"SYSTEM\\CurrentControlSet\\Services\\LenovoProcessManagement\\Parameters";
inline constexpr const wchar_t* kRegPerformance = L"SYSTEM\\CurrentControlSet\\Services\\LenovoProcessManagement\\Performance";
inline constexpr const wchar_t* kRegPowerSlider = L"SYSTEM\\CurrentControlSet\\Services\\LenovoProcessManagement\\Performance\\PowerSlider";
inline constexpr const wchar_t* kRegAiPerfSvc   = L"SYSTEM\\CurrentControlSet\\Services\\AiPerfSvc";
inline constexpr const wchar_t* kRegOobe        = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OOBE";

// 32-bit !*.exe and Policy_EPPTurbo bitfield decoder (spec-power-policy.md Section 5.1).
struct AppRuleWord {
    std::uint32_t raw = 0;

    constexpr std::uint32_t eppIdleOrBase0() const noexcept { return (raw & 0xFu) * 10u; }
    constexpr std::uint32_t eppIdleOrBase1() const noexcept { return ((raw >> 4) & 0xFu) * 10u; }
    constexpr std::uint32_t eppTurbo0() const noexcept      { return ((raw >> 8) & 0xFu) * 10u; }
    constexpr std::uint32_t eppTurbo1() const noexcept      { return ((raw >> 12) & 0xFu) * 10u; }
    constexpr std::uint8_t  turboSeconds() const noexcept   { return static_cast<std::uint8_t>((raw >> 16) & 0xFFu); }
    constexpr std::uint8_t  appCategory() const noexcept    { return static_cast<std::uint8_t>((raw >> 24) & 0x0Fu); }
    constexpr bool          noTurboToApm() const noexcept   { return ((raw >> 28) & 1u) != 0u; }
    constexpr bool          openByUserHint() const noexcept { return ((raw >> 29) & 1u) != 0u; }
    constexpr std::uint8_t  sagvIndex() const noexcept      { return static_cast<std::uint8_t>((raw >> 30) & 0x03u); }

    constexpr std::int32_t sagvValue() const noexcept {
        constexpr std::int32_t kSagvTable[4] = {0, 3, 4, -1};
        return kSagvTable[sagvIndex()];
    }
};

struct CpuTopology {
    std::uint64_t bigCoreMask = 0;
    std::uint64_t littleCoreMask = 0;
    std::uint64_t last2LittleCoreMask = 0;
    std::uint32_t logicalCoreCount = 0;
    bool          isHybrid = false;
};

struct PolicyConfig {
    // Active 21VH DWORD defaults match spec-power-policy.md Section 4.
    std::uint32_t policyDispatcherFunc = 0x0520D511u;
    std::uint32_t policyEnableFunc     = 0x00100540u;
    std::uint32_t policyNotRuninAC       = 0x01000101u;
    std::uint32_t policyDynamicPLx     = 12u;
    std::uint32_t policyModernITS      = 1u;
    std::uint32_t policyFNSyncPowerMode = 1u;
    std::uint32_t policyNotifyBIOS     = 1u;
    std::uint32_t policyPLxSetMode     = 0x00010001u;
    std::uint32_t policyBenchWA        = 0x00008242u;
    std::uint32_t policyEPPTurbo       = 0x15045F5Fu;
    std::uint32_t policyDisableDCTurbo = 1u;
    std::uint32_t policyDisablePLx     = 1u;
    std::uint32_t policyEnableSAGV     = 1u;
    std::uint32_t policyNamedPipe      = 1u;
    std::uint32_t policySend2ServOption = 1u;
    std::uint32_t policySWOEMV         = 3u;
    std::uint32_t policyBU             = 3u;
    std::uint32_t projectVersion       = 0x6Fu;
    std::uint32_t vantageDefaultMode   = 3u;
    std::uint32_t itsCurrentSetting    = 0u;
    std::uint32_t itsCurrentSettingV   = 0u;
    std::uint32_t itsAutoModeSetting   = 7u;
    std::uint32_t itsSeVantageSetting  = 1u;
    std::uint32_t peSpecialPowerMode   = 0u;
    std::uint32_t batteryPrefer        = 0u;
    std::uint32_t osBuildNumber        = 0u;

    // Decoded string policy arrays (spec-ipf-focus.md Section 2.4).
    std::wstring policyPowerBucketRaw;
    std::wstring policyCppcRaw;
    std::wstring policyCfqcRaw;
    std::wstring policyCfqc1Raw;

    std::array<std::uint32_t, 12> powerBucket{};
    bool hasPowerBucket = false;

    std::array<std::uint32_t, 8> cppcPacked{}; // byte0=AC, byte2=DC
    bool hasCppc = false;

    std::array<std::uint32_t, 16> cfqcPacked{}; // [2*i]=CFQC (lo=AC*100, hi=DC*100), [2*i+1]=CFQC1
    bool hasCfqc = false;

    // Derived runtime flags.
    bool masterDispatcherEnabled = false;
    bool disablePpm              = false;
    bool mobileMarkDetect        = false;
    bool blockIepmMaxPerf        = false;
    bool dynamicTurboForced      = false;
    bool mouseFgHandler          = false;
    bool enableApmBench          = false;
    bool enableAqmBackground     = false;
    bool enableSagv              = false;
    bool enableDccOpstControl    = false;
    bool disableG1G2LongEpp      = false;
    bool notRunInAc              = false;
    bool notSetEppInAc           = false;
    bool notTurboInAc            = false;
    bool notKeepIepm             = false;
    bool initMlScenario          = false;
    bool pinTeamsEdgeLittleCores = false;
    bool benchWaEcoQoS           = false;

    // !*.exe lowercased stem (no leading '!' and no trailing ".exe") -> AppRuleWord
    std::unordered_map<std::wstring, AppRuleWord> appRules;

    // Optional AiPerfSvc ImagePath if the Windows service exists.
    bool         hasAiPerfSvc = false;
    std::wstring aiPerfSvcImagePath;
};

CpuTopology DetectHybridCpuTopology() noexcept;
bool LoadPolicyConfigReadOnly(PolicyConfig& out);
bool WritePowerSliderDword(const wchar_t* valueName, std::uint32_t value);
bool WriteParametersDword(const wchar_t* valueName, std::uint32_t value);
bool ReadPowerSliderDword(const wchar_t* valueName, std::uint32_t& outValue);
bool ReadParametersDword(const wchar_t* valueName, std::uint32_t& outValue);
std::wstring NormalizeServiceImagePath(const std::wstring& rawImagePath);
std::wstring ExtractExeStemLower(const std::wstring& pathOrName);

} // namespace tbm::policy
