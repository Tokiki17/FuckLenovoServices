#include "config_policy.hpp"
#include "logging.hpp"
#include "raii.hpp"

#include <algorithm>
#include <cwctype>
#include <vector>

namespace tbm::policy {

namespace {

bool ReadRegDword(HKEY hKey, const wchar_t* name, std::uint32_t& outValue) noexcept {
    DWORD type = 0;
    DWORD val = 0;
    DWORD size = sizeof(val);
    const LSTATUS st = ::RegQueryValueExW(
        hKey, name, nullptr, &type, reinterpret_cast<LPBYTE>(&val), &size);
    if (st != ERROR_SUCCESS || type != REG_DWORD || size != sizeof(DWORD)) {
        return false;
    }
    outValue = val;
    return true;
}

bool ReadRegString(HKEY hKey, const wchar_t* name, std::wstring& outValue) {
    outValue.clear();
    DWORD type = 0;
    DWORD bytes = 0;
    LSTATUS st = ::RegQueryValueExW(hKey, name, nullptr, &type, nullptr, &bytes);
    if (st != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || bytes < sizeof(wchar_t)) {
        return false;
    }
    std::wstring buf(bytes / sizeof(wchar_t) + 1u, L'\0');
    st = ::RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &bytes);
    if (st != ERROR_SUCCESS) {
        return false;
    }
    const auto nul = buf.find(L'\0');
    if (nul != std::wstring::npos) {
        buf.resize(nul);
    }
    outValue = std::move(buf);
    return true;
}

bool ReadDwordFallback(HKEY primary, HKEY secondary, const wchar_t* name, std::uint32_t& outValue) noexcept {
    if (primary && ReadRegDword(primary, name, outValue)) {
        return true;
    }
    return secondary && ReadRegDword(secondary, name, outValue);
}

bool ReadStringFallback(HKEY primary, HKEY secondary, const wchar_t* name, std::wstring& outValue) {
    if (primary && ReadRegString(primary, name, outValue)) {
        return true;
    }
    return secondary && ReadRegString(secondary, name, outValue);
}

std::vector<std::uint32_t> ParseDelimitedUints(const std::wstring& raw, std::size_t maxCount) {
    std::vector<std::uint32_t> out;
    out.reserve(maxCount);
    std::size_t i = 0;
    while (i < raw.size() && out.size() < maxCount) {
        while (i < raw.size() && !(raw[i] >= L'0' && raw[i] <= L'9')) {
            ++i;
        }
        if (i >= raw.size()) {
            break;
        }
        std::uint64_t val = 0;
        while (i < raw.size() && (raw[i] >= L'0' && raw[i] <= L'9')) {
            val = val * 10u + static_cast<std::uint64_t>(raw[i] - L'0');
            if (val > 0xFFFFFFFFull) {
                val = 0xFFFFFFFFull;
            }
            ++i;
        }
        out.push_back(static_cast<std::uint32_t>(val));
    }
    return out;
}

void EnumAppRulesFromKey(HKEY hKey, std::unordered_map<std::wstring, AppRuleWord>& outRules) {
    DWORD valueCount = 0;
    DWORD maxNameLen = 0;
    DWORD maxDataLen = 0;
    if (::RegQueryInfoKeyW(
            hKey, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            &valueCount, &maxNameLen, &maxDataLen, nullptr, nullptr) != ERROR_SUCCESS) {
        return;
    }
    std::wstring nameBuf(maxNameLen + 2u, L'\0');
    std::vector<std::uint8_t> dataBuf(std::max<DWORD>(maxDataLen, 8u));

    for (DWORD idx = 0; idx < valueCount; ++idx) {
        DWORD nameLen = static_cast<DWORD>(nameBuf.size());
        DWORD type = 0;
        DWORD dataLen = static_cast<DWORD>(dataBuf.size());
        const LSTATUS st = ::RegEnumValueW(
            hKey, idx, nameBuf.data(), &nameLen, nullptr, &type, dataBuf.data(), &dataLen);
        if (st != ERROR_SUCCESS || nameLen < 2) {
            continue;
        }
        if (nameBuf[0] != L'!') {
            continue; // Phase 2 Intel-only 21VH excludes @*.exe dGPU rules.
        }
        std::uint32_t word = 0;
        if (type == REG_DWORD && dataLen >= 4) {
            std::memcpy(&word, dataBuf.data(), 4);
        } else if (type == REG_QWORD && dataLen >= 8) {
            std::memcpy(&word, dataBuf.data(), 4);
        } else {
            continue;
        }
        std::wstring stem(nameBuf.data() + 1, nameLen - 1);
        AsciiLowerInPlace(stem);
        if (stem.size() > 4 && stem.compare(stem.size() - 4, 4, L".exe") == 0) {
            stem.resize(stem.size() - 4);
        }
        outRules[stem] = AppRuleWord{word};
    }
}

void QueryAiPerfService(PolicyConfig& out) {
    UniqueRegKey key;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, kRegAiPerfSvc, 0, KEY_READ, key.put()) != ERROR_SUCCESS) {
        out.hasAiPerfSvc = false;
        return;
    }
    std::wstring rawImagePath;
    if (!ReadRegString(key.get(), L"ImagePath", rawImagePath) || rawImagePath.empty()) {
        out.hasAiPerfSvc = false;
        return;
    }
    out.aiPerfSvcImagePath = NormalizeServiceImagePath(rawImagePath);
    out.hasAiPerfSvc = !out.aiPerfSvcImagePath.empty();
}

void DeriveFlags(PolicyConfig& cfg) noexcept {
    const std::uint32_t df = cfg.policyDispatcherFunc;
    const std::uint32_t ef = cfg.policyEnableFunc;
    const std::uint32_t ac = cfg.policyNotRuninAC;

    cfg.masterDispatcherEnabled = (df & 0x00000001u) != 0u;
    cfg.disablePpm              = (df & 0x00000010u) != 0u;
    cfg.mobileMarkDetect        = (df & 0x00000100u) != 0u;
    cfg.blockIepmMaxPerf        = (df & 0x00000400u) != 0u;
    cfg.mouseFgHandler          = (df & 0x00001000u) != 0u;
    cfg.enableApmBench          = (df & 0x00004000u) != 0u;
    cfg.enableAqmBackground     = (df & 0x00400000u) != 0u;
    cfg.enableSagv              = ((df & 0x03000000u) != 0u) || (cfg.policyEnableSAGV != 0u);

    cfg.enableDccOpstControl    = (ef & 0x00000100u) != 0u;
    cfg.disableG1G2LongEpp      = (ef & 0x00000400u) != 0u;
    cfg.dynamicTurboForced      = ((ef & 0x00008000u) != 0u) || cfg.blockIepmMaxPerf;
    cfg.pinTeamsEdgeLittleCores = (ef & 0x00200000u) != 0u;

    cfg.notRunInAc              = (ac & 0x000000FFu) != 0u;
    cfg.notSetEppInAc           = ((ac >> 8) & 0xFFu) != 0u;
    cfg.notTurboInAc            = ((ac >> 16) & 0xFFu) != 0u;
    cfg.notKeepIepm             = ((ac >> 24) & 0xFFu) != 0u;

    if (cfg.mobileMarkDetect) {
        cfg.policyBenchWA |= 0x2000u;
    }
    if ((df & 0x00008000u) != 0u) {
        cfg.policyBenchWA |= 0x60u;
    }
    if ((df & 0x00200000u) != 0u) {
        cfg.policyBenchWA |= 0x800000u;
    }
    cfg.benchWaEcoQoS = (cfg.policyBenchWA & 0x8000u) != 0u;

    // spec-ipf-focus.md Section 2.4: DynamicPLx values 1, 3, 4, 5, 12 enable MLScenario.
    switch (cfg.policyDynamicPLx) {
    case 1u:
    case 3u:
    case 4u:
    case 5u:
    case 12u:
        cfg.initMlScenario = true;
        break;
    default:
        cfg.initMlScenario = false;
        break;
    }
}

void ParsePolicyArrays(PolicyConfig& cfg) {
    if (!cfg.policyPowerBucketRaw.empty()) {
        const auto vals = ParseDelimitedUints(cfg.policyPowerBucketRaw, 12u);
        if (vals.size() >= 12u && vals[11] != 0u && vals[1] > 0u) {
            for (std::size_t i = 0; i < 12u; ++i) {
                cfg.powerBucket[i] = vals[i];
            }
            cfg.hasPowerBucket = true;
        }
    }
    if (!cfg.policyCppcRaw.empty()) {
        const auto vals = ParseDelimitedUints(cfg.policyCppcRaw, 16u);
        if (vals.size() >= 16u && (vals[13] > 0u || vals[1] > 0u)) {
            for (std::size_t i = 0; i < 8u; ++i) {
                const std::uint32_t ac = vals[i * 2] & 0xFFu;
                const std::uint32_t dc = vals[i * 2 + 1] & 0xFFu;
                cfg.cppcPacked[i] = ac | (dc << 16);
            }
            cfg.hasCppc = true;
        }
    }
    if (!cfg.policyCfqcRaw.empty()) {
        const auto vals = ParseDelimitedUints(cfg.policyCfqcRaw, 16u);
        if (vals.size() >= 16u && (vals[0] > 0u || vals[1] > 0u)) {
            for (std::size_t i = 0; i < 8u; ++i) {
                const std::uint32_t ac = (vals[i * 2] * 100u) & 0xFFFFu;
                const std::uint32_t dc = (vals[i * 2 + 1] * 100u) & 0xFFFFu;
                cfg.cfqcPacked[i * 2] = ac | (dc << 16);
            }
            cfg.hasCfqc = true;
        }
    }
    if (!cfg.policyCfqc1Raw.empty()) {
        const auto vals = ParseDelimitedUints(cfg.policyCfqc1Raw, 16u);
        if (vals.size() >= 16u && (vals[0] > 0u || vals[1] > 0u)) {
            for (std::size_t i = 0; i < 8u; ++i) {
                const std::uint32_t ac = (vals[i * 2] * 100u) & 0xFFFFu;
                const std::uint32_t dc = (vals[i * 2 + 1] * 100u) & 0xFFFFu;
                cfg.cfqcPacked[i * 2 + 1] = ac | (dc << 16);
            }
        }
    }
}

bool WriteSubkeyDword(const wchar_t* subkey, const wchar_t* valueName, std::uint32_t value) {
    UniqueRegKey key;
    const LSTATUS st = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_SET_VALUE, key.put());
    if (st != ERROR_SUCCESS) {
        log::Write(log::Level::Warn, L"cfg", L"RegOpenKeyExW(SET_VALUE) failed %s st=%ld", subkey, st);
        return false;
    }
    const DWORD dv = value;
    const LSTATUS wst = ::RegSetValueExW(
        key.get(), valueName, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&dv), sizeof(dv));
    if (wst != ERROR_SUCCESS) {
        log::Write(log::Level::Warn, L"cfg", L"RegSetValueExW failed %s\\%s st=%ld", subkey, valueName, wst);
        return false;
    }
    return true;
}

bool ReadSubkeyDword(const wchar_t* subkey, const wchar_t* valueName, std::uint32_t& outValue) {
    UniqueRegKey key;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ, key.put()) != ERROR_SUCCESS) {
        return false;
    }
    return ReadRegDword(key.get(), valueName, outValue);
}

} // namespace

CpuTopology DetectHybridCpuTopology() noexcept {
    CpuTopology topo{};
    DWORD len = 0;
    ::GetLogicalProcessorInformationEx(RelationProcessorCore, nullptr, &len);
    if (::GetLastError() != ERROR_INSUFFICIENT_BUFFER || len == 0) {
        return topo;
    }

    UniqueLocalMem mem(::LocalAlloc(LMEM_ZEROINIT, len));
    if (!mem) {
        return topo;
    }
    auto* buffer = static_cast<BYTE*>(mem.get());
    if (!::GetLogicalProcessorInformationEx(
            RelationProcessorCore,
            reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buffer),
            &len)) {
        return topo;
    }

    unsigned int minEff = 255u;
    unsigned int maxEff = 0u;
    bool sawAnyCore = false;
    std::uint64_t allGroup0Mask = 0u;

    DWORD offset = 0;
    while (offset < len) {
        const auto* info = reinterpret_cast<const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*>(buffer + offset);
        if (info->Size == 0 || offset + info->Size > len) {
            break;
        }
        if (info->Relationship == RelationProcessorCore) {
            sawAnyCore = true;
            const unsigned int eff = static_cast<unsigned int>(info->Processor.EfficiencyClass);
            if (eff < minEff) {
                minEff = eff;
            }
            if (eff > maxEff) {
                maxEff = eff;
            }
            for (WORD g = 0; g < info->Processor.GroupCount; ++g) {
                const auto& gm = info->Processor.GroupMask[g];
                const std::uint64_t mask = static_cast<std::uint64_t>(gm.Mask);
                std::uint64_t tmp = mask;
                while (tmp != 0) {
                    tmp &= (tmp - 1u);
                    ++topo.logicalCoreCount;
                }
                if (gm.Group == 0) {
                    allGroup0Mask |= mask;
                }
            }
        }
        offset += info->Size;
    }

    if (topo.logicalCoreCount == 0u || !sawAnyCore || minEff == maxEff) {
        topo.isHybrid = false;
        topo.bigCoreMask = allGroup0Mask;
        topo.littleCoreMask = 0u;
        topo.last2LittleCoreMask = 0u;
        return topo;
    }

    offset = 0;
    while (offset < len) {
        const auto* info = reinterpret_cast<const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*>(buffer + offset);
        if (info->Size == 0 || offset + info->Size > len) {
            break;
        }
        if (info->Relationship == RelationProcessorCore) {
            const unsigned int eff = static_cast<unsigned int>(info->Processor.EfficiencyClass);
            const bool isBig = (eff == maxEff);
            for (WORD g = 0; g < info->Processor.GroupCount; ++g) {
                const auto& gm = info->Processor.GroupMask[g];
                if (gm.Group == 0) {
                    const std::uint64_t mask = static_cast<std::uint64_t>(gm.Mask);
                    if (isBig) {
                        topo.bigCoreMask |= mask;
                    } else {
                        topo.littleCoreMask |= mask;
                    }
                }
            }
        }
        offset += info->Size;
    }

    topo.isHybrid = (topo.bigCoreMask != 0u && topo.littleCoreMask != 0u);

    // Select the highest 2 logical CPUs from LittleCoreMask (64-bit KAFFINITY).
    std::uint32_t picked = 0;
    for (int bit = 63; bit >= 0 && picked < 2u; --bit) {
        const std::uint64_t b = 1ull << static_cast<unsigned>(bit);
        if ((topo.littleCoreMask & b) != 0u) {
            topo.last2LittleCoreMask |= b;
            ++picked;
        }
    }
    return topo;
}

bool LoadPolicyConfigReadOnly(PolicyConfig& out) {
    out = PolicyConfig{};
    out.osBuildNumber = GetWindowsBuildNumber();

    UniqueRegKey params;
    UniqueRegKey perf;
    UniqueRegKey slider;
    ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, kRegParameters, 0, KEY_READ, params.put());
    ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, kRegPerformance, 0, KEY_READ, perf.put());
    ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, kRegPowerSlider, 0, KEY_READ, slider.put());

    const bool openedAny = static_cast<bool>(params) || static_cast<bool>(perf) || static_cast<bool>(slider);
    if (!openedAny) {
        QueryAiPerfService(out);
        ParsePolicyArrays(out);
        DeriveFlags(out);
        return false;
    }

    // Static policy values: Parameters -> Performance\PowerSlider (supports YOGA packages lacking Parameters).
    ReadDwordFallback(params.get(), slider.get(), L"Policy_DispatcherFunc", out.policyDispatcherFunc);
    ReadDwordFallback(params.get(), slider.get(), L"Policy_EnableFunc", out.policyEnableFunc);
    ReadDwordFallback(params.get(), slider.get(), L"Policy_NotRuninAC", out.policyNotRuninAC);
    ReadDwordFallback(params.get(), slider.get(), L"Policy_DynamicPLx", out.policyDynamicPLx);
    ReadDwordFallback(params.get(), slider.get(), L"Policy_ModernITS", out.policyModernITS);
    ReadDwordFallback(params.get(), slider.get(), L"Policy_FNSyncPowerMode", out.policyFNSyncPowerMode);
    ReadDwordFallback(params.get(), slider.get(), L"Policy_NotifyBIOS", out.policyNotifyBIOS);
    ReadDwordFallback(params.get(), slider.get(), L"Policy_PLxSetMode", out.policyPLxSetMode);
    ReadDwordFallback(params.get(), slider.get(), L"Policy_BenchWA", out.policyBenchWA);
    ReadDwordFallback(params.get(), slider.get(), L"Policy_DisableDCTurbo", out.policyDisableDCTurbo);
    ReadDwordFallback(params.get(), slider.get(), L"Policy_DisablePLx", out.policyDisablePLx);
    ReadDwordFallback(params.get(), slider.get(), L"Policy_EnableSAGV", out.policyEnableSAGV);
    ReadDwordFallback(params.get(), slider.get(), L"Policy_NamedPipe", out.policyNamedPipe);
    ReadDwordFallback(params.get(), slider.get(), L"Policy_Send2ServOption", out.policySend2ServOption);
    ReadDwordFallback(params.get(), slider.get(), L"Policy_SWOEMV", out.policySWOEMV);
    ReadDwordFallback(params.get(), slider.get(), L"Policy_BU", out.policyBU);
    ReadDwordFallback(params.get(), slider.get(), L"Project_Version", out.projectVersion);
    ReadDwordFallback(params.get(), slider.get(), L"Vantage_DefaultMode", out.vantageDefaultMode);
    ReadDwordFallback(params.get(), slider.get(), L"Battery_Prefer", out.batteryPrefer);
    ReadStringFallback(params.get(), slider.get(), L"Policy_PowerBucket", out.policyPowerBucketRaw);
    ReadStringFallback(params.get(), slider.get(), L"Policy_CPPC", out.policyCppcRaw);
    ReadStringFallback(params.get(), slider.get(), L"Policy_CFQC", out.policyCfqcRaw);
    ReadStringFallback(params.get(), slider.get(), L"Policy_CFQC1", out.policyCfqc1Raw);

    // Dynamic live state values: Performance\PowerSlider -> Parameters.
    ReadDwordFallback(slider.get(), params.get(), L"Policy_EPPTurbo", out.policyEPPTurbo);
    ReadDwordFallback(slider.get(), params.get(), L"ITS_CurrentSetting", out.itsCurrentSetting);
    ReadDwordFallback(slider.get(), params.get(), L"ITS_CurrentSettingV", out.itsCurrentSettingV);
    ReadDwordFallback(slider.get(), params.get(), L"ITS_AutomaticModeSetting", out.itsAutoModeSetting);
    ReadDwordFallback(slider.get(), params.get(), L"ITS_SE_VantageSetting", out.itsSeVantageSetting);
    ReadDwordFallback(slider.get(), params.get(), L"PE_SpecialPowerMode", out.peSpecialPowerMode);

    // Merge !*.exe rules in deterministic order: Parameters first, then Performance overlays.
    if (params) {
        EnumAppRulesFromKey(params.get(), out.appRules);
    }
    if (perf) {
        EnumAppRulesFromKey(perf.get(), out.appRules);
    }

    QueryAiPerfService(out);
    ParsePolicyArrays(out);
    DeriveFlags(out);
    return openedAny;
}

bool WritePowerSliderDword(const wchar_t* valueName, std::uint32_t value) {
    return WriteSubkeyDword(kRegPowerSlider, valueName, value);
}

bool WriteParametersDword(const wchar_t* valueName, std::uint32_t value) {
    return WriteSubkeyDword(kRegParameters, valueName, value);
}

bool ReadPowerSliderDword(const wchar_t* valueName, std::uint32_t& outValue) {
    return ReadSubkeyDword(kRegPowerSlider, valueName, outValue);
}

bool ReadParametersDword(const wchar_t* valueName, std::uint32_t& outValue) {
    return ReadSubkeyDword(kRegParameters, valueName, outValue);
}

std::wstring NormalizeServiceImagePath(const std::wstring& rawImagePath) {
    if (rawImagePath.empty()) {
        return {};
    }
    DWORD cap = static_cast<DWORD>(rawImagePath.size()) + 260u;
    std::wstring expanded(cap, L'\0');
    const DWORD len = ::ExpandEnvironmentStringsW(rawImagePath.c_str(), expanded.data(), cap);
    if (len == 0) {
        expanded = rawImagePath;
    } else if (len > cap) {
        expanded.resize(len);
        const DWORD len2 = ::ExpandEnvironmentStringsW(rawImagePath.c_str(), expanded.data(), len);
        if (len2 > 0 && len2 <= len) {
            expanded.resize(len2 - 1);
        } else {
            expanded = rawImagePath;
        }
    } else {
        expanded.resize(len - 1);
    }

    // Strip leading/trailing whitespace and extract quoted executable path if arguments follow.
    std::size_t start = 0;
    while (start < expanded.size() && std::iswspace(expanded[start])) {
        ++start;
    }
    if (start >= expanded.size()) {
        return {};
    }
    if (expanded[start] == L'"') {
        const auto endQuote = expanded.find(L'"', start + 1);
        if (endQuote != std::wstring::npos) {
            return expanded.substr(start + 1, endQuote - start - 1);
        }
        return expanded.substr(start + 1);
    }
    // Unquoted path: prefer substring ending in .exe (case-insensitive) if arguments exist.
    std::wstring lower = AsciiLowerCopy(expanded.substr(start));
    const auto exePos = lower.find(L".exe");
    if (exePos != std::wstring::npos) {
        return expanded.substr(start, exePos + 4);
    }
    return expanded.substr(start);
}

std::wstring ExtractExeStemLower(const std::wstring& pathOrName) {
    std::wstring name = pathOrName;
    const auto slash = name.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        name.erase(0, slash + 1);
    }
    AsciiLowerInPlace(name);
    if (name.size() > 4 && name.compare(name.size() - 4, 4, L".exe") == 0) {
        name.resize(name.size() - 4);
    }
    return name;
}

} // namespace tbm::policy
