# Specification: LenovoIPF.dll, LenovoFouceUI.dll, Lenovo.Event.dll, and Dispatcher Worker ABI

Source binaries analyzed read-only:

- `C:\Windows\System32\DriverStore\FileRepository\lnvprocessmanagement.inf_amd64_285e84d94c708ecb\`
  - `LenovoIPF.dll` (ImageBase `0x180000000`, 21 exports, PDB `D:\3.0-dispatcher\process_management-3.2\x64\Release\LenovoIPF.pdb`, timestamp `2026-07-27`)
  - `LenovoFouceUI.dll` (ImageBase `0x180000000`, 5 exports, PDB `D:\3.0-dispatcher\process_management-3.2\x64\Release\LenovoFouceUI.pdb`, timestamp `2026-08-11`)
  - `Lenovo.Event.dll` (ImageBase `0x180000000`, 3 exports, PDB `D:\3.0-dispatcher\process_management-3.2\x64\Release\Lenovo.Event.pdb`, timestamp `2026-08-11`)
  - `LNVDispatcherService.exe` (ImageBase `0x140000000`, 336 IAT imports)
  - `LNV_DES.exe` (statically imports `LenovoIPF.dll!SendOEMVUpdate`; no references to `LenovoFouceUI.dll` or `Lenovo.Event.dll`)
- `C:\Windows\System32\DriverStore\FileRepository\ipf_cpu.inf_amd64_67eebeb56ed505a2\`
  - `ipfcore.dll` (ImageBase `0x180000000`)
  - `ipfipc.dll` (ImageBase `0x180000000`)
  - `ipfsrv.dll` (ImageBase `0x180000000`)
  - `ipf_uf.exe` (ImageBase `0x140000000`)

All binaries are x64 PE32+ with CFG (`DllCharacteristics = 0x4160` on the three Lenovo DLLs). Every signature, offset, GUID, ESIF status code, and call site below comes directly from `dumpbin.exe` disassembly and PE bytes.

---

## 1. LenovoIPF.dll

### 1.1 Export Table (Exact Names and Ordinals)

Preserve vendor spelling typos (`setCallBackFuntion`, `UpdtePowerLevel*`) when calling `GetProcAddress`.

| Ord | Hint | RVA | Export Name |
| ---: | ---: | --- | --- |
| 1 | 0 | `0x1B90` | `CheckConnection` |
| 2 | 1 | `0x23A0` | `DisConnection` |
| 3 | 2 | `0x32D0` | `GetCpuTempValue` |
| 4 | 3 | `0x29C0` | `GetDefaultPLX` |
| 5 | 4 | `0x31C0` | `GetSystemPowerValue` |
| 6 | 5 | `0x2250` | `InitialConnection` |
| 7 | 6 | `0x1CF0` | `InitialConnection_LNVDES` |
| 8 | 7 | `0x2110` | `InitialConnection_ML` |
| 9 | 8 | `0x1BB0` | `InitialConnection_ToolKit` |
| 10 | 9 | `0x1E30` | `InitialConnection_Win32` |
| 11 | 10 | `0x2DC0` | `RestoreDefaultPLX` |
| 12 | 11 | `0x2630` | `SendOEMV` |
| 13 | 12 | `0x2820` | `SendOEMVUpdate` |
| 14 | 13 | `0x2430` | `SendOEMV_GROUP` |
| 15 | 14 | `0x2EF0` | `UpdtePowerLevel` |
| 16 | 15 | `0x3020` | `UpdtePowerLevel4` |
| 17 | 16 | `0x2EA0` | `UpdtePowerLevelNoTAU` |
| 18 | 17 | `0x33E0` | `UpdtePowerLevel_Platform` |
| 19 | 18 | `0x3100` | `UpdtePowerLevelmw` |
| 20 | 19 | `0x3160` | `UpdtePowerLevelmw2` |
| 21 | 20 | `0x1B80` | `setCallBackFuntion` |

### 1.2 C++20 `extern "C"` Typedefs and Payload Structs

```cpp
#pragma once
#include <cstddef>
#include <cstdint>

namespace lnv::ipf {

// Callback registered via setCallBackFuntion (stored at 0x18002E840).
// Dispatched from internal ESIF callback 0x1800035A0.
using IpFEventCallback = void(__cdecl*)(int32_t eventId, int32_t value);

// 8-byte OEM variable entry used by SendOEMV / SendOEMVUpdate / SendOEMV_GROUP.
struct OemVariable {
    uint32_t id;
    uint32_t value;
};
static_assert(sizeof(OemVariable) == 8);
static_assert(offsetof(OemVariable, id) == 0);
static_assert(offsetof(OemVariable, value) == 4);

// Broadcast header passed inside ESIF send-event ("send-event IETM APP_BROADCAST").
#pragma pack(push, 1)
struct BroadcastEventHeader {
    uint8_t guid[16];     // 0206f98c-b03d-d049-bc21-fcb1c00d0f56 (LE bytes below)
    uint32_t payloadSize; // count * sizeof(OemVariable)
};
#pragma pack(pop)
static_assert(sizeof(BroadcastEventHeader) == 0x14);
static_assert(offsetof(BroadcastEventHeader, guid) == 0x00);
static_assert(offsetof(BroadcastEventHeader, payloadSize) == 0x10);

// SendOEMVUpdate allocates 0x1C (28) bytes = header + 1 OemVariable.
#pragma pack(push, 1)
struct BroadcastEventSingle {
    BroadcastEventHeader header;
    OemVariable var;
};
#pragma pack(pop)
static_assert(sizeof(BroadcastEventSingle) == 0x1C);
static_assert(offsetof(BroadcastEventSingle, var) == 0x14);

// SendOEMV allocates 0x3C (60) bytes = header + 5 hardcoded OemVariable pairs.
#pragma pack(push, 1)
struct BroadcastEventDefaults {
    BroadcastEventHeader header;
    OemVariable vars[5];
};
#pragma pack(pop)
static_assert(sizeof(BroadcastEventDefaults) == 0x3C);
static_assert(offsetof(BroadcastEventDefaults, vars) == 0x14);

// EsifAppConfig passed to ipfcore!EsifAppCreate (0x180003F10).
// Confirmed against LNV_IPF @ 0x18002C8F0, LNV_Tool @ 0x18002BD90,
// ML_Scenario @ 0x18002C340, LNV_DES @ 0x18002CEA0, and InitialConnection_Win32 @ 0x180001E30.
#pragma pack(push, 1)
struct EsifAppConfig {
    uint32_t version;       // +0x000: always 1
    char appName[0x40];     // +0x004: max 64 bytes (strncpy_s with _TRUNCATE)
    char appVersion[0x14];  // +0x044: "1.0.11406.42226"
    char description[0x40]; // +0x058: e.g. "Lenovo Dispatcher Serivice" (vendor typo)
    uint8_t reserved[0x400];// +0x098: zeroed via memset(base + 0x98, 0, 0x400)
    char sessionPath[0x104];// +0x498: "pipe://ipfsrv.elevated" (fallback "pipe://ipfsrv.public")
    char sdkVersion[0x14];  // +0x59C: zeroed in static configs and Win32 init
};
#pragma pack(pop)
static_assert(sizeof(EsifAppConfig) == 0x5B0);
static_assert(offsetof(EsifAppConfig, version) == 0x000);
static_assert(offsetof(EsifAppConfig, appName) == 0x004);
static_assert(offsetof(EsifAppConfig, appVersion) == 0x044);
static_assert(offsetof(EsifAppConfig, description) == 0x058);
static_assert(offsetof(EsifAppConfig, reserved) == 0x098);
static_assert(offsetof(EsifAppConfig, sessionPath) == 0x498);
static_assert(offsetof(EsifAppConfig, sdkVersion) == 0x59C);

// Internal ESIF event data struct passed as r9 to callback 0x1800035A0.
#pragma pack(push, 1)
struct EsifEventDataView {
    uint32_t type;       // +0x00
    const void* bufPtr;  // +0x04 (unaligned pointer read via mov rbx, [r9+4])
    uint32_t bufLen;     // +0x0C
};
#pragma pack(pop)
static_assert(sizeof(EsifEventDataView) == 0x10);
static_assert(offsetof(EsifEventDataView, bufPtr) == 0x04);
static_assert(offsetof(EsifEventDataView, bufLen) == 0x0C);

// Exact C++20 extern "C" typedefs for all 21 exports.
extern "C" {
using FnSetCallBackFuntion         = void(__cdecl*)(IpFEventCallback cb);
using FnCheckConnection            = int32_t(__cdecl*)();
using FnDisConnection              = void(__cdecl*)();

using FnInitialConnection          = int32_t(__cdecl*)();
using FnInitialConnection_ToolKit  = int32_t(__cdecl*)();
using FnInitialConnection_LNVDES   = int32_t(__cdecl*)();
using FnInitialConnection_ML       = int32_t(__cdecl*)();
using FnInitialConnection_Win32    = int32_t(__cdecl*)(const char* appName);

using FnSendOEMV                   = int32_t(__cdecl*)();
using FnSendOEMVUpdate             = int32_t(__cdecl*)(uint32_t id, uint32_t value);
using FnSendOEMV_GROUP             = int32_t(__cdecl*)(int32_t count, const OemVariable* vars);

using FnGetDefaultPLX              = int32_t(__cdecl*)(uint32_t outPL_mW_or_cached[3]);
using FnRestoreDefaultPLX          = int32_t(__cdecl*)();
using FnUpdtePowerLevel            = int32_t(__cdecl*)(int32_t pl1W, int32_t pl2W, int32_t tauRaw);
using FnUpdtePowerLevelNoTAU       = int32_t(__cdecl*)(int32_t pl1W, int32_t pl2W);
using FnUpdtePowerLevel4           = int32_t(__cdecl*)(int32_t pl4W);
using FnUpdtePowerLevelmw          = int32_t(__cdecl*)(const uint32_t pl12_mW[2]);
using FnUpdtePowerLevelmw2         = int32_t(__cdecl*)(int32_t pl1_mW, int32_t pl2_mW);
using FnUpdtePowerLevel_Platform   = int32_t(__cdecl*)(int32_t pl1W, int32_t pl2W);

using FnGetSystemPowerValue        = uint32_t(__cdecl*)();
using FnGetCpuTempValue            = uint32_t(__cdecl*)();
}

} // namespace lnv::ipf
```

### 1.3 Export Behavioral Notes and Quirks

- `setCallBackFuntion` (`0x1B80`): stores `rcx` at `0x18002E840`. Must be called before `InitialConnection*`.
- `CheckConnection` (`0x1B90`): returns `2` if session handle (`0x18002BD88`) equals `INVALID_HANDLE_VALUE` (`-1`), returns `0` if connected flag (`0x18002E7F8`) equals `1`, else returns `1`.
- Static `EsifAppConfig` profiles (all use `appVersion = "1.0.11406.42226"` and `sessionPath = "pipe://ipfsrv.elevated"`):
  - `InitialConnection` (`0x2250`): `LNV_IPF`, `"Lenovo Dispatcher Serivice"` (`0x18002C8F0`). Returns ESIF error code on failure.
  - `InitialConnection_ToolKit` (`0x1BB0`): `LNV_Tool`, `"Lenovo Tools"` (`0x18002BD90`). Returns `-1` on connect failure.
  - `InitialConnection_LNVDES` (`0x1CF0`): `LNV_DES`, `"Lenovo User APP"` (`0x18002CEA0`). Returns `-1` on connect failure.
  - `InitialConnection_ML` (`0x2110`): `ML_Scenario`, `"Lenovo Log"` (`0x18002C340`). Returns `-1` on connect failure.
  - `InitialConnection_Win32(appName)` (`0x1E30`): copies up to `0x40` bytes into `+0x04` (pre-seeded with `"LNV_Dispatch"` before `strncpy_s`), sets description `"Lenovo User APP"`, endpoint `"pipe://ipfsrv.elevated"`, connects, calls event registration `0x180003990`.
  - All five return `1` early if re-entrancy/init guard `0x18002E7FC` is already non-zero.
- Post-connect registration (`0x180003990`): sets flag `0x18002E804 = 1`, registers ESIF events `0x2710` (disconnect) and `0xAE` (`ESIF_EVENT_COLLABORATION_CHANGED`) with internal callback `0x1800035A0`.
- `DisConnection` (`0x23A0`): unregisters `0x2710` and `0xAE` if `0x18002E804 == 1`, calls `0x180003F50` and `0x180003F30`, resets handle to `-1` and `0x18002E7F8 = 0`, jumps to `0x180003E70` (unloads `ipfcore.dll`).
- `SendOEMV` (`0x2630`): sends 5 hardcoded pairs from `0x180027EE0..0x180027EFF` plus `[rbp+0x07] = 5`: `{3, 0}, {4, 0}, {1, 1}, {17, 0}, {5, 0}` via `"send-event IETM APP_BROADCAST"`. Always returns `0`.
  - Broadcast GUID bytes (raw LE): `8C F9 06 02 3D B0 49 D0 BC 21 FC B1 C0 0D 0F 56` (`0206f98c-b03d-d049-bc21-fcb1c00d0f56`).
- `SendOEMVUpdate(id, value)` (`0x2820`): sends 1 pair (`0x1C` bytes total). Returns ESIF code (or `0` if allocation fails).
- `SendOEMV_GROUP(count, vars)` (`0x2430`): sends `count` pairs (`0x14 + count * 8` bytes). Always returns `0`.
- `GetDefaultPLX(outPL[3])` (`0x29C0`): reads and caches PL1, PL2, PL4 (`0x18002E808/0C/10` and defaults `0x18002E818/1C/20`) via `GET_RAPL_POWER_LIMIT_{1,2,4}`.
- `RestoreDefaultPLX()` (`0x2DC0`): writes cached PL1/2/4 via `0x180003BB0` (`SET_RAPL_POWER_LIMIT_{1,2,4}`), disables them via `0x180003D00` (`SET_RAPL_POWER_LIMIT_ENABLE_{1,2,4}`, `r8d = 0`), then unregisters events `0x2710` and `0xAE`.
- `UpdtePowerLevel(pl1W, pl2W, tauRaw)` (`0x2EF0`): caches `pl1W, pl2W` in watts, if `tauRaw >= 0` sends raw unscaled `tauRaw` with ESIF data type `0x1F` to `SET_RAPL_POWER_LIMIT_TIME_WINDOW_1`, then loops `i=0..2` sending `cached[i] * 1000` (mW) and `ENABLE=1`.
- `UpdtePowerLevelNoTAU(pl1W, pl2W)` (`0x2EA0`): caches `pl1W, pl2W`, loops `i=0..2` sending `cached[i] * 1000` (mW) without changing tau or enable state. Note: `i=2` uses whatever PL4 value is cached at `0x18002E810`.
- `UpdtePowerLevel4(pl4W)` (`0x3020`): caches `pl4W`, sends `pl4W * 1000` (mW) to `SET_RAPL_POWER_LIMIT_4`.
- `UpdtePowerLevelmw(pl12_mW)` / `UpdtePowerLevelmw2(pl1_mW, pl2_mW)` (`0x3100`/`0x3160`): caches values as already-in-mW and loops `i=0..2` calling `0x180003BB0` + `ENABLE=1`.
- `UpdtePowerLevel_Platform(pl1W, pl2W)` (`0x33E0`): sends `pl1W * 1000` to `SET_PLATFORM_POWER_LIMIT_1` and `pl2W * 1000` to `SET_PLATFORM_POWER_LIMIT_2` (ESIF data type `0x1A`). Quirk: compares return value against `0xE74` (`ESIF_E_SESSION_DISCONNECTED`) and otherwise returns `0x3EA` (`ESIF_E_NOT_SUPPORTED`) at `0x3582`.
- `GetSystemPowerValue()` (`0x31C0`): executes `TCPU GET_RAPL_POWER`, returns `uint32_t` (0 on failure).
- `GetCpuTempValue()` (`0x32D0`): executes `TCPU GET_TEMPERATURE`, returns `uint32_t` in decikelvin. `LNVDispatcherService.exe` (`0x140036135`) uses unsigned integer division by `10` then subtracts `273.15`, truncating fractional degrees.

### 1.4 Internal ESIF Event Dispatch (`0x1800035A0`)

| ESIF Event ID | Source Condition | Forwarded `eventId` | Forwarded `value` |
| --- | --- | --- | --- |
| `0x10` | `ESIF_EVENT_TEMP_THRESHOLD_CROSSED` (`len >= 4`) | `0x10` | `*(int32_t*)bufPtr` |
| `0x22` | Verbosity update (`len >= 4`) | (not forwarded) | updates global `0x18002BD80` (`>=2` logs errors) |
| `0x6B` | Platform event (`len >= 4`) | `0x6B` | `*(int32_t*)bufPtr` |
| `0xA9` | Broadcast GUID byte `[0]=0x8C, [1]=0xF9, [15]=0x57` | `0xA9` | `*(uint8_t*)(bufPtr + 0x14)` |
| `0xA9` | Broadcast GUID byte `[0]=0x8C, [1]=0xF9, [15]=0x56` | (ignored) | — |
| `0xA9` | Broadcast GUID byte `[2]=0x06, [3]=0x02` | `0` | `*(uint8_t*)(bufPtr + 0x14)` |
| `0xAE` | `ESIF_EVENT_COLLABORATION_CHANGED` (`len >= 4`) | `0xAE` | `*(int32_t*)bufPtr` |
| `0x2710` | Disconnect notification | (not forwarded) | logs `"Disconnected\n"` |

### 1.5 Verified ESIF Status Codes (`0x1800010C0`)

| Hex | Dec | Name |
| --- | ---: | --- |
| `0x000` | 0 | `ESIF_OK` |
| `0x3E9` | 1001 | `ESIF_E_NO_LOWER_FRAMEWORK` |
| `0x3EA` | 1002 | `ESIF_E_NOT_SUPPORTED` |
| `0x3EB` | 1003 | `ESIF_E_UNSPECIFIED` |
| `0x3EC` | 1004 | `ESIF_E_INVALID_HANDLE` |
| `0x3ED` | 1005 | `ESIF_E_ITERATION_DONE` |
| `0x578` | 1400 | `ESIF_E_CALLBACK_IS_NULL` |
| `0x8FC` | 2300 | `ESIF_E_PARAMETER_IS_NULL` |
| `0x8FD` | 2301 | `ESIF_E_PARAMETER_IS_OUT_OF_BOUNDS` |
| `0x960` | 2400 | `ESIF_E_NULL_PRIMITIVE` |
| `0xE74` | 3700 | `ESIF_E_SESSION_DISCONNECTED` |
| `0xE75` | 3701 | `ESIF_E_SESSION_REQUEST_FAILED` |
| `0xE76` | 3702 | `ESIF_E_SESSION_ALREADY_STARTED` |
| `0xE77` | 3703 | `ESIF_E_SESSION_PERMISSION_DENIED` |
| `0x2710` | 10000 | `ESIF_E_ABAT_ERRORS_RSVD` |

### 1.6 How `LenovoIPF.dll` Locates `ipfcore.dll` and `ipfipc.dll`

Verified in `LenovoIPF.dll` (`0x180003EA0 -> 0x4180 -> 0x4780 -> 0x4580 -> 0x4490`) and `ipfcore.dll` (`0x18000B4CF -> 0x14180 -> 0x14776 -> 0x14998 -> 0x1457D`):

1. Calls `CM_Get_Device_ID_List_SizeA` / `CM_Get_Device_ID_ListA("PCI", CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT = 0x101)`.
2. Finds the PCI device node matching interface GUID `ee27098e-1b22-472a-89d8-5ccce16b1356` (raw LE bytes `8e 09 27 ee 22 1b 2a 47 89 d8 5c cc e1 6b 13 56` at `LenovoIPF.dll!0x18002B108`, `ipfcore.dll!0x1800B9870`, `ipfsrv.dll!0x1800CD178`).
3. Opens the devnode software key with `CM_Open_DevNode_Key(devInst, KEY_READ = 0x20019, 0, RegDisposition_OpenExisting = 1, &hKey, 0)` and queries `REG_SZ` value `"InstallDir"` (`ipfcore.dll!0x1800147B6`).
4. Combines `<InstallDir>\ipfcore.dll` (in `LenovoIPF.dll`) or `<InstallDir>\ipfipc.dll` (in `ipfcore.dll`).
5. Rejects reparse points: calls `GetFileAttributesA` and checks bit `10` (`0x400`, `FILE_ATTRIBUTE_REPARSE_POINT`). If set, calls removal helpers (`0x18000BB40` for directory, `0x18000BA54` for file) and skips loading if non-zero.
6. If registry lookup fails or file is missing, falls back to `GetSystemDirectoryA` + `"\Intel\IPF"` (`0x18001E580` / `ipfcore.dll!0x18009D3F0`) + DLL filename.
7. Loads the resolved absolute path with `LoadLibraryExA(fullPath, NULL, 0x1000)` (`LOAD_LIBRARY_SEARCH_DEFAULT_DIRS`).

Result for `ThinkBookDispatcher.exe`:
- `ipfcore.dll` and `ipfipc.dll` resolution is independent of caller executable directory. No extra `PATH`, `AddDllDirectory`, `SetDllDirectoryW`, or environment setup is required to resolve `ipfcore.dll` or `ipfipc.dll`.
- `active` `CertValidator::ResolveSupportDllPath` (`src/service/cert_validator.cpp`) resolves `LenovoIPF.dll` from `<svc_dir>\LenovoIPF.dll` first (staged from `DriverStore` by `install.ps1`), with automatic `DriverStore` `lnvprocessmanagement.inf_amd64_*` discovery as `fallback`.

### 1.7 Caller Binary Path and Signature Checks

| Binary | Binary Path / Signature Check on Callers | Notes |
| --- | --- | --- |
| `LenovoIPF.dll` | None | No `WINTRUST`/`CRYPT32` imports. `GetModuleFileNameW` is CRT only. |
| `ipfcore.dll` | None | No `WINTRUST`/`CRYPT32`/`GetNamedPipeClientProcessId`/`OpenProcess`/`QueryFullProcessImageNameW`. |
| `ipfipc.dll` | None | Same as `ipfcore.dll`. |
| `ipfsrv.dll` | None (no binary path/cert check) | Uses Windows token/SID ACLs (`SetNamedSecurityInfoA`, `SetSecurityDescriptorDacl`, `ConvertStringSidToSidA`, `GetTokenInformation`, `OpenProcessToken`). Endpoint `"pipe://ipfsrv.elevated"` requires an elevated/authorized security context. |
| `ipf_uf.exe` | None for IPC clients | Dynamically resolves `WinVerifyTrust`, `WTHelperProvDataFromStateData`, `WTHelperGetProvCertFromChain`, `WTHelperGetProvSignerFromChain` at `0x1400306D0..0x140030998` and invokes `0x140034DA0` from child-process launcher wrappers (`0x140035990` `CreateProcessAsUserW`, `0x140035AB0` `CreateProcessAsUserA`, `0x140035C20` `ShellExecuteA`, `0x140035D40` `ShellExecuteW`), not on named-pipe client connections. |

---

## 2. IPFProcess_Func, MLScenarioWorkerThread, Policy Configuration, and CreateProcMonitor

### 2.1 `IPFProcess_Func` (`0x1400355B0` entry / `0x1400355E0` body)

- Waits indefinitely on event handle `[this + 0x598]`.
- Handles dirty flags `+0x5B0`, `+0x5B1`, `+0x5B2`, `+0x5B3`, `+0x5B4`, `+0x5B5`, `+0x5B7`, `+0x5B8`, dispatching through `SendOEMVUpdate_wrapper` (`0x1400431A0`) or packing bits into `[this + 0xB38]` / `[this + 0xB3C]` when ODV mode `[this + 0x87C] != 0`.
- OEM variable IDs sent from `0x1400355E0`:
  - `id = 1`: `0` (clear) or `dword [this + 0x1DC]`
  - `id = 2`: `dword [this + 0x538]`
  - `id = 3`: `dword [this + 0x1E0]`
  - `id = 5`: `dword [this + 0x5BC]`
  - `id = 0x11`: sent via `0x140043050` with value `8` (when `[this + 0x321] != 0 && [this + 0x52] != 0`), `1` (when `[this + 0x128] != 0 || [this + 0x129] != 0`), or `0`
  - `id = 0x12`: `dword [this + 0xFB0]`
  - `id = 0x13`: `dword [this + 0xFB8]`
- On flag `+0x5B8`: clears flag, calls `GetSystemPowerValue()` (stores at `[this + 0x12A8] + 0x370`), `GetDefaultPLX(&this[0x718])` (copies `[0]` and `[1]` to `+0x1C4`, `+0x1C8`), `GetCpuTempValue()` (stores raw decikelvin at `[this + 0x714]` and `[this + 0x12A8] + 0x374`, converts via `double(raw / 10) - 273.15` and feeds smoother `0x14009C4E0` at `[this + 0xEB8]`).
- `SendOEMVUpdate_wrapper` (`0x1400431A0`): retries on ESIF errors `0x578` (`ESIF_E_CALLBACK_IS_NULL`), `0x8FC` (`ESIF_E_PARAMETER_IS_NULL`), and `0x3EC` (`ESIF_E_INVALID_HANDLE`) by calling `DisconnectDTT` (`0x140033720`) + `ReCheckDTTConnection` (`0x1400396A0`), resending OEM var `0x11` (`8` or `1`), then retrying `(id, value)`.
- `UpdatePowerLimit4` (`0x14003E330`): guards with critical section `[this + 0x1348]`, skips if value unchanged or `0`, calls `UpdtePowerLevel4(pl4W)`; on non-zero return calls `DisconnectDTT` + `DTTConnection` (`0x1400335E0`).
- `UpdatePowerLimitNoTAU` (`0x140043B20`): skips if AMD flag `[this + 0x4E] == 1` (`"AMD not set PLx."`); if connected (`[this + 0x1120] == 1`), calls `UpdtePowerLevelNoTAU(pl1W, pl2W)`.

### 2.2 `MLScenarioWorkerThread` (`0x140036FE0` / `0x140037030` / `0x140038F10`)

- Entry `0x140036FE0` dispatches to `0x140038F10` (lightweight loop) if `[this + 0x410] == 1`, else `0x140037030` (main loop).
- Initialization in `0x140037030`:
  - Calls `0x14005E090` (`this + 0xD90`), `0x1400366B0` (reads `ITS_SE_Scenario_0..6` registry entries), `PdhOpenQueryW(NULL, 0, &this[0x5D8])`, `GetComputerNameW`.
  - Logs `_Policy_AIEngine` (`+0x56`), `_Policy_AIEnginePLx` (`+0x57`), `_Policy_DynamicPLx` (`+0x4F`).
- Sampling intervals:
  - Main loop `0x140037030`: `Sleep(dword [this + 0x19C] * dword [this + 0x728])`. Bootup delay multiplier `[this + 0x728]` starts at `0x3C` (60) and resets to `1` after the first active tick (`0x140037384..0x1400373A1`).
  - Lightweight loop `0x140038F10`: fixed `Sleep(1000)` (`0x3E8` ms).
  - Both loops exit when stop flag `[this + 0x1309]` is non-zero (checked via `0x1400102A0`).
- Thresholds and smoothing observed in `0x140037030` / `0x140036C60` / `0x1400397D0`:
  - 5-sample and 10-sample moving averages (`0x14009C3A0`).
  - CPU/workload double thresholds: `20.0` (`0x140112120`), `60.0` (`0x140112140`).
  - Idle detector (`0x140036C60`): tick counter `[this + 0x1190]` wraps at `0xB4` (180) normally or `0xE10` (3600) when flag bit 15 of `[this + 0xB24]` is set; compares `[this + 0x111C]` against `10 * [this + 0x1B8]` (or `1 * [this + 0x1B8]`).
  - `Send_LA4_Info` (`0x1400397D0`): triggers on `[rax + 0x0C] > 0x55` (85) or heartbeat counter `[0x1401CBDC4] > 0x12C` (300); clamps doubles at `200.0` (`0x140112178` -> `0xC8`).
- **Clean-room status (`retired`, `src/service/ipf_pdh_engine.cpp`):** `IpfProcessThread` remains `active` as a pure event-driven `INFINITE`-wait OEM variable sender (`SendOEMVUpdate` with ESIF reconnect retry and one-time startup `GetDefaultPLX` baseline check). Background ESIF telemetry polling (`GetSystemPowerValue` / `GetCpuTempValue` / `RequestTelemetryRefresh`) and `MlScenarioWorkerThread` 1 Hz 13-counter PDH polling (including the `pdh.dll` import) are `retired` because no consumer reads the snapshot and background PL1/PL2 overrides remain disabled.

### 2.3 Exact PDH Counter Paths (`pdh.dll` imported directly)

`LNVDispatcherService.exe` imports `PdhOpenQueryW`, `PdhAddCounterW`, `PdhAddEnglishCounterW`, `PdhRemoveCounter`, `PdhCollectQueryData`, `PdhCloseQuery`, `PdhGetFormattedCounterArrayW`, `PdhGetCounterInfoW`, and `PdhExpandCounterPathW`.

Setup struct `0x14002BA50` (offsets on `MLScenarioWorkerThread`) and performance collector `0x14002CE10..0x14002D0EC`:

1. `\Processor Information(_Total)\% Processor Utility` (`0x14010C6B0` / `0x140111AF0`)
2. `\Processor Information(_Total)\Processor Frequency` (`0x140111C00`)
3. `\Processor Information(_Total)\% Processor Performance` (`0x140111C70`)
4. `\GPU Engine(*)\Utilization Percentage` (`0x14010C660` / `0x140111AA0`)
5. `\GPU Adapter Memory(*)\Dedicated Usage` (`0x14010C7C0` / `0x140111CE0`)
6. `\GPU Adapter Memory(*)\Total Committed` (`0x140111D30`)
7. `\GPU Adapter Memory(*)\Shared Usage` (`0x140111D80`)
8. `\Energy Meter(*)\Power` (`0x14010C718` / `0x140111B58`)
9. `\User Input Delay per Session(*)\Max Input Delay` (`0x14010C750` / `0x140111B90`)
10. `\PhysicalDisk(_Total)\Avg. Disk sec/Read` (`0x140111940`)
11. `\PhysicalDisk(_Total)\Avg. Disk sec/Write` (`0x1401119A0`)
12. `\PhysicalDisk(_Total)\% Disk Time` (`0x140111A00`)
13. `\PhysicalDisk(_Total)\Disk Bytes/sec` (`0x140111A50`)

Engine-name filters stored beside the PDH strings (`0x14002CEE0..0x14002CF1C`): `L"GPU"`, `L"NPU"`, `L"Basic Render"`.

PDH retry policy (`0x140057940`): if `[perf + 0x08] == 0` for 5 consecutive polls (`[perf + 0x4B8] == 5`), sets re-init flag `[perf + 0x380] = 1`, resets fail count, logs `"PerformanceCounterMain::GetPerformanceCounter,AddPDH fail."`, and closes/re-adds counters on the next tick.

### 2.4 `Policy_DynamicPLx`, `Policy_PowerBucket`, `Policy_CPPC`, `Policy_CFQC`, `Policy_CFQC1`

Parsed in config loader `0x14007C470` (`0x14007F0B7..0x14007FDF8`) using `0x140022A80`, which parses delimiter-separated unsigned decimal integers (`0`..`9` digits, advancing past non-digits such as `:` and `;`) from `REG_SZ` values into a `uint32_t[]` buffer.

Reference values from `historical` local capture snapshot `backups\LenovoProcessManagement.reg` (gitignored, not present in a fresh checkout):
- `Policy_DynamicPLx = dword:0x0c` (12)
- `Policy_PowerBucket = "0:15;10:30;25:45;38:50;40:70;60:80;70:100;"`
- `Policy_CPPC = "50:80;50:72;50:72;40:60;40:50;40:50;30:50;30:50"`
- `Policy_CFQC = "0:20;0:20;0:25;0:25;0:25;0:35;0:35;0:50;"`
- `Policy_CFQC1 = "0:20;0:25;0:25;0:25;0:25;0:45;0:60;0:60;"`

Exact binary behavior in `0x14007F0B7..0x14007FDF8`:

- `Policy_DynamicPLx`: enables bit/byte feature flags (all cases also set `*(uint32_t*)(0x1401CC070 + 0x14) = 1`):
  - `1`: `0x1401CC48F = 1`
  - `3`: `0x1401CC48F = 1`, `0x1401CC49C = 1`, `0x1401CDA18 = 1`
  - `4`: `0x1401CC48F = 1`, `0x1401CC49A = 1`
  - `5`: `0x1401CC48F = 1`, `0x1401CC49A = 1`, `0x1401CC4A1 = 1`
  - `12` (`0x0C`): `0x1401CC48F = 1`, `0x1401CC49A = 1`, `0x1401CC49C = 1`, `0x1401CC4A1 = 1`, `0x1401CC4A2 = 1`
  - `ServiceMain` (`0x140088041`) checks `0x1401CC48F == 1` (and `0x1401CC74B == 0`) to launch `MLScenarioThread` (`0x1400329A0`).
- `Policy_PowerBucket`: reads 12 `uint32_t`s (`0x0C`). If `buf[11] != 0 && buf[1] > 0`, copies all 12 into `0x1401CD0FC[0..11]`.
- `Policy_CPPC`: reads 16 `uint32_t`s (`0x10`, 8 AC:DC pairs). If `buf[13] > 0 || buf[1] > 0`, sets `0x1401CC49E = 1` and packs each pair `i=0..7` into `uint32_t` `0x1401CCCDC[i]`: byte 0 = `AC & 0xFF`, byte 2 = `DC & 0xFF`.
- `Policy_CFQC`: reads 16 `uint32_t`s (`0x10`, 8 AC:DC pairs). If `buf[0] > 0 || buf[1] > 0`, sets `0x1401CC49F = 1` and packs each pair `i=0..7` (multiplied by `100` / `0x64`) into `uint32_t` `0x1401CCD1C[2*i]`: low uint16 = `AC * 100`, high uint16 = `DC * 100`.
- `Policy_CFQC1`: reads 16 `uint32_t`s (`0x10`, 8 AC:DC pairs). Same packing into `0x1401CCD1C[2*i + 1]`.
- Observation: in this build, direct RIP-relative references to `0x1401CD0FC`, `0x1401CCCDC`, and `0x1401CCD1C` appear only inside `0x14007F...` (the parser/override logger). `Policy_DynamicPLx` flags `0x1401CC49A/9C/A1/A2` likewise have no direct reads outside `0x14007EF..`/`0x14007F1..`. Only `0x1401CC48F` is directly checked at `0x140088041` (plus cleared at `0x14008676A`). Note that `Policy_PowerBucket` has 7 pairs (14 ints) in the `.reg` file while the parser requests `0x0C` (12 ints), so the 7th pair (`70:100`) is truncated.

### 2.5 `CreateProcMonitor` (`0x140074280..0x1400743D3`)

- Launched from `ServiceMain` (`0x140087F3A`) when `dword [0x1401CD600] == 1`.
- Pure infinite loop (`Sleep(30000)` / `0x7530` ms) with NO exit flag or waitable stop event.
- Each iteration:
  1. Locks critical section `0x1401CC3A0`.
  2. Logs `LastIndex` (`dword [0x1401CBDA4]`).
  3. Inspects double-buffered map `0x1401CD908[LastIndex]` (stride `0x10`), logs map size and first entry's value (`[rax + 4]`).
  4. Clears that map (`0x14008EB40`).
  5. Toggles active index `0x1401CBDA4` between `0` and `1`.
  6. Unlocks critical section.
- **Clean-room status (`retired`, `src/service/msrio_minifilter.cpp`):** The 30 s `CreateProcMonitor` timer thread and its unread double-buffered map are `retired` in `ThinkBookDispatcher.exe`.

---

## 3. LenovoFouceUI.dll

### 3.1 Export Table

| Ord | Hint | RVA | Export Name |
| ---: | ---: | --- | --- |
| 1 | 0 | `0x1000` | `EnableUIAutomationFocusChange` |
| 2 | 1 | `0x12A0` | `PowerSetUserConfigACPowerMode` |
| 3 | 2 | `0x12B0` | `PowerSetUserConfigDCPowerMode` |
| 4 | 3 | `0x11E0` | `PowerSetUserConfigPowerMode` |
| 5 | 4 | `0x1180` | `UNEnableUIAutomationFocusChange` |

### 3.2 C++20 `extern "C"` Typedefs

```cpp
#pragma once
#include <guiddef.h>
#include <cstdint>

struct IUIAutomation;
struct IUIAutomationFocusChangedEventHandler;

namespace lnv::focus {

// Invoked from COM handler vtable method HandleFocusChangedEvent (0x180001360).
// Delivers ONLY the foreground element's PID (from get_CurrentProcessId, vtable +0xA0).
// Does NOT deliver executable path or HWND.
using FocusChangedCallback = void(__cdecl*)(void* userData, int32_t pid);

extern "C" {
// Returns: 0 = OK, 1 = CoCreateInstance/handler alloc failed, 3 = AddFocusChangedEventHandler failed.
// Note: prev (rcx) is released if non-null; rdx is unused in this build.
using FnEnableUIAutomationFocusChange = int32_t(__cdecl*)(
    IUIAutomation* prev,
    void* unused,
    FocusChangedCallback callback,
    void* userData);

// Returns 0 always. Releases handler and pAuto after RemoveFocusChangedEventHandler.
using FnUNEnableUIAutomationFocusChange = int32_t(__cdecl*)(
    IUIAutomation* pAuto,
    IUIAutomationFocusChangedEventHandler* handler);

// Queries CallNtPowerInformation(SystemBatteryState=5, ..., 0x20) and sets AC/DC power mode
// (AC-first if AcOnLine != 0, else DC-first), retrying each once on non-zero return.
using FnPowerSetUserConfigPowerMode   = uint32_t(__cdecl*)(const GUID* powerModeGuid);

// Direct tail jumps to POWRPROF.dll!PowerSetUserConfigured{AC,DC}PowerMode.
using FnPowerSetUserConfigACPowerMode = uint32_t(__cdecl*)(const GUID* powerModeGuid);
using FnPowerSetUserConfigDCPowerMode = uint32_t(__cdecl*)(const GUID* powerModeGuid);
}

} // namespace lnv::focus
```

### 3.3 COM Apartment, GUIDs, and Critical Implementation Caveat

- COM apartment: `EnableUIAutomationFocusChange` calls `CoInitializeEx(NULL, COINIT_MULTITHREADED)` (MTA, flag `0`).
- COM interfaces created:
  - `CLSID_CUIAutomation`: `{ff48dba4-60ef-4201-aa87-54103eef594e}`
  - `IID_IUIAutomation`: `{30cbe57d-d9d0-452a-ab13-7ac5ac4825ee}`
  - `IID_IUIAutomationFocusChangedEventHandler`: `{c270f6b5-5c69-4290-9745-7a7f97169468}`
  - `IID_IUnknown`: `{00000000-0000-0000-c000-000000000046}`
- Handler delivery (`0x180001360`): calls `sender->get_CurrentProcessId(&pid)` (vtable `+0xA0`), then invokes `callback(userData, pid)`. No executable path and no window handle are provided.
- Critical caveat: `EnableUIAutomationFocusChange` stores `pAuto` and `handler` only in local stack variables (`[rsp+0x40]`, `[rsp+0x38]`) rather than returning them via out-parameters, and unconditionally calls `CoUninitialize()` at `0x180001155` before returning. Callers therefore cannot obtain valid pointers to pass to `UNEnableUIAutomationFocusChange`, and the COM object lifetime is bound to an uninitialized apartment unless the caller already called `CoInitializeEx(NULL, COINIT_MULTITHREADED)` beforehand. `ThinkBookDispatcher.exe` should implement UI Automation focus tracking directly (or `SetWinEventHook(EVENT_SYSTEM_FOREGROUND, ...)`) instead of calling those two exports.

### 3.4 Caller Handling in `LNVDispatcherService.exe` and `ThinkBookDispatcher.exe`

- **Stock loader (`historical`, `0x14001DB70`, called from config loader `0x14007C470` at `0x140080AF4`):**
  - Checks OS build `>= 26100` (`0x65F4`, Windows 11 24H2).
  - Builds `<exeDir>\LenovoFouceUI.dll`.
  - Calls `ValidateCertFile` (`0x14009F0A0`, backed by `WINTRUST.dll!WinVerifyTrust`). If it returns non-zero, logs `"LenovoAssemblyValidation::DLL ValidateAssembly not trust %u."` and skips loading.
  - Calls `LoadLibraryW` (stores handle at `0x1401508F8`) and resolves ONLY the three `PowerSetUserConfig*` exports (`0x140150910`, `0x140150918`, `0x140150920`).
- **Clean-room status (`src/service/power_dytc_its.cpp`):** `LenovoFouceUI.dll` `PowerSetUserConfig*` exports (validated via `CertValidator::ValidateAssemblyFile` on build `>= 26100`) are `active`, with `powrprof.dll!PowerSetUserConfigured{AC,DC}PowerMode` as `fallback`. `EnableUIAutomationFocusChange` and `UNEnableUIAutomationFocusChange` are `retired` (never imported or resolved).
- Call sites:
  - `PowerSetUserConfigPowerMode`: `0x14001EC30` (and checked at `0x14001EDD9`, `0x14001EFAA` inside `EcoWorkerThread::UpdatePowerMode` `0x14001EB30`).
  - `PowerSetUserConfigACPowerMode`: `0x14005DD88` (inside `0x14005DBA0`).
  - `PowerSetUserConfigDCPowerMode`: `0x14005DDC0` (inside `0x14005DBA0`).
- Teardown (`0x14001D8A0`, called at `0x1400FF46B`): calls `FreeLibrary(g_hFouceUI)` if non-null, then deletes critical section `[this + 0x68]`.

---

## 4. Lenovo.Event.dll

### 4.1 Export Table

| Ord | Hint | RVA | Export Name |
| ---: | ---: | --- | --- |
| 1 | 0 | `0x1340` | `dllmainstart` |
| 2 | 1 | `0x1530` | `dllstop` |
| 3 | 2 | `0x1330` | `setEventCB` |

### 4.2 C++20 `extern "C"` Typedefs and Event Struct

`Lenovo.Event.dll` is a customized Intel PresentMon ETW consumer DLL (`L"PresentMon Consumer Thread"`, `L"PresentMon Output Thread"`).

```cpp
#pragma once
#include <cstddef>
#include <cstdint>

namespace lnv::event {

// Global payload buffer at 0x180058520 passed as rcx to callback at 0x180008211.
// Only offsets +0x04, +0x08, and +0x218 are directly referenced in the DLL and dispatcher.
struct LenovoEventData {
    uint8_t  reserved_00[0x04]; // +0x000
    uint32_t sessionOrPid;      // +0x004 (0x180058524): written from SessionId/OldProcessId/NewProcessId event (0x180012568)
    uint32_t stateOrCount;      // +0x008 (0x180058528): cleared/updated on process events (0x180011B20, 0x18001227D, 0x1800124C6)
    uint8_t  reserved_0C[0x20C];// +0x00C..+0x217
    uint32_t fps;               // +0x218 (0x180058738): max observed FPS; read by LNVDispatcherService 0x140034C59
};
static_assert(sizeof(LenovoEventData) == 0x21C);
static_assert(offsetof(LenovoEventData, sessionOrPid) == 0x004);
static_assert(offsetof(LenovoEventData, stateOrCount) == 0x008);
static_assert(offsetof(LenovoEventData, fps) == 0x218);

using LenovoEventCallback = void(__cdecl*)(const LenovoEventData* data, void* userContext);

extern "C" {
using FnSetEventCB   = void(__cdecl*)(LenovoEventCallback cb, void* userContext);
using FnDllMainStart = int32_t(__cdecl*)();
using FnDllStop      = int32_t(__cdecl*)();
}

} // namespace lnv::event
```

### 4.3 Runtime Behavior, Event Codes, and Caller Checks

- `setEventCB(cb, ctx)` (`0x1330`): stores `cb` at `0x180058510`, `ctx` at `0x180058740`. Must be called before `dllmainstart()`.
- `dllmainstart()` (`0x1340`):
  - Initializes a 46-entry tracked process whitelist (`devenv.exe`, `qqlive.exe`, `qqliveplayerhd.exe`, `aida64.exe`, `geekbench`, `cinebench`, `3dmark11`, `pcmark10`, `3dmark`, `tathostservice.exe`, `tattargetservice.exe`, `furmark.exe`, `photoshop.exe`, `adobe premiere pro.exe`, `pro_comm_msg.exe`, `creo`, `keyshot`, `illustrator`, `cinema 4d`, `sketchup`, `rhino.exe`, `ansys`, `afterfx.exe`, `trace.exe`, `acwebbrowser`, `mark`, `jianyingpro.exe`, `acad.exe`, `lightroom.exe`, `resolve.exe`, `3dsmax.exe`, `capcut`, `omniverse`, `cinema`, `style builder.exe`, `layout.exe`, `psexpress.exe`, `unity.exe`, `livecodingconsole.exe`, `unrealeditor.exe`, `creat`, `kit.exe`, `csrss.exe`, `msedge.exe`, `windowsterminal.exe`, `notepad.exe`).
  - Delay-loads `advapi32.dll`, `shell32.dll`, `tdh.dll`, and `user32.dll` using `LOAD_LIBRARY_SEARCH_SYSTEM32` (`0x800`).
  - Names calling thread `"PresentMon Consumer Thread"`.
  - Starts an ETW trace session; restarts if `ERROR_ALREADY_EXISTS` (`0xB7`); checks `S-1-5-32-559` (Performance Log Users) membership if `ERROR_ACCESS_DENIED` (`5`).
  - Starts `"PresentMon Output Thread"` (`0x180007BE0`) and enters blocking consumer loop (`0x180003040`). Returns `0` on failure/normal completion, `6` on terminate-existing-session branch.
- `dllstop()` (`0x1530`): stops ETW trace session (`0x18000DC20`), joins consumer thread (`0x1800030F0`), sets stop flag and joins output thread / deletes CS (`0x180008670`), destroys window `0x180058748`, runs console cleanup (`0x180002D70`), returns `0`.
- Callback trigger bug / shipping-build observation:
  - Output thread (`0x1800081ED..0x18000821E`) invokes `cb(&0x180058520, ctx)` ONLY when `dword [0x180058518] != 0`, then clears `0x180058518 = 0`. A full scan of `Lenovo.Event.dll` shows NO RIP-relative instruction writing a non-zero value to `0x180058518`.
  - In `LNVDispatcherService.exe`, both `Event_Start_wrap` (`0x1400397B0`) and `Event_Stop` (`0x140039F40`) start with unconditional `jmp` instructions skipping `setEventCB`, `dllmainstart`, and `dllstop` (`0x1400397B9: jmp 0x1400397C6`, `0x140039F49: jmp 0x140039F69`). The callback (`0x140034C30`) reads `*(uint32_t*)(data + 0x218)` (`fps`), casts to `uint8_t`, and stores at `[ctx + 0x12F8]`.
- Caller binary path / signature checks: NONE. `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION = 0x1000)` + `QueryFullProcessImageNameW` at `0x1800071A4`/`0x1800071CC` only resolves image names of DXGI/D3D9 presenter target PIDs.
- **Clean-room status:** `Lenovo.Event.dll` PresentMon ETW consumer is `retired` in `ThinkBookDispatcher.exe` (never loaded or invoked).

---

## 5. Initialization and Reverse-Order Teardown Sequence for `ThinkBookDispatcher.exe`

Observed vendor sequence (`ServiceMain` `0x1400876B0..0x14008845D`, `0x1400329A0`, shutdown `0x140085290..0x140085DE4`, `0x140034CA0`, `0x14001D8A0`) adapted into a clean, leak-free lifecycle:

### 5.1 Initialization Order

1. **Load configuration and policies** (`0x14007C470`): read `Policy_DynamicPLx`, `Policy_PowerBucket`, `Policy_CPPC`, `Policy_CFQC`, `Policy_CFQC1` and OS build number.
2. **Optional power-mode helper (`LenovoFouceUI.dll`)** (`0x14001DB70`): on Windows build `>= 26100`, verify signature / load `LenovoFouceUI.dll` and resolve only `PowerSetUserConfigPowerMode`, `PowerSetUserConfigACPowerMode`, and `PowerSetUserConfigDCPowerMode` (or call `POWRPROF.dll!PowerSetUserConfigured{AC,DC}PowerMode` directly). Do not rely on `EnableUIAutomationFocusChange`.
3. **Register Windows power notifications** (`0x140087AF6..0x140087E7C`): `GetSystemPowerStatus`, `RegisterPowerSettingNotification`, and `PowerRegisterForEffectivePowerModeNotifications`.
4. **Register `LenovoIPF.dll` callback BEFORE connecting** (`0x1400329C5`):
   - Call `setCallBackFuntion(OnIpfEvent)` (must precede `InitialConnection*`).
   - Run `InitialConnection()` (or `InitialConnection_Win32("ThinkBookDisp")` if a distinct app name is desired). Run from an elevated context because endpoint `"pipe://ipfsrv.elevated"` enforces SID/DACL access control in `ipfsrv.dll`.
   - Call `GetDefaultPLX(baselinePL)` to capture baseline PL1/PL2/PL4 before any writes.
   - Verify `CheckConnection() == 0`.
5. **Initialize PDH query** (`0x140037075`, `0x1400578B0`): call `PdhOpenQueryW`, add required English counters via `PdhAddEnglishCounterW` (CPU utility, frequency, performance; GPU engine utilization), and prime the first sample.
6. **Optional `Lenovo.Event.dll` ETW consumer** (only if enabling PresentMon FPS tracking; disabled in vendor shipping build):
   - Call `setEventCB(OnEventData, ctx)` first.
   - Run `dllmainstart()` on a dedicated worker thread (it blocks inside the consumer loop). Note the `0x180058518` trigger caveat above.
7. **Start worker threads** (`0x140032CA8..0x140032DE2`, `0x140087F3A`):
   - `MLScenarioWorkerThread` (stop-event-aware wait matching `intervalMs`, boot delay reset after tick 1).
   - `IPFProcess_Func` (event-driven OEM variable sender and telemetry reader).
   - `CreateProcMonitor` replacement (stop-event-aware 30 s wait swapping the double-buffered map under CS).
   - Optional foreground focus watcher (direct UI Automation on a dedicated MTA thread or `SetWinEventHook(EVENT_SYSTEM_FOREGROUND, ...)`).
8. **Create IPC named pipe server** (`0x14008845D`).

### 5.2 Reverse-Order Teardown Sequence

Unlike `LNVDispatcherService.exe` (which calls `TerminateThread` on workers at `0x140034CDC` and `0x140085A65..0x140085D64` and skips `dllstop`), perform graceful reverse-order teardown:

1. **Close IPC named pipe server**: disconnect clients, cancel pending I/O, join pipe thread.
2. **Stop worker threads**: signal stop events for `CreateProcMonitor`, `IPFProcess_Func`, `MLScenarioWorkerThread`, and foreground focus watcher; join each with timeout and close thread/event handles.
3. **Stop `Lenovo.Event.dll`** (if started): call `dllstop()` from another thread, then join the thread running `dllmainstart()`.
4. **Close PDH query** (`0x1400578E0..0x140057930`): remove counters and call `PdhCloseQuery`.
5. **Restore and disconnect `LenovoIPF.dll`**:
   - If PL1/PL2/PL4 were modified, call `RestoreDefaultPLX()` (restores cached PL1/2/4, disables limits, unregisters events `0x2710` and `0xAE`).
   - Call `DisConnection()` (disconnects ESIF session, resets globals, unloads `ipfcore.dll`).
   - Clear callback (`setCallBackFuntion(nullptr)`) and `FreeLibrary(hLenovoIPF)`.
6. **Unregister Windows power notifications**.
7. **Unload `LenovoFouceUI.dll`** (`0x14001D8A0`): `FreeLibrary(hFouceUI)`, then delete worker critical sections.
