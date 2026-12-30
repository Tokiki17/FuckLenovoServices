# Power, Service, WMI, Policy Bitmask, and Process Rules Specification

> Read-only ABI reverse-engineering specification for clean-room C++20 reimplementation of `LenovoProcessManagement` (`ThinkBookDispatcher.exe`, running as `NT AUTHORITY\SYSTEM`) on ThinkBook 14/16 Gen 7+ Intel 21VH.
>
> All virtual addresses (VAs) use default PE32+ `ImageBase = 0x140000000`. All GUIDs, bitfields, opcodes, WMI names, `VARIANT` types, IOCTLs, and counts were verified directly against `dumpbin.exe` output and `historical` local capture snapshots (`backups\LenovoProcessManagement.reg`, `logs\phase1c_powerslider_live.txt`, `logs\phase1c_wmi_classes.json`; gitignored and not present in a fresh checkout).

## 0. Target Binary & Reference Data

- **Primary binary (read-only):** `C:\Windows\System32\DriverStore\FileRepository\lnvprocessmanagement.inf_amd64_285e84d94c708ecb\LNVDispatcherService.exe` (1,463,016 bytes, PE32+ x64, `ImageBase = 0x140000000`, timestamp `2026-08-11 17:24:30`, PDB `D:\3.0-dispatcher\process_management-3.2\x64\Release\LNVDispatcherService.pdb`).
- **SHA-256 (per `spec-ipc-des.md`):** full-file `99B65F9CC8AB2BC31B048C92865E3FFE2306356761C364794D60ABEABB503DF1`, Authenticode-stripped `8AD4346F5AA1BCB774E50060BBE2DDA6B8E426E10B042C8C5CE9968D4A6428BB`.
- **Reference snapshots (`historical` local capture artifacts, gitignored):**
  - `backups\LenovoProcessManagement.reg` (UTF-16LE, 4 keys: Root 11, `Parameters` 359, `Performance` 315, `Performance\PowerSlider` 64)
  - `logs\phase1c_powerslider_live.txt` (64 live values matching backup `Performance\PowerSlider`)
  - `logs\phase1c_wmi_classes.json` (65 `ROOT\WMI` `LENOVO_*` / `Lenovo_*` CIM classes present on 21VH)
- **Peer specs (cross-references):**
  - [spec-msrio.md](spec-msrio.md) — `WinMSRIO.dll` / `LnvMSRIO.sys` (`\LnvMiniFilterDriverPort`, `\\.\WinMsrDev`; `WinMSRIO.dll` is `retired` in `ThinkBookDispatcher.exe`)
  - [spec-ipf-focus.md](spec-ipf-focus.md) — `LenovoIPF.dll`, `LenovoFouceUI.dll`, `Lenovo.Event.dll` (`retired`), `Policy_DynamicPLx`, `Policy_PowerBucket`
  - [spec-ipc-des.md](spec-ipc-des.md) — `041978ea` / `576a0c` / `77320edf` / `435a78be` pipes, `ValidateAssembly`, `LaunchLenovoPPM` (`0x14007C2F0`), `LNV_DES.exe` parent-path check
  - [spec-lnvdes.md](spec-lnvdes.md) — `LNV_DES.exe` ABI specification and clean-room `ThinkBookDES.exe` design

---

## 1. ServiceMain (`0x1400876B0`), HandlerEx (`0x140085290`), and Power Notifications

### 1.1 Service Registration & `SERVICE_STATUS`

Registry root: `HKLM\SYSTEM\CurrentControlSet\Services\LenovoProcessManagement` (11 values):

| Value | Type / Data | Notes |
| --- | --- | --- |
| `Type` | `REG_DWORD = 0x10` | `SERVICE_WIN32_OWN_PROCESS` (in binary `SERVICE_STATUS.dwServiceType = 0x30`, adding `SERVICE_INTERACTIVE_PROCESS`) |
| `Start` | `REG_DWORD = 0x04` | `SERVICE_DISABLED` in captured backup |
| `ErrorControl` | `REG_DWORD = 0x01` | `SERVICE_ERROR_NORMAL` |
| `ObjectName` | `REG_SZ = "LocalSystem"` | `NT AUTHORITY\SYSTEM` |
| `DelayedAutostart` | `REG_DWORD = 0x00` | Immediate start when enabled |
| `Group` | `REG_SZ = ""` | None |
| `Owners` | `REG_MULTI_SZ = "oem59.inf"` | INF package owner |
| `DisplayName` | `REG_SZ = "@oem59.inf,%ServiceName%;Lenovo Dispatcher service"` | Localized name |
| `Description` | `REG_SZ = "@oem59.inf,%ServiceDescription%;Adaptive Power and Acoustic management base on hardware usage & user scenario"` | Localized description |
| `ImagePath` | `REG_EXPAND_SZ = "%SystemRoot%\System32\DriverStore\FileRepository\lnvprocessmanagement.inf_amd64_285e84d94c708ecb\LNVDispatcherService.exe"` | Exact binary path |
| `FailureActions` | `REG_BINARY` (44 B) | ResetPeriod `0x8CA0` (36,000 s = 10 h), 3 actions, all `SC_ACTION_RESTART` (`1`) with delay `0x1770` (6,000 ms) |

Runtime `SERVICE_STATUS` at `0x1401CBE00` (handle at `0x1401CBE20`, registered with name `L"LenovoProcessManagement"` at `0x140118648`):

- `dwServiceType` (`0x1401CBE00`): `0x30` (set at `0x140087721`).
- `dwCurrentState` (`0x1401CBE04`): `4` (`SERVICE_RUNNING`) at `0x14008772B`, `0x140088870`, and end of `0x0E` (`0x1400857BD`); `1` (`SERVICE_STOPPED`) on `SERVICE_CONTROL_STOP` (`0x140085DB8`).
- `dwControlsAccepted` (`0x1401CBE08`): `0x81` (`SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SESSIONCHANGE`), set at `0x140087735`. Note: `SERVICE_ACCEPT_SHUTDOWN` and `SERVICE_ACCEPT_POWEREVENT` are **not** set in `dwControlsAccepted`; Windows still delivers `SERVICE_CONTROL_POWEREVENT` (`0x0D`) to `HandlerEx` once `RegisterPowerSettingNotification` is called.
- `dwWin32ExitCode` (`0x1401CBE0C`), `dwServiceSpecificExitCode` (`0x1401CBE10`), `dwCheckPoint` (`0x1401CBE14`), `dwWaitHint` (`0x1401CBE18`): all `0`.
- `SetServiceStatus` call sites (all 3): `0x140087793` (initial `RUNNING`), `0x14008889C` (post-init `RUNNING`, logs `"Service Status PASS"` / `"Service Status Failed"`), `0x140085DE4` (`STOPPED`).

### 1.2 `ServiceMain` Startup Sequence (`0x1400876B0`)

1. `0x140080B30`: CPU / BU / `Policy_BenchWA` initialization.
2. `0x140073890`: Checks installed peer services (`LenovoSmartService`, `AiPerfSvc`, `LenovoPcManagerService`, `LenovoVantageService`).
3. If `*(uint32_t*)0x1401CC850 == 1`, logs `"Gaming project."`. Otherwise calls `0x14007C470` (`RegistryLoader`) and `0x14007C400` (`LoadAPOConfigration`).
4. If `*(uint8_t*)0x1401CC74B == 0` (non-AMD, i.e., Intel 21VH), calls `0x140023100` and `0x140021680` (`Read_REG_WhiteList`). Otherwise sets `*(uint8_t*)0x1401CDA1C = 1`.
5. Calls `RegisterServiceCtrlHandlerExW(L"LenovoProcessManagement", HandlerEx@0x140085290, nullptr)` and `SetServiceStatus` (`RUNNING`, `dwControlsAccepted = 0x81`).
6. Creates event `0x1401CBEA0` and spawns `AsyncSetModeWatch` (`0x1400727F0`, handle at `0x1401CBE98`).
7. Registers all power setting notifications listed in Section 1.3 and `PowerRegisterSuspendResumeNotification` (`0x140087BDF`).

### 1.3 `RegisterPowerSettingNotification` GUIDs (All 10 Call Sites) & Other Power Registrations

All calls pass `Flags = DEVICE_NOTIFY_SERVICE_HANDLE (1)` and `hRecipient = [0x1401CBE20]`.

| # | GUID | `.rdata` VA | Reg Call Site | Handle BSS | Handler VA in `HandlerEx` | Role & State Updates |
| ---: | --- | --- | --- | --- | --- | --- |
| 1 | `{36687F9E-E3A5-4DBF-B1DC-15EB381C6863}` | `0x1401299B0` | `0x140087AF6` | `0x1401CBE50` | `0x140086CED` | `GUID_PROCESSOR_PERF_ENERGY_PERFORMANCE_PREFERENCE` (EPP): updates `uint32_t [0x1401CC4D4]`, logs `"[OSPPMChanged] EPP =  %d "` |
| 2 | `{75B0AE3F-BCE0-45A7-8C89-C9611C25E100}` | `0x140129950` | `0x140087B17` | `0x1401CBE58` | `0x140086D34` | `GUID_PROCESSOR_MAX_FREQUENCY` (`PROCFREQMAX`): updates `uint32_t [0x1401CC4D8]`, logs `"[OSPPMChanged] Frequency =  %d "` |
| 3 | `{550E8400-E29B-41D4-A716-446655440000}` | `0x140120638` | `0x140087B4F` | `0x1401CBE88` | `0x140086AAD` | Energy Saver notification: creates event `0x1401CBEA8` before registration (`0x140087B2E`); updates `ITS_SE_VantageSetting` (`0x1401CBE1C`) via `RegWrite_236C0(..., 0)` (`PowerSlider`), reads `ITS_CurrentSettingV` (logs `"EnergySaverOn, _ITS_CurrentSettingV %d"`), signals `0x1401CBEA8` if `0x1401CB77D == 0` |
| 4 | `{31F9F286-5084-42FE-B720-2B0264993763}` | `0x1401298B0` | `0x140087B70` | `0x1401CBE38` | `0x1400860E6` | Active power scheme changed: calls `PowerGetActiveScheme` + `PowerReadFriendlyName`; logs plan name & `g_iPolicyBenchWA` (`0x1401CB6D0`); if `Policy_BenchWA & 0x2000`, searches friendly name for `L"BAPCo MobileMark 25"`, `L"BAPCo MobileMark 18"`, `L"BAPCo MobileMark 30"`; sets/clears `0x1401CC568`, signals `0x1401CC9D8`, notifies `0x1401CBDA8` via `0x140012E90` |
| 5 | `{5D3E9A59-E9D5-4B00-A6BD-FF34FF516548}` | `0x140129A70` | `0x140087BA8` | `0x1401CBE30` | `0x140086628` | `GUID_ACDC_POWER_SOURCE`: if not gaming (`0x1401CC850 != 1`), calls `ACDC_Handler` (`0x140070CA0`), sets `0x1401CC49B` (`1` = AC / `0` = DC), calls `0x140031A90` |
| 6 | `{BA3E0F4D-B817-4094-A2D1-D56379E6A0F3}` | `0x140120608` | `0x140087C14` | `0x1401CBE78` | `0x140086800` | Screen/display state change: if `Data[0] == 0`, sets `0x1401CB77E = 1`, clears `0x1401CC8D0 = 0`, signals `0x1401CC9E0` when `0x1401CD610 != 0 && !0x140072900()`; if `Data[0] != 0` and was `1`, submits work item `0x140088AF0` and sets `[0x1401CD6E8+0x380] = 1`, clears `0x1401CB77E = 0` |
| 7 | `{6475D9C7-367E-4832-BCE2-4C28B9D7E126}` | `0x140120618` | `0x140087C4C` | `0x1401CBE40` | `0x14008670E` | Dispatcher Enable/Disable: uses one-shot skip byte `0x14014C314` (if `1`, clears to `0` and returns). `Data[0] == 0`: logs `"LNVDispatcher Disable"`, calls `0x1400741E0`/`0x14009CE40`, clears `0x1401CC48F`, `0x1401CC497`, `0x1401CC498`, `0x1401CC265`, `0x1401CDA14`, `0x1401CC260`, `0x1401CD0F9`. `Data[0] == 1`: logs `"LNVDispatcher Enable"`, calls `0x14009CE40` + `RegistryLoader` (`0x14007C470`), sets `0x1401CDA14=1`, `0x1401CC260=1`, `0x1401CD0F9=1`, calls `LaunchLenovoPPM` (`0x14007C2F0`) if `0x1401CBD9C != 0`. **Vendor bug at `0x140087C59`:** stores handle to `0x1401CBE40` but NULL-checks `0x1401CBE78` (call #6's handle) |
| 8 | `{437B336C-5AAF-4049-A68E-7F1D193A7B6C}` | `0x140120628` | `0x140087C84` | `0x1401CBE48` | *(none)* | Registered in `ServiceMain`, but has no handler xref inside `HandlerEx` |
| 9 | `{A7AD8041-B45A-4CAE-87A3-EECBB468A9E1}` | `0x140129A80` | `0x140087CBC` | `0x1401CBE80` | `0x140086959` | `GUID_BATTERY_PERCENTAGE_REMAINING`: stores `Data[0]` into `uint32_t [0x1401CC9A8]` |
| 10 | `{5D3E9A59-E9D5-4B00-A6BD-FF34FF516548}` | `0x140129A70` | `0x1400885A2` | `0x1401CBE30` | `0x140086628` | Duplicate registration of `GUID_ACDC_POWER_SOURCE`, overwriting `0x1401CBE30` |

**Important GUID clarifications:**

- **`{786E8A1D-B427-4344-9207-09E70BDCBEA9}`** (`.rdata@0x140129A90`, `UserPresenceChange`): handled at `0x14008669D` (logs `"UserPresenceChange Changed Data= %llx"`, then `"User NOT Presence"` if `== 2` else `"User Presence"`), **UNREGISTERED** (no `RegisterPowerSettingNotification` xref anywhere in `.text`).
- **`{71042A74-67C5-4A2D-9F50-DBF79F9E4899}`**: **NOT** a `RegisterPowerSettingNotification` GUID. Exists only as a UTF-16 string at `.rdata@0x1401043C4` (no binary GUID bytes in `.rdata`).
- **`PowerRegisterSuspendResumeNotification` (`0x140087BDF`):** called with `Flags = DEVICE_NOTIFY_CALLBACK (2)`, `DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS` at `0x14014C590` (callback function pointer `0x140065860`), output handle `0x1401CBE28`.
- **`PowerRegisterForEffectivePowerModeNotifications` (thunk `0x1400C54CF`):** imported and referenced once via thunk (`0x140100860`).

### 1.4 Processor Power Setting GUIDs Modified by `LNVDispatcherService.exe`

Functions `UpdateDefaultEPP` (`0x14003CA70`), `UpdateDefaultACEPP` (`0x14003CE70`), `UpdateEPMParam` (`0x14003D050`), and `0x14003FCB0` / `0x14003FE70` modify Windows power plans under subgroup `{54533251-82BE-4824-96C1-47B60B740D00}` (`GUID_PROCESSOR_SETTINGS_SUBGROUP`, `0x140129930`).

- **Build-number gate:** `UpdateDefaultACEPP` (`0x14003CE85`) and `UpdateEPMParam` (`0x14003D078`) return immediately unless `*(uint32_t*)(this + 0x1174) < 0x6658` (`dwBuildNumber < 26200`, i.e., skipped on Windows 11 25H2+ build 26200+).
- **Target schemes:**
  - `0x140151058`: initialized to `{381B4222-F694-41F0-9685-FF5BB260DF2E}` (`GUID_TYPICAL_POWER_SAVINGS` / Balanced) at `0x1400060D0`.
  - `0x14014C260`: `{961CC777-2547-4F9D-8174-7D86181B8A7A}` (Overlay Better Performance / High Performance GUID).

| `.rdata` VA | GUID | Written By / Value |
| --- | --- | --- |
| `0x1401299B0` | `{36687F9E-E3A5-4DBF-B1DC-15EB381C6863}` | `PowerWriteDCValueIndex` (`0x14003CB4E`, `0x14003CD16`) / `PowerWriteACValueIndex` (`0x14003CF55`, `0x14003CF83`): EPP (Efficiency Class 0) |
| `0x1401299C0` | `{36687F9E-E3A5-4DBF-B1DC-15EB381C6864}` | EPP (Efficiency Class 1) |
| `0x140129950` | `{75B0AE3F-BCE0-45A7-8C89-C9611C25E100}` | `PROCFREQMAX` (Class 0): `0xFA0` (4000 MHz) when `[this+0x4E]==1`, else `0` |
| `0x140129960` | `{75B0AE3F-BCE0-45A7-8C89-C9611C25E101}` | `PROCFREQMAX` (Class 1): `0xFA0` or `0` |
| `0x1401299E0` | `{0CC5B647-C1DF-4637-891A-DEC35C318583}` | `0x14003FCB0` (`[this+0x414] == 0x32`): `[this+0x1134]`; `0x14003FE70` (`arg2 > 0x32`): `0x19` (25) |
| `0x1401299D0` | `{EA062031-0E34-4FF1-9B6D-EB1059334028}` | `0x14003FCB0`: `[this+0x1138]`; `0x14003FE70`: `0x64` (100) |
| `0x140129A20` | `{7F2F5CFA-F10C-4823-B5E1-E93AE85F46B5}` | `0x14003FCB0`: `[this+0x113C]`; `0x14003FE70`: `0x04` |
| `0x140129A60` | `{B000397D-9B0B-483D-98C9-692A6060CFBF}` | `0x14003FCB0`: `[this+0x1140]`; `0x14003FE70`: `0x07` |
| `0x140129A50` | `{F8861C27-95E7-475C-865B-13C0CB3F9D6B}` | `0x14003FCB0`: `[this+0x1144]` |
| `0x140129A40` | `{4009EFA7-E72D-4CBA-9EDF-91084EA8CBC3}` | `0x14003FCB0`: `[this+0x1148]` |
| `0x140129A30` | `{7F2492B6-60B1-45E5-AE55-773F8CD5CAEC}` | `0x14003FCB0`: `[this+0x114C]` |
| `0x140129A10` | `{97CFAC41-2217-47EB-992D-618B1977C907}` | `0x14003FCB0`: `[this+0x1150]` |

Additional `.rdata` GUIDs present (not registered via `RegisterPowerSettingNotification`): `{DED574B5-45A0-4F42-8737-46345C09C238}` (`0x1401298E0`, `0x14014C580`), `{7516B95F-F776-4464-8C53-06167F40CC99}` (`0x1401298F0`), `{ADED5E82-B909-4619-9949-F5D71DAC0BCB}` (`0x140129900`), `{DE830923-A562-41AF-A086-E3A2C6BAD2DA}` (`0x140129910`), `{13D09884-F74E-474A-A852-B6BDE8AD03A8}` (`0x140129920`), `{893DEE8E-2BEF-41E0-89C6-B55D0929964C}` (`0x140129940`), `{06CADF0E-64ED-448A-8927-CE7BF90EB35D}` (`0x140129970`), `{12A0AB44-FE28-4FA9-B3BD-4B64F44960A6}` (`0x140129980`), `{4D2B0152-7D5C-498B-88E2-34345392A2C5}` (`0x140129990`), `{45BCC044-D885-43E2-8605-EE0EC6E96B59}` (`0x1401299A0`), `{0CC5B647-C1DF-4637-891A-DEC35C318584}` (`0x1401299F0`), `{DFD10D17-D5EB-45DD-877A-9A34DDD15C82}` (`0x140129A00`), `{4D36E968-E325-11CE-BFC1-08002BE10318}` (`0x140129AA0`, Display adapter class), `{EE1E4F72-E368-46B1-B3C6-5048B11C2DBD}` (`0x14014C560`), `{3AF9B8D9-7C97-431D-AD78-34A8BFEA439F}` (`0x14014C570`).

### 1.5 Complete `HandlerEx` (`0x140085290`) 27-Case `dwOpcode` Table

Decoded from the two-level jump table `0x1400875EC[dwOpcode - 1] -> 0x14008757C[idx]`.

| `dwOpcode` | Dec | Idx | Case VA | Control Name / Exact Behavior |
| --- | ---: | ---: | --- | --- |
| `0x01` | 1 | 0 | `0x1400857CC` | `SERVICE_CONTROL_STOP`: sets `0x1401CB6EF = 1`, signals `0x1401CC9D0`, clears `0x1401CCCB6 = 0` & calls `0x14000B000` (if `0x1401CCCB6==1`), calls `0x140073620(AC)`, `0x14001DA60`, `0x1400114B0`, `0x14003C9D0`, `0x14003F360`, calls `0x14009CE40` + `0x140013B90`, clears `0x1401CBE0C=0`, sets `dwCurrentState = 1` (`STOPPED`) via `SetServiceStatus` |
| `0x0D` | 13 | 1 | `0x1400860B1` | `SERVICE_CONTROL_POWEREVENT`: handles `PBT_POWERSETTINGCHANGE (0x8013)` for GUIDs in Section 1.3 |
| `0x0E` | 14 | 2 | `0x140085332` | `SERVICE_CONTROL_SESSIONCHANGE`: logs `dwEvtype`. `5` (`WTS_SESSION_LOGON`): sets `0x1401CC8FB = 1`, calls `0x140031C30`, updates & writes `PE_SpecialPowerMode` (`0x1401CBF18`), clears `0x1401CD157 = 0` & `0x1401CC1D4 = 0`, calls `0x1400741E0`, sets `0x1401CC52C = 0xFF`, disconnects pipe `0x1401CDA60` + `LaunchLenovoPPM` (`0x14007C2F0`), calls `EnableDispatcherActive` (`0x140016350`) if `0x1401CC4AC == 1`, calls `0x1400891F0` / `0x140089390` based on `0x1401CD2F0` (`3`/`1`/`0`). `6` (`WTS_SESSION_LOGOFF`): clears `0x1401CD157/CC1D4`, calls `0x1400741E0`, disconnects `0x1401CBDA8` + `LaunchLenovoPPM`. Sets `dwCurrentState = 4` |
| `0x94` | 148 | 3 | `0x140085DF0` | Gaming: no-op; AMD: sets `0x1401CCC84 = 1` (`"DisableARMAI..."`); Intel: `SERVICE_CONTROL_OEMEXTRAMEPERFORMANCEMODE` -> calls `0x1400717F0` |
| `0xA3` | 163 | 4 | `0x140086D90` | `[SE_FNQ_VANTAGE_Control] New ITS Inteligent`: if AC (`0x1401CC49B`) & Geek (`0x1401CCCB6`), clears Geek & calls `0x14000B000`; calls `0x140075240(0)`; sets `0x1401CD5F0 = 0`; if AC & `0x1401CC8AE`, clears `ITS_SE_VantageSetting &= ~4`, clears `0x1401CCCB6=0`, calls `0x140073620(AC)`; clears `0x1401CBD48 &= ~0x40`; if AMD calls `0x14001B4C0` |
| `0xA4` | 164 | 5 | `0x140086E50` | `[SE_FNQ_VANTAGE_Control] New ITS BSM`: same Geek cleanup & `0x140075240`; if `Policy_DispatcherFunc (0x1401CCF64) & 1` (bit 0), signals `0x1401CC9D0`; sets `0x1401CD5F0 = 1`; clears `ITS_SE_VantageSetting &= ~4` & `0x1401CBD48 &= ~0x40`; if AMD calls `0x14001B4C0` |
| `0xA5` | 165 | 6 | `0x140086F32` | `[SE_FNQ_VANTAGE_Control] New ITS EPM`: sets `0x1401CC488 = 3`; same Geek cleanup & `0x140075240`; unconditionally signals `0x1401CC9D0`; sets `0x1401CD5F0 = 3`; clears `ITS_SE_VantageSetting &= ~4` & `0x1401CBD48 &= ~0x40`; if AMD calls `0x14001B4C0` |
| `0xA6` | 166 | 7 | `0x14008735C` | `SE Max Battery UnCheck`: clears `ITS_SE_VantageSetting &= ~0x12` (bits 1 & 4), `0x1401CCCB5 = 0`, writes `ITS_SE_VantageSetting` |
| `0xAA` | 170 | 8 | `0x140087005` | `IEPM Check`: if `0x1401CCCBD != 0`, forces uncheck (`0x1401CCCB3 = 0`, `&= ~2`); else sets `0x1401CCCB3 = 1`, signals `0x1401CB6C0`, sets `ITS_SE_VantageSetting |= 2`; writes `ITS_SE_VantageSetting` |
| `0xAB` | 171 | 9 | `0x1400870B7` | `IEPM UnCheck`: sets `0x1401CCCB3 = 0`, signals `0x1401CB6C0`, clears `ITS_SE_VantageSetting &= ~2`, writes `ITS_SE_VantageSetting` |
| `0xAC` | 172 | 10 | `0x1400873BC` | `[SE_Control] GEEK on`: gated on `0x1401CC8AE != 0`; sets `0x1401CCCB6 = 1`, calls `0x140075240` (if `0x1401CC978 != 7`), sets `ITS_SE_VantageSetting |= 4`, calls `0x140073620(AC)`, sets `0x1401CBD48 |= 0x40` |
| `0xAD` | 173 | 11 | `0x140087134` | `SE Max Perf Check`: clears bit 1 (`&= ~2`); if `0x1401CCCBD != 0`, clears `CCCB3/CCCB4/CCCB5` & `&= ~8`; else sets `0x1401CCCB4 = 1`, signals `0x1401CB6C0`, sets `ITS_SE_VantageSetting |= 8`; writes `ITS_SE_VantageSetting` |
| `0xAE` | 174 | 12 | `0x140087210` | `SE Max Perf UnCheck`: clears `ITS_SE_VantageSetting &= ~0x0A` (bits 1 & 3), `0x1401CCCB4 = 0`, signals `0x1401CB6C0`, writes `ITS_SE_VantageSetting` |
| `0xAF` | 175 | 13 | `0x1400872A9` | `SE Max Battery Check`: clears bit 1 (`&= ~2`); if `0x1401CCCBD != 0`, clears `0x1401CCCB5 = 0`; else reads `Parameters\Battery_Prefer` into `0x1401CCCD4`, sets `0x1401CCCB5 = 1`, sets `ITS_SE_VantageSetting |= 0x10`; writes `ITS_SE_VantageSetting` |
| `0xB2` | 178 | 14 | `0x140085E43` | Gaming: no-op; AMD: `0x1401CCC84 = 0` (`"EnableARMAI..."`); Intel: if AC && `0x1401CD2F0 == 3` && `0x1401CCCBA` (SAGV), logs `"SAGV Control:current value is %d"` & if `0x1401CB6E8 != 0` calls `0x14001BB40` and clears `0x1401CB6E8 = 0`; else if `0x1401CD2F0 == 0` calls `ForeGroundChange` (`0x140075A10`) |
| `0xB3` | 179 | 15 | `0x140085F28` | `SERVICE_CONTROL_OEM_FOCUSUI_CHANGE`: if not gaming & `0x1401CC4DD == 1`, calls `0x140075910` |
| `0xB4` | 180 | 16 | `0x140085EDB` | Gaming: no-op; AMD: `0x1401CCC84 = 0` (`"EnableARMAI..."`); Intel: `SERVICE_CONTROL_OEM_AQM_BACKGROUND` -> calls `0x140076010` |
| `0xB7` | 183 | 17 | `0x140085F5F` | `SERVICE_CONTROL_OEM_Camera_Using`: sets `0x1401CD5C0 = 1`, signals `0x1401CB6C0`. **[Phase 2 excluded/redundant]** |
| `0xB8` | 184 | 18 | `0x140085FBA` | `SERVICE_CONTROL_OEM_Camera_NotUsing`: sets `0x1401CD5C0 = 0`, signals `0x1401CB6C0`. **[Phase 2 excluded/redundant]** |
| `0xB9` | 185 | 19 | `0x140086015` | `SERVICE_CONTROL_OEM_AUDIO_MIC_Using`: sets `0x1401CD5C4 = 1`, signals `0x1401CB6C0` |
| `0xBA` | 186 | 20 | `0x140086063` | `SERVICE_CONTROL_OEM_AUDIO_MIC_NotUsing`: sets `0x1401CD5C4 = 0`, signals `0x1401CB6C0` |
| `0xBB` | 187 | 21 | `0x140087459` | `PE_SpecialPowerMode |= 2`, calls BIOS WMI `0x1400196C0`, if return `0` writes `PowerSlider\PE_SpecialPowerMode` |
| `0xBC` | 188 | 22 | `0x140087491` | `PE_SpecialPowerMode &= ~2`, calls BIOS WMI `0x1400196C0(0)`, if return `0` writes `PowerSlider\PE_SpecialPowerMode` |
| `0xBD` | 189 | 23 | `0x14008750A` | `Vantage_GPUMode = 1` (`0x1401CC4C0`), writes `PowerSlider\Vantage_GPUMode`. **[Phase 2 excluded/redundant — dGPU switch]** |
| `0xBE` | 190 | 24 | `0x1400874E8` | `Vantage_GPUMode = 2`, writes `PowerSlider\Vantage_GPUMode`. **[Phase 2 excluded/redundant — dGPU switch]** |
| `0xBF` | 191 | 25 | `0x1400874C6` | `Vantage_GPUMode = 3`, writes `PowerSlider\Vantage_GPUMode`. **[Phase 2 excluded/redundant — dGPU switch]** |
| `0xC3` | 195 | 26 | `0x14008752C` | `Vantage need restore AdaptiveGraphicMode`: `Vantage_GPUMode = 3`, writes `PowerSlider\Vantage_GPUMode`. **[Phase 2 excluded/redundant — dGPU switch]** |

`ITS_SE_VantageSetting` (`0x1401CBE1C`) bitmask decoded from `0xA3`–`0xAF` and live value `1`:

- `bit 0` (`0x01`): present in live `PowerSlider\ITS_SE_VantageSetting = 1` (Energy Saver / base Vantage enable flag).
- `bit 1` (`0x02`): IEPM checked (`0xAA` sets, `0xAB`/`0xAD`/`0xAE`/`0xAF`/`0xA6` clear).
- `bit 2` (`0x04`): GEEK mode on (`0xAC` sets, `0xA3`/`0xA4`/`0xA5` clear on AC).
- `bit 3` (`0x08`): SE Max Perf checked (`0xAD` sets, `0xAE` clears).
- `bit 4` (`0x10`): SE Max Battery checked (`0xAF` sets, `0xA6` clears).

---

## 2. `ROOT\WMI` (`AI_PPM` `0x140010350`), `LENOVO_*` Classes, and DYTC IOCTLs

### 2.1 `AI_PPM` Worker (`0x140010350`)

Connects via `CoCreateInstance(CLSID_WbemLocator {4590F811-1D3A-11D0-891F-00AA004B2E24}, ..., IID_IWbemLocator {DC12A687-737F-11CF-884D-00AA004B2E24})` to namespace `ROOT\WMI` (`0x1401053C0`) with `CoSetProxyBlanket`.

**Clean-room status (`active`, `src/service/wmi_bridge.cpp`):** `ServiceMain` initializes process COM security with `CoInitializeSecurity`; `WmiBridge` subscribes asynchronously to `Lenovo_Dispatcher_Event`, `LENOVO_UTILITY_EVENT`, and `LENOVO_REPORT_STATUS_TO_DISPATCHER_EVENT`, and cancels every active sink via `IWbemServices::CancelAsyncCall` on teardown. When an optional class returns `WBEM_E_INVALID_CLASS` (`0x80041010`) or `WBEM_E_NOT_FOUND` (`0x80041002`) and at least one sibling subscription succeeds (e.g., YOGA Air 14 Ultra 83QK lacks `Lenovo_Dispatcher_Event` while exposing `util=1` and `status=1`), `WmiBridge` logs at `[INFO]` instead of `[WARN]`; if all three fail, `MonitorThread` logs `[WARN]` and exits without idling a thread or COM connection.

**Exact WQL event subscriptions:**
1. `select * from Lenovo_Dispatcher_Event` (`0x1401053F0`)
2. `select * from LENOVO_UTILITY_EVENT` (`0x140105458`)

**Properties read & `VARIANT` type check (`0x140010959..0x140010A07`):**
- `L"powerlevel"` (`0x1401054B8`)
- `L"PressTypeDataVal"` (`0x1401054D0`) — explicitly verified `vt == VT_I4 (3)` at `0x1400109FE`.

**Event ID routing (`0x140010A7B..0x140010BFB`):**
- `0x64..0x69` (100..105): stop/special callback `[this+0x58]` (and `[this+0x48]` for `0x64`).
- `0x6E..0x8C` (110..140): `AI_Mode` (`"LNV_Dispatcher [AI_Mode]: Calling ID %d "`).
- `0x50..0x59` (80..89): `PMF_Mode` (`"LNV_Dispatcher [PMF_Mode]: Calling ID %d "`).
- `0x20..0x28` (32..40): `MYH_Mode` (`"LNV_Dispatcher [MYH_Mode]: Calling ID %d "`).

### 2.2 Complete `LENOVO_*` WMI Class, Method, and Property Table

| Function VA | WMI Class (`ROOT\WMI`) | Method / Query | Input Args | Output Property & Verified `VT_*` | Present on 21VH (`phase1c_wmi_classes.json`) |
| --- | --- | --- | --- | --- | --- |
| `0x140010350` | `Lenovo_Dispatcher_Event` | WQL `select * from Lenovo_Dispatcher_Event` | — | `powerlevel` | Yes (`LENOVO_DISPATCHER_EVENT`) |
| `0x140010350` | `LENOVO_UTILITY_EVENT` | WQL `select * from LENOVO_UTILITY_EVENT` | — | `PressTypeDataVal` (`VT_I4 = 3`) | Yes |
| `0x140016490` | `LENOVO_OTHER_METHOD` | `GetFeatureValue` | `IDs` | `value` | Yes |
| `0x14001A4E0` | `LENOVO_OTHER_METHOD` | `SetFeatureValue` | `IDs`, `value` | — | Yes |
| `0x140017610` | `LENOVO_GAMEZONE_DATA` | `GetIGPUModeStatus` | — | `Data` (`VT_I4 = 3` or `VT_BOOL = 0xB`) | Yes |
| `0x14001ACA0` | `LENOVO_GAMEZONE_DATA` | `SetIGPUModeStatus` | `mode` | `Data` (`VT_I4 = 3` or `VT_BOOL = 0xB`) | Yes |
| `0x140018130` | `LENOVO_GAMEZONE_DATA` | `GetProductInfo` | — | `Data` | Yes |
| `0x14001B4C0` | `LENOVO_GAMEZONE_DATA` | `SetSmartFanMode` | `Data` | — | Yes |
| `0x140018B90` | `LENOVO_GSENSOR_DATA` | `GetFeatureValue` | `IDs` | `Data` | No (Yoga only) |
| `0x1400196C0` | `Lenovo_SetBiosSetting` / `Lenovo_SaveBiosSettings` | `SetBiosSetting` / `SaveBiosSettings` | `parameter` / none | — | Yes |
| `0x1400743E0` | `LENOVO_REPORT_DBDC_DATA` | Event/object read | — | `Counts`, `Threshold`, `CurrentLimit`, `ROS_Power` (all `VT_I4 = 3`) | Yes |
| `0x140078AB0` | `LENOVO_IGPUMODE_HDMI_METHOD` / `_EVENT` | `GetIGPUMHDMIStatus` / event | — | `HDMI_Status` / `Mode` (`0` or `1`, toggles `0x1401CC498`) | No (dGPU/HDMI mux) |
| `0x140089530` | `LENOVO_REPORT_STATUS_TO_DISPATCHER_EVENT` | Event (`TemperatureWatch`) | — | `Type` (`VT_I4 = 3`, `> 0`), `Value` (`VT_I4 = 3`) | Yes |

### 2.3 DYTC Interface (`\\.\EnergyDrv`) and Mode Mapping

All DYTC calls go through helper `0x1400096B0` (using `DeviceIoControl` with `ioctl = [this+0x70]`, 4-byte input, 4-byte output). In `active` `ThinkBookDispatcher.exe` (`src/service/power_dytc_its.hpp`), the verified IOCTL constant is `kEnergyDrvDytcIoctl = 0x8310213Cu`:

| Function VA | DYTC Command Word | Meaning |
| --- | --- | --- |
| `0x14000A250` | `0x03` | `GetFuncCap` (`ITS_FN_Capability`) |
| `0x14000A560` | `0x09` | `Get60Nit` (`ITS_60nits`) |
| `0x14000A2E0` | `0x0A` | `Get_DYTC_CMD_FUNC_CAP_EXT` |
| `0x14000AF10` | `0x0D \| (fanMode << 12) \| (1 << 16) \| (1 << 20)` | `SetFanTable` (see `0x140031FA0` mapping below) |
| `0x14000A410` | `0x0E` | `Get_DYTC_CMD_MODE_DISPATCHERFUNCTION` |
| `0x14000A4C0` | `0x0F` | `Get_DYTC_CMD_MODE_NIT_DISPATCHERTHRESHOLD` |
| `0x1400093F0` | `0xF0001 \| (mapped << 12)` | `ClearManuMode`: calls `BitSet_0A970(this, &cmd, val, startBit, endBit)` (`*cmd \|= val << startBit`) on `cmd = 1` with `(0xF, 16, 19)` and `(0, 20, 20)`, explicitly sets `cmd = 0xF0001` at `0x14000946F`, then writes `mapped` into bits `[12..15]` (`val << 12`) with map `1 -> 8`, `2 -> 6`, `3 -> 5`, `4 -> 0xF`, `5 -> 7`, `6 -> 0xB`, and sends via `0x14000BEE0` |

**`ITS_AutomaticModeSetting` -> mode lookup table at `0x14014C270` (20 entries):**
`[0, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0]`

On live 21VH (`PowerSlider`):
- `ITS_AutomaticModeSetting = 7` -> table index `7` = `3` (EPM / Extreme Performance)
- `ITS_CurrentSetting = 0` (Intelligent Cooling)
- `ITS_CurrentSettingV = 0` (Vantage UI mirror)
- `ITS_FanMode = 2` (in `PowerSlider`; `4` in `Parameters`)
- `PowerSlider = 4` (in `PowerSlider`; `2` in `Parameters`)
- `ITS_FN_Capability = 0x101A` (bits `[1, 3, 4, 12]`)
- `ITS_SE_AutoModeCapability = 0x05` (bits `[0, 2]`)
- `ITS_SE_HWCapability = 0x30` (bits `[4, 5]`)
- `ITS_HW_Capability = 0x10` (bit `4`)
- `ITS_60nits = 0x26` (38)
- `ITS_UserNits = 0x64` (100)

`ITS_Cap_09B30` (`0x140009B30`) writes `ITS_FN_Capability` (masked `& 0x30` into `rax+0x34` after writing) and `ITS_SE_AutoModeCapability` directly to `Performance\PowerSlider` via `0x14000BC10(..., bParam=1)`.

---

## 3. PowerSlider / Modern ITS & Background Monitor State Machines

### 3.1 `EcoWorkerThread` (`0x14001DD50`)

1. If Modern ITS (`Policy_ModernITS == 1`), opens `HKLM\SYSTEM\CurrentControlSet\Services\LenovoProcessManagement\Performance\PowerSlider` and queries `L"ITS_CurrentSetting"`. Otherwise opens `HKLM\SYSTEM\CurrentControlSet\Services\LITSSVC\LNBITS\IC\MMC` and queries `L"CurrentSetting"`.
2. Loops using `RegNotifyChangeKeyValue` + `WaitForSingleObject` (+ `Sleep` debounce) to re-read mode value.
3. Mode mapping logged as `"[NewITS_Status] ITS Mode Arive; (1:BSM, 3:EPM)Last Mode is %d, New mode  is %d"`:
   - `0` = Intelligent Cooling (`"-PowerModeChange: INT : %d"`)
   - `1` = Battery Saver Mode / BSM (`"EcoWorkerThread::Process hBSMChangeCallback enable,BSM"`)
   - `3` = Extreme Performance Mode / EPM (`"-PowerModeChange: EPM : %d"`)
4. Updates overlay power scheme via `0x1400233B0(L"ActiveOverlayAcPowerScheme")` / `0x1400233B0(L"ActiveOverlayDcPowerScheme")` + `PowerSetActiveScheme(nullptr, guid)` (`0x1400C54B7`, defaulting to `{381B4222-F694-41F0-9685-FF5BB260DF2E}`).
5. Sends mode change notification to `LNV_DES.exe` (`[this+0x50]`) via `0x140012E90`.

### 3.2 `UpdateITSbyPowerMode` (`0x14003F360`)

1. Acquires critical section, checks Yoga mode (`"Current mode is Yoga."`), logs `"***_ManuITSMode is %d."` (`[this+0x538]`).
2. Sets `m_hStartProcEvent` for `_ManuITSMode` in `{6, 2, 16}` (when `[this+0xEB0] == 0` for `2`) or `{7, 1}`; otherwise resets `m_hStartProcEvent`.
3. Queries current DYTC mode (`0x14000B100`). Compares fan table via `0x140031FA0` (`1..7 -> 0, 0x500, 0x600, 0x700, 0x800, 0x3000, 0x2000`); if unchanged, logs `"MLScenarioWorkerThread::UpdateITSbyPowerMode do nothing."`.
4. Otherwise calls `0x14000B100`, logs `Dispatcher 3.x _PITSMode = %d UpdateITSbyPowerMode = %d,RC = %d`, releases CS, updates PL4 (`0x14003E330`), signals `[this+0x598]` if non-null, and calls `0x140031A90`.

### 3.3 `AsyncSetModeWatch` (`0x1400727F0`)

Waits on event `0x1401CBEA0` (created in `ServiceMain`), resets it, locks CS `0x1401CC080`, pops queued items from list `0x1401CDAA8` (logs `"AsyncSetModeWatch ,list size is %d"`), unlocks CS, and invokes `0x140072440`.

### 3.4 `0x1400817B0` — OOBE Watch (NOT ITS Sync)

Monitors `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE` value `L"DefaultAccountAction"` via `RegNotifyChangeKeyValue`.

- **Clean-room status (`active`, `src/service/power_dytc_its.cpp`):** `PowerDytcIts::Start` probes `DefaultAccountAction` once synchronously at startup and spawns `OobeWatchThread` only if OOBE is currently active (`status != 0 && status != 2`). Once `DefaultAccountAction` reaches `0` or `2`, the thread exits cleanly instead of staying resident.

- **OOBE finished** (`status == 0` or `2`): clears `0x1401CCA08 = 0`, restores `0x1401CC624 = [0x1401CC628]`, calls `0x140043860`.
- **OOBE active:** calls `0x14001EB30` + `UpdateITSbyPowerMode` (`0x14003F360`), sets `0x1401CCA08 = 1`, forces `0x1401CC624 = 6`, zeroes `0x1401CC618` and `0x1401CC61C`, copies `[0x1401CD594]` -> `0x1401CCF30/34` and `[0x1401CD59C]` -> `0x1401CCF38/3C`, calls `0x14003C7D0`.

### 3.5 `YOGAModeWatch` (`0x14008A150`)

Monitors `HKLM\SOFTWARE\Lenovo\MoccaMode` via `RegNotifyChangeKeyValue`:

- `STPON`: toggles `0x1401CCF26` bit 3 (`0x08`); calls `0x14000B100` (ON) or `0x140031C30` (OFF).
- `Mode`: Laptop (clears `0x1401CCF25` bit 3 & `0x1401CCF27` bits `0..3`), `MYH_Tablet`, `MYH_Tent`, `MYH_BOOK`, `LayFlat` (sets corresponding bits in `0x1401CCF27` & `0x1401CCF25` bit 3, calls `UpdateITSbyPowerMode` `0x14003F360`).

### 3.6 Background CPU Monitors (Float Thresholds at `0x140120BE8`: `15.0, 30.0, 50.0, 60.0`)

| Function VA | Trigger | Logic & Threshold |
| --- | --- | --- |
| `CheckBackground_AQM` (`0x140072D60`) | `ForeGroundChange` (`0x140075A10`) / `Policy_DispatcherFunc` bit 22 | Iterates process map `0x1401CD9C8`, calls `OpenProcess` + `GetExitCodeProcess == STILL_ACTIVE (0x103)`, computes CPU delta via `0x14000FAD0`, updates map `0x1401CD8E8`, accumulates total CPU float into `0x1401CD5E4` |
| `CheckBackground_APMBench` (`0x140072A20`) | `Policy_BenchWA & 0x20` OR `Policy_DispatcherFunc` bit 14 OR new bit 25 (`0x140072027..0x140072050`, `0x140075C5D..0x140075C7F`) | Compares `0x1401CD5DC > 50.0%`, writes bit 5 of `0x1401CCF25` |
| `CheckBackground_DCC` (`0x1400730B0`) | `0x1401CCF25` / foreground & AQM background change (`0x140075C28`, `0x1400761B4`) | Compares `0x1401CD5E8 > 15.0%`, writes bit 6 of `0x1401CCF25`; when `zwbackground` active (`0x1401CC4B1`), levels `<=30 -> 0`, `(30, 60] -> 1`, `>60 -> 2` |

### 3.7 Verified Registry Write-Backs

Helper `RegWrite_236C0(const char* name, uint32_t value, bool bParameters)`: `bParameters == true` writes `HKLM\...\Parameters`, `false` writes `HKLM\...\Performance\PowerSlider`.

| Registry Value | Subkey | Writer Function(s) |
| --- | --- | --- |
| `ITS_SE_VantageSetting` | `Performance\PowerSlider` | `HandlerEx` (`0xA6`, `0xAA`, `0xAB`, `0xAD`, `0xAE`, `0xAF`), EnergySaver handler (`0x140086C20`) |
| `PE_SpecialPowerMode` | `Performance\PowerSlider` | `HandlerEx` (`0x0E` logon `0x140085560`, `0xBB` `0x140087486`, `0xBC` `0x1400874BB`) |
| `Vantage_GPUMode` | `Performance\PowerSlider` | `HandlerEx` (`0xBD`, `0xBE`, `0xBF`, `0xC3`) — **Phase 2 excluded** |
| `ITS_FN_Capability`, `ITS_SE_AutoModeCapability` | `Performance\PowerSlider` | `ITS_Cap_09B30` (`0x140009F12`, `0x140009F45`) |
| `Policy_BSMSetBright` | `Parameters` | `RegistryLoader` (`0x14007D96C`, default `1` when missing and flag `[rsp+51h]` set) |
| `Policy_DispatcherFunc` | `Parameters` | `RegistryLoader` (`0x14007CE48`, `0x14007CEA6`) |
| `Policy_DYTCTest` | `Parameters` | `RegistryLoader` (`0x14007CF50`, sets bit 30 when `Policy_EnableDGPUPlug_Flag != 0`) |
| `Policy_FNSyncPowerMode` | `Parameters` | `RegistryLoader` (`0x14007D1BB`, `0x14007D486`, `0x14007D672` — writes `1` when `Policy_DispatcherFunc` bit 21 set) |
| `Policy_EnableSAGV` | `Parameters` | `RegistryLoader` (`0x14007E18F` — writes inverted `Policy_EnableFunc` bit 18) |
| `Policy_BenchWA` | `Parameters` | `RegistryLoader` (`0x14007CADA` — writes `old \| 0x100008` when missing) |
| `@<app>.exe` (`REG_QWORD`) | `Performance` | `AtExe_84360` -> `Write_APPList_QWORD` (`0x140022DF0`, `REG_QWORD = 0x0B`) — **Phase 2 excluded (NVAPI)** |

---

## 4. `Policy_*` Bitmasks & Active Configuration on 21VH

### 4.1 `Policy_DispatcherFunc` (`0x0520D511` = `86037777` on 21VH)

Stored into `0x1401CCF64` (legacy DWORD) and `0x1401CCF6C` (new DWORD) at `0x14007CE5A..0x14007CE91`. Note: several call sites OR a legacy bit in `0x1401CCF64` with a remapped higher bit in `0x1401CCF6C` (noted below).

Bits set in `0x0520D511`: **`[0, 4, 8, 10, 12, 14, 15, 21, 24, 26]`**.

| Bit | Mask | 21VH | Xref VA(s) | Exact Behavior | Phase 2 (21VH) |
| ---: | --- | --- | --- | --- | --- |
| 0 | `0x00000001` | **1** | `0x14007CF71`, `0x140086E91` | Master enable (`"GetDispatcherFunc success."`); also gates `SetEvent(0x1401CC9D0)` on `0xA4` (BSM) | **ACTIVE** |
| 4 | `0x00000010` | **1** | `0x14007CF8F`, `0x14007F3C6`, `0x14007D260` | `_Policy_DisablePPM` -> `0x1401CCCBB` | **ACTIVE** |
| 5 | `0x00000020` | 0 | `0x14007CFB0`, `0x14007CFE2`, `0x14007D330` | `AQM2STD` CPU/GPU threshold (`Policy_CPUTHConfigTest` bits `4..7` * 10 -> `0x1401CC5FC`, bits `12..15` * 10 -> `0x1401CC600`) | Inactive |
| 6 | `0x00000040` | 0 | `0x14007D018`, `0x14007D36A` | `ITSLatency_ms_Threshold` (`Policy_CPUTHConfigTest` bits `8..11` * 100) | Inactive |
| 8 | `0x00000100` | **1** | `0x14007D0C0` | Sets `Policy_BenchWA` bit 13 (`0x2000`, `0x1401CC458`) — MobileMark detection | **ACTIVE** |
| 9 | `0x00000200` | 0 | `0x14007D124` | Sets `0x1401CCCBC` | Inactive |
| 10 | `0x00000400` | **1** | `0x14007D175`, `0x14008256C`, `0x1400825F8` | Sets `0x1401CCCBD = 1` & `0x1401CC8D5 = 1`; new map checks `0x1401CCF6C` bit 21. Forces `Policy_EnableFunc` bit 15 (`0x80` at `0x1401CCF19`), blocks IEPM/MaxPerf check | **ACTIVE** |
| 11 | `0x00000800` | 0 | `0x14007D1D9`, `0x14007D4A8` | `BootUpDelay` 60 s (`0x1401CCB68 = 0x3C`) | Inactive |
| 12 | `0x00001000` | **1** | `0x140075A2E`, `0x14007D639` | Mouse/FG handler (new map checks `0x1401CCF6C` bit 23); clears `0x1401CD674 = 0` | **ACTIVE** |
| 14 | `0x00004000` | **1** | `0x140072030`, `0x140075C5F`, `0x140083D19` | Enables `CheckBackground_APMBench` (new map checks `0x1401CCF6C` bit 25) | **ACTIVE** |
| 15 | `0x00008000` | **1** | `0x14007D0F3` | Sets `Policy_BenchWA` bits `5..6` (`0x60`) in `0x1401CC458` | **ACTIVE** |
| 16..19 | `0x000F0000` | 0 | `0x14007D03D`, `0x14007D281` | If nibble `!= 0`, sets `0x1401CCCBE = 1` | Inactive |
| 21 | `0x00200000` | **1** | `0x14007D1A4`, `0x1400883A3` | Writes `Policy_FNSyncPowerMode = 1`, sets `Policy_BenchWA` bit 23 (`0x800000`) | **ACTIVE** |
| 22 | `0x00400000` | 0 | `0x140071F7A` | Enables `CheckBackground_AQM` (`0x140072D60`) | Inactive |
| 24..25 | `0x03000000` | **1** (bit 24) | `0x14007D0A0` | If 2-bit field `> 0`, sets `0x1401CCCBA = 1` (`_Policy_EnableSAGV`) | **ACTIVE** |
| 26 | `0x04000000` | **1** | *(none)* | **Unreferenced in this `LNVDispatcherService.exe` build** (0 shift/mask xrefs) | Reserved / No-op |
| 27 | `0x08000000` | 0 | `0x14007D05D` | Sets `0x1401CC4FE` | Inactive |
| 28 | `0x10000000` | 0 | `0x14007D145` | Sets `0x1401CCCC9 = 1` | Inactive |
| 29 | `0x20000000` | 0 | `0x14007D15D` | Sets `0x1401CCCCA = 1` | Inactive |
| 30 | `0x40000000` | 0 | `0x14007D074`, `0x14007D7E1` | `_Policy_EnableDGPUPlug` (`0x1401CC4FF`) | **EXCLUDED (NVIDIA/dGPU)** |
| 31 | `0x80000000` | 0 | *(override block)* | Appears only with `Policy_DYTCTest` override | Inactive |

### 4.2 `Policy_EnableFunc` (`0x00100540` on 21VH)

Stored byte-wise at `0x1401CCF18` (b0), `0x1401CCF19` (b1), `0x1401CCF1A` (b2), `0x1401CCF1B` (b3). Hardcoded BIOS-DB literal `0x100540` is written at `0x14009856C` (and `0x100940` at `0x140097D13`). Before reading, `0x14007E010..0x14007E070` sets default bits `0` and `8` (`0x0101`, clearing `1..5`).

Bits set in `0x00100540`: **`[6, 8, 10, 20]`**.

| Byte / Overall Bit | Mask | 21VH | Xref VA(s) | Exact Behavior | Phase 2 (21VH) |
| --- | --- | --- | --- | --- | --- |
| `b0` bit 2 (bit 2) | `0x00000004` | 0 | `0x14007239B`, `0x140075FE7` | Sets `0x1401CD5AC = 1` | Inactive |
| `b0` bit 6 (bit 6) | `0x00000040` | **1** | `0x140075F3E` | SAGV Control branch inside `ForeGroundChange` (`0x140075A10`) | **ACTIVE** |
| `b0` bit 7 (bit 7) | `0x00000080` | 0 | `0x1400721FF` | `not turbo to APM` gate for app categories `<=1` or `5` | Inactive |
| `b1` bit 0 (bit 8) | `0x00000100` | **1** | `0x14007E3D4`, `0x140075CF2`, `0x140075E34` | `Policy_EnableDCCOPSTControl` (logged at `0x14007E3E3`) | **ACTIVE** |
| `b1` bit 2 (bit 10) | `0x00000400` | **1** | `0x140072280` | `DisableG1G2APPLongEPP_FREQUENCY` gate (`turboSec==0 \|\| AC`, cat `<=1 \|\| 5`) | **ACTIVE** |
| `b1` bit 3 (bit 11) | `0x00000800` | 0 | `0x14007E139..0x14007E14D`, `0x140071155`, `0x140075ABD`, `0x1400882B7` | `Policy_SendFGAPPInfo2AIChip` (forced `1` if `0x1401CB77A != 0`) | Inactive |
| `b1` bit 6 (bit 14) | `0x00004000` | 0 | `0x14007E0A4` | AIGC flag (logged at `0x14007E111`) | Inactive |
| `b1` bit 7 (bit 15) | `0x00008000` | 0* | `0x14007E11E..0x14007E133`, `0x14007E1A3` | `Policy_DynamicTurbo` (*forced `1` at runtime by `0x1401CCCBD == 1`, i.e., `Policy_DispatcherFunc` bit 10!) | **ACTIVE (forced)** |
| `b2` bit 0 (bit 16) | `0x00010000` | 0 | `0x14007E197` | `Policy_ZipTurbo` | Inactive |
| `b2` bit 2 (bit 18) | `0x00040000` | 0 | `0x14007E156..0x14007E18F` | Inverted and written back to `Parameters\Policy_EnableSAGV` (`0 -> 1`) | **ACTIVE (writes `1`)** |
| `b2` bit 4 (bit 20) | `0x00100000` | **1** | *(none)* | **Unreferenced in this build** (0 xrefs to `0x1401CCF1A` bit 4; present only in hardcoded `0x100540` / `0x100940` literals) | Reserved / No-op |
| `b2` bit 5 (bit 21) | `0x00200000` | 0 | `0x1400826F4`, `0x140070F80`, `0x1400714E4` | Pins `ms-teams` / `msedge` to `LitteleCoreMask` (`0x140150488`) when `platformId == 0x35` | Inactive |
| `b3` (bits 24..31) | `0xFF000000` | 0 | *(none)* | 0 xrefs in entire `.text` | Unused |

### 4.3 All Other `Policy_*` Keys (21VH Values)

| Key | 21VH Value | Loader / Use | Phase 2 Status |
| --- | --- | --- | --- |
| `Policy_NotRuninAC` | `0x01000101` | `0x14007DF93`: 4 bytes = `_Policy_NotRuninAC=1`, `_Policy_NotSetEPPinAC=1`, `_Policy_NotTurboinAC=0`, `Policy_NotKeepIEPM=1` | **ACTIVE** |
| `Policy_DynamicPLx` | `0x0C` (12) | `0x14007F0E6..0x14007F171`: loader explicitly handles `1`, `3`, `4` (`0x1401CC48F`, `0x1401CC49A`, `0x1401CC49C`, `0x1401CDA18`, `[0x1401CC070+0x14]=1`). Value `12` skips `1`/`3`/`4` — see `spec-ipf-focus.md` for PLx/IPF semantics | **ACTIVE (see `spec-ipf-focus.md`)** |
| `Policy_ModernITS` | `1` | `0x14008095F`: sets `0x1401CCCB0 = 1`, `0x1401CDA1E = 1` (selects `Performance\PowerSlider` in `EcoWorkerThread`) | **ACTIVE** |
| `Policy_FNSyncPowerMode` | `1` | `0x14007E95C`: `1` sets `0x1401CDA19=1, 0x1401CCCB1=1, 0x1401CC8B9=1, 0x1401CCCB2=0, 0x1401CC8D3=1`; `2` sets `CDA19/CCCB1=1` (+ `CDA1A/CCCB2`) | **ACTIVE** |
| `Policy_NotifyBIOS` | `1` | `0x14007DAA7`: `0x1401CC4AC = (val != 0)` (gates `EnableDispatcherActive` on logon `0x0E`) | **ACTIVE** |
| `Policy_PLxSetMode` | `0x00010001` | `0x14007E3F8`: two `uint16_t` (`low = 1`, `high = 1`) | **ACTIVE** |
| `Policy_BenchWA` | `0x00008242` | `0x14007CA9F` (if missing, ORs `0x100008`). Active bits in `0x8242`: `[1, 6, 9, 15]`; runtime OR adds bit 13 (`0x2000`, MobileMark) and bit 23 (`0x800000`) from `Policy_DispatcherFunc`, bits `5..6` (`0x60`) from bit 15. Bit 15 (`0x8000`) triggers `SetAff_0F300` + EcoQoS at `0x140084111`. Bit 5 (`0x20`) gates `CheckBackground_APMBench` at `0x140072027` | **ACTIVE** |
| `Policy_EPPTurbo` | `0x15045F5F` | `Performance\PowerSlider` only; loaded at `0x14007208D` into `0x1401CCF0C` using exact `!*.exe` 32-bit format (Section 5.1): `n0=150, n1=50, n2=150, n3=50, sec=4, cat=5, b28=1, b29=0, sagv=0` | **ACTIVE** |
| `Policy_CPPC` | `"50:80;50:72;50:72;40:60;40:50;40:50;30:50;30:50"` | Passed to `0x140023B20` at `0x14007C8F8` (8 pairs; see `spec-ipf-focus.md`) | Read-only string |
| `Policy_CFQC` | `"0:20;0:20;0:25;0:25;0:25;0:35;0:35;0:50;"` | Passed to `0x140023B20` at `0x14007C914` | Read-only string |
| `Policy_CFQC1` | `"0:20;0:25;0:25;0:25;0:25;0:45;0:60;0:60;"` | Passed to `0x140023B20` at `0x14007C930` | Read-only string |
| `Policy_PowerBucket` | `"0:15;10:30;25:45;38:50;40:70;60:80;70:100;"` | 7 pairs in reg; `spec-ipf-focus.md` documents loader reads 12 `uint32_t` (6 pairs), truncating the 7th pair | Active (see `spec-ipf-focus.md`) |
| `Policy_DisableDCTurbo` | `1` | `0x14007D999`: sets `0x1401CCCB7 = 1` (disables APM turbo on DC at `0x1400722F4`) | **ACTIVE** |
| `Policy_DisablePLx` | `1` | Parameters & PowerSlider | **ACTIVE** |
| `Policy_DisablePPMCtrl` | `0` | Disabled | Inactive |
| `Policy_EnableSAGV` | `1` | Overwritten by inverted `Policy_EnableFunc` bit 18 at `0x14007E18F` | **ACTIVE** |
| `Policy_Mouse` | `1` | Parameters & PowerSlider | **ACTIVE** |
| `Policy_NamedPipe` | `1` | `0x14007DF48`: sets `0x1401CBD98 = 1` (enables `041978ea` pipe; see `spec-ipc-des.md`) | **ACTIVE** |
| `Policy_Send2ServOption` | `1` | Enables `576a0c` RPC client path in `LNV_DES.exe` (`spec-ipc-des.md`) | **ACTIVE** |
| `Policy_SWOEMV` | `3` | OEMV broadcast option (`0x140012BD3` command `0x1005`) | **ACTIVE** |
| `Policy_Override` | `3` | Parameters & PowerSlider | **ACTIVE** |
| `Policy_PerformanceFunc` | `0x101` | Bits `[0, 8]` | **ACTIVE** |
| `Policy_SMBOption` | `0x10101` | Bits `[0, 8, 16]` | **ACTIVE** |
| `Policy_Special_ZwFile` | `1` | ZW file handling flag | **ACTIVE** |
| `Policy_TurboTime` | `0x08080808` | 4 packed bytes (8 s each) | **ACTIVE** |
| `Policy_TurboValue` | `0x14` (20) | Default turbo value | **ACTIVE** |
| `Policy_ACDC` / `Policy_ACDCTag` | `0` / `1` | AC/DC policy & last tag | **ACTIVE** |
| `Policy_AIEngine` | `0` | AI engine disabled | Inactive |
| `Policy_BSMSetBright` | `0` | `0x14007D913`: BSM brightness adjust disabled | Inactive |
| `Policy_BU` | `3` | `Parameters` only | **ACTIVE** |
| `Policy_ThermalMode` | `0` | Disabled | Inactive |
| `Policy_SEWork` | `0` | Disabled | Inactive |
| `Vantage_DefaultMode` | `3` | EPM default | **ACTIVE** |
| `Policy_DGPUAPI` | `1` | dGPU API toggle | **EXCLUDED (Phase 2 — NVIDIA/dGPU)** |
| `Policy_DGPUControlMode` | `1` | `Parameters` only | **EXCLUDED (Phase 2 — NVIDIA/dGPU)** |
| `Policy_GPUOCStatus` | `0` | GPU OC status | **EXCLUDED (Phase 2 — NVIDIA/dGPU)** |
| `Policy_EnableDGPUPlug_Flag` | *(absent)* | `0x14007CEB5` / `0x14007D4E0` | **EXCLUDED (Phase 2 — NVIDIA/dGPU)** |

### 4.4 Retired Paths in `ThinkBookDispatcher.exe`

The following legacy, dGPU, and unrelated paths are `retired` in `ThinkBookDispatcher.exe` (not implemented):

- **NVIDIA / dGPU / NVAPI / nvlddmkm / nvml:** `AtExe_84360` (`0x140084360`, NVAPI GPU enumeration & `@<app>.exe` QWORD write-back), `Policy_DispatcherFunc` bit 30 (`_Policy_EnableDGPUPlug`), `Policy_EnableDGPUPlug_Flag`, `Policy_DGPUAPI`, `Policy_DGPUControlMode`, `Policy_GPUOCStatus`, `HandlerEx` opcodes `0xBD`/`0xBE`/`0xBF`/`0xC3` (`Vantage_GPUMode`), `LENOVO_IGPUMODE_HDMI_METHOD`/`_EVENT` (`0x140078AB0`), `@*.exe` `0x00001000` dGPU monitor tracking & `0x00002000` active dGPU flag.
- **Camera opcodes:** `HandlerEx` `0xB7` (`SERVICE_CONTROL_OEM_Camera_Using`) and `0xB8` (`SERVICE_CONTROL_OEM_Camera_NotUsing`).
- **PresentMon (`Lenovo.Event.dll`):** already stubbed out in `LNVDispatcherService.exe` (see `spec-ipf-focus.md`).
- **AMD / ARM / Yoga-only paths:** `0x1401CC74B` (AMD), `0x1401CC48E` (ARM), `LENOVO_GSENSOR_DATA` (`0x140018B90`), `YOGAModeWatch` (`0x14008A150`).

---

## 5. `!*.exe` / `@*.exe` Bitfields, EcoQoS, CPU Affinity, and `Performance` Subkeys

### 5.1 Complete 32-Bit `!*.exe` (and `Policy_EPPTurbo`) Bitfield Layout

Verified directly from `UpdateVariable_EPPTurbo` (`0x140043340..0x14004383F`), `0x14003C910..0x14003C9CA`, `0x1400720D4..0x140072340`, and `0x14008323A..0x140083245`.

```cpp
#pragma once
#include <cstdint>

namespace lnv::policy {

struct AppRuleWord {
    uint32_t raw;

    // Nibbles 0..3 are scaled by 10. Value 0xF yields 150 (>100 = ignore/default).
    constexpr uint32_t eppIdleOrBase0() const noexcept { return (raw & 0xFu) * 10u; }         // -> [this+0xAF8], r8d when timer==0
    constexpr uint32_t eppIdleOrBase1() const noexcept { return ((raw >> 4) & 0xFu) * 10u; }  // -> [this+0xAF0], edx when timer==0
    constexpr uint32_t eppTurbo0()      const noexcept { return ((raw >> 8) & 0xFu) * 10u; }  // -> [this+0xAFC], r8d when timer!=0
    constexpr uint32_t eppTurbo1()      const noexcept { return ((raw >> 12) & 0xFu) * 10u; } // -> [this+0xAF4], edx when timer!=0 (0x50 => "APPTurbo_EPP_DC_Turbo is 80.")

    constexpr uint8_t  turboSeconds()   const noexcept { return static_cast<uint8_t>((raw >> 16) & 0xFFu); }
    constexpr uint8_t  appCategory()    const noexcept { return static_cast<uint8_t>((raw >> 24) & 0x0Fu); }
    constexpr bool     noTurboToApm()   const noexcept { return ((raw >> 28) & 1u) != 0; }
    constexpr bool     openByUserHint() const noexcept { return ((raw >> 29) & 1u) != 0; }
    constexpr uint8_t  sagvIndex()      const noexcept { return static_cast<uint8_t>((raw >> 30) & 0x03u); }

    // Lookup table at 0x14014C5A0: {0, 3, 4, -1}
    constexpr int32_t  sagvValue() const noexcept {
        constexpr int32_t kSagvTable[4] = {0, 3, 4, -1};
        return kSagvTable[sagvIndex()];
    }
};

// Note: 0x14003C7C0 (called with [AF0/AF8] when timer==0 and [AF4/AFC] when timer!=0)
// is literally a 4-instruction ret stub in this LNVDispatcherService.exe build.

} // namespace lnv::policy
```

**Category values observed (`bits 24..27`):** `1` = office/browser/IM/media/pre-launch, `2` = 3DMark/games/benchmark, `3` = DCC/CAD/IDE/AI creative, `5` = special shell/utility/system (`Policy_EPPTurbo`, `explorer.exe`, `browser.exe`, `WindowsTerminal.exe`, `WinStore.App.exe`, `Taskmgr.exe`, `HWiNFO64.exe`, `msedgewebview2.exe`, etc.).

**Bit 28 (`0x10000000`):** At `0x140072305`, clears `0x1401CCCB9 = 0` (`"UpdateVariable_EPPTurbo,not turbo to APM."`).

**Bit 29 (`0x20000000`):** Present on `!msedge.exe`, `!slbrowser.exe`, `!qqlive.exe`, `!CapCut.exe`, `!JianyingPro.exe`, `!VEDetector.exe`, `!Chrome.exe` (open-by-user / parent `explorer.exe` hint; `0x140082A02..0x140082AE9` checks `explorer.exe` parent specifically for `ironcad` / `cdraft_m`).

**All 28 Distinct `!*.exe` DWORDs in `Parameters` (total = 190 entries):**

| DWORD | Cnt | n0 | n1 | n2 | n3 | Sec | Cat | b28 | b29 | SAGV (`idx->val`) | Representative Entries |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| `0x01025F5F` | 6 | 150 | 50 | 150 | 50 | 2 | 1 | 0 | 0 | `0 -> 0` | `!OneDrive.exe`, `!cloudmusic_reporter.exe`, `!olk.exe`, `!outlook.exe` (+2) |
| `0x01045F6F` | 1 | 150 | 60 | 150 | 50 | 4 | 1 | 0 | 0 | `0 -> 0` | `!SecHealthUI.exe` |
| `0x01045F8F` | 31 | 150 | 80 | 150 | 50 | 4 | 1 | 0 | 0 | `0 -> 0` | `!2345picviewer`, `!POWERPNT.exe`, `!QQ.exe`, `!QyClient.exe` (+27) |
| `0x01050F4F` | 4 | 150 | 40 | 150 | 0 | 5 | 1 | 0 | 0 | `0 -> 0` | `!7zfm.exe`, `!7zg.exe`, `!WinRAR.exe`, `!bandizip.exe` |
| `0x01055F7F` | 1 | 150 | 70 | 150 | 50 | 5 | 1 | 0 | 0 | `0 -> 0` | `!mgtv.exe` |
| `0x01084F7F` | 1 | 150 | 70 | 150 | 40 | 8 | 1 | 0 | 0 | `0 -> 0` | `!Teams.exe` |
| `0x01085F7F` | 1 | 150 | 70 | 150 | 50 | 8 | 1 | 0 | 0 | `0 -> 0` | `!ms-teams.exe` |
| `0x02002F4F` | 56 | 150 | 40 | 150 | 20 | 0 | 2 | 0 | 0 | `0 -> 0` | `!3DMarkAMDFSR.exe`, `!3DMarkCPUProfile.exe`, `!3DMarkDXRFeatureTest.exe`, `!3DMarkIntelXeSS.exe` (+52) |
| `0x021E2F4F` | 2 | 150 | 40 | 150 | 20 | 30 | 2 | 0 | 0 | `0 -> 0` | `!steam.exe`, `!wegame.exe` |
| `0x030F0F4F` | 34 | 150 | 40 | 150 | 0 | 15 | 3 | 0 | 0 | `0 -> 0` | `!3dsmax.exe`, `!Adobe Audition.exe`, `!Cinema 4D.exe`, `!Code.exe` (+30) |
| `0x05025F5F` | 8 | 150 | 50 | 150 | 50 | 2 | 5 | 0 | 0 | `0 -> 0` | `!Au_.exe`, `!FanView.exe`, `!HWiNFO64.exe`, `!Notepad.exe` (+4) |
| `0x05055F5F` | 1 | 150 | 50 | 150 | 50 | 5 | 5 | 0 | 0 | `0 -> 0` | `!browser.exe` |
| `0x11005F7F` | 3 | 150 | 70 | 150 | 50 | 0 | 1 | 1 | 0 | `0 -> 0` | `!MobileMark 25.exe`, `!batteryMonitor.exe`, `!pwrtest64_10.exe` |
| `0x11025F5F` | 1 | 150 | 50 | 150 | 50 | 2 | 1 | 1 | 0 | `0 -> 0` | `!excel.exe` |
| `0x11045F8F` | 6 | 150 | 80 | 150 | 50 | 4 | 1 | 1 | 0 | `0 -> 0` | `!WinWord.exe`, `!dingtalk.exe`, `!mailmaster.exe`, `!photosapp.exe` (+2) |
| `0x11055F7F` | 1 | 150 | 70 | 150 | 50 | 5 | 1 | 1 | 0 | `0 -> 0` | `!msteams.exe` |
| `0x15006F6F` | 2 | 150 | 60 | 150 | 60 | 0 | 5 | 1 | 0 | `0 -> 0` | `!XLSmartUtils.exe`, `!msedgewebview2.exe` |
| `0x15024F5F` | 3 | 150 | 50 | 150 | 40 | 2 | 5 | 1 | 0 | `0 -> 0` | `!WindowsTerminal.exe`, `!startV20230825.exe`, `!ux_wu20230616.exe` |
| `0x15045F5F` | 1 | 150 | 50 | 150 | 50 | 4 | 5 | 1 | 0 | `0 -> 0` | `!explorer.exe` (matches `PowerSlider\Policy_EPPTurbo`) |
| `0x150F5F5F` | 1 | 150 | 50 | 150 | 50 | 15 | 5 | 1 | 0 | `0 -> 0` | `!WinStore.App.exe` |
| `0x21045F8F` | 2 | 150 | 80 | 150 | 50 | 4 | 1 | 0 | 1 | `0 -> 0` | `!msedge.exe`, `!slbrowser.exe` |
| `0x21055F7F` | 1 | 150 | 70 | 150 | 50 | 5 | 1 | 0 | 1 | `0 -> 0` | `!qqlive.exe` |
| `0x230F0F4F` | 3 | 150 | 40 | 150 | 0 | 15 | 3 | 0 | 1 | `0 -> 0` | `!CapCut.exe`, `!JianyingPro.exe`, `!VEDetector.exe` |
| `0x31045F8F` | 1 | 150 | 80 | 150 | 50 | 4 | 1 | 1 | 1 | `0 -> 0` | `!Chrome.exe` |
| `0x42002F4F` | 13 | 150 | 40 | 150 | 20 | 0 | 2 | 0 | 0 | `1 -> 3` | `!3DMark.exe`, `!3DMarkICFDemo.exe`, `!3DMarkICFWorkload.exe`, `!3DMarkSolarBay.exe` (+9) |
| `0x430F0F4F` | 4 | 150 | 40 | 150 | 0 | 15 | 3 | 0 | 0 | `1 -> 3` | `!AINow.WinUI.exe`, `!Adobe Premiere Pro.exe`, `!CreatorZoneUI.exe`, `!Lenovo AINow.exe` |
| `0x43190F4F` | 1 | 150 | 40 | 150 | 0 | 25 | 3 | 0 | 0 | `1 -> 3` | `!AfterFX.exe` |
| `0x830F0F4F` | 1 | 150 | 40 | 150 | 0 | 15 | 3 | 0 | 0 | `2 -> 4` | `!Photoshop.exe` |

### 5.2 `@*.exe` Entries (Read by `Read_REG_WhiteList` `0x140021680` from `Performance`)

| Value | Count (`Parameters`) | Count (`Performance`) | Runtime Map / Meaning | Phase 2 (21VH) |
| --- | ---: | ---: | --- | --- |
| `0x00000100` | 116 | 117 (+`@vedetector.exe`) | Set `0x1401CDAF8`: force-iGPU / OS-app / blacklist (`"[dGPU]Skip OS app and Blacklist: %ls (PID: %d)"` at `0x1400847CC`) | Excluded (dGPU path) |
| `0x00001000` | 6 | 6 | Map `0x1401CC050` / `0x1401CC428`: `gpumon.exe`, `gpumoncmd.exe`, `mmc.exe`, `nvcplui.exe`, `nvidia app.exe`, `taskmgr.exe` (`"ProcessTurboModel,GPUType %d"` reads bits `12..15` at `0x1400829EA`) | Excluded (dGPU monitor) |
| `0x00002000` | 0 (runtime) | 0 (runtime) | Written by NVAPI `AtExe_84360` (`0x140084CC5`) as `REG_QWORD` via `Write_APPList_QWORD` (`0x140022DF0`) when dGPU usage `> 1.0` (`0x140120BE0`) | Excluded (NVAPI) |

### 5.3 Process Priority & EcoQoS (`SetPrioEco_0EFB0` `0x14000EFB0`, `SetAff_0F300` `0x14000F300`)

Triggered **solely** from `ProcCreateExitManage` (`0x140084111..0x140084136`) when `Policy_BenchWA & 0x8000` is set (and no antivirus process matched at `0x1400840F8`).

1. `OpenProcess(PROCESS_SET_INFORMATION | PROCESS_SET_QUOTA /* 0x300 */, FALSE, pid)` (`0x14000F321`).
2. `SetProcessAffinityMask(hProc, *(uint32_t*)0x1401CC450)` (`0x14000F346`).
3. Calls `SetPrioEco_0EFB0(hProc, pid)`:
   - `SetPriorityClass(hProc, IDLE_PRIORITY_CLASS /* 0x40 */)` (`0x14000EFE0`).
   - `SetProcessInformation(hProc, ProcessPowerThrottling /* 4 */, {Version=1, ControlMask=1, StateMask=1}, 12)` (`PROCESS_POWER_THROTTLING_EXECUTION_SPEED`, `0x14000F018..0x14000F045`).
   - Verifies via `NtQueryInformationProcess(hProc, 0x4D /* ProcessPowerThrottlingState */, buf, 12, nullptr)` (`0x14000F084`); checks `buf.ControlMask == 1`.

### 5.4 Hybrid CPU Core Topology Detection & Affinity Pinning

- **Topology helper (`0x14000ED10` + `0x14000F3B0`):**
  1. Calls `GetLogicalProcessorInformationEx(RelationProcessorCore /* 0 */, nullptr, &len)`, expects `ERROR_INSUFFICIENT_BUFFER (0x7A)`, allocates with `LocalAlloc`, calls again.
  2. Iterates each `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` record and `GroupCount` (`+0x1E`):
     - If `EfficiencyClass` (`+0x09`) `== 1`: adds bit `1u << idx` to `BigCoreMask` (`0x140150490`).
     - Else: adds bit `1u << idx` to `LitteleCore` (`0x140150488`) *(vendor typo preserved)*.
  3. Loops `i = 31` down to `0` (`0x14000F4FF..0x14000F5FA`): collects the highest 2 logical CPUs present in `LitteleCore` (with `i < count`) into `MaskLast2LitteleCoreMask` (`0x14015048C`).
  4. Logs `"LitteleCore 0x%x,BigCoreMask 0x%x,MaskLast2LitteleCoreMask 0x%x"`.
- **Clean-room status (`active`, `src/service/config_policy.cpp`):** `DetectHybridCpuTopology()` scans Group 0 `RelationProcessorCore` `EfficiencyClass` values (`minEff`..`maxEff`). Homogeneous CPUs (`minEff == maxEff`, e.g., AMD Ryzen) set `isHybrid = false` and `bigCoreMask = allGroup0Mask`. Both 2-tier Intel (P/E) and 3-tier Intel Core Ultra (LP-E/E/P) assign `eff == maxEff` to `bigCoreMask` and `eff < maxEff` to `littleCoreMask`, picking the highest 2 logical CPUs in `littleCoreMask` for `last2LittleCoreMask`.
- **`ms-teams` / `msedge` affinity pin (`0x1400826F1..0x140082955`):**
  - Path A: if `Policy_EnableFunc` bit 21 (`0x200000`) && `platformId == 0x35` && `!0x1401CC0AA` && `!0x1401CC569`, calls `0x14000F2A0(pid, LitteleCoreMask)`.
  - Path B: if `0x1401CD604 == 1` && `platformId == 1`, calls `0x14000F2A0(pid, LitteleCoreMask)`.
- **`ironcad` / `cdraft_m` affinity pin (`0x140088B80` process, `0x140088DC0` thread):**
  - Triggered when parent process name contains `explorer.exe` (`0x140082A02..0x140082BF3`).
  - Uses hardcoded `intellittleCoreMask = 0x3` (cores 0 & 1) and `AMDlittleCoreMask = 0x404`.
  - **Vendor log bug at `0x140088CB7`:** AMD branch passes `0x404` (`[rsp+0x58]`) to `SetProcessAffinityMask`, then logs `0x3` (`[rsp+0x50]`) in `"AMDlittleCoreMask: 0x%X"`.
  - Thread helper `0x140088DC0` enumerates threads via `CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD = 4, 0)`, opens matching PID threads with `THREAD_SET_INFORMATION | THREAD_QUERY_INFORMATION (0x60)`, calls `SetThreadAffinityMask`.

### 5.5 Registry Subkey Diff: `Parameters` vs `Performance` vs `Performance\PowerSlider`

Verified counts from `historical` local capture snapshot `backups\LenovoProcessManagement.reg` (gitignored):

| Subkey | Total Values | Non-exe Keys | `!*.exe` | `@*.exe` |
| --- | ---: | ---: | ---: | ---: |
| `Parameters` | **359** | 47 | 190 (28 distinct DWORDs) | 122 (`116` of `0x100`, `6` of `0x1000`) |
| `Performance` | **315** | 0 | 192 (+`!XLSmartUI.exe = 0x430F0F4F`, +`!benchmark-launcher.exe = 0x030F0F4F`) | 123 (+`@vedetector.exe = 0x00000100`) |
| `Performance\PowerSlider` | **64** | 64 | 0 | 0 |

**`Parameters` vs `Performance\PowerSlider` differences:**
- **4 shared keys with different values:** `ITS_AutomaticModeSetting` (`4` vs `7`), `ITS_FanMode` (`4` vs `2`), `PowerSlider` (`2` vs `4`), `Project_Version` (`0x6F` vs `0x6D`).
- **3 `Parameters`-only keys (absent from `PowerSlider`):** `CurrentVersion = 0xC80`, `Policy_BU = 3`, `Policy_DGPUControlMode = 1`.
- **20 `PowerSlider`-only keys (absent from `Parameters`):** `AIGC_Priority = 2`, `ITS_CurrentSetting = 0`, `ITS_CurrentSettingV = 0`, `ITS_HW_Capability = 0x10`, `ITS_SE_AutoModeCapability = 5`, `ITS_SE_CurrentScenario = 0`, `ITS_SE_HWCapability = 0x30`, `ITS_SE_Scenario_0..6 = 0` (7 keys), `ITS_SE_VantageSetting = 1`, `ITS_UserNits = 0x64`, `PE_SpecialPowerMode = 0`, `Policy_EPPTurbo = 0x15045F5F`, `Vantage_GPUMode = 3`, `Version = 0x2001`.

**Cross-generation registry layout (`YOGA Air 14 Ultra 83QK`, `oem59.inf` `v3.2.0.16`/`v3.2.0.17`):**
- Unlike ThinkBook 21VH (`v3.2.0.40`), the YOGA package has **no** `Parameters` subkey: 189 `!*.exe` rules reside under `Performance`, and all `Policy_*` settings (`Policy_DispatcherFunc = 0x0470D511`, `Policy_BenchWA = 0x8242`, `Policy_PowerBucket`, `Policy_CPPC`, `Policy_CFQC`, `Policy_CFQC1`, `Policy_LONGTurbo = 0`, etc.) plus live `ITS_*` state reside under `Performance\PowerSlider`.
- **Clean-room precedence (`active`, `src/service/config_policy.cpp`):** `LoadPolicyConfigReadOnly` opens `Parameters`, `Performance`, and `Performance\PowerSlider` independently: static `Policy_*` DWORDs/strings read `Parameters -> Performance\PowerSlider`, live dynamic keys (`Policy_EPPTurbo`, `ITS_CurrentSetting`, `ITS_CurrentSettingV`, `ITS_AutomaticModeSetting`, `ITS_SE_VantageSetting`, `PE_SpecialPowerMode`) read `Performance\PowerSlider -> Parameters`, and `!*.exe` rules merge `Parameters` followed by `Performance`.
