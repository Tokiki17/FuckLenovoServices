# WinMSRIO.dll & LnvMSRIO.sys ABI Specification

Read-only reverse-engineering specification for `ThinkBookDispatcher.exe` (C++20, `NT AUTHORITY\SYSTEM` Windows service).

All signatures, offsets, IOCTLs, and behaviors below were verified directly via `dumpbin.exe` against the DriverStore binaries under `C:\Windows\System32\DriverStore\FileRepository\lnvprocessmanagement.inf_amd64_285e84d94c708ecb\`:

- `LnvMSRIO.sys` (58,088 bytes, ImageBase `0x140000000`, timestamp `2026-08-11 16:33:03`, FileVersion `3.2.0.40`, PDB `D:\Work\1.Dispatcher\Git\process_management\x64\Release\LnvMSRIO.pdb`)
- `WinMSRIO.dll` (178,920 bytes, ImageBase `0x180000000`, timestamp `2026-08-11 17:09:17`, PDB `D:\3.0-dispatcher\process_management-3.2\x64\Release\WinMSRIO.pdb`)
- `LNVDispatcherService.exe` (1,463,016 bytes, ImageBase `0x140000000`, timestamp `2026-08-11 17:24:30`, PDB `D:\3.0-dispatcher\process_management-3.2\x64\Release\LNVDispatcherService.pdb`)

Reference snapshots (`historical` local capture artifacts, gitignored and not present in a fresh checkout): `logs\phase1c_fltmc.txt`, `backups\LnvMSRIO.reg`, and `backups\LenovoProcessManagement.reg`.

---

## Executive Security / Compatibility Verdict

**`LnvMSRIO.sys` performs NO caller binary path, process name, PID, or Authenticode signature check anywhere in the driver.**

- Communication port `\LnvMiniFilterDriverPort` restricts access solely by a kernel DACL granting `0x1F01FF` (`FLT_PORT_ALL_ACCESS`) to `SeExports->SeLocalSystemSid` (`NT AUTHORITY\SYSTEM`), plus `MaxConnections = 1`.
- Device object `\Device\WinMsrDev` (`\DosDevices\WinMsrDev`) restricts access solely by `IoCreateDeviceSecure` with SDDL `D:P(A;;GA;;;SY)` (`NT AUTHORITY\SYSTEM` Generic All, protected DACL).
- Therefore, an unsigned C++20 `ThinkBookDispatcher.exe` running as `NT AUTHORITY\SYSTEM` can connect directly to `\LnvMiniFilterDriverPort` and call `WinMSRIO.dll` / `\\.\WinMsrDev` identically to `LNVDispatcherService.exe`, provided `LenovoProcessManagement` is stopped so the single minifilter port slot is free.
- `WinMSRIO.dll` does **not** import `FLTLIB.DLL` and sends **zero** `FilterSendMessage` calls. Its exports talk only to `\\.\WinMsrDev` (MSR/MMIO/PlatformInfo) and `\\.\SPBTESTTOOL` (`Tcon*`, a separate SPB/I2C driver not provided by `LnvMSRIO.sys`).

---

## 1. WinMSRIO.dll Exports (All 12) & Internal IOCTLs

On x64 Windows there is a single calling convention (Microsoft x64 fastcall; `extern "C"` C linkage). Export ordinals and RVAs come from `WinMSRIO.dll` Export Directory (`0x215F0`).

### 1.1 Internal Globals in `WinMSRIO.dll`

| VA | Type | Initial | Meaning |
| --- | --- | --- | --- |
| `0x180023000` | `HANDLE` | `INVALID_HANDLE_VALUE` | Handle to `\\.\WinMsrDev` |
| `0x180023008` | `uint32_t` | `9` | Init status (`0` = ok, `1` = non-NT, `2` = open driver failed) |
| `0x180023BB8` | `HANDLE` | `nullptr` | Handle to `\\.\SPBTESTTOOL` |
| `0x180023BC0` | `OVERLAPPED` | zeroed | Global shared `OVERLAPPED` struct for all `Tcon*` calls (`hEvent` at `0x180023BD8` is never created) |
| `0x180023BE0` | `BOOL` | `0` | `GetVersionExW` `dwPlatformId == VER_PLATFORM_WIN32_NT` (`2`) |
| `0x180023BE4` | `BOOL` | `0` | `CPUID(0)` succeeded |
| `0x180023BE8` | `BOOL` | `0` | `CPUID(1).EDX` bit 5 (MSR supported) |
| `0x180023BEC` | `BOOL` | `0` | `CPUID(1).EDX` bit 4 (TSC supported) |
| `0x180023BF0` | `uint32_t` | `0` | `g_Initialized` flag (`0` or `1`) |
| `0x180023BF4` | `uint32_t` | `0` | Legacy driver mode (`1` = Win9x, `4` = NT) |

Note: `WinMSRIO.dll` imports `ADVAPI32.dll` SCM functions (`OpenSCManagerW`, `CreateServiceW`, `DeleteService`, `StartServiceW`, `ControlService`, `ChangeServiceConfigW`, `QueryServiceConfigW`, `OpenServiceW`, `CloseServiceHandle`) for helper `0x180001050`, and also contains unexported CPUID/RDTSC/affinity helpers (`0x180001000`, `0x180004200`–`0x1800045FD`). None of those SCM helpers are called by any export; `InitializeMSRIO` only opens an already-loaded `\\.\WinMsrDev`.

### 1.2 C++20 `extern "C"` Typedefs

```cpp
#pragma once
#include <cstdint>
#include <cstddef>

extern "C" {

struct PlatformInfo {
    std::uint32_t platformId; // Verified: LnvMSRIO.sys accepts 0x33, 0x35, 0x36 for MSR table
    char biosPrefix[4];       // Verified: first 4 ASCII bytes of BIOS prefix, e.g. "MTCN" (not NUL-terminated)
};
static_assert(sizeof(PlatformInfo) == 8);
static_assert(offsetof(PlatformInfo, platformId) == 0);
static_assert(offsetof(PlatformInfo, biosPrefix) == 4);

// Ord 2, RVA 0x1BD0
using PFN_InitializeMSRIO = std::int32_t (*)();
// Ord 1, RVA 0x1CA0
using PFN_DeinitializeMSRIO = void (*)();
// Ord 3, RVA 0x3FF0
using PFN_NotifyPlatformInfo = std::int32_t (*)(const PlatformInfo* info);
// Ord 4, RVA 0x3B30
using PFN_RdmsrCollection = std::int32_t (*)(std::uint32_t msrSlotIndex,
                                             std::uint32_t* outLow,
                                             std::uint32_t* outHigh);
// Ord 12, RVA 0x3C60
using PFN_WrmsrCollection = std::int32_t (*)(std::uint32_t msrSlotIndex,
                                             std::uint32_t low,
                                             std::uint32_t high);
// Ord 5, RVA 0x3D50
using PFN_ReadPhysicalMemoryCollection = std::uint32_t (*)(std::uint32_t addrIndex,
                                                           void* outBuffer,
                                                           std::uint32_t count,
                                                           std::uint32_t unitSize);
// Ord 11, RVA 0x3E70
using PFN_WritePhysicalMemoryCollection = std::uint32_t (*)(std::uint32_t addrIndex,
                                                            const void* inBuffer,
                                                            std::uint32_t count,
                                                            std::uint32_t unitSize);
// Ord 6, RVA 0x1700
using PFN_TconInit = bool (*)();
// Ord 8, RVA 0x1800
using PFN_TconUninit = bool (*)();
// Ord 9, RVA 0x18D0
using PFN_TconWrite = std::uint32_t (*)(std::uint32_t length, const void* buffer);
// Ord 7, RVA 0x1990
using PFN_TconRead = std::uint32_t (*)(std::uint32_t length, void* buffer);
// Ord 10, RVA 0x1A50
using PFN_TconWriteRead = std::uint32_t (*)(std::uint32_t writeLength,
                                            const void* writeBuffer,
                                            std::uint32_t readLength,
                                            void* readBuffer);

} // extern "C"
```

### 1.3 Export-by-Export Behavior, Return Codes, and IOCTLs

| Export | Ord / RVA | Device | Operation / IOCTL | Return Value |
| --- | --- | --- | --- | --- |
| `InitializeMSRIO` | 2 / `0x1BD0` | `\\.\WinMsrDev` | Probes OS (`GetVersionExW`) and CPUID flags, then retries opening `\\.\WinMsrDev` (`GENERIC_READ\|GENERIC_WRITE`, share `0`, `OPEN_EXISTING`, `FILE_ATTRIBUTE_NORMAL`) up to 4 times with `Sleep(i * 100)` (`0, 100, 200, 300 ms`). Also queries self image path via `OpenProcess(0x400)` + `QueryFullProcessImageNameW` (result buffer is unused, handle closed). | `1` if `g_InitStatus == 0`, else `0`. |
| `DeinitializeMSRIO` | 1 / `0x1CA0` | `\\.\WinMsrDev` | If initialized and NT, calls `IOCTL 0x9C402004` (get refcount); if refcount == `1`, closes `g_hDriver`. Then unconditionally closes `g_hDriver` if `!= INVALID_HANDLE_VALUE` and clears `g_Initialized = 0`. | `void`. |
| `NotifyPlatformInfo` | 3 / `0x3FF0` | `\\.\WinMsrDev` | `DeviceIoControl(0x9C4021D4, info, 8, &out4, 4, &br, nullptr)`. Requires `g_hDriver != -1` and `CPUID` MSR bit (`0x180023BE8`). | `1` if `DeviceIoControl` succeeds, else `0`. |
| `RdmsrCollection` | 4 / `0x3B30` | `\\.\WinMsrDev` | `DeviceIoControl(0x9C4021CC, &msrSlotIndex, 4, &val64, 8, &br, nullptr)`. Copies low 32 bits to `*outLow` and high 32 bits to `*outHigh`. Requires non-null outputs and MSR bit. | `1` on success, else `0`. |
| `WrmsrCollection` | 12 / `0x3C60` | `\\.\WinMsrDev` | Packs `{ msrSlotIndex, low, high }` (12 bytes) and calls `DeviceIoControl(0x9C4021D0, in12, 12, &out4, 4, &br, nullptr)`. Requires MSR bit. | `1` on success, else `0`. |
| `ReadPhysicalMemoryCollection` | 5 / `0x3D50` | `\\.\WinMsrDev` | Packs `{ addrIndex, unitSize, count }` (12 bytes), computes `total = unitSize * count`, calls `DeviceIoControl(0x9C4021C4, in12, 12, outBuffer, total, &br, nullptr)`. Note parameter order is `(addrIndex, buf, count, unitSize)` while struct field order is `{ addrIndex, unitSize, count }`. | `unitSize * count` if `DeviceIoControl` returns non-zero and `br == total`, else `0`. |
| `WritePhysicalMemoryCollection` | 11 / `0x3E70` | `\\.\WinMsrDev` | `malloc(12 + unitSize * count)`, writes `{ addrIndex, unitSize, count }` at `+0x00` and copies `inBuffer` to `+0x0C`, calls `DeviceIoControl(0x9C4021C8, buf, 12 + total, nullptr, 0, &br, nullptr)`, then `free(buf)`. | `unitSize * count` if `DeviceIoControl` succeeds, else `0`. |
| `TconInit` | 6 / `0x1700` | `\\.\SPBTESTTOOL` | `CreateFileW(L"\\\\.\\SPBTESTTOOL", GENERIC_READ\|GENERIC_WRITE, FILE_SHARE_READ\|FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr)`, then `DeviceIoControl(0x04001C00, nullptr, 0, nullptr, 0, &br, &g_Ov)` and `GetOverlappedResult(..., TRUE)`. | `false` (`0`) if `g_hSpb == nullptr`; otherwise leaks stale `al` from `GetOverlappedResult`/`GetLastError` (see Section 5). |
| `TconUninit` | 8 / `0x1800` | `\\.\SPBTESTTOOL` | `DeviceIoControl(0x04001C04, nullptr, 0, nullptr, 0, &br, &g_Ov)`, `GetOverlappedResult(..., TRUE)`, then `CloseHandle(g_hSpb)`. Does **not** clear `g_hSpb`. | `false` if `g_hSpb == nullptr`, else `true`. |
| `TconWrite` | 9 / `0x18D0` | `\\.\SPBTESTTOOL` | `WriteFile(g_hSpb, buffer, length, &br, &g_Ov)` + `GetOverlappedResult(g_hSpb, &g_Ov, &transferred, TRUE)`. | `DWORD transferred` (`0` if `g_hSpb == nullptr`). |
| `TconRead` | 7 / `0x1990` | `\\.\SPBTESTTOOL` | `ReadFile(g_hSpb, buffer, length, &br, &g_Ov)` + `GetOverlappedResult(g_hSpb, &g_Ov, &transferred, TRUE)`. | `DWORD transferred` (`0` if `g_hSpb == nullptr`). |
| `TconWriteRead` | 10 / `0x1A50` | `\\.\SPBTESTTOOL` | `DeviceIoControl(0x04001C10, writeBuffer, writeLength, readBuffer, readLength, &br, &g_Ov)` + `GetOverlappedResult(g_hSpb, &g_Ov, &transferred, TRUE)`. | `DWORD transferred` (`0` if `g_hSpb == nullptr`). |

### 1.4 All `LnvMSRIO.sys` IOCTL Codes (`\\.\WinMsrDev`, `DeviceType = 0x9C40`, `METHOD_BUFFERED`, `FILE_ANY_ACCESS`)

| IOCTL | Func | Input | Output | Driver Handler & Semantics |
| --- | --- | --- | --- | --- |
| `0x9C402000` | `0x800` | none | `uint32_t` (4B) | Returns `0x01000000` (version `1.0.0.0`). |
| `0x9C402004` | `0x801` | none | `uint32_t` (4B) | Returns `g_RefCount` (`0x140005290`), incremented on `IRP_MJ_CREATE` and decremented on `IRP_MJ_CLOSE`. |
| `0x9C4021C0` | `0x870` | none | `uint64_t[2]` (16B) | **Not wrapped by `WinMSRIO.dll`.** Calls `HalGetBusDataByOffset(PCIConfiguration, bus=0, slot=0, &mchbar, 0x48, 4)`, computes `phys = (mchbar & 0xFFFFFFF0) + 0x59A0`, maps 8 bytes with `MmMapIoSpace(..., MmNonCached)`, returns `{ qword & 0x7FFF, (qword >> 32) & 0x7FFF }` (Intel RAPL PL1/PL2 raw 15-bit values). |
| `0x9C4021C4` | `0x871` | 12B header | `unitSize * count` | Handler `0x140002040`. `addrIndex` must be `0` (`g_Addr0` at `0x1400052A0`) or `1` (`g_Addr1` at `0x1400052A4`); arbitrary physical addresses are **rejected** with `STATUS_INVALID_PARAMETER` (`0xC000000D`). `unitSize` must be `1`, `2`, or `8` (bug: `8` uses `rep movsd`, 4-byte units!). |
| `0x9C4021C8` | `0x872` | 12B header + data | none (0B) | Handler `0x140002540`. Same `addrIndex` (`0` or `1`) and `unitSize` (`1`, `2`, or buggy `8`) rules. Uses `lock or [rsp], 0` memory fence after `1`/`2`-byte writes (`0x140002B80`/`0x140002BB0`). |
| `0x9C4021CC` | `0x873` | `uint32_t slot` (4B) | `uint64_t` (8B) | Handler `0x1400021F0`. Reads `g_MsrTable[slot]` for `slot` in `0..5` only (returns `0xC000000D` if `slot > 5` or `g_MsrTable[slot] == 0`). Executes `rdmsr`. |
| `0x9C4021D0` | `0x874` | 12B `{ slot, lo, hi }` | 4B zeroed | Handler `0x140002710`. Writes `g_MsrTable[slot]` for `slot` in `0..5` only. Executes `wrmsr`. |
| `0x9C4021D4` | `0x875` | 8B `PlatformInfo` | 4B zeroed | Handler `0x140001BC0`. Populates `g_MsrTable` if `platformId` is `0x33`, `0x35`, or `0x36` (else zeroes table). If `strncmp(biosPrefix, "MTCN", 4) == 0`, sets `g_Addr0 = 0xFE0B05A6` (overwriting dead `0xFE0B05A4`); else sets `g_Addr1 = 0xFE0B05A6` (overwriting dead `0xFE0B05A4`). |

Note on `LnvMSRIO.sys` `unitSize` / `addrIndex` inputs:

```cpp
struct PhysMemRequestHeader {
    std::uint32_t addrIndex; // 0 = g_Addr0 (MTCN), 1 = g_Addr1 (non-MTCN)
    std::uint32_t unitSize;  // 1 (byte), 2 (word), or 8 (BUG: executes rep movsd = 4-byte dwords!)
    std::uint32_t count;
};
static_assert(sizeof(PhysMemRequestHeader) == 12);

struct WrmsrRequest {
    std::uint32_t msrSlotIndex; // 0..5 (NOT an architectural MSR index)
    std::uint32_t low;          // EAX
    std::uint32_t high;         // EDX
};
static_assert(sizeof(WrmsrRequest) == 12);
```

### 1.5 `\\.\SPBTESTTOOL` IOCTLs (used only by `Tcon*` exports)

- `0x04001C00`: `TconInit` (`DeviceType = 0x0400`, `Function = 0x700`, `METHOD_BUFFERED`, `FILE_ANY_ACCESS`)
- `0x04001C04`: `TconUninit` (`Function = 0x701`)
- `0x04001C10`: `TconWriteRead` (`Function = 0x704`; `inBuf = writeBuffer`, `outBuf = readBuffer`)
- `TconWrite` uses `WriteFile`; `TconRead` uses `ReadFile`.

---

## 2. LnvMSRIO.sys Minifilter Communication Port & Security

Verified from `LnvMSRIO.sys` `DriverEntry` (`0x140009000` -> `0x140002890`), minifilter init (`0x1400012D0`), callbacks (`0x140001100`, `0x140001290`, `0x140001B00`, `0x140001D20`, `0x140001140`), and `historical` local snapshots `logs\phase1c_fltmc.txt` and `backups\LnvMSRIO.reg` (gitignored).

| Property | Exact Value |
| --- | --- |
| Driver service / altitude | `LnvMSRIO`, `Type = 2`, `Start = 2`, `Group = "FSFilter Activity Monitor"`, `DependOnService = FltMgr`, `DefaultInstance = "LnvMSRIO Instance"`, `Altitude = "300050.5"`, `SprtFtrs = 0x0C` |
| `FLT_REGISTRATION` (`0x1400043E0`) | `Size = 0x70`, `Version = 0x203` (`FLT_REGISTRATION_VERSION`), `Flags = 0`, all FS callback pointers `NULL` (pure notification/port filter; no I/O interception) |
| Port name (`0x140003440`) | `L"\\LnvMiniFilterDriverPort"` |
| `MaxConnections` | `1` (passed in `[rsp+38h]` to `FltCreateCommunicationPort` at `0x14000152F`) |
| `OBJECT_ATTRIBUTES.Attributes` | `0x240` (`OBJ_CASE_INSENSITIVE \| OBJ_KERNEL_HANDLE`) |
| Port Security Descriptor | Manual absolute SD (`0x140001349`–`0x1400014ED`), pool tag `'Dacl'`, single `ACCESS_ALLOWED_ACE` granting `0x1F01FF` (`FLT_PORT_ALL_ACCESS`) to `SeExports->SeLocalSystemSid` (`[SeExports]+0x108`) **only** |
| Device Object / Symlink | `\Device\WinMsrDev` / `\DosDevices\WinMsrDev`, `DeviceType = 0x9C40`, `Characteristics = 0x100` (`FILE_DEVICE_SECURE_OPEN`), `Exclusive = FALSE`, class GUID `{41966169-3FD7-4392-AFE4-E6A9D0A92C72}`, SDDL `L"D:P(A;;GA;;;SY)"` |
| **Caller image / signature check?** | **NONE.** Neither `ConnectNotifyCallback`, `MessageNotifyCallback`, nor `IRP_MJ_CREATE` inspects caller process name, path, token privileges (beyond kernel ACL), or Authenticode signature. |
| Connection context | Ignored completely by `ConnectNotifyCallback` (`0x140001100`). `LNVDispatcherService.exe` passes `lpContext = nullptr, SizeOfContext = 0`. |
| Connect behavior | Returns `STATUS_ACCESS_DENIED` (`0xC0000022`) if `g_ClientPort != nullptr` (`0x140005288`); otherwise saves `ClientPort` and returns `STATUS_SUCCESS` (`0`). |
| Disconnect behavior | `DisconnectNotifyCallback` (`0x140001290`) calls `FltCloseClientPort(g_Filter, &g_ClientPort)` and zeroes `g_ClientPort`. |
| User -> Kernel messages (`MessageNotifyCallback` `0x140001B00`) | Stub/no-op. Calls `ProbeForRead` / `ProbeForWrite`, requires `InputBufferLength >= 4`, checks `*(uint32_t*)InputBuffer` is `0` or `1` (else `STATUS_INVALID_PARAMETER`), then returns `STATUS_SUCCESS` without modifying state or writing output. |
| Kernel -> User messages (`FltSendMessage`) | `SenderBufferLength = 0xA28` (2,600 bytes), `ReplyBuffer = nullptr`, `ReplyLength = nullptr`, `Timeout = -10,000,000` (`0xFFFFFFFFFF676980`, 1000 ms). No reply header is sent back by user mode. |
| Kernel Power Setting Callback | Registered at `0x140002A23` if `ZwPowerInformation(PlatformInformation /*0x42*/, nullptr, 0, &outByte, 1)` succeeds with `outByte != 0` (Modern Standby / AoAc check, verified against Windows SDK `winnt.h`). GUID `0x1400043C0` = `{6FE69556-704A-47A0-8F24-C28D936FDA47}` (`GUID_CONSOLE_DISPLAY_STATE`). |

---

## 3. Event Struct (`FilterGetMessage`) & Ring Queue (`0xC8 * 0xA10`)

### 3.1 `FilterGetMessage` Wire Layout (`0xA38` bytes total)

`LNVDispatcherService.exe` (`0x140024D05`) calls `FilterGetMessage(hPort, &msg.header, 0xA38, &overlapped)`. Note `FILTER_MESSAGE_HEADER` is 16 bytes (`0x10`) and `LnvMSRIO.sys` sends `0xA28` bytes as the payload, totaling `0xA38` bytes. `LNVDispatcherService.exe` passes `&msg.payload` (`[rsp+70h]`, skipping the 16-byte header) to callback `0x140081450`.

```cpp
#pragma once
#include <cstdint>
#include <cstddef>
#include <windows.h>
#include <fltuser.h>

enum class LnvFilterEventType : std::uint32_t {
    ProcessCreate       = 0, // From PsSetCreateProcessNotifyRoutineEx (CreateInfo != nullptr)
    ProcessExit         = 1, // From PsSetCreateProcessNotifyRoutineEx (CreateInfo == nullptr)
    ConsoleDisplayState = 2, // From PoRegisterPowerSettingCallback (GUID_CONSOLE_DISPLAY_STATE)
};

// Exact 0xA28-byte SenderBuffer allocated by LnvMSRIO.sys (pool tag 'dpsc', ExAllocatePool2)
struct LnvFilterEventPayload {
    LnvFilterEventType eventType;     // +0x000: 0=create, 1=exit, 2=display state
    std::uint32_t reserved0;          // +0x004: always 0
    std::uint32_t pidOrDisplayState;  // +0x008: PID (types 0,1) or display state 0=Off/1=On/2=Dim (type 2)
    std::uint8_t  isCreate;           // +0x00C: 1 for ProcessCreate, 0 otherwise
    std::uint8_t  pad0[3];            // +0x00D: always 0
    std::uint32_t parentPid;          // +0x010: CreateInfo->ParentProcessId (type 0), 0 otherwise
    wchar_t       imageFileName[260]; // +0x014: 0x208 bytes; copied if Length < 0x208 (NUL-terminated)
    wchar_t       commandLine[1024];  // +0x21C: 0x800 bytes; copied if Length < 0x800 (NUL-terminated)
    std::uint8_t  pad1[4];            // +0xA1C: alignment padding (0)
    std::uint64_t timestamp100ns;     // +0xA20: KUSER_SHARED_DATA.SystemTime (0xFFFFF78000000014) on type 0; 0 otherwise
};
static_assert(sizeof(LnvFilterEventPayload) == 0xA28);
static_assert(offsetof(LnvFilterEventPayload, eventType) == 0x000);
static_assert(offsetof(LnvFilterEventPayload, reserved0) == 0x004);
static_assert(offsetof(LnvFilterEventPayload, pidOrDisplayState) == 0x008);
static_assert(offsetof(LnvFilterEventPayload, isCreate) == 0x00C);
static_assert(offsetof(LnvFilterEventPayload, parentPid) == 0x010);
static_assert(offsetof(LnvFilterEventPayload, imageFileName) == 0x014);
static_assert(offsetof(LnvFilterEventPayload, commandLine) == 0x21C);
static_assert(offsetof(LnvFilterEventPayload, timestamp100ns) == 0xA20);

struct LnvFilterMessage {
    FILTER_MESSAGE_HEADER header;     // +0x000: 0x10 bytes (ULONG ReplyLength; ULONGLONG MessageId;)
    LnvFilterEventPayload payload;    // +0x010: 0xA28 bytes
};
static_assert(sizeof(FILTER_MESSAGE_HEADER) == 0x10);
static_assert(offsetof(LnvFilterMessage, payload) == 0x10);
static_assert(sizeof(LnvFilterMessage) == 0xA38);
```

Notes verified in `LnvMSRIO.sys` (`0x140001D20` and `0x140001140`):
- `imageFileName` is copied from `CreateInfo->ImageFileName` only when `Length < 0x208` (520 bytes). Paths >= 260 UTF-16 code units are left empty (all zeros).
- `commandLine` is copied from `CreateInfo->CommandLine` only when `Length < 0x800` (2048 bytes). Command lines >= 1024 UTF-16 code units are left empty (all zeros).
- `timestamp100ns` is UTC 100-ns ticks since 1601-01-01 (`FILETIME` epoch), populated only for `ProcessCreate`.
- No `FILTER_REPLY_HEADER` is ever sent or awaited (`FltSendMessage` passes `ReplyBuffer = nullptr, ReplyLength = nullptr`).

### 3.2 `0xC8 * 0xA10` Ring Queue in `LNVDispatcherService.exe`

Allocated at `0x1400888DE` (`malloc(0x7DC80)` = `200 * 2576` = `515,200` bytes) only when `g_DisableMiniFilter` (`0x1401CC74B`) is `0` and `Policy_BU != 1` (active on ThinkBook 21VH where `Policy_BU = 3`).

Globals:
- `0x1401CB770`: `ProcQueueEntry* g_RingBuf` (capacity `0xC8` = 200)
- `0x1401CBAA0`: `uint32_t g_WriteIdx` (wraps at `>= 0xC7` -> `0`)
- `0x1401CBAA4`: `uint32_t g_ReadIdx` (wraps at `>= 0xC7` -> `0`)
- `0x1401CBAA8`: `uint32_t g_Count`
- `0x1401CBAB0`: `HANDLE g_QueueEvent` (manual-reset event, signaled on enqueue)
- `0x1401CBAB8`: `HANDLE g_ExitBatchEvent` (manual-reset event, signaled when exit PID set `0x1401CC010` has `size >= 8`)
- `0x1401CC238`: `CRITICAL_SECTION g_RingCs`

```cpp
struct ProcQueueEntry {
    std::uint32_t pid;                // +0x000: from payload.pidOrDisplayState (+0x008)
    std::uint32_t parentPid;          // +0x004: from payload.parentPid (+0x010)
    wchar_t       imageFileName[260]; // +0x008: 0x208 bytes, from payload.imageFileName (+0x014)
    wchar_t       commandLine[1024];  // +0x210: 0x800 bytes, from payload.commandLine (+0x21C)
};
static_assert(sizeof(ProcQueueEntry) == 0xA10);
static_assert(offsetof(ProcQueueEntry, pid) == 0x000);
static_assert(offsetof(ProcQueueEntry, parentPid) == 0x004);
static_assert(offsetof(ProcQueueEntry, imageFileName) == 0x008);
static_assert(offsetof(ProcQueueEntry, commandLine) == 0x210);
static_assert(0xC8 * sizeof(ProcQueueEntry) == 0x7DC80);
```

Producer (`0x140081450`):
- `eventType == 0`: acquires `g_RingCs`, checks `g_Count <= 0xC8` (**off-by-one bug**, see Section 5), copies fields above (drops `isCreate`, `reserved0`, `timestamp100ns`), advances `g_WriteIdx` and `g_Count`, releases `g_RingCs`, calls `SetEvent(g_QueueEvent)`.
- `eventType == 1`: calls `0x140084220(pid)` which inserts `pid` into exit set `0x1401CC010` under `0x1401CC210` and signals `g_ExitBatchEvent` when size `>= 8`.
- `eventType == 2`: handles display state (`1` = On / Wakeup, `0` = Off, `2` = Dim log only).

Consumer (`0x140081AE0`):
- Waits on `{ g_QueueEvent, g_ExitBatchEvent }` (`WaitForMultipleObjects`, infinite).
- On `WAIT_OBJECT_0`: resets `g_QueueEvent`, loops while `g_Count > 0`: pops pointer `&g_RingBuf[g_ReadIdx]`, advances `g_ReadIdx` and decrements `g_Count`, **releases `g_RingCs`**, then calls `ProcCreateExitManage(entryPtr)` (`0x140081DE0`) holding a raw pointer into the ring slot (race risk if queue wraps!).
- On `WAIT_OBJECT_0 + 1`: resets `g_ExitBatchEvent`, drains up to 8 PIDs from `0x1401CC010`, and notifies the IPC endpoint (`0x1401CBDA8`) with opcode `0x1007` (32 bytes = `uint32_t[8]`).

---

## 4. MSR, EC/TCON, Physical Memory & NotifyPlatformInfo Usage

### 4.1 What `LNVDispatcherService.exe` Actually Imports vs Never Calls

`LNVDispatcherService.exe` statically imports **8 of 12** `WinMSRIO.dll` exports and never loads `WinMSRIO.dll` dynamically (`GetProcAddress` / `LoadLibrary` never reference it):

- Imported: `InitializeMSRIO`, `DeinitializeMSRIO`, `NotifyPlatformInfo`, `ReadPhysicalMemoryCollection`, `TconInit`, `TconUninit`, `TconWrite`, `TconWriteRead`.
- **Never imported or called**: `RdmsrCollection`, `WrmsrCollection`, `WritePhysicalMemoryCollection`, `TconRead`.

### 4.2 MSR Allowlist in `LnvMSRIO.sys` (Never Called by `LNVDispatcherService.exe`)

Populated only when `NotifyPlatformInfo` passes `platformId` in `{ 0x33, 0x35, 0x36 }`. All other `platformId` values zero all 6 slots:

| Slot | Global VA | MSR Index | Architectural Name |
| --- | --- | --- | --- |
| `0` | `0x1400052A8` | `0x19B` | `IA32_THERM_INTERRUPT` |
| `1` | `0x1400052AC` | `0x19C` | `IA32_THERM_STATUS` |
| `2` | `0x1400052B0` | `0x1B0` | `IA32_ENERGY_PERF_BIAS` |
| `3` | `0x1400052B4` | `0x772` | `IA32_HWP_REQUEST_PKG` |
| `4` | `0x1400052B8` | `0x774` | `IA32_HWP_REQUEST` |
| `5` | `0x1400052BC` | `0x65C` | `MSR_PLATFORM_POWER_LIMIT` (PSys PL1/PL2) |

`LNVDispatcherService.exe` performs **zero** MSR reads or writes via `WinMSRIO.dll` on any platform.

### 4.3 `NotifyPlatformInfo`, Physical Memory, and `MCHBAR+0x59A0` PLx

1. **`InitializeMSRIO` + `NotifyPlatformInfo` (`0x1400329A0`, called from `0x14008806B`)**:
   - Trigger: `g_bInitMLScenario` (`0x1401CC48F`) `== 1` and `g_DisableMiniFilter` (`0x1401CC74B`) `== 0`, and object flag `[this+0xAEC] & 1 == 0` (`0x1401CCF2C`).
   - Calls `InitializeMSRIO()` via wrapper `0x140036690` (return value ignored).
   - Builds `PlatformInfo { .platformId = *(uint32_t*)0x1401CC854, .biosPrefix = first 4 bytes of std::string at 0x1401CC870 }` and calls `NotifyPlatformInfo(&info)` (return value ignored).
   - On `LnvMSRIO.sys` side: if `biosPrefix` matches `"MTCN"`, sets `g_Addr0 = 0xFE0B05A6` (after dead store `0xFE0B05A4`); otherwise sets `g_Addr1 = 0xFE0B05A6` (after dead store `0xFE0B05A4`). These appear to be platform-specific MMIO fan-speed register addresses based on the caller guard below.
   - Note on `MTCN`: `LNVDispatcherService.exe` checks `"MTCN"` at `0x140093954` to set `Project_Version = 0x6F` (matches `backups\LenovoProcessManagement.reg` on this 21VH host, where `Parameters\Project_Version = 0x6F`).
   - Teardown (`0x140034ED7`): calls `DeinitializeMSRIO()` via `0x140039FB0` if `[this+0xAEC] & 1 == 0` and `Policy_BU != 1`.
2. **`ReadPhysicalMemoryCollection` (`0x140035330`, called only from `0x140037485`)**:
   - Trigger: inside `MLScenarioWorkerThread` when `this+0x50 == 1`, `this+0x5B == 1`, `this+0x13E8 == 1`, and **`Policy_FanSpeedAddress` (`this+0x1C` / `0x1401CC45C`) `!= 0`**.
   - Calls `ReadPhysicalMemoryCollection(0, buf0, 1, 2)` and `ReadPhysicalMemoryCollection(1, buf1, 1, 2)`, assembling 2-byte LE values into `this+0x13B0` and `this+0x13B4`.
   - **Dead on 21VH (and globally)**: `Policy_FanSpeedAddress` is absent from `backups\LenovoProcessManagement.reg` (defaults to `0`), AND nothing in `LNVDispatcherService.exe` ever reads `this+0x13B0` or `this+0x13B4`.
3. **PL1/PL2 (`IOCTL 0x9C4021C0`, `MCHBAR + 0x59A0`)**:
   - Supported inside `LnvMSRIO.sys` (`0x14000184D`), **not** exposed by `WinMSRIO.dll` and **never** called by `LNVDispatcherService.exe`. On 21VH, `Policy_DynamicPLx = 12` and `Policy_PLxSetMode = 0x10001` are driven through `LenovoIPF.dll` / DTT (see `spec-ipf-focus.md` and `spec-power-policy.md`).

### 4.4 TCON / Panel Calls (`\\.\SPBTESTTOOL`)

All TCON calls are disabled/inactive on this 21VH system:

1. **BeyondVision (`0x140032A6D`, `0x140031A90`, `0x140034EED`)**:
   - Guarded by `Policy_BeyondVisionEnable` (`this+0x5D3` / `0x1401CCA13`). Absent from `backups\LenovoProcessManagement.reg` (defaults to `0`).
   - When enabled: init calls `TconInit()` and `TconWriteRead(2, { 0xF3, 0x00 }, 1, &bits)`; ON writes `TconWrite(3, { 0xF3, 0x04, 0x05 })` when `bits & 0x80`; OFF writes `TconWrite(3, { 0xF3, 0x04, 0x00 })`; teardown calls `TconUninit()`.
2. **TconGamut (`0x1400891F0` `TconGamutGetMode`, `0x140089390` `TconGamutSetMode`)**:
   - Guarded by byte `0x1401CC74A`, which is **never written** anywhere in `LNVDispatcherService.exe` (always `0`, dead code in this build).
   - `TconGamutGetMode`: `TconInit()`, `TconWriteRead(2, { 0xF0, 0x1D }, 1, &r0)`, `TconWriteRead(2, { 0xF0, 0x1E }, 1, &r1)`, `TconUninit()`.
   - `TconGamutSetMode(mode, flag)`: `TconInit()`, `TconWrite(3, { 0xF0, 0x1D, mode })` for `mode` in `{ 0, 4, 6 }`, `TconWrite(3, { 0xF0, 0x1E, flag ? 1 : 0 })`, `TconUninit()`.

**Current status in `ThinkBookDispatcher.exe`:** `\LnvMiniFilterDriverPort` (`FLTLIB.DLL`) is `active` for kernel process create/exit and display-state events (`src/service/msrio_minifilter.cpp`). `WinMSRIO.dll`, `\\.\WinMsrDev`, and `\\.\SPBTESTTOOL` are `retired` in `ThinkBookDispatcher.exe` (neither imported nor loaded, verified by `scripts/build_phase2.ps1`).

---

## 5. Bugs, Resource Leaks & C++20 Lifecycle Caveats

### 5.1 `LNVDispatcherService.exe` Minifilter & Queue Defects (Fix in `ThinkBookDispatcher.exe`)

1. **Synchronous `S_OK` kills listener thread (`0x140024D21`)**:
   - `MiniFilterProcessClient` checks `hr != HRESULT_FROM_WIN32(ERROR_IO_PENDING)` (`0x800703E5`) and exits on **any** other value including `S_OK` (`0`)! If a message is already queued in `LnvMSRIO.sys`, the thread logs `"MiniFilterProcessClient Stop..."` and exits immediately.
   - **C++20 fix**: handle both `hr == S_OK` (process immediately without waiting) and `hr == HRESULT_FROM_WIN32(ERROR_IO_PENDING)` (wait on `{ ov.hEvent, stopEvent }`).
2. **Broken shutdown & overlapped stack UAF (`0x140024C60`–`0x140024DAE`)**:
   - `MiniFilterProcessClient` has no stop method, never calls `CancelIoEx`, never closes its per-thread event (`[rsp+50h]`), never closes `m_hPort` (`[rcx+0]`), `m_hStopEvent` (`[rcx+0x10]`), or `m_hThread` (`[rcx+8]`), and returns while an asynchronous `FilterGetMessage` may still reference stack-allocated `OVERLAPPED` and message buffer `[rsp+60h]`.
   - **C++20 fix**:
     - Store `LnvFilterMessage` and `OVERLAPPED` on the worker thread stack (or heap) and **never return** while I/O is pending.
     - To stop cleanly: signal `stopEvent`, wake the wait (`WaitForMultipleObjects` returns `WAIT_OBJECT_0 + 1`), call `CancelIoEx(portHandle, &ov)`, then **must** call `GetOverlappedResult(portHandle, &ov, &bytes, TRUE)` (ignoring `ERROR_OPERATION_ABORTED`) before destroying `ov`, `msg`, `ov.hEvent`, or `portHandle`.
     - Note `CloseHandle(portHandle)` releases the single `MaxConnections = 1` slot in `LnvMSRIO.sys` (`DisconnectNotifyCallback`).
3. **Ring queue off-by-one & consumer race (`0x140081481`, `0x140081C26`)**:
   - Producer checks `g_Count > 0xC8` instead of `g_Count >= 0xC8`, overwriting the oldest unconsumed slot when `g_Count == 200` and letting `g_Count` reach `201`.
   - Consumer releases `g_RingCs` and then passes a raw pointer `&g_RingBuf[g_ReadIdx]` into `ProcCreateExitManage` (`0x140081DE0`), allowing the producer to overwrite the entry in-flight under burst load.
   - **C++20 fix (`active`, `src/service/msrio_minifilter.cpp`):** copies each event by value into a bounded `std::deque<CompactProcCreateEvent>` (136-byte stack node storing `pid`, `parentPid`, and lowercased 64-wchar `stemLower`, skipping the unused 1024-wchar `commandLine` copy) with a drop counter. `tbm::wire::ProcQueueEntry` (`0xA10` B) remains in `src/service/ipc_wire.hpp` solely for ABI assertions.
4. **Unsafe `TerminateThread` on shutdown (`0x140034CDC`, `0x140034D70`, `0x140034DB5`, `0x140085D08`, `0x140085D64`)**:
   - `ThinkBookDispatcher.exe` must use cooperative stop events / `std::stop_token` and join every worker thread cleanly before exit.
5. **Bounded `FilterConnectCommunicationPort` retry**:
   - `LNVDispatcherService.exe` retries 3 times with `1500 ms` (`0x5DC`) delay (`0x140024B8E`). Keep bounded retry (e.g., wait for `LnvMSRIO` service or `ERROR_ALREADY_EXISTS` / `0x80070005` during service handoff) with cooperative stop checks between retries.

### 5.2 `WinMSRIO.dll` & `LnvMSRIO.sys` Defects (If Ever Called)

- `TconInit` (`0x18000173F`): checks `CreateFileW` result against `nullptr` instead of `INVALID_HANDLE_VALUE` (`-1`).
- `TconInit` (`0x18000178F`–`0x1800017EA`): global `OVERLAPPED g_Ov` has `hEvent == nullptr` (never created), races across threads, overwrites `g_Ov.Internal`/`InternalHigh` on synchronous success, and returns a stale byte in `al` instead of `[rsp+44h]`.
- `TconUninit` (`0x1800018B6`): closes `g_hSpb` without resetting it to `nullptr`, leaving a dangling handle.
- `WritePhysicalMemoryCollection` (`0x180003EE6`): does not check `malloc` return for `nullptr` before writing the 12-byte header.
- `LnvMSRIO.sys` (`0x140002197`, `0x1400026AC`): `unitSize == 8` invokes `rep movsd` (4-byte dwords), copying only half the requested bytes.
- `LnvMSRIO.sys` (`0x14000212E`, `0x140002635`): `MmMapIoSpace` return value is not checked for `nullptr` before `rep movs`.
- `LnvMSRIO.sys` (`0x140001CC1`–`0x140001CEB`): sets `g_Addr0`/`g_Addr1` to `0xFE0B05A4` then immediately overwrites with `0xFE0B05A6`.
- `LnvMSRIO.sys` (`0x140001500` vs `0x140001D20`): `g_ClientPort` is read/written without a spinlock or rundown protection across `DisconnectNotifyCallback` and `FltSendMessage` (kernel-side race if the port disconnects under heavy process churn — harmless to avoid reconnecting unnecessarily).
- `DeinitializeMSRIO` (`0x180001CA0`): sets `g_hDriver = INVALID_HANDLE_VALUE` after the first close (`0x180001CCD`), so no double-close occurs.
