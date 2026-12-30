# `LNV_DES.exe` ABI Specification & Clean-Room `ThinkBookDES.exe` Design

> Read-only ABI reverse-engineering specification from `C:\Windows\System32\DriverStore\FileRepository\lnvprocessmanagement.inf_amd64_285e84d94c708ecb\LNV_DES.exe` (550,120 bytes, `ImageBase = 0x140000000`, timestamp `2026-08-11`, PDB `D:\3.0-dispatcher\process_management-3.2\x64\Release\LNV_DES.pdb`, business `.text` `0x140001000..0x140016FFF`, IGCL loader exports 99 `ctl*` symbols). Cross-reference [spec-ipc-des.md](spec-ipc-des.md) for pipe framing, security descriptors, `041978ea` 8-byte headers, and MS-RPC IDL on `\pipe\Lenovo.ProcessManager.EndPoint_576a0c`.

---

## 0. Corrections & Key Discoveries vs. Initial Brief

1. **`Policy_Mouse` is NOT read by `LNV_DES.exe`.** Although `Policy_Mouse = dword:1` exists in 21VH's `Parameters` registry backup, the only occurrence of `mouse` (ASCII or UTF-16LE, case-insensitive) in `LNV_DES.exe` is `"set mouse hook error line:%d"` (`0x140048058`). The mouse/keyboard hooks are installed unconditionally at startup (`0x140012771..0x1400127EB`).
2. **`Performance\PowerSlider` is NOT read by stock `LNV_DES.exe` v3.2.0.40.** On 21VH, every `RegOpenKeyExW` and `RegCreateKeyW` call targets `HKLM\SYSTEM\CurrentControlSet\Services\LenovoProcessManagement\Parameters` (`0x140047370`, stored in pointer `0x140062068`). On YOGA Air 14 Ultra 83QK (`v3.2.0.17`), `Parameters` is absent and all `Policy_*` values live under `Performance\PowerSlider` with `!*.exe` rules under `Performance`. **Clean-room status (`active`, `src/des/foreground_rawinput.cpp`, `src/des/igcl_opst.cpp`):** `LoadDesConfigReadOnly()` opens `Parameters`, `Performance`, and `Performance\PowerSlider` independently (`Policy_*`: `Parameters -> Performance\PowerSlider`; `ITS_CurrentSetting`: `Performance\PowerSlider -> Parameters`; `!*.exe`: merged `Parameters` + `Performance`). Runtime `Policy_EPPTurbo` and `Policy_DPSTPowerLevel` read/write paths fall back from `Parameters` to existing `Performance\PowerSlider` without creating missing subkeys (silently skipping on `ERROR_ACCESS_DENIED`). `ThinkBookDES.exe --self-test` also accepts `--require-lenovo-host` (`install.ps1` passes it) to fail fast if `DispatcherFunc == 0` or expected `!*.exe` rules are empty.
3. **`LenovoIPF.dll!InitialConnection_LNVDES` is NOT imported or called by `LNV_DES.exe`.** `LNV_DES.exe` statically imports only `LenovoIPF.dll!SendOEMVUpdate` (thunk `0x14001C107`), and `0x14000A8DA` contains a bug storing `ReadReg`'s return code `0` into `g_64828` instead of the `Policy_SWOEMV` value (`3`), making `0x14000CA70` a dead no-op in the stock binary.
4. **Function map correction:** `0x14000C200..0x14000C8AF` is WASAPI **microphone capture** monitoring (`eCapture = 1`, `IAudioSessionManager2`, control codes `0xB9`/`0xBA`, gated by `Policy_BenchWA & 0x100000`), not `LenovoCamera.dll`. `LenovoCamera.dll` imports (`ConnectCamera`, `DisConnecteCamera`, `RegisterCameraUsage`) sit at thunks `0x14001C0F5..0x14001C101` and are called from `runCameraFunc` (`0x1400108A0`) and shutdown (`0x14001297D`), gated by `Policy_BenchWA & 0x8`.
5. **Foreground callback map correction:** `0x140009180..0x140009E81` is `GetProcessNameW` (with PID cache map `0x140064CA0`); `0x140009E90..0x14000A2B0` is `GetProcessNameA_Cached` (map `0x140064AF0`, used only for `Policy_DynamicPLxLOG` diagnostic logging); the actual foreground handler `runFGFunc` is `0x1400108E0..0x140012025`, invoked by worker thread `0x140008B90`.
6. **Opcode `0x1002` (`MINIWIN`) quirk:** It does not call `EnumWindows` or `ShowWindow`. It loops calling `GetForegroundWindow()`, posts `WM_SYSCOMMAND (0x112) / SC_MINIMIZE (0xF020)`, exits only on class substring `"TrayWnd"`, and skips `"Progman"` or any class containing `"W"` without sleeping (tight spin risk on windows like `CabinetWClass` or `Chrome_WidgetWin_1`).

---

## 1. Startup, Registry Flags, Globals, and Parent Check

### 1.1 Startup Sequence (`WinMain`, `0x1400121A0..0x140012A73`)

1. Calls `LoadConfig` (`0x14000A780`) to read policy DWORDs and `ITS_CurrentSetting` from `HKLM\SYSTEM\CurrentControlSet\Services\LenovoProcessManagement\Parameters`.
2. Creates single-instance mutex `L"LenovoPPM.Mutex_123edc"` (`0x1400121C7`). If `GetLastError() == ERROR_ALREADY_EXISTS (0xB7)`, logs `"Current process is exist."`, closes mutex, returns `-1`.
3. Dynamically loads `NTDLL.DLL` and resolves `NtQueryInformationProcess` into `0x140064878`.
4. Calls `GetParentProcessId(GetCurrentProcessId())` (`0x140008ED0`) **twice** (once for validation, once for logging) and calls `IsTrustService(parentPid)` (`0x14000A320`). Exits `-1` if `IsTrustService` returns `0`.
5. If `(Policy_BenchWA & 0x2) != 0`, calls `Read_REG_WhiteList` (`0x14000B5C0`). If that returns non-zero AND map `0x140064C00` is empty (`size == 0`), exits `-1` (`0x14001229B..0x1400122A3`).
6. Stores own PID in `0x140064978`. Loads window class/title strings (`IDS 0x67`, `0x6D`), registers class with `WndProc = 0x14000CC20`, creates hidden `10x10` `WS_OVERLAPPEDWINDOW (0xCF0000)` window stored in `0x140064840`.
7. Calls `OpenSCManagerW(nullptr, L"ServicesActive", 0x10000000 /*GENERIC_ALL*/)` -> `0x140064A78` and `OpenServiceW(scm, L"LenovoProcessManagement", 0x100 /*SERVICE_USER_DEFINED_CONTROL*/)` -> `0x140064A80`. On failure, clears `g_64CB0 = 0` and skips RPC/camera/audio startup.
8. If `Policy_Send2ServOption (0x140064834) == 1`, initializes MS-RPC client context at `0x140064B00` via `0x1400151C0` (`ncacn_np`, `\pipe\Lenovo.ProcessManager.EndPoint_576a0c`, `RPC_C_AUTHN_LEVEL_PKT_PRIVACY=6`, `RPC_C_AUTHN_WINNT=10`).
9. Conditionally schedules background tasks:
   - If `Policy_BenchWA & 0x8`: spawns `runCameraFunc` (`0x1400108A0`, `LenovoCamera.dll`).
   - If `Policy_BenchWA & 0x100000`: spawns `runAudioFunc` (`0x140010710`, WASAPI mic capture monitor).
10. Creates events and worker threads unconditionally:
    - Input activity event `0x140064850` + thread `0x14000ABF0` (handle `0x140064858`).
    - 20 s foreground watchdog thread `0x140008C00` (handle `0x140064870`).
    - Foreground event `0x140064860` + worker thread `0x140008B90` (handle `0x140064868`).
11. If `Policy_NamedPipe (0x140064880) == 1`, allocates `CDispatchCommand` (`0x18` bytes -> `0x140064888`) and starts pipe client thread `0x14000B190` on `\\.\Pipe\Lenovo.Dispatcher.EndPoint_041978ea`.
12. Installs `SetWinEventHook(EVENT_SYSTEM_FOREGROUND=3, 3, nullptr, 0x14000CBE0, 0, 0, WINEVENT_OUTOFCONTEXT=0)` -> `0x140064CB8`. Exits `-1` if null.
13. Installs `SetWindowsHookExW(WH_MOUSE_LL=14, 0x140010660, hMod, 0)` -> `0x140064890` and `SetWindowsHookExW(WH_KEYBOARD_LL=13, 0x140010660, hMod, 0)` -> `0x140064898` (logs errors only, continues if null).
14. Enters `GetMessageW` / `TranslateAcceleratorW` / `TranslateMessage` / `DispatchMessageW` loop until `WM_QUIT (0x12)`.
15. Shutdown (`0x14001285F..0x140012A73`): sets `0x140064A90 = 1`, disconnects RPC (`0x140015190`), waits `1000 ms` on pipe thread then calls `TerminateThread`, terminates audio/input/FG/watchdog threads (no stop-event join), calls `DisConnecteCamera` if `Policy_BenchWA & 0x8`, closes service/event handles, calls `UnhookWinEvent` and `UnhookWindowsHookEx`.

### 1.2 Exact Registry Paths and Values Read/Written

All reads go through `0x14000BB20(void* out, const char* name, DWORD type)` (`REG_DWORD`, size 4, `KEY_READ = 0x20019`), and all writes go through `0x14000CCB0(const char* name, DWORD val)` (or inline code at `0x1400117F7..0x140011949`), all under:

`HKLM\SYSTEM\CurrentControlSet\Services\LenovoProcessManagement\Parameters` (`0x140047370`)

| Value Name | R/W | Reader/Writer VA | Global / Target | Semantics & 21VH Backup Value |
| --- | --- | --- | --- | --- |
| `Policy_DynamicPLxLOG` | R | `0x14000A799` | `0x140064AE0` (`== 1`) | Enables verbose foreground mismatch logging (`0x140010A13`) and log writer `0x140016940`. Absent on 21VH (default 0). |
| `Policy_Dytctest` | R | `0x14000A7C2` | `0x140064AD0`, `0x140064AD4` | Checked **first**; overrides `Policy_DispatcherFunc` if present. Absent on 21VH. |
| `Policy_DispatcherFunc` | R | `0x14000A7DD` | `0x140064AD0`, `0x140064AD4` | Fallback if `Policy_Dytctest` fails. Bits 12 (`0x1000`) or 23 (`0x800000`) set `0x140064AE4 = 1`. Bit 22 (`0x400000`) sets `0x140064839 = 1`. **21VH: `0x0520D511`** (bit 12 = 1, bit 22 = 0, bit 23 = 0). |
| `Policy_DynamicPLx` | R | `0x14000A846` | `0x14006482C` | Stored and logged only; no other xrefs in `LNV_DES.exe`. **21VH: `0x0C` (12)**. |
| `Policy_BenchWA` | R | `0x14000A877` | `0x140064824` | Bitmask gating whitelist/camera/audio/priority features (see §1.3). **21VH: `0x8242`**. |
| `Policy_NamedPipe` | R | `0x14000A89C` | `0x140064880` (`== 1`) | Enables `041978ea` command pipe client thread. **21VH: `1`**. |
| `Policy_SWOEMV` | R | `0x14000A8C5` | `0x140064828` | **Bug (`0x14000A8DA`):** writes `eax` (`0`, `ReadReg` status) instead of `[rsp+20h]` (`3`). **21VH: `3`**. |
| `Policy_Send2ServOption` | R | `0x14000A8E6` | `0x140064834` | `1` = use MS-RPC `SendWin32Message` (with `ControlService` fallback); `0` = direct `ControlService`. **21VH: `1`**. |
| `Policy_EnableSAGV` | R | `0x14000A91F` | `0x140064838` (`== 1`) | Enables foreground hook when `level == 3` (opcode `0x1004` and startup). **21VH: `1`**. |
| `Policy_LONGTurbo` | R | `0x14000A961` | `0x140062078` (init `1`) | Gates parent-app `javaw`/`pcmark10`/`svchost` XOR branch (`0x1400116C5`). Copy-paste log string prints `"g_iSend2ServOption is %d"`. Absent on 21VH (stays `1`). |
| `ITS_CurrentSetting` | R | `0x14000A992` | `0x140064A94` | Initial ITS mode used to compute startup `0x140064CB0` (`mode == 0 \|\| (g_64838 && mode == 3)`). **21VH: `0`**. |
| `Policy_DPSTPowerLevel` | R/W | `0x140012F50` / `0x140012F76` | local in `0x140012DF0` | Saved when `g_64A94 == 0 && curLevel != 0`; read when `itsMode == 0` (defaults to `2` if missing). |
| `Policy_VBPowerLevel` | R/W | `0x140013609` / `0x140013685` | local in `0x1400133E0` | Excluded AMD Vari-Bright path (`0x1006`). |
| `Policy_EPPTurbo` | W | `0x14001181F..0x140011923` | `REG_DWORD` | Written by `runFGFunc` when matched in `!*.exe` map (`0x140064C00`) with non-zero nibble `(val >> 24) & 0xF`. |
| `!*.exe` (`REG_DWORD`, 4 B on 21VH; stock passes 8 B buffer) | R (enum) | `0x14000B5C0` | map `0x140064C00` | Strips leading `'!'` and trailing `.exe` (4 chars), lowercases via `0x140027600`, inserts `std::map<std::wstring, uint64_t>`. Stock passes an 8-byte zeroed buffer (`cbData = 8`) to `RegEnumValueW` without checking `lpType`; `active` `ThinkBookDES.exe` (`src/des/foreground_rawinput.cpp`) accepts both `REG_DWORD` (4 B) and `REG_QWORD` (8 B). |
| `$*.exe` (`REG_DWORD`, 4 B) | R (enum) | `0x14000B944` | map `0x140064C90` | Strips leading `'$'` and trailing `.exe`, lowercases, inserts `std::map<std::wstring, uint32_t>`. Never read elsewhere in `LNV_DES.exe`. |

*(Note: `Policy_Mouse` is NOT read. `ITS_CurrentSettingV` is NOT read. `Read_REG_WhiteList` at `0x14000B5C0` allocates a `0x208`-byte name buffer with `cchName = 0x200` chars = `0x400` bytes, a latent buffer-overrun bug in stock code if a value name exceeds 260 chars.)*

### 1.3 Global Flags & `Policy_BenchWA` Bitmask

| Global VA | Type | Set By | Used By & Active 21VH State |
| --- | --- | --- | --- |
| `0x140064824` | `uint32_t` | `Policy_BenchWA` (`0x14000A890`) | Bit 0 (`0x1`): fallback `0xB2` branch when bit 1 is 0 (`0x140011E9D`).<br>Bit 1 (`0x2`): calls `0x14000B5C0` (`!*.exe`) & enables `0x140011577` (**ON**, `0x8242`).<br>Bit 3 (`0x8`): `LenovoCamera.dll` thread (`0x1400124CF`, `0x140012974`) (**OFF**).<br>Bit 12 (`0x1000`): `SetPriorityClass(0x8000)` boost/rollback (`0x140011A48`) (**OFF**).<br>Bit 20 (`0x100000`): WASAPI mic monitor (`0x140012553`, `0x14001291D`) (**OFF**). |
| `0x140064834` | `uint32_t` | `Policy_Send2ServOption` (`0x14000A906`) | `1` = MS-RPC `SendWin32Message`, `0` = `ControlService`. **ON (1)**. |
| `0x140064838` | `uint8_t` | `Policy_EnableSAGV == 1` (`0x14000A93D`) | Allows FG hook at `level == 3` in `0x140004820` and startup `0x14000AA03`. **ON (1)**. |
| `0x140064839` | `uint8_t` | `Policy_DispatcherFunc` bit 22 (`0x14000A82E`) | Allows FG hook at `level == 1` in `0x14000482D`. **OFF (0)** on 21VH (`0x0520D511 & 0x400000 == 0`). Note: startup `0x14000A9BA..0x14000AA45` forgets to check `g_64839 && mode == 1`. |
| `0x14006483B` | `uint8_t` | `runFGFunc`: `1` on `L"explorer"` (`0x140011399`), `0` on next FG event (`0x1400109D5`) | Allows mouse/keyboard hook (`0x140010683`) to signal `0x140064850` even when `0x140064AE4 == 0`. |
| `0x140064AE4` | `uint32_t` | `Policy_DispatcherFunc` bit 12 or bit 23 (`0x14000A81E`) | Enables mouse/keyboard hook unconditionally. **ON (1)** on 21VH (`0x0520D511 & 0x1000 != 0`; bit 23 = 0). |
| `0x140064CB0` | `uint32_t` | `0x14000A9CC/AA19/AA45`, `0x140008760/87A1` | Master foreground-hook processing enable flag (checked in `0x14000C0EA`, `0x14000AC43`, `0x140008C25`, `0x14000CBE5`, `0x140011473`). |
| `0x140064A90` | `uint32_t` | Opcode `0x0001` (`0x1400046AC`) or msg loop exit (`0x140012872`) | Global process-exit flag polled by worker threads. |
| `0x140064886` | `uint8_t` | `0x140008788`, `0x14000A9DF`; cleared `0x1400111F1` | Forces next `runFGFunc` to evaluate current `GetForegroundWindow()` PID even if unchanged. |
| `0x140064887` | `uint8_t` | `0x140011460` (UWP enum fail); cleared `0x140011201` | Forces next `runFGFunc` to re-run and skips repeating failed `applicationframehost` notification. |

### 1.4 Parent-Check Logic (`0x140008ED0` & `0x14000A320`) and Clean-Room RAII Design

Stock behavior:
- `GetParentProcessId(pid)` (`0x140008ED0`) calls `OpenProcess(PROCESS_ALL_ACCESS=0x1FFFFF, FALSE, pid)` and `NtQueryInformationProcess(hProc, ProcessBasicInformation=0, &pbi, 0x30, &retLen)`, returning `pbi.InheritedFromUniqueProcessId`. Leaks `hProc` on every call (called twice in `WinMain`).
- `IsTrustService(parentPid)` (`0x14000A320`) calls `OpenProcess(PROCESS_QUERY_INFORMATION=0x400, FALSE, parentPid)` and `OpenProcess(0x400, FALSE, selfPid)`, queries `QueryFullProcessImageNameW` (1024-wchar buffer for parent, `0x104`-wchar buffer for self — too small for long paths!), strips own executable name after last `\`, appends `L"LNVDispatcherService.exe"` (`0x140047AA8`), and compares case-insensitively. Leaks both handles unconditionally. No Authenticode signature check is performed.

Clean-room `ThinkBookDES.exe` parent check (zero leaked handles, verifies `<des_dir>\ThinkBookDispatcher.exe`):

```cpp
#include <windows.h>
#include <winternl.h>
#include <cwctype>
#include <string>
#include <vector>

struct UniqueHandle {
    HANDLE h = nullptr;
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE handle) noexcept
        : h(handle == INVALID_HANDLE_VALUE ? nullptr : handle) {}
    ~UniqueHandle() { if (h) CloseHandle(h); }
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& o) noexcept : h(o.h) { o.h = nullptr; }
    UniqueHandle& operator=(UniqueHandle&& o) noexcept {
        if (this != &o) { if (h) CloseHandle(h); h = o.h; o.h = nullptr; }
        return *this;
    }
    HANDLE get() const noexcept { return h; }
    explicit operator bool() const noexcept { return h != nullptr; }
};

static std::wstring QueryImagePath(HANDLE process) {
    DWORD cap = 1024;
    for (;;) {
        std::wstring buf(cap, L'\0');
        DWORD len = cap;
        if (QueryFullProcessImageNameW(process, 0, buf.data(), &len)) {
            buf.resize(len);
            return buf;
        }
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || cap >= 32768) return {};
        cap *= 2;
    }
}

bool VerifyParentIsThinkBookDispatcher() {
    using FnNtQueryInfoProc = NTSTATUS(NTAPI*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
    auto* ntq = reinterpret_cast<FnNtQueryInfoProc>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    if (!ntq) return false;

    PROCESS_BASIC_INFORMATION pbi{};
    ULONG retLen = 0;
    if (ntq(GetCurrentProcess(), ProcessBasicInformation, &pbi, sizeof(pbi), &retLen) < 0 ||
        retLen != sizeof(pbi)) {
        return false;
    }
    const DWORD parentPid = static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(pbi.InheritedFromUniqueProcessId));
    if (parentPid == 0) return false;

    UniqueHandle parent(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, parentPid));
    if (!parent) return false;

    std::wstring parentPath = QueryImagePath(parent.get());
    std::wstring selfPath = QueryImagePath(GetCurrentProcess());
    if (parentPath.empty() || selfPath.empty()) return false;

    const auto slash = selfPath.find_last_of(L'\\');
    if (slash == std::wstring::npos) return false;
    std::wstring expectedPath = selfPath.substr(0, slash + 1) + L"ThinkBookDispatcher.exe";

    return _wcsicmp(parentPath.c_str(), expectedPath.c_str()) == 0;
}
```

*(Optionally also verify `expectedPath` and `parent` start time precedes self start time to harden against PID reuse.)*

**Clean-room parent-exit supervision (`active`, `src/des/des_raii.hpp`, `src/des/des_main.cpp`):** `VerifyParentIsThinkBookDispatcher` requests `PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE` (with `PROCESS_QUERY_LIMITED_INFORMATION` `fallback`) and returns the verified handle to `wmain`, which attaches `RegisterWaitForSingleObject(..., WT_EXECUTEONLYONCE)` (`UniqueWaitHandle`). If parent `ThinkBookDispatcher.exe` terminates unexpectedly, `ThinkBookDES.exe` immediately signals `stop_event` and posts `WM_CLOSE` to release `LenovoPPM.Mutex_123edc` without orphaned polling deadlocks. `parentWait.reset()` (`UnregisterWaitEx(..., INVALID_HANDLE_VALUE)`) runs before destroying wait context, IPC client, or foreground controller.

---

## 2. Opcode `0x1001` (`IntelGFX-OPST-GFX`, IGCL `ControlLib.dll`)

Wire format (from [spec-ipc-des.md](spec-ipc-des.md#21-primary-command-pipe-pipelenovodispatcherendpoint_041978ea)): 14 bytes total, `payload_len = 6`, `+8: uint8_t itsMode`, `+9: uint8_t enable`, `+10: uint8_t arg2`, `+11: uint8_t arg3`, `+12..13: uint16_t extra`. If `enable == 0`, returns `1` (`status = 0`, no-op). Otherwise calls `0x140013160(itsMode, arg2)` and returns `iRet == 0` (`status = 0` on `CTL_RESULT_SUCCESS`, else `6`).

### 2.1 Dynamic Loading of `ControlLib.dll` (`0x140003380..0x140003483`)

- When no runtime path override is set (`0x140064798 == nullptr`), `ctlInit` checks `uint16_t` major version at `[pInitArgs + 0x0A] <= 1` (else returns `0x40000009`), formats `L"ControlLib.dll"`, and calls:
  `LoadLibraryExW(L"ControlLib.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32 /*0x800*/)`.
- Resolves exports via `GetProcAddress` (only 8 of the 99 statically linked `ctl*` wrappers are called by `LNV_DES.exe` business logic; all 125 exports are present in `C:\Windows\System32\ControlLib.dll`):
  1. `ctlInit` (`0x140003380`)
  2. `ctlClose` (`0x140001F20`)
  3. `ctlEnumerateDevices` (`0x140002360`)
  4. `ctlEnumerateDisplayOutputs` (`0x1400023D0`)
  5. `ctlGetDisplayProperties` (`0x140002B20`)
  6. `ctlGetPowerOptimizationCaps` (`0x140002D60`)
  7. `ctlGetPowerOptimizationSetting` (`0x140002DC0`)
  8. `ctlSetPowerOptimizationSetting` (`0x140004230`)
- Note: `0x140001F20` (`ctlClose`) calls `FreeLibrary(g_hControlLib)` and zeroes `g_64790` **only if** `ctlClose(hApi)` returns `CTL_RESULT_SUCCESS (0)`.

### 2.2 C++20 IGCL Struct Layouts & Constants

Every size and offset below is verified directly against `0x140012DF0..0x1400133D0` stack displacements and matches Intel IGCL `igcl_api.h` natural x64 alignment.

```cpp
#pragma once
#include <cstddef>
#include <cstdint>

namespace igcl {

using ctl_result_t = uint32_t;
using ctl_api_handle_t = void*;
using ctl_device_adapter_handle_t = void*;
using ctl_display_output_handle_t = void*;

constexpr ctl_result_t CTL_RESULT_SUCCESS                        = 0x00000000u;
constexpr ctl_result_t CTL_RESULT_ERROR_NOT_INITIALIZED          = 0x40000001u;
constexpr ctl_result_t CTL_RESULT_ERROR_UNSUPPORTED_VERSION      = 0x40000009u;
constexpr ctl_result_t CTL_RESULT_ERROR_INVALID_NULL_HANDLE      = 0x4000000Du;
constexpr ctl_result_t CTL_RESULT_ERROR_INVALID_NULL_POINTER     = 0x4000000Eu;
constexpr ctl_result_t CTL_RESULT_ERROR_LOAD                     = 0x40000026u;

constexpr uint32_t CTL_IMPL_VERSION_1_1                          = 0x00010001u; // (1u << 16) | 1u
constexpr uint32_t CTL_DISPLAY_CONFIG_FLAG_DISPLAY_ATTACHED      = 0x00000002u; // CTL_BIT(1)
constexpr uint32_t CTL_POWER_OPTIMIZATION_PLAN_BALANCED          = 0u;
constexpr uint32_t CTL_POWER_OPTIMIZATION_FLAG_DPST              = 0x00000004u; // CTL_BIT(2)
constexpr uint32_t CTL_POWER_OPTIMIZATION_DPST_FLAG_BKLT         = 0x00000001u; // CTL_BIT(0)
constexpr uint32_t CTL_POWER_OPTIMIZATION_DPST_FLAG_OPST         = 0x00000004u; // CTL_BIT(2)
constexpr uint32_t CTL_POWER_SOURCE_DC                           = 1u;

struct ctl_application_id_t {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
};
static_assert(sizeof(ctl_application_id_t) == 0x10);

struct ctl_init_args_t {
    uint32_t             Size;             // +0x00: 0x24 (36)
    uint8_t              Version;          // +0x04: 0
    uint8_t              pad0[3];          // +0x05..0x07
    uint32_t             AppVersion;       // +0x08: 0x00010001 (major word at +0x0A checked <= 1)
    uint32_t             flags;            // +0x0C: 0
    uint32_t             SupportedVersion; // +0x10: [out] 0 on input
    ctl_application_id_t ApplicationUID;   // +0x14: all zeroes
};
static_assert(sizeof(ctl_init_args_t) == 0x24);
static_assert(offsetof(ctl_init_args_t, Size) == 0x00);
static_assert(offsetof(ctl_init_args_t, Version) == 0x04);
static_assert(offsetof(ctl_init_args_t, AppVersion) == 0x08);
static_assert(offsetof(ctl_init_args_t, flags) == 0x0C);
static_assert(offsetof(ctl_init_args_t, SupportedVersion) == 0x10);
static_assert(offsetof(ctl_init_args_t, ApplicationUID) == 0x14);

// Only DisplayConfigFlags (+0x30) is read by LNV_DES.exe (Size = 0xC8 = 200 bytes).
struct ctl_display_properties_t {
    uint32_t Size;               // +0x00: 0xC8
    uint8_t  Version;            // +0x04: 0
    uint8_t  opaque_05[0x2B];    // +0x05..0x2F: untouched by LNV_DES.exe (zero-init)
    uint32_t DisplayConfigFlags; // +0x30: bit 0x2 = CTL_DISPLAY_CONFIG_FLAG_DISPLAY_ATTACHED
    uint8_t  opaque_34[0x94];    // +0x34..0xC7: untouched by LNV_DES.exe (zero-init)
};
static_assert(sizeof(ctl_display_properties_t) == 0xC8);
static_assert(offsetof(ctl_display_properties_t, DisplayConfigFlags) == 0x30);

struct ctl_power_optimization_caps_t {
    uint32_t Size;              // +0x00: 0x0C (12)
    uint8_t  Version;           // +0x04: 0
    uint8_t  pad0[3];           // +0x05..0x07
    uint32_t SupportedFeatures; // +0x08: [out] tested with 0x4 (CTL_POWER_OPTIMIZATION_FLAG_DPST)
};
static_assert(sizeof(ctl_power_optimization_caps_t) == 0x0C);
static_assert(offsetof(ctl_power_optimization_caps_t, SupportedFeatures) == 0x08);

// Embedded at offset +0x14 of ctl_power_optimization_settings_t.
// Note: LNV_DES.exe leaves the first 5 bytes (+0x00..+0x04 of dpst, i.e. struct +0x14..+0x18) zeroed.
struct ctl_power_optimization_dpst_t {
    uint8_t  header_zeroed[5];  // +0x00..+0x04 (settings +0x14..+0x18): zeroed by LNV_DES.exe
    uint8_t  MinLevel;          // +0x05 (settings +0x19): [out]
    uint8_t  MaxLevel;          // +0x06 (settings +0x1A): [out]
    uint8_t  Level;             // +0x07 (settings +0x1B): [in/out]
    uint32_t SupportedFeatures; // +0x08 (settings +0x1C): [out] bit 0 (BKLT) or bit 2 (OPST)
    uint32_t EnabledFeatures;   // +0x0C (settings +0x20): [in/out] bit 0 (BKLT) or bit 2 (OPST)
};
static_assert(sizeof(ctl_power_optimization_dpst_t) == 0x10);
static_assert(offsetof(ctl_power_optimization_dpst_t, MinLevel) == 0x05);
static_assert(offsetof(ctl_power_optimization_dpst_t, MaxLevel) == 0x06);
static_assert(offsetof(ctl_power_optimization_dpst_t, Level) == 0x07);
static_assert(offsetof(ctl_power_optimization_dpst_t, SupportedFeatures) == 0x08);
static_assert(offsetof(ctl_power_optimization_dpst_t, EnabledFeatures) == 0x0C);

struct ctl_power_optimization_settings_t {
    uint32_t Size;                     // +0x00: 0x2C (44)
    uint8_t  Version;                  // +0x04: 0
    uint8_t  pad0[3];                  // +0x05..0x07
    uint32_t PowerOptimizationPlan;    // +0x08: 0 (BALANCED)
    uint32_t PowerOptimizationFeature; // +0x0C: 4 (CTL_POWER_OPTIMIZATION_FLAG_DPST)
    uint8_t  Enable;                   // +0x10: 0 on get, 1 on set
    uint8_t  pad1[3];                  // +0x11..0x13
    union {
        ctl_power_optimization_dpst_t DPSTInfo;
        uint8_t raw[0x14];             // +0x14..0x27 (union size 20 B from sibling PSR/LRR structs)
    } FeatureSpecificData;
    uint32_t PowerSource;              // +0x28: 1 (CTL_POWER_SOURCE_DC)
};
static_assert(sizeof(ctl_power_optimization_settings_t) == 0x2C);
static_assert(offsetof(ctl_power_optimization_settings_t, Size) == 0x00);
static_assert(offsetof(ctl_power_optimization_settings_t, Version) == 0x04);
static_assert(offsetof(ctl_power_optimization_settings_t, PowerOptimizationPlan) == 0x08);
static_assert(offsetof(ctl_power_optimization_settings_t, PowerOptimizationFeature) == 0x0C);
static_assert(offsetof(ctl_power_optimization_settings_t, Enable) == 0x10);
static_assert(offsetof(ctl_power_optimization_settings_t, FeatureSpecificData) == 0x14);
static_assert(offsetof(ctl_power_optimization_settings_t, PowerSource) == 0x28);

} // namespace igcl
```

*(Note: verify `ctl_power_optimization_dpst_t` matches the exact `ControlLib.dll` header on target driver updates if Microsoft/Intel revises IGCL; `LNV_DES.exe` checks `dpst.SupportedFeatures` / `EnabledFeatures` bit `4` (`OPST`) and bit `1` (`BKLT`).)*

### 2.3 Call Sequence & `(itsMode, arg2)` Mapping (`0x140013160` -> `0x140012DF0`)

1. `ctlInit(&initArgs, &hApi)` with `Size=0x24`, `Version=0`, `AppVersion=0x00010001`, `flags=0`, `ApplicationUID={0}`.
2. Two-call `ctlEnumerateDevices(hApi, &devCount, nullptr)` then `ctlEnumerateDevices(hApi, &devCount, devices)`.
3. For each device handle: two-call `ctlEnumerateDisplayOutputs(hDev, &dispCount, nullptr)` then `ctlEnumerateDisplayOutputs(hDev, &dispCount, displays)`.
4. For each display handle: `ctlGetDisplayProperties(hDisp, &props)` (`Size=0xC8`). If `(props.DisplayConfigFlags & 0x02) != 0`, invoke `ApplyOpst(hDisp, itsMode, arg2)`:
   - `ctlGetPowerOptimizationCaps(hDisp, &caps)` (`Size=0x0C`). If `ret != 0` return `ret`. If `(caps.SupportedFeatures & 0x4) == 0` return `0`.
   - `ctlGetPowerOptimizationSetting(hDisp, &get)` (`Size=0x2C`, `Plan=0`, `Feature=4`, `PowerSource=1`). If `ret != 0` return `ret`. If `get.Enable == 0` return `0`.
   - **Baseline save / early-exit guard (`0x140012F26..0x140012F5C`):**
     - If `itsMode == 0xFF && g_lastItsMode != 0`: return `0` immediately (do not override).
     - If `g_lastItsMode == 0 && get.DPSTInfo.Level != 0`: persist `get.DPSTInfo.Level` to `HKLM\...\Parameters\Policy_DPSTPowerLevel`.
   - **Target level mapping (`0x140012F62..0x140012FC2`):**

| `itsMode` | `targetLevel` | Notes |
| --- | --- | --- |
| `0xFF` | `arg2` | Direct override (only allowed when `g_lastItsMode == 0`). |
| `0` | `RegRead("Policy_DPSTPowerLevel")` (default `2` if missing) | Restores saved user/OEM baseline DPST/OPST level. |
| `1` | `get.DPSTInfo.MaxLevel` | Maximum power saving (`rbp-0x27`). |
| `3` | `get.DPSTInfo.MinLevel` | Minimum aggressiveness (`rbp-0x28`). |
| Any other (e.g., `2`) | `0` | Clamped below to `MinLevel` before `ctlSetPowerOptimizationSetting`. |

   - Updates `g_lastItsMode = itsMode`.
   - If `targetLevel == get.DPSTInfo.Level`: return `0`.
   - Checks `(get.DPSTInfo.SupportedFeatures & 4) != 0 || (get.DPSTInfo.SupportedFeatures & 1) != 0`; else return `0`.
   - Clamps: `if (targetLevel < MinLevel) targetLevel = MinLevel; else if (targetLevel > MaxLevel) targetLevel = MaxLevel;`.
   - Builds zeroed `set` (`Size=0x2C`, `Version=0`, `Plan=0`, `Feature=4`, `Enable=1`, `PowerSource=1`, `DPSTInfo.Level = targetLevel`, `DPSTInfo.EnabledFeatures = (get.DPSTInfo.SupportedFeatures & 4) ? 4 : 1`).
   - Calls `ctlSetPowerOptimizationSetting(hDisp, &set)`. If `ret != 0`, return `ret`.
   - Re-reads via `ctlGetPowerOptimizationSetting(hDisp, &get)` for verification/logging (checks `get.DPSTInfo.EnabledFeatures & 4`).

### 2.4 Clean-Room Teardown Fixes

Stock `0x140013160` leaks `hApi` (never calls `ctlClose` on success), leaks the `devices` array on success, returns `0` on `ctlEnumerateDevices` failure (`0x1400133A1`) hiding the error, and keeps a sticky global error code `0x140064D90` never reset on entry. `ThinkBookDES.exe` must:
- Keep `ControlLib.dll` behind a scoped RAII wrapper calling `ctlClose(hApi)` first and calling `FreeLibrary(hMod)` only when `ctlClose` returns `CTL_RESULT_SUCCESS` (or on process exit).
- Store device/display handles in `std::vector`.
- Return the per-call `ctl_result_t` directly without sticky globals.

---

## 3. Opcodes `0x1002`, `0x1004`, `0x1005`, `0x1007`, `0x0001`, and Excluded Paths

All opcodes execute in `CDispatchCommand::ExecuteCommand` (`0x140004660`), returning `1` (`header.status = 0`) or `0` (`header.status = 6`).

### 3.1 Opcode `0x1002` — `MINIWIN` (`0x1400138B0..0x140013D75`)

- Payload: `+8: uint8_t enable` (total wire 9 B, `payload_len = 1`).
- If `enable != 0`: logs `"Cancel ResumeWindows"`, returns `1` (`status = 0`).
- If `enable == 0`: executes `0x1400138B0`:
  1. Calls `GetForegroundWindow()`.
  2. If `IsZoomed(hwnd) != 0`, inserts `(1, hwnd)` into map `0x140064E58` (dead map; never read).
  3. Calls `GetWindowTextA(hwnd, title, 0x104)` (unused) and `GetClassNameA(hwnd, cls, 0x104)`.
  4. **Substring skip checks** (via `0x140019A40`, case-sensitive `std::string::find`):
     - Contains `"TrayWnd"` -> **breaks loop** and returns (`"MiniMizeALL-End"`).
     - Contains `"Progman"` -> skips minimizing, **loops back immediately**.
     - Contains `"W"` -> skips minimizing, **loops back immediately**.
  5. Otherwise calls `PostMessageW(hwnd, WM_SYSCOMMAND /*0x112*/, SC_MINIMIZE /*0xF020*/, 0)`, increments `0x140064E00`, inserts `(counter, hwnd)` into map `0x140064E30` (never read), and loops back.
- **Clean-room status (`active`):** `HandleMiniWinCommand` (`src/des/display_ipf_ops.cpp`) replaces the unthrottled `"W"`/`"Progman"` spin loop with a single `EnumWindows` pass (hard cap 128 visible top-level minimizable windows, skipping `Shell_TrayWnd`, `Shell_SecondaryTrayWnd`, `Progman`, and `WorkerW`) posting `WM_SYSCOMMAND` / `SC_MINIMIZE`.

### 3.2 Opcode `0x1004` — Foreground Hook Gate (`0x1400047F9..0x14000485D`, `0x140008750`)

- Payload: `+8: uint8_t level` (total wire 9 B, `payload_len = 1`). Does **not** set thermal mode directly.
- Evaluates:
  `bool enable = (level == 0) || (g_64838 != 0 && level == 3) || (g_64839 != 0 && level == 1);`
- Calls `0x140008750(enable)`:
  - If `enable != 0`: sets `g_64CB0 = 1`. If `g_64CB8 != nullptr` (hook installed), sets `g_64886 = 1` and calls `SetEvent(g_64860)` to trigger immediate foreground evaluation.
  - If `enable == 0`: sets `g_64CB0 = 0` (leaves `SetWinEventHook` installed, just suppresses callbacks and 20 s checks).
- Always returns `1` (`status = 0`).

### 3.3 Opcode `0x1005` — `SWOEMV` (`0x140004783..0x1400047F4`, `0x1400149E0`, `0x14000CA70`)

- Wire length: **14 bytes** (`header.payload_len` has vendor quirk `1`). Payload: `+8: uint16_t p0`, `+10: uint16_t p1`, `+12: uint16_t p2`.
- Branch A (`p1 > 1000` / `0x3E8`):
  - If `p0 != 0`: calls `0x1400149E0(width=p1, height=p2, hz=p0)`:
    - Zeroes `DEVMODEW` (220 bytes = `0xDC`).
    - `dmSize (+0x44) = 0xDC`
    - `dmFields (+0x48) = 0x580000` (`DM_PELSWIDTH [0x080000] | DM_PELSHEIGHT [0x100000] | DM_DISPLAYFREQUENCY [0x400000]`)
    - `dmPelsWidth (+0xAC) = p1`
    - `dmPelsHeight (+0xB0) = p2`
    - `dmDisplayFrequency (+0xB8) = p0`
    - Calls `ChangeDisplaySettingsW(&dm, CDS_FULLSCREEN /*4*/)`.
  - If `p0 == 0`: calls `ChangeDisplaySettingsW(nullptr, 0)` (restores registry display mode).
  - Always returns `1` (`status = 0`), ignoring `ChangeDisplaySettingsW` return code.
- Branch B (`p1 <= 1000`):
  - Calls `0x14000CA70((uint8_t)p0, (uint8_t)p1)`: if `g_64828 != 0`, tail-jumps to `LenovoIPF.dll!SendOEMVUpdate(uint8_t id, uint8_t value)`. Returns `iRet == 0`.
  - **Stock bug:** `0x14000A8DA` stores `0` into `g_64828`, so Branch B never calls `SendOEMVUpdate` in stock `LNV_DES.exe`. (`InitialConnection_LNVDES` is also absent from `LNV_DES.exe` imports.)
  - **Clean-room status (`active`):** `HandleSwOemvCommand` (`src/des/display_ipf_ops.cpp`) executes Branch A (`p1 > 1000`) via `ChangeDisplaySettingsW` and treats Branch B (`p1 <= 1000`) as a clean no-op. `LenovoIPF.dll` import is `retired` in `ThinkBookDES.exe` (enforced by `--self-test` PE import check); service-side `IpfPdhEngine` owns all live ESIF `SendOEMVUpdate` calls.

### 3.4 Opcode `0x1007` — `RemoveExitPid` (`0x14000BE30..0x14000BF14`)

- Wire length: **40 bytes** (`header.payload_len` has vendor quirk `1`). Payload: `+8..39: uint32_t pids[8]`.
- Locks `CRITICAL_SECTION 0x140064BD8`, iterates `i = 0..7`, looks up `pids[i]` in `std::map<uint32_t, ProcCacheEntry>` (`0x140064CA0`), erases and frees node if found, unlocks CS. Returns `1` (`status = 0`).
- `ProcCacheEntry` node layout (`0x50` bytes): `+0x20: uint32_t pid`, `+0x28: std::wstring nameLowerNoExt` (32 B), `+0x48: uint32_t handleCount`, `+0x4C: uint32_t parentPid`.

### 3.5 Opcode `0x0001` — Clean Stop (`0x14000469A..0x1400046C7`)

- Wire length: 8 bytes (`payload_len = 0`).
- Calls `SetEvent(this->stopEvent /*+0x08*/)`, sets `g_64A90 = 1`, posts `PostMessageW(this->hwnd /*+0x10*/, WM_QUIT /*0x12*/, 0, 0)`. Returns `1` (`status = 0`).

### 3.6 Retired / Dead Paths on Intel 21VH

- **Opcode `0x1006` (`VB`, `0x1400133E0..0x14001383E`):** AMD Vari-Bright via `0x140001BB0` (`LoadLibrary` of `L"amdadlx64.dll"`, resolves `ADLXQueryFullVersion`, `ADLXQueryVersion`, `ADLXInitializeWithCallerAdl`, `ADLXInitializeWithIncompatibleDriver`, `ADLXInitialize`, `ADLXTerminate`). `retired` in `ThinkBookDES.exe`: handler returns `1` (`status = 0`) no-op.
- **`LenovoCamera.dll` (`0x1400108A0`, `0x14000FDC0`, thunks `0x14001C0F5..0x14001C101`):** Gated by `Policy_BenchWA & 0x8` (`0` on 21VH `0x8242`). `retired` in `ThinkBookDES.exe`.
- **WASAPI mic monitor (`0x140010710`, `0x14000C200..0x14000C8AF`):** Gated by `Policy_BenchWA & 0x100000` (`0` on 21VH `0x8242`). `retired` in `ThinkBookDES.exe`. (Also `$*.exe` map `0x140064C90` is populated by `0x14000B5C0` but never queried.)

---

## 4. Foreground Window Hook, Input Activity Thread, and Raw Input Replacement

### 4.1 Foreground Hook & Watchdog (`0x14000CBE0`, `0x140008B90`, `0x140008C00`)

- Hook: `SetWinEventHook(EVENT_SYSTEM_FOREGROUND /*3*/, 3, nullptr, 0x14000CBE0, 0, 0, WINEVENT_OUTOFCONTEXT /*0*/)`.
- Callback `0x14000CBE0(hHook, event, hwnd, idObject, idChild, ...)`: if `event == 3`, saves `g_64A58 = hwnd`, `g_64A60 = idObject`, `g_64A64 = idChild`; if `g_64CB0 != 0`, signals `SetEvent(g_64860)`.
- Worker thread `0x140008B90`: waits `INFINITE` on `g_64860`, resets it, calls `runFGFunc(g_64A58, g_64A60, g_64A64)` (`0x1400108E0`).
- Watchdog thread `0x140008C00`: loops `Sleep(20000)` (`0x4E20`); if `g_64CB0 != 0`, calls `SetEvent(g_64860)` (`"Check FG APP."`).

### 4.2 `GetProcessNameW` (`0x140009180..0x140009E17`) & Map `0x140064CA0`

- If `pid == 0`, clears `g_64B80` and `g_64BA0/BA4` and returns `false`.
- Checks `std::map<uint32_t, ProcCacheEntry>` at `0x140064CA0` under `CRITICAL_SECTION 0x140064BD8`. On hit, populates `g_64B80` (lowercase stem without `.exe`), `g_64BA0` (handle count), `g_64BA4` (parent PID), and returns `true`.
- On miss: opens process with `PROCESS_ALL_ACCESS (0x1FFFFF)` (clean-room: use `PROCESS_QUERY_LIMITED_INFORMATION`), calls `GetProcessHandleCount` and `QueryFullProcessImageNameW` (note stock `0x1400093A5` uses 260-wchar buffer), extracts lowercase basename without `.exe`, reads `InheritedFromUniqueProcessId` via `NtQueryInformationProcess`, inserts into `0x140064CA0` under CS, closes handle, returns `true`.

### 4.3 `runFGFunc` Complete Decision Flow (`0x1400108E0..0x140011FA0`)

1. Fetches `fgHwnd = GetForegroundWindow()` (`0x140064BC8`), `fgPid = GetWindowThreadProcessId(fgHwnd)`, and `eventPid = GetWindowThreadProcessId(eventHwnd)`.
2. **Debounce / event filter (`0x140010951..0x140010989`):** skips unless `g_64886 != 0` OR `g_64887 != 0` OR (`(fgPid != g_64ADC || eventPid != g_64AD8) && eventPid != g_64978 /*self*/ && !(idObject == -9 || idObject == -8) && idChild == 0`).
3. Saves `g_64ADC = fgPid`, `g_64AD8 = eventPid`, clears `g_6483B = 0`.
4. If `g_64886 == 1`, overrides `eventPid = fgPid` and jumps to step 8. If `fgPid == eventPid`, jumps to step 8.
5. Otherwise (`fgPid != eventPid`): resolves `eventName` and `fgName` via `GetProcessNameW`:
   - Logs mismatch if `Policy_DynamicPLxLOG (0x140064AE0) == 1`.
   - Prefix `L"cinebench"` (9 chars): skips `Sleep(1000)` and proceeds directly to step 8 with `eventPid` (`0x140010D0A..0x140010D20`).
   - Prefix `L"qqlive"` (6 chars) on `eventName` or `fgName`: checks `GetWindowLongW(hwnd, GWL_STYLE=-16) & 0x00C10000` (`WS_CAPTION | WS_MAXIMIZEBOX`); if zero, ignores popup noise and returns (`0x140010E80..0x14001104A`).
   - If `eventName.empty()` and `g_64AD8 == eventPid`: logs `"no name find ,Bye"` and returns.
   - Otherwise calls `Sleep(1000)`, re-queries `GetForegroundWindow()`, sets `eventPid = newFgPid`.
6. Step 8 (`0x1400111CD`): clears `g_64886` and `g_64887`; if neither was set and `g_64A48 /*lastPid*/ == eventPid`, returns.
7. Calls `GetProcessNameW(eventPid)` -> copies `g_64B80` into `g_64BA8`.
8. **App-category checks:**
   - `L"wps"` matching previous `g_64B60` (never written anywhere else in binary, so effectively dead): returns.
   - `handleCount == 0` OR substring `L"dwm"`: updates `g_64A48 = eventPid` and returns.
   - Exact `L"explorer"` (len 8): sets `g_6483B = 1` (enables input hook wake-up).
   - Exact `L"applicationframehost"` (len 20): calls `Sleep(100)` (plus `Sleep(1000)` if `g_64A48 == eventPid`), calls `EnumChildWindows(fgHwnd, 0x1400087C0, 0)` to resolve real UWP child exe name into `g_64BA8` (lowercased, stripped `.exe`). If still `L"applicationframehost"`, sets `g_64887 = 1` and skips notification.
9. If `g_64CB0 == 0`: updates `g_64A48 = eventPid` and returns.
10. **Map lookups:**
    - Looks up `g_64BA8` in hardcoded ignore `std::set<std::wstring>` (`0x140064B18`, initialized at `0x140001190`):
      `lockapp`, `facebeautify`, `userssctrl`, `searchhost`, `fnhotkeyutility`, `lsf`, `lenovonow.task`, `shellexperiencehost`, `procdump`.
    - If `Policy_BenchWA & 0x2` (active on 21VH): looks up `g_64BA8` in `!*.exe` map (`0x140064C00`).
      - Saves previous non-zero nibble into `g_64ACC`, extracts `nibble = (val >> 24) & 0xF` into `g_64AC8`.
      - **Matched branch (`nibble != 0` and not in ignore set `0x140064B18`):**
        - If `nibble == 1 && Policy_LONGTurbo != 0`: intends to XOR `0x320000` when parent exe is `javaw.exe`, `pcmark10.exe`, or `svchost.exe`. **Stock bug (`0x140011725..0x140011748`):** stores `bool` return value (`1`) of `GetProcessNameW` as `L"\x0001"` instead of `g_64B80`, making this XOR dead code.
        - Writes `REG_DWORD` `Policy_EPPTurbo = val` to `HKLM\...\Parameters`.
        - Sends control code **`0x94`** (RPC `flag = 2`), size `0x88` (with `val` at `+0x80`).
        - If `Policy_BenchWA & 0x1000` (off on 21VH): boosts `eventPid` via `SetPriorityClass(ABOVE_NORMAL_PRIORITY_CLASS=0x8000)` and rolls back `g_64A48` using map `0x140064B50`.
      - **Unmatched branch (`0x140011D50`):**
        - If `nibble == 1` and `g_64A48 == parentPid`, returns without sending.
        - Clears `g_64AC8 = 0`. If `g_64887 != 0 && g_64A48 == eventPid && name == "applicationframehost"`, returns.
        - If not in ignore set `0x140064B18`, sends control code **`0xB2`** (RPC `flag = 1`), size `0x88`.
    - Else if `Policy_BenchWA & 0x1` (inactive on 21VH): if not in ignore set, sends **`0xB2`** (RPC `flag = 1`), size `0x88`.
11. Updates `g_64A48 = eventPid`.

### 4.4 Exact `0x88`-Byte IPC Payload & Control Code Mapping (`0x14000C0D0`)

Bridge `0x14000C0D0(hSvc, dwControl, size, data)` gates on `g_64CB0 != 0`. If `Policy_Send2ServOption (0x140064834) == 1`, maps `dwControl` to MS-RPC `SendWin32Message(hBinding, flag, size, data)` (IDL in [spec-ipc-des.md](spec-ipc-des.md#23-ms-rpc-interface-pipelenovoprocessmanagerendpoint_576a0c)); falls back to `ControlService(hSvc, dwControl, &status)` on RPC error or unmapped code.

| Control Code | RPC `flag` | `size` (bytes) | Caller VA | Payload Details |
| --- | ---: | ---: | --- | --- |
| `0x94` | `2` | `0x88` (136) | `0x140011A10` | `ForegroundPayload` below; `+0x80` = `uint64_t entryVal` from `!*.exe` map (service reads low `uint32_t` as `dwAPPInfo2AI`). |
| `0xB2` | `1` | `0x88` (136) | `0x140011E7B`, `0x140011F6B` | `ForegroundPayload` below; stock leaves `+0x80..+0x87` uninitialized stack bytes (clean-room: zero-init entire struct!). |
| `0xB3` | `3` | `0` | `0x14000AC88` | Input activity pulse from thread `0x14000ABF0`; `data = &0x14006484C`, `size = 0`. |
| *(mapped)* `0xB4` | `4` | — | *(none in `LNV_DES.exe`)* | Mapped inside `0x14000C157` (`flag = 4`) but never sent by `LNV_DES.exe`. |
| `0xB7` / `0xB8` | fallback only | `0` | `0x14000FDF2/FE14` | Camera active/inactive (`LenovoCamera.dll`, excluded on 21VH). |
| `0xB9` / `0xBA` | fallback only | `0` | `0x14000C46A/C47D` | Mic active/inactive (WASAPI, excluded on 21VH). |

```cpp
#pragma pack(push, 1)
struct ForegroundPayload {
    uint32_t pid;              // +0x00: foreground process ID
    wchar_t  app_name[60];     // +0x04: UTF-16LE lowercase exe stem without ".exe" (max 120 B = 0x78)
    uint32_t pad_7c;           // +0x7C: reserved / null terminator guard (stock bug writes wchar NUL past +0x7B if len>=60)
    uint64_t policy_value;     // +0x80: !*.exe QWORD value for flag=2 (0x94); 0 for flag=1 (0xB2)
};
#pragma pack(pop)

static_assert(sizeof(ForegroundPayload) == 0x88);
static_assert(offsetof(ForegroundPayload, pid) == 0x00);
static_assert(offsetof(ForegroundPayload, app_name) == 0x04);
static_assert(offsetof(ForegroundPayload, policy_value) == 0x80);
```

*(Clean-room fix: always zero-initialize `ForegroundPayload{}`, truncate `app_name` to at most 59 `wchar_t`s so `app_name[59] == L'\0'` never overflows into `+0x7C`/`+0x80`. Note `spec-ipc-des.md` documents the service-side `%s`/`%ls` logging mismatch for `flag == 1` vs `flag == 2`; `LNV_DES.exe` unambiguously writes **UTF-16LE** in both paths at `0x140011995`, `0x140011E05`, and `0x140011EEB`.)*

### 4.5 Input Activity Hook (`0x140010660`), Thread (`0x14000ABF0`), and Hook Handle Bug

Stock `0x140010660(int nCode, WPARAM wParam, LPARAM lParam)`:
- Shared callback for **both** `WH_MOUSE_LL (14)` (`g_64890`) and `WH_KEYBOARD_LL (13)` (`g_64898`).
- If `nCode == 0` AND (`g_64AE4 != 0` || `g_6483B != 0`) AND `wParam` is one of `WM_LBUTTONDOWN (0x201)`, `WM_RBUTTONDOWN (0x204)`, or `WM_KEYDOWN (0x100)`: calls `SetEvent(g_64850)`.
- Thread `0x14000ABF0`: waits `INFINITE` on `g_64850`; if `g_64CB0 != 0`, sends `0xB3` (RPC `flag = 3`, `size = 0`, `data = &0x14006484C`) via `0x1400152F0` under CS `0x140064B28` (or `ControlService(0xB3)` fallback), then calls `ResetEvent(g_64850)`.
- **Exact bug at `0x1400106B8`:** `mov rcx, qword ptr [0000000140064890h]; jmp CallNextHookEx`. It **always** passes the mouse hook handle `0x140064890` to `CallNextHookEx`, even when invoked as the keyboard hook (`0x140064898`).

### 4.6 Clean C++20 Replacement & Current `retired` Status

The Raw Input prototype below eliminates `WH_MOUSE_LL` and `WH_KEYBOARD_LL` completely (zero cross-process input hook stalls, zero `LowLevelHooksTimeout` drops, zero hook-handle bug).

**Clean-room status (`retired`, `src/des/foreground_rawinput.cpp`):** Global Raw Input (`WM_INPUT` / `RegisterRawInputDevices` `RIDEV_INPUTSINK`), the `0xB3` / RPC `flag = 3` activity sender thread, and the 20 s `WatchdogThreadProc` are `retired` in `ThinkBookDES.exe` because the service no longer consumes background input-activity telemetry. Only the `HWND_MESSAGE` window (for `WINEVENT_OUTOFCONTEXT` delivery and `WM_CLOSE` shutdown) and `EVENT_SYSTEM_FOREGROUND` worker remain `active`. Foreground mismatch handling uses live `GetForegroundWindow()` with zero delay (or a single 60 ms event-interruptible wait when `fgPid == 0`); UWP `applicationframehost` resolves `EnumChildWindows` immediately on warm switches, with bounded interruptible retries (`80 ms`, `220 ms`) only for cold launches.

```cpp
#include <windows.h>
#include <atomic>
#include <vector>

class RawInputActivityMonitor {
public:
    // Signals the same activity event consumed by the 0xB3 / RPC flag=3 sender thread.
    RawInputActivityMonitor(HANDLE activityEvent,
                            const std::atomic<bool>& policyHookAlwaysOn,
                            const std::atomic<bool>& explorerForeground) noexcept
        : event_(activityEvent),
          alwaysOn_(policyHookAlwaysOn),
          explorerFg_(explorerForeground) {}

    bool Register(HWND msgOnlyHwnd) const noexcept {
        RAWINPUTDEVICE rids[2]{};
        // Mouse: Generic Desktop (0x01) / Mouse (0x02), background sink, no legacy suppression.
        rids[0].usUsagePage = 0x01;
        rids[0].usUsage     = 0x02;
        rids[0].dwFlags     = RIDEV_INPUTSINK;
        rids[0].hwndTarget  = msgOnlyHwnd;
        // Keyboard: Generic Desktop (0x01) / Keyboard (0x06), background sink.
        rids[1].usUsagePage = 0x01;
        rids[1].usUsage     = 0x06;
        rids[1].dwFlags     = RIDEV_INPUTSINK;
        rids[1].hwndTarget  = msgOnlyHwnd;
        return RegisterRawInputDevices(rids, 2, sizeof(RAWINPUTDEVICE)) != FALSE;
    }

    void Unregister() const noexcept {
        RAWINPUTDEVICE rids[2]{};
        rids[0] = { 0x01, 0x02, RIDEV_REMOVE, nullptr };
        rids[1] = { 0x01, 0x06, RIDEV_REMOVE, nullptr };
        RegisterRawInputDevices(rids, 2, sizeof(RAWINPUTDEVICE));
    }

    void OnWmInput(LPARAM lParam) noexcept {
        // Gate mirrors 0x14001067B..0x140010689 before touching GetRawInputData.
        if (!alwaysOn_.load(std::memory_order_relaxed) &&
            !explorerFg_.load(std::memory_order_relaxed)) {
            return;
        }
        UINT size = 0;
        auto hRaw = reinterpret_cast<HRAWINPUT>(lParam);
        if (GetRawInputData(hRaw, RID_INPUT, nullptr, &size, sizeof(RAWINPUTHEADER)) != 0 || size == 0) {
            return;
        }
        buf_.resize(size);
        if (GetRawInputData(hRaw, RID_INPUT, buf_.data(), &size, sizeof(RAWINPUTHEADER)) != size) {
            return;
        }
        const auto* raw = reinterpret_cast<const RAWINPUT*>(buf_.data());
        bool active = false;
        if (raw->header.dwType == RIM_TYPEMOUSE) {
            const USHORT flags = raw->data.mouse.usButtonFlags;
            // Matches WM_LBUTTONDOWN (0x201) and WM_RBUTTONDOWN (0x204).
            active = (flags & (RI_MOUSE_LEFT_BUTTON_DOWN | RI_MOUSE_RIGHT_BUTTON_DOWN)) != 0;
        } else if (raw->header.dwType == RIM_TYPEKEYBOARD) {
            // Matches WM_KEYDOWN (0x100): key-make only (RI_KEY_BREAK bit 0 == 0).
            active = (raw->data.keyboard.Flags & RI_KEY_BREAK) == 0 &&
                     raw->data.keyboard.Message == WM_KEYDOWN;
        }
        if (active && event_) {
            SetEvent(event_);
        }
    }

    static HWND CreateMessageWindow(HINSTANCE hInst, WNDPROC wndProc, void* self) noexcept {
        WNDCLASSEXW wc{ sizeof(wc) };
        wc.lpfnWndProc   = wndProc;
        wc.hInstance     = hInst;
        wc.lpszClassName = L"ThinkBookDES.RawInput";
        RegisterClassExW(&wc); // ignore ERROR_CLASS_ALREADY_EXISTS if reused
        return CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0,
                               HWND_MESSAGE, nullptr, hInst, self);
    }

private:
    HANDLE event_;
    const std::atomic<bool>& alwaysOn_;
    const std::atomic<bool>& explorerFg_;
    std::vector<BYTE> buf_; // reused across WM_INPUT messages on the UI thread (no per-event alloc)
};
```

*(Note: call `DefWindowProcW(hwnd, msg, wParam, lParam)` after `OnWmInput` returns for `WM_INPUT` cleanup as required by Win32 Raw Input documentation. The snippet above is kept as `historical` / `retired` reference; the `active` `ForegroundRawInputController` in `src/des/foreground_rawinput.cpp` runs strictly on `EVENT_SYSTEM_FOREGROUND` with zero polling threads, zero Raw Input subscriptions, and `PostMessageW(hwnd, WM_CLOSE, 0, 0)` graceful shutdown.)*
