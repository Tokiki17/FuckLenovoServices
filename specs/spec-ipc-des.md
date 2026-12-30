# IPC, Certificate Validation, and LNV_DES.exe Lifecycle Specification

> Read-only ABI reverse-engineering specification from `C:\Windows\System32\DriverStore\FileRepository\lnvprocessmanagement.inf_amd64_285e84d94c708ecb\` for clean-room C++20 reimplementation of `LenovoProcessManagement` (`LNVDispatcherService.exe`). All virtual addresses (VAs) use default `ImageBase` (`0x140000000` for EXEs, `0x180000000` for DLL).

## 0. Target Binaries and Verified Hashes

| Binary | Size (bytes) | Full-File On-Disk SHA-256 | Authenticode-Stripped PE SHA-256 | Signature |
| --- | ---: | --- | --- | --- |
| `LNVDispatcherService.exe` | 1,463,016 | `99B65F9CC8AB2BC31B048C92865E3FFE2306356761C364794D60ABEABB503DF1` | `8AD4346F5AA1BCB774E50060BBE2DDA6B8E426E10B042C8C5CE9968D4A6428BB` | Valid WHQL (`Microsoft Windows Hardware Compatibility Publisher`, thumbprint `32B4E7CE92A59C722B8BDF7AE3E66520CFB9DE21`) |
| `LNV_DES.exe` | 550,120 | `339FC634609B1FA0EAB0B322B61C699616BBFAA14F9058CC45D48B49D693C025` | `5E9EDD3836C90910E1EB7C68669219AA2F683B9D762CB725B12ADEE8DD31E820` | Valid WHQL (same signer/thumbprint) |
| `Lenovo.CertificateValidation.Native.dll` | 386,792 | `FD3C3D932A05069CB12492F962DF4B5DC0262877B8B45AE54CFBD4DEBFD8936F` | `B183ABAD5C80E098A4F76DA9D4DE9DD494FA26574F7A03CE0B282A6FC80162AF` | Valid WHQL (same signer/thumbprint) |

**Hash reconciliation (`Lenovo.CertificateValidation.Native.dll`):** Both hashes are real and correspond to the same file on disk. The full-file SHA-256 on disk is `FD3C3D932A05069CB12492F962DF4B5DC0262877B8B45AE54CFBD4DEBFD8936F`. `LNVDispatcherService.exe` (`0x14009D950`) computes a PE Authenticode-stripped SHA-256 excluding `CheckSum` (4 B at `e_lfanew+0x58` = `0x170`), `DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY]` (8 B at `e_lfanew+0xA8` = `0x1C0`), and the trailing Authenticode certificate table (`0x57200..0x5E6E8`, size `0x74E8` = 29,928 B), yielding `B183ABAD5C80E098A4F76DA9D4DE9DD494FA26574F7A03CE0B282A6FC80162AF`, which matches the hardcoded string at `0x1401297B0`.

### Summary of Corrections vs. Initial Brief

1. **Four pipe strings exist in `LNVDispatcherService.exe`, not two.** `LNV_DES.exe` connects to `\\.\Pipe\Lenovo.Dispatcher.EndPoint_041978ea` (raw binary) and `\pipe\Lenovo.ProcessManager.EndPoint_576a0c` (MS-RPC), **not** `77320edf`.
2. **`\\.\Pipe\Lenovo.DispatcherSE.EndPoint_77320edf`** is exclusively for `AiPerfSvc` (one-way turbo/pre-launch notifications). It is only created if Windows service `AiPerfSvc` exists.
3. **`0x140012790`** is `CDispatchCommand::ReadMonitorThread` serving `041978ea`, **not** `576a0c`.
4. **`\pipe\Lenovo.ProcessManager.EndPoint_576a0c`** is **MS-RPC over `ncacn_np`**, not custom binary framing.
5. **`LNVDispatcherService.exe` calls `ValidateAssembly` (`0x14009F0A0`)**, not `ValidateCertFile`.
6. **`LaunchLenovoPPM` starts at `0x14007C2F0`** (`0x14007C330` is mid-function) and delegates to `launchAdmin` (`0x1400117A0`), which duplicates the service's own token and calls `SetTokenInformation(TokenSessionId)` rather than `WTSQueryUserToken`.
7. **CRITICAL:** `LNV_DES.exe` checks its **parent process full image path** against `<LNV_DES_dir>\LNVDispatcherService.exe` (case-insensitive ASCII fold) and exits `-1` if mismatched. It performs **no Authenticode signature check** on the service binary.

---

## 1. Named Pipes and RPC Endpoints

### 1.1 Endpoint Inventory and External Client Scan

| Endpoint Name | Protocol / Framing | Server Function(s) | Gating Condition | Client(s) Confirmed |
| --- | --- | --- | --- | --- |
| `\\.\Pipe\Lenovo.Dispatcher.EndPoint_041978ea` | Raw duplex message pipe (8 B header + payload) | `CDispatchCommand::ReadMonitorThread` (`0x140012790`) | Started inside `CDispatchCommand` (init at `0x1400122A5`) | `LNV_DES.exe` (`0x14000B190`), gated by `Policy_NamedPipe == 1` |
| `\pipe\Lenovo.ProcessManager.EndPoint_576a0c` | MS-RPC over `ncacn_np` (`{0F46C286-CFDD-3613-9073-3C5AFC63A20F}` v1.0) | `0x140098D30` (init), `0x1400993D0` (stop) | `global_0x1401CD600 == 1` (`0x140088AAB`) | `LNV_DES.exe` (`0x1400151C0`), gated by `Policy_Send2ServOption == 1`; falls back to `ControlService` |
| `\\.\Pipe\Lenovo.DispatcherSE.EndPoint_77320edf` | Raw duplex message pipe (one-way reads by service) | `NamedPipeBase::ReadMonitorThread` (`0x14004E0F0`) | `global_0x1401CB778 != 0` (`AiPerfSvc` service exists) | Intended client: `AiPerfSvc` (ImagePath read from SCM registry) |
| `\\.\Pipe\Lenovo.Dispatcher.Curve.EndPoint_435a78be` | Named pipe string (`0x140128930`, `"WriteCurveData:..."`) | Unreferenced directly in `svc_disasm.txt` | N/A | None found |

**External client scan (read-only):** A scan of 2,679 files (`.exe`, `.dll`, `.sys`, `.config`, `.xml`, `.json`, ≤80 MB) across `C:\Program Files\Lenovo`, `C:\Program Files (x86)\Lenovo`, `C:\ProgramData\Lenovo\Vantage`, and `C:\Windows\System32\DriverStore\FileRepository\{lnv*,lenovo*}` found hits **only** in:
- `LNVDispatcherService.exe`: `77320edf`, `041978ea`, `576a0c`, `435a78be`
- `LNV_DES.exe`: `041978ea`, `576a0c`

No Lenovo Vantage binary in the scanned directories references any of the four endpoints. Note that `AiPerfSvc` may reside outside those scanned directories if installed elsewhere.

**Live snapshot cross-check (`historical` local capture `logs/phase1c_pipes.json`, gitignored):** Only `Lenovo.DispatcherSE.EndPoint_77320edf` and `Lenovo.ProcessManager.EndPoint_576a0c` were present in that snapshot (alongside unrelated `com.lenovo.smartsense.*` pipes); `041978ea` was absent at capture time.

### 1.2 Shared Raw Named Pipe Creation (`NamedPipeBase::PipeConnect`, `0x14004D850`)

Both `041978ea` and `77320edf` call `NamedPipeBase::PipeConnect(PipeObj*, const wchar_t* pipeName, HANDLE* outPipe)`.

**`CreateNamedPipeW` arguments (`0x14004DB68..0x14004DB99`):**

| Parameter | Raw Value | Decoded Flags / Meaning |
| --- | --- | --- |
| `lpName` | `L"\\.\Pipe\Lenovo.Dispatcher.EndPoint_041978ea"` or `L"\\.\Pipe\Lenovo.DispatcherSE.EndPoint_77320edf"` | Passed via `rdx` |
| `dwOpenMode` | `0x40080003` | `PIPE_ACCESS_DUPLEX (0x3) | FILE_FLAG_FIRST_PIPE_INSTANCE (0x80000) | FILE_FLAG_OVERLAPPED (0x40000000)` |
| `dwPipeMode` | `0x0000000E` | `PIPE_TYPE_MESSAGE (0x4) | PIPE_READMODE_MESSAGE (0x2) | PIPE_WAIT (0x0) | PIPE_REJECT_REMOTE_CLIENTS (0x8)` |
| `nMaxInstances` | `1` | Single instance |
| `nOutBufferSize` | `0x80` (128 B) | Kernel outbound buffer hint |
| `nInBufferSize` | `0x80` (128 B) | Kernel inbound buffer hint |
| `nDefaultTimeOut` | `0` | OS default (50 ms) |
| `lpSecurityAttributes` | `nLength=0x18`, `bInheritHandle=FALSE`, `lpSecurityDescriptor=&sd` | Non-inheritable |

**`SECURITY_DESCRIPTOR` / DACL (`0x14004D897..0x14004DA9B`):**
- `InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION=1)`.
- `OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY=8, &hToken)` -> `GetTokenInformation(TokenUser=1)` -> extracts service process user SID.
- `InitializeAcl(acl, GetLengthSid(sid) + 0x14, ACL_REVISION=2)`.
- `AddAccessAllowedAce(acl, ACL_REVISION=2, 0xC0000000 /*GENERIC_READ | GENERIC_WRITE*/, pUserSid)`.
- `SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE)`.
- **SDDL equivalent** (when running as `LocalSystem`): `D:(A;;GRGW;;;SY)`. Because `LNV_DES.exe` inherits the service's own SID (`DuplicateTokenEx` on service token), it passes this DACL even though it runs in the interactive console session.

**Overlapped `ConnectNamedPipe` and wait semantics (`0x14004DB07..0x14004DD3F`):**
- Zeroes `OVERLAPPED` at `[this+0x80]`, resets manual-reset event `[this+0x38]`, assigns `OVERLAPPED.hEvent = [this+0x38]`.
- Calls `ConnectNamedPipe(hPipe, &ov)`.
- **Bug in original binary (`0x14004DBFA`):** Checks `if (ret != 0) return false;`, which erroneously treats a synchronous connect return of `TRUE` as failure.
- On `ret == 0`:
  - `ERROR_PIPE_CONNECTED (0x217)`: jumps to `0x14004DD2D`, leaving return value `false` (another bug: `al` is still `0` at `0x14004DD2D`!).
  - `ERROR_IO_PENDING (0x3E5)`: `WaitForSingleObject(ov.hEvent, INFINITE)` -> `GetOverlappedResult(hPipe, &ov, &dummy, FALSE)`. On failure closes `hPipe` and zeroes `[this+0x10]`; on success writes `*outPipe = hPipe` and returns `true`.
  - Any other `GLE`: logs error and returns `false` without closing `hPipe`.
- **Handle/memory leaks in original `PipeConnect`:** `hToken` (`[rsp+0x78]`) is leaked on every exit path except `SetSecurityDescriptorDacl` failure (`0x14004DABB`). `LocalAlloc` buffers `[rsp+0x50]` (`TOKEN_USER`) and `[rsp+0x48]` (`ACL`) are leaked on early error paths (`0x14004D9AD..0x14004DC11`).
- **Reconnect loops:**
  - `041978ea` (`0x140012790`): `WaitForMultipleObjects(2, {reconnectEvent [this+0x8], stopEvent [this+0x280]}, FALSE, INFINITE)`. On `PipeConnect` failure or `ValidateClient` failure: `Sleep(5000)` (`0x1388`), `SetEvent(reconnectEvent)`, retry. On read failure: `SetEvent(reconnectEvent)`, `DisconnectNamedPipe`, `CloseHandle`, clear connected flag, loop back to wait.
  - `77320edf` (`0x14004E0F0`): `WaitForSingleObject([this+0x18], INFINITE)` (no stop event). On `PipeConnect` or `ValidateClient` failure: `Sleep(5000)` (`0x1388`), `SetEvent([this+0x18])` (plus `DisconnectNamedPipe`/`CloseHandle` on `ValidateClient` failure), retry.
  - `CDispatchCommand::~CDispatchCommand` (`0x140012360`): sets stop flag `[this+0x228]=1`, `SetEvent(stopEvent)`, waits `1000 ms`, and calls `TerminateThread` if still running.

### 1.3 Client Validation (`NamedPipeBase::ValidateClient`, `0x14004E3D0`)

Called on both `041978ea` and `77320edf` immediately after `PipeConnect` succeeds:
1. `GetNamedPipeClientProcessId(hPipe, &clientPid)`.
2. `OpenProcess(PROCESS_QUERY_INFORMATION=0x400, FALSE, clientPid)`.
3. `QueryFullProcessImageNameW(hProc, 0, pathBuf, &size)` (`pathBuf` is 1024 `wchar_t`s, `size = 0x400`).
4. `CreateFileW(pathBuf, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL)` (keeps a sharing lock while validating).
5. Calls `0x14009F0A0(pathBuf)`, which loads `Lenovo.CertificateValidation.Native.dll` and invokes **`ValidateAssembly(pathBuf)`**. Must return `0` (trusted).
6. Copies `clientPath` (`[rsp+0xE8]`) and `expectedPath` (`[rsp+0xC8]`) into local `std::wstring` objects:
   - For `041978ea`: `expectedPath` is global `0x1401CDA08` (`<svc_dir>\LNV_DES.exe`).
   - For `77320edf`: `expectedPath` is `[PipeInfo+0x208]` (buffer `0x104` `wchar_t`s), populated by `0x140022CB0` from `HKLM\SYSTEM\CurrentControlSet\Services\AiPerfSvc\ImagePath` passed through `ExpandEnvironmentStringsW`.
7. Calls `0x1400147F0` (`std::transform`) in place on both strings with `0x1400D4220` (`towlower`, which folds ASCII `'A'..'Z'` to `'a'..'z'` in default C locale or calls CRT `_towlower_l` otherwise).
8. Calls `0x14004D5F0(&clientPath, &expectedPath)` -> `0x14004E6E0` -> `0x140028570` -> `0x14001CF90`.
   - `0x140028570` checks exact length equality (`lenA == lenB`; returns `true` if both are `0`), then calls `0x14001CF90`.
   - `0x14001CF90` performs an exact UTF-16 code-unit comparison (`vpcmpeqw` AVX2 `wmemcmp`-style, returning `0` on match). Because both strings were lowercased in step 7, the overall path check is **case-insensitive**.
9. Calls `0x14009EFF0` (`FreeLibrary` on cert DLL) and closes the `CreateFileW` handle (`0x14004E6AF`).
   - **Handle leaks in original `ValidateClient`:** `hProc` (`[rsp+0x50]`) is never closed on any path, including early failure exits after `OpenProcess` (such as `QueryFullProcessImageNameW` or `CreateFileW` failure). `hFile` (`[rsp+0x58]`) is closed at `0x14004E6AF`.

### 1.4 MS-RPC Endpoint (`\pipe\Lenovo.ProcessManager.EndPoint_576a0c`)

**Server initialization (`0x140098D30`):**
- Protocol sequence: `L"ncacn_np"` (`0x140127A38`).
- Endpoint: `L"\pipe\Lenovo.ProcessManager.EndPoint_576a0c"` (`0x140127A50`).
- `RPC_SERVER_INTERFACE` @ `0x140106990` (`Length = 0x60`):
  - `InterfaceId`: **`{0F46C286-CFDD-3613-9073-3C5AFC63A20F}` v1.0**
  - `TransferSyntax`: `{8A885D04-1CEB-11C9-9FE8-08002B104860}` v2.0 (DCE NDR; `MIDL_STUB_DESC` also references NDR64 `{71710533-BEBA-4937-8319-B5DBEF9CCC36}` v1.0 at `0x140106898`).
  - `DispatchTableCount = 2` (`ServerDispatch[0] = 0x1400994C0`, `ServerDispatch[1] = 0x1400994A0`).
- **Security Descriptor (`0x140098DBC..0x1400990CA`)** built with two `EXPLICIT_ACCESS_W` entries via `SetEntriesInAclW`:
  - ACE 0: `SET_ACCESS (2)`, `0xC0000000` (`GENERIC_READ | GENERIC_WRITE`), `TRUSTEE_IS_WELL_KNOWN_GROUP (5)`, authority `{0,0,0,0,0,2}` (`SECURITY_LOCAL_SID_AUTHORITY`), subauth `[1]` = **`S-1-2-1`** (CONSOLE LOGON).
  - ACE 1: `SET_ACCESS (2)`, `0x10000000` (`GENERIC_ALL`), `TRUSTEE_IS_GROUP (2)`, authority `{0,0,0,0,0,5}` (`SECURITY_NT_AUTHORITY`), subauth `[32, 544]` = **`S-1-5-32-544`** (`BA`, Builtin Administrators).
  - **SDDL equivalent:** `D:(A;;GRGW;;;S-1-2-1)(A;;GA;;;BA)` (there is no 2-letter SDDL alias for `S-1-2-1`).
- Registration calls:
  - `RpcServerUseProtseqEpW(L"ncacn_np", /*MaxCalls=*/1, L"\pipe\Lenovo.ProcessManager.EndPoint_576a0c", &sd)` (`0x14009910C`).
  - `RpcServerRegisterIf3(IfSpec, NULL, NULL, /*Flags=*/0x9 /*RPC_IF_AUTOLISTEN | RPC_IF_ALLOW_SECURE_ONLY*/, /*MaxCalls=*/1, /*MaxRpcSize=*/0x80, /*IfCallback=*/0x140099300, /*SecurityDescriptor=*/&sd)` (`0x140099173`). Note: `MaxRpcSize = 0x80` (128 B) is smaller than the 136-byte (`0x88`) payload passed to `SendWin32Message`; in a clean-room server, set a realistic upper bound (e.g., 4096 B).
  - `RpcServerInqBindings(&bindingVec)` -> `RpcEpRegisterW(IfSpec, bindingVec, NULL, NULL)` (`0x1400991D5`).
  - `RpcServerRegisterAuthInfoW(NULL, /*AuthnSvc=*/10 /*RPC_C_AUTHN_WINNT*/, NULL, NULL)` (`0x140099208`).
  - `RpcServerListen(1, 1, 0)` (`0x14009923B`); treats `RPC_S_ALREADY_LISTENING (0x6B1)` as success.
- **Security callback (`0x140099300`):** Calls `RpcBindingInqAuthClientW(clientBinding, &privs, NULL, &authnLevel, &authnSvc, NULL)`. Requires `authnLevel == 6` (`RPC_C_AUTHN_LEVEL_PKT_PRIVACY`) **AND** `authnSvc == 10` (`RPC_C_AUTHN_WINNT`); otherwise returns `5` (`RPC_S_ACCESS_DENIED`). **Does not check client exe path or Authenticode signature.**
- **Clean-room ordering (`active`, `src/service/pipe_rpc_servers.cpp`):** Calls `RpcServerRegisterAuthInfoW(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr)` **before** `RpcServerRegisterIf3` (`MaxRpcSize = 4096`) to eliminate startup authentication races.
- **Teardown (`0x1400993D0`):** `RpcMgmtStopServerListening(NULL)` -> `RpcServerUnregisterIf(IfSpec, NULL, 0)` -> `RpcEpUnregister(IfSpec, bindingVec, NULL)` -> `RpcBindingVectorFree(&bindingVec)`.

---

## 2. Wire Protocols

### 2.1 Primary Command Pipe: `\\.\Pipe\Lenovo.Dispatcher.EndPoint_041978ea`

- **Endianness:** Little-endian (native x64).
- **Direction:** Request/reply driven by `LNVDispatcherService.exe` (`0x140012B20`, `0x140012E90`) to `LNV_DES.exe` (`0x1400045D0`, `0x140004660`).
- **Framing:** Message-mode named pipe (`PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE`). Service read buffer is `0x100` (256) bytes (`0x1400129FA`); `LNV_DES.exe` read buffer is `0x80` (128) bytes (`0x14000B2F3`).
- **Sequence byte:** Service increments `[this+0x229]` (`0x140012700`), wrapping `0x7F -> 0x00` (range `0..127`).
- **Timeout & Reply:** Service holds critical section `[this+0x230]`, writes request with `1000 ms` timeout (`0x140012C83`), then waits `1000 ms` on `{replyEvent [this+0x288], stopEvent [this+0x280]}` (`0x140012CE1`). Service requires `dwHasWritten == 8` (`0x14001345F`). On failure when `cmd != 0x0001`, service calls `DisconnectNamedPipe`, `CloseHandle`, and `SetEvent(reconnectEvent)` (`0x140013520..0x140013571`). Note: `0x140012520` (the service's reply-validation helper) is stubbed to `return 1` and ignores the reply `status` byte.
- **Heartbeat:** None. Keepalive relies on pipe errors during command writes or pending `ReadFile`.
- **Client reconnect (`LNV_DES.exe` `0x14000B190`):**
  1. `Sleep(retryDelay)` (`0 ms` initially, `2000 ms` after any read failure).
  2. `WaitNamedPipeW(pipeName, 2000)`. On failure `Sleep(2000)` and retry.
  3. `CreateFileW(pipeName, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL)`. Bug: checks `hPipe == NULL` instead of `INVALID_HANDLE_VALUE` (`0x14000B283`), sleeping `5000 ms` on `NULL`.
  4. Loops `ReadFile(..., 128, ...)` with `INFINITE` wait on overlapped event -> `DispatchCommand` (`0x1400045D0`) -> `WriteFile` 8-byte reply (`1000 ms` overlapped wait).
  5. On read error: `CloseHandle`, triggers `AsyncRestartService` (`0x140008530` -> `0x14000BF20`, which polls the exit flag up to `30 * 2000 ms = 60 s` then runs `sc start LenovoProcessManagement` with `CREATE_NO_WINDOW`), sets `retryDelay = 2000 ms`, retries.

#### Header Struct (8 bytes)

```cpp
#include <cstddef>
#include <cstdint>

#pragma pack(push, 1)
struct DispatcherPipeHeader {
    std::uint8_t  seq;          // +0: wraps 0x00..0x7F in service (0x140012700); echoed in reply
    std::uint8_t  reserved0;    // +1: 0 in request; echoed in reply
    std::uint16_t cmd;          // +2: opcode (little-endian); echoed in reply
    std::uint8_t  reserved1;    // +4: 0 in request and reply
    std::uint8_t  status;       // +5: 0 in request; reply = ExecuteCommand() ? 0 : 6
    std::uint16_t payload_len;  // +6: 0 in reply; byte length in request (quirks on 0x1005/0x1007)
};
#pragma pack(pop)

static_assert(sizeof(DispatcherPipeHeader) == 8);
static_assert(offsetof(DispatcherPipeHeader, seq) == 0);
static_assert(offsetof(DispatcherPipeHeader, reserved0) == 1);
static_assert(offsetof(DispatcherPipeHeader, cmd) == 2);
static_assert(offsetof(DispatcherPipeHeader, reserved1) == 4);
static_assert(offsetof(DispatcherPipeHeader, status) == 5);
static_assert(offsetof(DispatcherPipeHeader, payload_len) == 6);
```

#### Command Opcodes (`0x140012B20` / `0x140012E90` -> `LNV_DES.exe` `0x140004660`)

| Opcode | Name (from logs) | Total Wire Bytes | Header `payload_len` | Payload Layout (from offset `+8`) | `LNV_DES.exe` Action & Reply `status` |
| --- | --- | ---: | ---: | --- | --- |
| `0x0001` | Stop / Quit | 8 | 0 | (none) | Sets event `[rbp+8]`, sets global quit flag `0x140064A90 = 1`, `PostMessageW([rbp+0x10], WM_QUIT=0x12, 0, 0)`. Returns `1` (`status=0`). |
| `0x1001` | `IntelGFX-OPST-GFX` (`OPST`) | 14 (`0x0E`) | 6 | `+8`: `uint8_t itsMode`<br>`+9`: `uint8_t enable`<br>`+10`: `uint8_t arg2`<br>`+11`: `uint8_t arg3`<br>`+12..13`: `uint16_t extra` | If `enable != 0`, calls IGCL helper `0x140013160(itsMode, arg2)` (enumerates adapters/displays, calls `0x140012DF0`); returns `iRet == 0` (`status=0` if `iRet==0`, else `6`). If `enable == 0`, no-op (`status=0`). |
| `0x1002` | `MINIWIN` | 9 | 1 | `+8`: `uint8_t enable` | If `enable == 0`, calls `0x1400138B0` (`MiniMizeALL-start`); if non-zero, logs `Cancel ResumeWindows`. Returns `1` (`status=0`). |
| `0x1004` | `Dispatcher Thermal Mode` | 9 | 1 | `+8`: `uint8_t level` | Does **not** set thermal mode in `LNV_DES.exe`. Evaluates `(level == 0) \|\| (g_0x140064838 && level == 3) \|\| (g_0x140064839 && level == 1)` and calls `0x140008750(flag)` (`0x140064CB0 = flag`, signals foreground-hook event `0x140064860` if `flag!=0`). Returns `eax==0` (`status=0`). |
| `0x1005` | `Dispatcher SWOEMV` | 14 (`0x0E`) | **1 (quirk!)** | `+8..9`: `uint16_t p0`<br>`+10..11`: `uint16_t p1`<br>`+12..13`: `uint16_t p2`<br>(Note: `0x140012E90` only initializes `p0 = byte`, leaving `p1..p2` uninitialized stack bytes; `0x140012B20` populates all three, e.g. `0x140084E78` sends `p0=0, p1=0x0780 (1920), p2=0x04B0 (1200)`.) | If `p1 > 1000` (`0x3E8`): if `p0 != 0`, calls `0x1400149E0(p1, p2, p0)` (`ChangeDisplaySettingsW` with `dmPelsWidth=p1`, `dmPelsHeight=p2`, `dmDisplayFrequency=p0`, `dmFields=0x580000`, `CDS_FULLSCREEN=4`); else `ChangeDisplaySettingsW(NULL, 0)` (restores display mode). Returns `1` (`status=0`). If `p1 <= 1000`: calls `0x14000CA70((uint8_t)p0, (uint8_t)p1)` -> `LenovoIPF.dll!SendOEMVUpdate`; returns `iRet == 0`. |
| `0x1006` | `VB` | 10 (`0x0A`) | 2 | `+8`: `uint8_t itsMode`<br>`+9`: `uint8_t arg1` | Calls `0x1400133E0(itsMode, arg1)` (display service COM interface at `0x140064DA0`). Returns `1` (`status=0`). |
| `0x1007` | `ProcExit` | 40 (`0x28`) | **1 (quirk!)** | `+8..39`: `uint32_t pids[8]` (32 B) | Calls `RemoveExitPid(pids, 8)` (`0x14000BE30`), erasing matching PIDs from map `0x140064CA0` under CS `0x140064BD8`. Returns `1` (`status=0`). |

*(Always frame `0x1005` and `0x1007` using the actual total wire lengths 14 B and 40 B, not `header.payload_len`.)*

### 2.2 Secondary Pipe: `\\.\Pipe\Lenovo.DispatcherSE.EndPoint_77320edf` (`AiPerfSvc`)

- **Endianness:** Little-endian.
- **Direction:** One-way client -> server (no `PipeWrite` calls exist for global `0x1401CBDF8`).
- **Buffer:** Service allocates `0x68` (104) bytes (`0x1401CBDB0`), dispatches to `SETurboInfoCallBack` (`0x140084EA0`).

```cpp
#pragma pack(push, 1)
struct SeTurboPipeHeader {
    std::uint32_t cmd_id;       // +0: 0x3E8 (1000) or 0x3E9 (1001)
};

struct SeTurboCmd1000 {
    std::uint32_t cmd_id;       // +0: 0x000003E8 (1000)
    std::uint32_t process_id;   // +4: ProcessID
    std::uint32_t turbo_time;   // +8: TurboTime
};

struct SeTurboCmd1001 {
    std::uint32_t cmd_id;       // +0: 0x000003E9 (1001)
    wchar_t       app_name[50]; // +4: UTF-16LE Pre-Launch APPName (100 B max)
};
#pragma pack(pop)

static_assert(sizeof(SeTurboPipeHeader) == 4);
static_assert(offsetof(SeTurboPipeHeader, cmd_id) == 0);
static_assert(sizeof(SeTurboCmd1000) == 12);
static_assert(offsetof(SeTurboCmd1000, process_id) == 4);
static_assert(offsetof(SeTurboCmd1000, turbo_time) == 8);
static_assert(sizeof(SeTurboCmd1001) == 104);
static_assert(offsetof(SeTurboCmd1001, app_name) == 4);
```

- **`cmd_id == 0x3E8` (1000):** Stores `turbo_time` at `0x1401CD620`, sets `0x1401CC9A4 = 0`, ORs `0x1401CCF26 |= 2`, calls `0x140034B20(&0x1401CC440)`.
- **`cmd_id == 0x3E9` (1001):** Sets `0x1401CD624 = 0x0A`, inserts `(app_name, currentTime)` into map `0x1401CD628` under lock `0x1401CD648`.

### 2.3 MS-RPC Interface: `\pipe\Lenovo.ProcessManager.EndPoint_576a0c`

Decoded directly from `RPC_SERVER_INTERFACE` (`0x140106990`), `MIDL_SERVER_INFO` (`0x140106930`), `TypeFormat` (`0x1401068B2`), `Proc0Format` (`0x1401068D2`), and `Proc1Format` (`0x140106908`):

```idl
[
    uuid(0F46C286-CFDD-3613-9073-3C5AFC63A20F),
    version(1.0)
]
interface LenovoProcessManager
{
    long SendWin32Message(
        [in] handle_t hBinding,
        [in] unsigned long flag,
        [in] unsigned long size,
        [in, size_is(size)] const unsigned char* data
    );

    long SetLNVDESActive(
        [in] handle_t hBinding
    );
}
```

- **Auth requirement:** `RPC_C_AUTHN_WINNT (10)` with `RPC_C_AUTHN_LEVEL_PKT_PRIVACY (6)`.
- **`LNV_DES.exe` client bridge (`0x14000C0D0` -> `0x1400151C0` / `0x1400152F0`):**
  - If `Policy_Send2ServOption (0x140064834) == 0`, skips RPC and calls `ControlService(hSvc, dwControl, &status)` directly.
  - If `Policy_Send2ServOption == 1`, maps control codes to `SendWin32Message` `flag`:
    - `0x94` -> `flag = 2` (foreground change + `dwAPPInfo2AI` at payload `+0x80`; handler logs `%ls`)
    - `0xB2` -> `flag = 1` (foreground change; handler `0x140075A10` logs `%s` when `0x1401CB6D5 == 0`, vs `%ls` when `0x1401CB6D5 != 0`!)
    - `0xB3` -> `flag = 3` (ignores payload; calls `0x140075910` or `0x1400817A0`)
    - `0xB4` -> `flag = 4` (handler `0x140076010` reads `DWORD pid` at `+0`)
  - Any other control code (or RPC failure) falls back to `ControlService`.
- **Observed payload for `flag` 1, 2, 4 (size `0x88` = 136 bytes):**
  - `+0x00`: `uint32_t pid`
  - `+0x04`: `char` / `wchar_t` process name buffer (`0x7C` bytes; note `flag 1` vs `flag 2` `%s`/`%ls` mismatch above)
  - `+0x80`: `uint32_t dwAPPInfo2AI` (read on `flag == 2` at `0x1400762F3`)
  - `+0x84`: trailing 4 bytes (unused in inspected handlers)
- **`SetLNVDESActive` (`0x1400994A0`):** Logs `"RPC server:SetLNVDESActive"` and returns `0` (no-op).

---

## 3. `Lenovo.CertificateValidation.Native.dll` ABI

All exports use the standard Windows x64 calling convention (`rcx, rdx, r8, r9`, caller cleans stack).

### 3.1 All 8 Exports (ordinal base 1)

| Ord | RVA | Export Name | Verified Signature | Return Semantics |
| ---: | --- | --- | --- | --- |
| 1 | `0xA8C0` -> `0x3360` | `AddValidThumbPrints` | `void AddValidThumbPrints(const wchar_t* csvThumbprints)` | Splits on `L','`, lowercases via `towlower`, appends to global `std::vector<std::wstring>` (`0x180056920`). **No lock!** |
| 2 | `0xA9A0` | `IsCatSigned` | `int IsCatSigned(const wchar_t* filePath, wchar_t* outCatPath)` | `1` = catalog-signed, `0` = not. **Unsafe:** copies catalog path via unbounded virtual copy at `0x18000AA0B`; prefer `IsCatalogSigned`. |
| 3 | `0xA8D0` | `IsCatalogSigned` | `int IsCatalogSigned(const wchar_t* filePath, wchar_t* outCatPath, int* outLen)` | `1` = catalog-signed, `0` = not. Writes `len + 1` to `*outLen`; copies to `outCatPath` if non-null. |
| 4 | `0xA590` -> `0x3F60` | `ValidateAssembly` | `unsigned int ValidateAssembly(const wchar_t* filePath)` | `0` = trusted; `1` = WinVerifyTrust passed (`0` or `0x800B010A`) but no signer matched `0x18000B940`; `3` = `TRUST_E_NOSIGNATURE (0x800B0100)`; `4` = `GetFileAttributesW == INVALID_FILE_ATTRIBUTES`; `5` = null or empty path; other = `WinVerifyTrust` `HRESULT` (also passed to `SetLastError`). |
| 5 | `0xA5A0` | `ValidateCertFile` | `int ValidateCertFile(const wchar_t* filePath)` | `0` = valid/trusted (`0x18000B940` returned `true`); `1` = parsed but untrusted; `2` = `GetFileAttributesW == INVALID_FILE_ATTRIBUTES`; `3` = null or empty path; `4` = cert parse helper (`0x180004D60`) returned null. |
| 6 | `0xA710` -> `0xF530` | `ValidateXmlContent` | `int ValidateXmlContent(const void* data, int size)` | Decodes via `CryptXmlOpenToDecode` / `CryptXmlGetDocContext` (`0x180006F30`). If parse returns `0`, `0x0A`, or `0x0B` and a signer context exists, calls `0x18000B940`: returns `0` if trusted, `6` if untrusted; else returns parser error code. |
| 7 | `0xA720` | `ValidateXmlFile` | `int ValidateXmlFile(const wchar_t* filePath)` | `1` = null/empty path; `2` = not found or `CreateFileW` failed; `3` = 0-byte file; `4` = `ReadFile` failed/short; otherwise forwards buffer and size to `ValidateXmlContent`. |
| 8 | `0xA8B0` -> `0xF5E0` | `ValidateXmlString` | `int ValidateXmlString(const wchar_t* xml)` | Converts UTF-16 string to narrow bytes via `0x18000F340`, copies to vector, forwards to `ValidateXmlContent`. |

### 3.2 Verification Logic Details

- **`ValidateAssembly` (`0x180003F60`):**
  - Action GUID: `WINTRUST_ACTION_GENERIC_VERIFY_V2` (`{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}`).
  - `WINTRUST_DATA.dwProvFlags = 0x1040` (`WTD_CACHE_ONLY_URL_RETRIEVAL [0x1000] | WTD_REVOCATION_CHECK_CHAIN [0x40]`).
  - `dwUIChoice = WTD_UI_NONE (2)`, `dwStateAction = WTD_STATEACTION_VERIFY (1)` followed by `WTD_STATEACTION_CLOSE (2)`.
  - Calls `0x18000EEA0` to extract signer chain certs, then checks each with `0x18000B940` until one returns `true` (`0`).
- **Trust predicate (`0x18000B940`):**
  1. Rejects thumbprint if found in blocklist vector `0x180056870`.
  2. Checks issuer/chain list `0x1800568D0` via `0x18000C190`.
  3. Compares signing timestamp against hardcoded `SYSTEMTIME` cutoff at `0x18000BA61..0x18000BA6E`: `wYear=0x07E0 (2016)`, `wMonth=0x0002 (2)`, `wDay=0x001C (28)` = **`2016-02-28`** (`FILETIME` must be strictly greater than cutoff).
  4. Checks allowlists `0x180056888` and `0x180056908`.
  5. Fallback: checks caller-added thumbprints in `0x180056920` (populated by `AddValidThumbPrints`).
- **Original loader thrashing (`0x14009EC70` / `0x14009ED10` / `0x14009EFF0` / `0x14009F0A0`):**
  - All three callers in `LNVDispatcherService.exe` (`0x14001DC69` for `LenovoFouceUI.dll`, `0x14004E501` in `ValidateClient`, `0x14007C38E` in `LaunchLenovoPPM`) call `0x14009F0A0` and then **immediately** call `0x14009EFF0` (`FreeLibrary`).
  - As a result, `0x14009ED10` re-opens the DLL, re-computes its Authenticode-stripped SHA-256 via CNG (`BCrypt*`), compares against `B183ABAD5C80E098A4F76DA9D4DE9DD494FA26574F7A03CE0B282A6FC80162AF`, calls `LoadLibraryExW(..., LOAD_WITH_ALTERED_SEARCH_PATH=8)`, and resolves 5 exports (`ValidateAssembly`, `ValidateCertFile`, `ValidateXmlFile`, `ValidateXmlString`, `IsCatalogSigned`) on **every single validation call**.

### 3.3 Thread Safety and Caching Recommendation

- **Thread safety:** `AddValidThumbPrints` mutates the global `std::vector<std::wstring>` (`0x180056920`) without synchronization. Read-only validation exports (`ValidateAssembly`, `ValidateCertFile`, `IsCatalogSigned`, `ValidateXml*`) are safe to call concurrently **only if** `AddValidThumbPrints` is never called after initialization (or all calls are serialized behind a process-wide `std::shared_mutex`). Note also `0x14009EC70` stores function pointers in an unsynchronized global struct at `0x1401CE3B8`.
- **Cache key for resident validation cache:** Do not cache by PID alone (PID reuse) or path alone (file replacement). Key each verified process entry on the tuple:
  `(DWORD pid, uint64_t creation_filetime, std::wstring canonical_path_lower, uint64_t file_size, uint64_t last_write_filetime)`
  with a bounded LRU or periodic eviction tied to process exit. When verifying a file opened via `CreateFileW`, obtain `file_size` and `last_write_filetime` from `GetFileInformationByHandle` on the same open handle that prevents concurrent writes (`FILE_SHARE_READ`).

---

## 4. `LNV_DES.exe` Lifecycle and Parent-Path Validation

> [!IMPORTANT]
> **`LNV_DES.exe` STRICTLY CHECKS ITS PARENT PROCESS PATH.**
> On startup (`0x140012243..0x140012283`), `LNV_DES.exe` calls `GetParentProcessId(GetCurrentProcessId())` (`0x140008ED0`) and `IsTrustService(parentPid)` (`0x14000A320`).
> - `IsTrustService` queries the full image path of `parentPid` and of itself via `OpenProcess(PROCESS_QUERY_INFORMATION=0x400)` + `QueryFullProcessImageNameW`.
> - It strips its own filename after the last `\`, appends **`L"LNVDispatcherService.exe"`** (`0x140047AA8`), and compares against the parent's full path via `0x1400276C0` (ASCII case-insensitive `_wcsicmp` at `0x140027660`).
> - If they do **not** match, it logs `"WndAppInfo:the service is not allowed!"` and **exits with `-1`**.
> - `LNV_DES.exe` does **NOT** import `WINTRUST.dll` or `CRYPT32.dll`, does **NOT** load `Lenovo.CertificateValidation.Native.dll`, and performs **no Authenticode signature check** on the parent service binary.
> - **Clean-room implication:** To host the unmodified `LNV_DES.exe`, the replacement service executable must be named `LNVDispatcherService.exe` and launched from the same directory as `LNV_DES.exe` (or the replacement must reimplement `LNV_DES.exe`'s responsibilities directly, e.g., `LenovoCamera.dll` / `LenovoIPF.dll` / IGCL calls and foreground hooks).

### 4.1 `LNV_DES.exe` Startup and Handle Leaks

- Single-instance mutex: `L"LenovoPPM.Mutex_123edc"` (`0x1400121C7`); exits `-1` on `ERROR_ALREADY_EXISTS (0xB7)`.
- **Live leak confirmation (`historical` local capture `logs/phase1c_lnvdes_t0.json`, gitignored):** `GetParentProcessId` (`0x140008ED0`) calls `OpenProcess(0x1FFFFF, FALSE, pid)` twice (once for logging, once for validation) and leaks both handles on itself. `IsTrustService` (`0x14000A320`) calls `OpenProcess(0x400, FALSE, parentPid)` and `OpenProcess(0x400, FALSE, selfPid)` and leaks both handles. In the live snapshot, `LNV_DES.exe` (running as `DEL2D54.tmp`, PID `10624`) held:
  - 1 leaked handle (`0x1400`) pinning zombie `LNVDispatcherService.exe` (PID `5904`, exit code `0xC0000409` / `3221226505`).
  - 3 leaked handles (`0x1FFFFF`) pointing to itself.
- `LNVDispatcherService.exe` `MainEntry` (`0x140092790`) computes `<svc_dir>\LNV_DES.exe` into `0x1401CDA08` and executes `%systemroot%\System32\taskkill.exe /F /T /IM LNV_DES.exe` via `system()` before `StartServiceCtrlDispatcherW`.

### 4.2 Spawning `LNV_DES.exe` (`LaunchLenovoPPM`, `0x14007C2F0` -> `launchAdmin`, `0x1400117A0`)

1. `LaunchLenovoPPM` (`0x14007C2F0`) opens `<svc_dir>\LNV_DES.exe` (`CreateFileW(..., GENERIC_READ, FILE_SHARE_READ, ...)`), validates it with `0x14009F0A0` (`ValidateAssembly` must return `0`), calls `launchAdmin(ansiPath, &0x1401CBF28)`, then calls `0x14009EFF0` (`FreeLibrary`) and closes the file handle.
2. `launchAdmin` (`0x1400117A0`) spawns into the active console session **without** calling `WTSQueryUserToken`:
   - `OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS=0xF01FF, &hToken)`.
   - `DuplicateTokenEx(hToken, 0xF01FF, NULL, SecurityIdentification=1, TokenPrimary=1, &hDupToken)`.
   - `sessionId = WTSGetActiveConsoleSessionId()`.
   - `SetTokenInformation(hDupToken, TokenSessionId=12, &sessionId, 4)`.
   - `CreateEnvironmentBlock(&pEnv, hDupToken, FALSE)`.
   - `STARTUPINFOW`: `cb=0x68`, `lpDesktop = L"WinSta0\Default"`, `dwFlags = STARTF_USESHOWWINDOW (1)`, `wShowWindow = SW_SHOW (5)`.
   - `CreateProcessAsUserW(hDupToken, NULL, cmdLine, NULL, NULL, FALSE, 0x430 /*CREATE_UNICODE_ENVIRONMENT | NORMAL_PRIORITY_CLASS | CREATE_NEW_CONSOLE*/, pEnv, NULL, &si, &pi)`.
   - **Command-line arguments:** None. `cmdLine` contains only the wide-converted executable path (`mbstowcs` into `0x104`-wchar buffer).
   - Saves `pi.hProcess` into global `0x1401CBF28`. **Bugs:** `pi.hThread` is leaked unconditionally; `pEnv` is leaked if `CreateProcessAsUserW` fails; `launchAdmin` always returns `1` (`0x140011A4A`) even on error (ignoring stack variable `[rsp+0x60]`).

### 4.3 Callers, Restarts, and Shutdown

All 7 call sites of `LaunchLenovoPPM` (`0x14007C2F0`):
- `0x140087E11`, `0x140087E88` (feature/enable paths)
- `0x140088752` (`ServiceMain` startup)
- `0x14008561A` (wake / resume / session change: stops old instance via `0x1400741E0`, disconnects pipe, relaunches)
- `0x1400857B7` (`WTS_SESSION_LOGON` / session switch when `0x1401CC850 == 1`)
- `0x1400867F2` (`LNVDispatcher` enable path)
- `0x140082620` (inside `ProcCreateExitManage`: respawns if `0x1401CBF28 == 0`)

**Service shutdown (`0x140085990`):** Calls `CDispatchCommand::Stop` (`0x1400135A0`) which sends opcode `0x0001` over `041978ea`. If that fails (returns `0`), falls back to `0x1400741E0`, which checks `EnumProcessModules`, calls `TerminateProcess(hProc, 0)`, and zeroes `0x1401CBF28` (without calling `CloseHandle`).

---

## 5. Clean C++20 Reimplementation Design Notes

1. **Resident Certificate Validator (`active`, `src/service/cert_validator.cpp`):**
   - Loads `Lenovo.CertificateValidation.Native.dll` once behind a mutex and keeps `HMODULE` resident until shutdown (zero `LoadLibrary`/`FreeLibrary` thrashing).
   - Under a `FILE_SHARE_READ` handle lock, verifies the known v3.2.0.40 Authenticode-stripped PE SHA-256 (`B183ABAD...`) or full-file SHA-256 (`FD3C3D93...`), and uses `VerifyAuthenticodeTrustedLenovoOrWhql` (`WinVerifyTrust` with `WTD_CACHE_ONLY_URL_RETRIEVAL`, allowing only Lenovo or `Microsoft Windows Hardware Compatibility Publisher`) as a cross-version `fallback` for newer `DriverStore` packages.
   - `77320edf` (`AiPerfSvc`) calls `ValidateSignedPipeClient` (`ValidateAssembly` + 5-tuple LRU cache keyed by `(pid, creation_time, canonical_path_lower, file_size, last_write_time)`). `041978ea` (`ThinkBookDES.exe`) calls `ValidateCompanionPipeClient` against the launch record registered by `DesLauncher`.
2. **Eliminate Overlapped Stack UAF and Cancellation Races:**
   - Never pass a stack-allocated `OVERLAPPED` to `ConnectNamedPipe`, `ReadFile`, or `WriteFile` unless the function guarantees `CancelIoEx(hPipe, &ov)` followed by `GetOverlappedResult(hPipe, &ov, &transferred, TRUE)` completes before returning.
   - Store `OVERLAPPED` and its I/O buffer together in a dedicated member or heap-allocated operation struct that outlives the pending IRP. Wait on `{ov.hEvent, stopEvent}` via `WaitForMultipleObjects`; on `stopEvent` or timeout, call `CancelIoEx(hPipe, &ov)` and drain with `GetOverlappedResult(..., TRUE)` before reusing the struct or closing `hPipe`.
   - Never use `TerminateThread` on pipe worker teardown; signal `stopEvent`, cancel pending I/O via `CancelIoEx`, and `join()` the `std::jthread`.
3. **RAII Handle & Security Hygiene:**
   - Wrap all Win32 handles (`HANDLE`, `HKEY`, `SC_HANDLE`, `HMODULE`, `HLOCAL`, `RPC_BINDING_VECTOR*`) in move-only RAII types (`wil::unique_handle` or minimal custom `unique_handle` checking both `nullptr` and `INVALID_HANDLE_VALUE` appropriately).
   - Fix `PipeConnect`'s `ConnectNamedPipe` bugs: handle synchronous `TRUE` return as connected, handle `ERROR_PIPE_CONNECTED` as connected, and always close `hToken` and free `LocalAlloc` buffers on every exit path.
   - Fix `CreateFileW` client check to compare against `INVALID_HANDLE_VALUE`, not `nullptr`.
   - Enforce `FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS` and explicit SDDL (`D:(A;;GRGW;;;SY)` for `041978ea`; `D:(A;;GRGW;;;S-1-2-1)(A;;GA;;;BA)` for `576a0c`). Set `RpcServerRegisterIf3` `MaxRpcSize` to at least `4096` bytes so `0x88`-byte payloads are strictly within bounds.
4. **Companion Supervision (`active`, `src/service/des_launcher.cpp`):**
   - Hosting stock `LNV_DES.exe` via `<LNV_DES_dir>\LNVDispatcherService.exe` is `historical` (Phase 1 patch only).
   - `active` Phase 2 spawns clean-room `ThinkBookDES.exe` (`/SUBSYSTEM:WINDOWS`) under a `FILE_SHARE_READ` lock into `WinSta0\Default` with `CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | NORMAL_PRIORITY_CLASS | CREATE_SUSPENDED` and `SW_HIDE`.
   - Calls `CertValidator::RegisterCompanionLaunch(pid, creationTime, path, fileId)` **before** `ResumeThread` so an immediate `041978ea` connect never races registration, closes `pi.hThread` immediately, frees `pEnv` via RAII on all paths, and stops the companion cleanly via opcode `0x0001` before bounded wait on logoff or service shutdown.
   - Bidirectional event-driven supervision (`active`, `src/service/des_launcher.cpp`, `src/des/des_main.cpp`): `DesLauncher` registers `RegisterWaitForSingleObject(..., WT_EXECUTEONLYONCE)` on the owned companion process handle (unregistering with `INVALID_HANDLE_VALUE` outside `mutex_`, and `nullptr` from inside the callback) to auto-respawn unexpected exits in the same active console session after a 500 ms debounce (rate-limited to suppress respawn after 3 unexpected exits within 60 s). `ThinkBookDES.exe` monitors its verified parent `SYNCHRONIZE` handle via `RegisterWaitForSingleObject` and exits immediately if the service terminates, eliminating orphaned mutex deadlocks.
   - Primary `041978ea` pipe sends (`active`, `src/service/pipe_rpc_servers.cpp`) frame requests in a fixed 64-byte stack buffer and reuse a persistent `writeEvent_` under `writeMutex_` (zero per-call heap or kernel Event churn).
