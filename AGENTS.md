# AGENTS.md

<!-- doc-sync: historical-dirs backups, logs, build, dist -->

Guidance for coding agents working in this repository (`FuckLenovoServices`, clean-room C++20 replacement for Lenovo `LenovoProcessManagement` and `LNV_DES.exe`).

## Build, Self-Test, and Packaging

Run non-elevated build and validation scripts with `pwsh`:

```powershell
# Build ThinkBookDispatcher.exe + ThinkBookDES.exe, run --self-test, verify PE subsystems & forbidden imports
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\build_phase2.ps1

# Build diagnostic tools (HandleAuditor.exe, ProcessSpawner.exe)
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\build_tools.ps1

# Full release build, Windows PowerShell 5.1 syntax check, proprietary-file exclusion check, and zip archive
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\package_release.ps1 -Version v1.0.0
```

Non-obvious CLI and CI traps:
- `ThinkBookDispatcher.exe --self-test` and `ThinkBookDES.exe --self-test` skip DriverStore and service-registry checks on non-Lenovo CI hosts unless `--require-lenovo-host` is passed (`install.ps1` passes `--require-lenovo-host` to both).
- `ThinkBookDES.exe --self-test --out <path>` requires `--out` when launched via `Start-Process` because `/SUBSYSTEM:WINDOWS` detaches standard output when no console handle is inherited.
- `scripts/github-workflow-release.yml` is a `fallback` GitHub Actions workflow template kept under `scripts/`, not an `active` workflow under `.github/workflows/`.

## Hard Invariants

- Never commit or stage proprietary Lenovo or Microsoft binaries or data files (`.dll`, `.sys`, `.exe`, `.xml`); `scripts/package_release.ps1` enforces forbidden filename checks (`LNV*`, `Lenovo*`, `WinMSRIO*`, `PCConfig.xml`, `Performance.xml`, `ThirdPartyNotices.txt`). Never modify files inside `%SystemRoot%\System32\DriverStore\FileRepository\`.
- All C++20 code must compile cleanly with `/nologo /std:c++20 /EHsc /O2 /W4 /WX`, wrap resources with RAII (`src/service/raii.hpp`, `src/des/des_raii.hpp`), and contain zero `PROCESS_ALL_ACCESS` (`0x1FFFFF`), `TerminateThread`, `SetWindowsHookEx*`, or `taskkill`.
- `ThinkBookDES.exe` must remain `/SUBSYSTEM:WINDOWS` (`Windows GUI`) and be launched with `CREATE_NO_WINDOW` and `SW_HIDE` so `CreateProcessAsUserW` into `WinSta0\Default` never flashes a console window.
- Do not run elevated service, installer, or stress scripts (`install.ps1`, `uninstall.ps1`, `verify.ps1 -RunStressTest`, `scripts/stress_test.ps1`) unprompted or concurrently.

## Read-Time Routing

Read the linked contract before editing the area below; each route names a constraint the code alone can hide.

- Minifilter port `\LnvMiniFilterDriverPort` connection or overlapped drain, `FilterGetMessage` event structs, process ring queue, or `WinMSRIO.dll` boundaries (`src/service/msrio_minifilter.hpp`, `src/service/msrio_minifilter.cpp`): read [specs/spec-msrio.md](specs/spec-msrio.md) (`MaxConnections = 1` under `SYSTEM` DACL with no reply header; `FilterGetMessage` can return synchronous `S_OK` or `ERROR_IO_PENDING`; pending overlapped buffers need `CancelIoEx` plus `GetOverlappedResult(..., TRUE)` before teardown; internal create queue compacts to 136 B skipping `commandLine`; `WinMSRIO.dll` is `retired` in `ThinkBookDispatcher.exe`).
- `LenovoIPF.dll` ESIF client, `LenovoFouceUI.dll`, or `Lenovo.Event.dll` boundaries (`src/service/ipf_pdh_engine.hpp`, `src/service/ipf_pdh_engine.cpp`, `src/service/power_dytc_its.cpp`): read [specs/spec-ipf-focus.md](specs/spec-ipf-focus.md) (preserve vendor-misspelled exports `setCallBackFuntion` and `UpdtePowerLevel*`; register the callback before `InitialConnection`; `ipfcore.dll` and `ipfipc.dll` resolve via PCI devnode `InstallDir` rather than `PATH`; only `PowerSetUserConfig*` in `LenovoFouceUI.dll` is usable on build `>= 26100` with `powrprof.dll` `fallback` because its UIA exports uninitialize COM prematurely; 1 Hz PDH polling, unread ESIF telemetry refresh, 30 s `CreateProcMonitor`, and `Lenovo.Event.dll` are `retired`).
- Dual IPC pipes (`041978ea`, `77320edf`), `576a0c` MS-RPC IDL/ACLs, `CertValidator`, or `DesLauncher` companion handshake (`src/service/ipc_wire.hpp`, `src/service/pipe_rpc_servers.hpp`, `src/service/pipe_rpc_servers.cpp`, `src/service/lenovo_pm.idl`, `src/service/cert_validator.hpp`, `src/service/cert_validator.cpp`, `src/service/des_launcher.hpp`, `src/service/des_launcher.cpp`, `src/des/pipe_rpc_client.hpp`, `src/des/pipe_rpc_client.cpp`, `src/des/lenovo_pm_client.idl`): read [specs/spec-ipc-des.md](specs/spec-ipc-des.md) (opcodes `0x1005` and `0x1007` carry a stock `payload_len = 1` header quirk despite 14-byte and 40-byte wire frames; `576a0c` enforces `S-1-2-1` plus `BA` DACL and `RPC_C_AUTHN_LEVEL_PKT_PRIVACY` with `RpcServerRegisterAuthInfoW` called before listening; `CertValidator` validates Authenticode-stripped PE SHA-256 with `WinVerifyTrust` Lenovo/WHQL `fallback`; `DesLauncher` must spawn `ThinkBookDES.exe` with `CREATE_SUSPENDED` and call `RegisterCompanionLaunch` before `ResumeThread`, and always call `UnregisterWaitEx(..., INVALID_HANDLE_VALUE)` outside `mutex_` or `nullptr` from inside callbacks).
- Service `HandlerEx` OEM control codes, power notifications, `ROOT\WMI` async sinks or methods, `\\.\EnergyDrv` DYTC commands, `Policy_*` bitmasks, `!*.exe` `AppRuleWord` rules, EcoQoS, or CPU topology masks (`src/service/service_main.cpp`, `src/service/config_policy.hpp`, `src/service/config_policy.cpp`, `src/service/power_dytc_its.hpp`, `src/service/power_dytc_its.cpp`, `src/service/wmi_bridge.hpp`, `src/service/wmi_bridge.cpp`): read [specs/spec-power-policy.md](specs/spec-power-policy.md) (do not confuse `HandlerEx` OEM control codes `0x94` and `0xA3..0xBC` with `576a0c` RPC `flag` values `1..4`; `ROOT\WMI` requires `CoInitializeSecurity` and `CancelAsyncCall` teardown; registry config falls back across `Parameters`, `Performance`, and `Performance\PowerSlider` for packages lacking `Parameters`; `UpdateDefaultACEPP` is skipped on build `>= 26200`; `DetectHybridCpuTopology` spans 2-tier, 3-tier Core Ultra, and homogeneous AMD CPUs; NVIDIA `@*.exe`/`0xBD..0xC3` and camera `0xB7..0xB8` paths are `retired`).
- `ThinkBookDES.exe` startup/parent check, Intel IGCL `ControlLib.dll` OPST/DPST structs, `0x1002` `MINIWIN`, or foreground UWP resolution (`src/des/des_main.cpp`, `src/des/igcl_opst.hpp`, `src/des/igcl_opst.cpp`, `src/des/display_ipf_ops.cpp`, `src/des/foreground_rawinput.cpp`): read [specs/spec-lnvdes.md](specs/spec-lnvdes.md) (single-instance mutex `LenovoPPM.Mutex_123edc`, parent path check `<des_dir>\ThinkBookDispatcher.exe` plus `SYNCHRONIZE` exit wait; multi-subkey fallback without creating missing keys; IGCL struct sizes `0x24`/`0xC8`/`0x0C`/`0x2C` with zeroed 5-byte `DPSTInfo` header and `ctlClose` before `FreeLibrary`; bounded `EnumWindows` minimization replacing stock's tight foreground spin loop; global Raw Input, `0xB3` sender thread, and 20 s watchdog are `retired`).
- Installer staging, factory baseline backup/restore, or Windows Update `DenyDeviceIDs` policy (`install.ps1`, `uninstall.ps1`, `verify.ps1`, `Install.bat`, `Uninstall.bat`): read [README.md](README.md#quick-start) (end-user scripts must parse cleanly in Windows PowerShell 5.1; hardware ID detection uses pure-registry `DriverDatabase -> Enum` reads without WMI; `factory_service_baseline.json` backup must remain idempotent so re-installs never overwrite the original DriverStore service path; `uninstall.ps1` must remove only hardware IDs recorded in `installed_deny_ids.json`).

**No-read boundary:** Changes confined to a single module's internal implementation, log formatting, or diagnostic utilities (`tools/HandleAuditor.cpp`, `tools/ProcessSpawner.cpp`) that do not change wire framing, DLL exports or structs, registry keys or bitmasks, security descriptors, or installer backup/policy paths need no spec reading.

## Write-Time Rule

If a change alters, or adds a cross-session rule about, the behavior, constraints, commands, status, or paths that an authoritative doc or this entrypoint describes, update the affected places. When none of those facts changed, leave the existing docs untouched.
