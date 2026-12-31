# **FUCK LENOVO SERVICES**

**FixLenovoServices** — Clean-room C++20 replacement for Lenovo `LenovoProcessManagement` (`LNVDispatcherService.exe` v3.2.0.40) and its desktop companion (`LNV_DES.exe`), eliminating severe kernel handle leaks, zombie process accumulation, and runaway memory exhaustion on Windows 11 Lenovo laptops.

[中文说明](#中文说明) | [English](#english)

---

## 中文说明

### 症状自检

如果你的联想笔记本在长时间不关机后出现可用内存莫名被吃光、任务管理器看不到大内存占用进程，但性能标签页显示提交内存与非分页缓冲异常飙升，通常就是 `LenovoProcessManagement` (`LNVDispatcherService.exe`, `oem*.inf`, 绑定 `ACPI\IDEA200C` 或 `ACPI\IDEA2011`) 的严重句柄泄漏所致。

典型实测特征（ThinkBook 16 G8+ IPH, Model 21VH, Windows 11 Build 26200, v3.2.0.40）：
- 服务自身私有内存仅显示约 19.9 MB，但持续以每小时约 1,300 个句柄的速度泄漏。
- 连续运行 23 天后累计泄漏 690,278 个句柄，钉死 49,662 个内核僵尸进程对象 (`\Objects\Processes`) 与 160,422 个 `Event` 对象，锁死超过 30 GiB 物理内存与提交额度。
- 停用该服务后 2 分钟内，可用物理内存立即回升 +17.9 GiB、提交内存回落 -18.2 GiB。

### 逆向定位的原版漏洞根因

对官方 `LNVDispatcherService.exe` (v3.2.0.40) 进行静态反汇编与实机句柄审计后，确认存在五类必漏或异常必漏缺陷：
1. 命名管道客户端校验死循环泄漏 (`NamedPipeBase::ValidateClient`, `0x14004E3D0`)：每次客户端连接调用 `OpenProcess(0x400)` 后只关闭文件句柄，所有分支均漏关进程句柄；同时每次连接反复 `LoadLibraryExW` / `FreeLibrary` 抖动加载验签 DLL。当旧版 `LNV_DES.exe` 更新后变成临时文件导致验签失败时，每 5 秒重试一次即可每小时泄漏 1,200 个以上 `Process` + `Token` 句柄。
2. 父进程查询全权限钉死 (`GetParentProcessId`, `0x140076E30`)：以 `0x1FFFFF` 全权限调用 `OpenProcess` 且无任何 `CloseHandle`，直接导致 `chrome.exe` 等进程退出后变成内核僵尸进程。
3. 独显探测线程退出泄漏 (`ZwFileWatch`, `0x140079570`)：启动后探测缺失的 NVIDIA `nvlddmkm` 注册表项，退出前漏关 `explorer.exe` 的 `0x1FFFFF` 句柄。
4. 后台检测与亲和性分支漏关 (`CheckBackground_AQM` `0x140072D60`、`ms-teams`/`msedge` 分支 `0x1400827EA`/`0x140082905`、`EnablePrivilege` `0x14008E490`)：均缺少对应 `CloseHandle`。
5. 伴侣进程与错误路径漏点：`LNV_DES.exe` 自身存在 4 个静态进程句柄泄漏；`PipeConnect` (`0x14004D850`) 与主入口 (`0x140092790`) 异常分支同样漏关句柄。

### 实测对比（1,000 次短命进程压测：500 × `cmd /c exit` + 500 × `python -c pass`）

| 指标 | 原版未修补 v3.2.0.40 | 阶段二原生 C++20 双端 |
| --- | ---: | ---: |
| 服务与桌面伴侣体积 | 1,463,016 B + 550,120 B | ~368 KB + ~287 KB |
| 1,000 次短命进程总句柄增量 | 662 -> 685 (+23) | 561 -> 559 (-2) |
| 1,000 次短命进程 `Process` 句柄增量 | 4 -> 12 (+8) | 1 -> 1 (0) |
| 1,000 次短命进程 `Token` 句柄增量 | 4 -> 11 (+7) | 1 -> 1 (0) |
| 100 次白名单进程与 16 秒等待增量 | 685 -> 692 (+7) | 559 -> 553 (-6) |
| 服务持有的僵尸进程数 | 1 至 2（长期累计达 49,662） | 0 |
| 压测窗口服务 CPU 累计消耗 | 0.891 s | 0.125 s（-86%） |
| 桌面伴侣进程句柄与 `Process` 句柄 | 206 至 208（漏 4 个） | 131 至 139（0 个） |

### 适用范围与诚实声明

- 适用系统：64 位 Windows 10/11，已安装受影响 `LenovoProcessManagement` 与 `LnvMSRIO` 驱动包的联想笔记本。
- 已实机验证机型：ThinkBook 16 G8+ IPH (Model 21VH, Intel Core Ultra 核显, Windows 11 Build 26200.10075) 与 YOGA Air 14 Ultra (Model 83QK, `oem59.inf` `v3.2.0.16`/`v3.2.0.17`, Windows 11 Build 26300)。
- 通用兼容设计：
  - 自动探测本机 `DriverStore` 最新 `lnvprocessmanagement.inf_amd64_*` 目录，不修改 `DriverStore` 原文件；硬件 ID 锁定采用纯注册表 `DriverDatabase -> Enum` 直读（零 WMI / 零 `Get-PnpDevice` 慢遍历）。
  - 注册表配置支持跨代布局：`Parameters` 缺失时自动回退至 `Performance\PowerSlider`，并合并 `Parameters` 与 `Performance` 的 `!*.exe` 规则。
  - 对未知新版联想签名 DLL 走系统 `WinVerifyTrust` 离线链验证（仅放行 Lenovo 或 Microsoft Windows Hardware Compatibility Publisher 签名）。
  - CPU 拓扑支持 2 层大小核、3 层 Core Ultra (LP-E / E / P) 以及同构 AMD Ryzen CPU。
- 功能保留与剔除说明：
  - 完整保留 `LnvMSRIO.sys` 微过滤队列消费、约 190+ 条 `!*.exe` 应用白名单大小核与 EcoQoS 调度、Fn+Q 与 Vantage PowerSlider / Modern ITS 模式同步、`EnergyDrv` DYTC、`LenovoIPF.dll` / Intel DTT 事件广播、`LenovoFouceUI.dll`、`ROOT\WMI` 三路事件订阅（缺失的可选类优雅降级）、三条命名管道/MS-RPC 协议、零弹窗桌面伴侣 `ThinkBookDES.exe`、双端内核级退出监听闭环及 Intel IGCL 屏幕节能控制。
  - 全链路事件驱动零空闲唤醒：剔除了无人消费的 1 Hz 13 路 PDH 轮询、后台 ESIF 功耗温度刷新、30 秒 `CreateProcMonitor` 定时线程、已完成 OOBE 的常驻监听线程，以及伴侣端全局键鼠 Raw Input 订阅、`0xB3` 发送线程、20 秒看门狗和 1 秒切窗盲睡。
  - 为保持纯净无冗余，本项目同时剔除了原版针对 NVIDIA 独显的 `ZwFileWatch` / `@*.exe` 轮询以及未使用的 `LenovoCamera.dll` / `PresentMon` / `WinMSRIO.dll` 包袱；安装器仅从本机 `DriverStore` 复制实际加载的 3 个签名 DLL（`Lenovo.CertificateValidation.Native.dll`、`LenovoIPF.dll`、`LenovoFouceUI.dll`）。

### 一键安装、验证与恢复原厂

1. 从 GitHub Releases 下载最新 `FixLenovoServices-v*-win-x64.zip` 并解压到任意本地目录。
2. 双击运行 **`Install.bat`**（会自动请求管理员权限）：
   - 自动检查本机是否存在 `LenovoProcessManagement` 与 `LnvMSRIO`；
   - 安装前强制对双端运行 `--self-test --require-lenovo-host` 自检，失败则立即中止不改动系统；
   - 自动幂等备份原厂服务路径与注册表至 `C:\Program Files\ThinkBookManager\backups\`；
   - 从本机官方 `DriverStore` 只读复制 3 个实际加载的签名运行库（`Lenovo.CertificateValidation.Native.dll`、`LenovoIPF.dll`、`LenovoFouceUI.dll`）至 `C:\Program Files\ThinkBookManager\Dispatcher\`，部署纯净版 `ThinkBookDispatcher.exe` 与 `ThinkBookDES.exe`；
   - 切换服务路径并启动，通过纯注册表 `DriverDatabase -> Enum` 秒级读取硬件 ID 并写入 `DeviceInstall\Restrictions\DenyDeviceIDs` 策略防止 Windows Update 静默覆盖回泄漏版本。
3. 验证运行状态（无需管理员）：
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File verify.ps1
   ```
   如需附带跑一次短命进程压测验证零泄漏：
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File verify.ps1 -RunStressTest
   ```
4. 一键恢复原厂：双击 **`Uninstall.bat`**（或 `C:\Program Files\ThinkBookManager\Uninstall.bat`）：
   - 停止并清理本程序，恢复原厂 `LNVDispatcherService.exe` 路径并启动（加 `-LeaveDisabled` 可保持禁用状态，加 `-RestoreRegistry` 可同时导入备份注册表）；
   - 仅移除本项目添加的 `DenyDeviceIDs` 条目，不影响其他策略。

### 本仓库不含任何联想专有文件

本仓库及 Release 压缩包**仅包含**从零编写的 clean-room C++20 源码与自编译产物（`ThinkBookDispatcher.exe`、`ThinkBookDES.exe`、`HandleAuditor.exe`、`ProcessSpawner.exe`）及开源脚本，**绝不包含**任何联想或微软的 `.dll` / `.sys` / `.exe` / `.xml` 专有文件。安装脚本会在运行时从用户自己合法持有的本机 `DriverStore` 只读复制签名运行库。

### 从源码构建

环境要求：Windows 10/11 x64，Visual Studio 2022 / Build Tools（勾选 C++ 桌面开发组件与 Windows SDK）。

```powershell
# 一键编译双端服务、伴侣程序、诊断工具，运行 PS 5.1 语法检查并打包 Release zip
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\package_release.ps1 -Version v1.1.0
```

所有 C++20 源码均在 `/nologo /std:c++20 /EHsc /O2 /GL /Gy /Gw /W4 /WX` 与 `/LTCG /OPT:REF /OPT:ICF` 下零警告通过编译，全部内核/注册表/COM/模块/RPC/线程池等待句柄使用严格 RAII 封装，代码中零 `0x1FFFFF` 全权限打开、零 `TerminateThread`、零 `SetWindowsHookEx`、零 `taskkill`。

### 架构规范与开发索引

以下文档位于源码仓库中，不打包进最终用户的 Release 压缩包：

- [AGENTS.md](AGENTS.md)：构建、自检、打包命令、硬性不变量及隐藏约束读时路由。
- [specs/spec-msrio.md](specs/spec-msrio.md)：`LnvMSRIO.sys` 微过滤端口、消息结构、环形队列及 `WinMSRIO.dll`（已 `retired`）ABI 规范。
- [specs/spec-ipf-focus.md](specs/spec-ipf-focus.md)：`LenovoIPF.dll` 事件广播、`LenovoFouceUI.dll` 及已 `retired` 的 PDH 轮询/`CreateProcMonitor`/`Lenovo.Event.dll` 规范。
- [specs/spec-ipc-des.md](specs/spec-ipc-des.md)：双命名管道、`576a0c` MS-RPC IDL/ACL、常驻验签与双向事件驱动伴侣进程监督规范。
- [specs/spec-power-policy.md](specs/spec-power-policy.md)：`HandlerEx` 控制码、电源通知、`ROOT\WMI`、`\\.\EnergyDrv` DYTC、跨机型注册表回退、`Policy_*` 位掩码、`!*.exe` 规则与 CPU 拓扑规范。
- [specs/spec-lnvdes.md](specs/spec-lnvdes.md)：`LNV_DES.exe` 逆向 ABI 与纯净版 `ThinkBookDES.exe` 设计（含多子键回退、IGCL OPST/DPST 与零轮询前台监测）。

---

## English

**FixLenovoServices** is a clean-room C++20 native replacement for Lenovo's `LenovoProcessManagement` (`LNVDispatcherService.exe` v3.2.0.40) and its desktop companion (`LNV_DES.exe`). It eliminates severe kernel handle leaks, zombie process pinning, and runaway memory exhaustion while preserving Fn+Q, Lenovo Vantage thermal/power sync, Modern ITS, Intel DTT/IPF hints, and per-app whitelist scheduling.

### Quick Start
1. Download `FixLenovoServices-v*-win-x64.zip` from Releases and extract it.
2. Double-click **`Install.bat`** (triggers UAC, runs `--self-test`, backs up factory settings, copies required signed runtime libraries from your own local `DriverStore` without modifying it, switches the service cleanly, and blocks Windows Update from silently overwriting the hardware ID).
3. Run `verify.ps1` (optionally with `-RunStressTest`) to inspect handle counts, `\Objects\Processes`, service status, and log tail.
4. Double-click **`Uninstall.bat`** anytime to restore the original factory service and clean up the Windows Update policy entries added by this installer.

### Key Highlights
- Fixes all 5 classes of leaks found in v3.2.0.40 (`ValidateClient` `0x14004E3D0`, `GetParentProcessId` `0x140076E30`, `ZwFileWatch` `0x140079570`, `CheckBackground_AQM`/affinity branches, and `LNV_DES.exe` static leaks).
- Pure event-driven architecture with zero idle timer wakeups: retires unread 1 Hz 13-counter PDH polling (`pdh.dll` removed), background ESIF telemetry refreshes, 30 s `CreateProcMonitor`, post-OOBE watch threads, global Raw Input / `0xB3` storms, 20 s DES watchdog, and 1 s foreground switch sleeps. Adds bidirectional `RegisterWaitForSingleObject` supervision between service and companion to prevent orphaned mutex deadlocks.
- Cross-model compatibility across ThinkBook 16 G8+ IPH (21VH, `v3.2.0.40`) and YOGA Air 14 Ultra (83QK, `v3.2.0.16`/`v3.2.0.17`) via `Parameters <-> Performance\PowerSlider` registry fallbacks, graceful optional WMI class degradation, and pure-registry `DriverDatabase -> Enum` hardware ID locking in `install.ps1` (zero WMI traversal).
- Strict C++20 RAII wrappers (`/W4 /WX /GL /LTCG /OPT:REF /OPT:ICF`), zero `PROCESS_ALL_ACCESS` (`0x1FFFFF`), zero `TerminateThread`, zero `SetWindowsHookEx`, resident certificate validation cache.
- Verified on ThinkBook 16 G8+ IPH (Model 21VH, Win11 Build 26200.10075): 1,000-process stress test drops from `+23` leaked handles (`+8` Process, `+7` Token) and `0.891 s` CPU to `-2` net handles (`0` Process, `0` Token) and `0.125 s` CPU (`-86%`).
- Zero proprietary Lenovo binaries are redistributed in this repository or its release archives; `install.ps1` copies only the 3 active signed runtime DLLs from your local `DriverStore`.

### Architecture & ABI Specifications

These documents live in the source repository and are not included in end-user Release archives:

- [AGENTS.md](AGENTS.md): Build, self-test, and packaging commands, hard invariants, and read-time routing for hidden constraints.
- [specs/spec-msrio.md](specs/spec-msrio.md): `LnvMSRIO.sys` minifilter port, message structs, ring queue, and `WinMSRIO.dll` (`retired`) ABI spec.
- [specs/spec-ipf-focus.md](specs/spec-ipf-focus.md): `LenovoIPF.dll` ESIF event broadcast, `LenovoFouceUI.dll`, and `retired` PDH polling / `CreateProcMonitor` / `Lenovo.Event.dll` ABI spec.
- [specs/spec-ipc-des.md](specs/spec-ipc-des.md): Dual named pipes, `576a0c` MS-RPC IDL/ACLs, resident cert validation, and bidirectional event-driven companion supervision spec.
- [specs/spec-power-policy.md](specs/spec-power-policy.md): `HandlerEx` opcodes, power notifications, `ROOT\WMI`, `\\.\EnergyDrv` DYTC, cross-model registry fallback, `Policy_*` bitmasks, `!*.exe` rules, and CPU topology.
- [specs/spec-lnvdes.md](specs/spec-lnvdes.md): `LNV_DES.exe` reverse-engineered ABI and clean-room `ThinkBookDES.exe` design (multi-subkey fallback, IGCL OPST/DPST, and zero-polling foreground tracking; Raw Input `retired`).

### License
[MIT License](LICENSE)
