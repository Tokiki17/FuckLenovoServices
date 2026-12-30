#Requires -RunAsAdministrator
param(
    [string]$InstallRoot = "C:\Program Files\ThinkBookManager",
    [switch]$SkipWindowsUpdateLock,
    [switch]$NoPause
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Finish-Script([int]$Code) {
    if (-not $NoPause) {
        Write-Host ""
        try {
            [void](Read-Host "按回车键关闭窗口 / Press Enter to exit")
        } catch {
        }
    }
    exit $Code
}

function Find-CandidateBinary([string]$Name) {
    $candidates = @(
        (Join-Path $PSScriptRoot "bin\$Name"),
        (Join-Path $PSScriptRoot $Name),
        (Join-Path $PSScriptRoot "build\phase2\$Name"),
        (Join-Path $PSScriptRoot "build\tools\$Name"),
        (Join-Path $PSScriptRoot "tools\$Name")
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return (Resolve-Path $c).Path }
    }
    return $null
}

function Extract-ExePath([string]$RawPath) {
    if ([string]::IsNullOrWhiteSpace($RawPath)) { return "" }
    $expanded = [Environment]::ExpandEnvironmentVariables($RawPath.Trim())
    if ($expanded.StartsWith('"')) {
        $endQuote = $expanded.IndexOf('"', 1)
        if ($endQuote -gt 1) {
            return $expanded.Substring(1, $endQuote - 1)
        }
        return $expanded.Substring(1)
    }
    $exeIdx = $expanded.ToLowerInvariant().IndexOf(".exe")
    if ($exeIdx -ge 0) {
        return $expanded.Substring(0, $exeIdx + 4)
    }
    return $expanded
}

function Find-DriverStorePackageDir([string]$CurrentServicePathName) {
    if (-not [string]::IsNullOrWhiteSpace($CurrentServicePathName)) {
        $exe = Extract-ExePath $CurrentServicePathName
        if ($exe -and (Test-Path $exe)) {
            $dir = Split-Path -Parent $exe
            $leaf = (Split-Path -Leaf $dir).ToLowerInvariant()
            if ($leaf.StartsWith("lnvprocessmanagement.inf_") -and (Test-Path (Join-Path $dir "Lenovo.CertificateValidation.Native.dll"))) {
                return $dir
            }
        }
    }

    $repoDir = Join-Path $env:SystemRoot "System32\DriverStore\FileRepository"
    if (-not (Test-Path $repoDir)) { return $null }

    $bestDir = $null
    $bestTicks = [int64]0
    $dirs = Get-ChildItem -Path $repoDir -Directory -Filter "lnvprocessmanagement.inf_amd64_*" -ErrorAction SilentlyContinue
    foreach ($d in $dirs) {
        $certPath = Join-Path $d.FullName "Lenovo.CertificateValidation.Native.dll"
        if (Test-Path $certPath) {
            $ticks = (Get-Item $certPath).LastWriteTimeUtc.Ticks
            if ((-not $bestDir) -or ($ticks -gt $bestTicks)) {
                $bestDir = $d.FullName
                $bestTicks = $ticks
            }
        }
    }
    return $bestDir
}

function Wait-ServiceState([string]$Name, [string]$Desired, [int]$TimeoutSeconds = 20) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        $s = Get-Service -Name $Name -ErrorAction Stop
        if ($s.Status.ToString() -eq $Desired) { return $s }
        Start-Sleep -Milliseconds 250
    }
    $final = Get-Service -Name $Name -ErrorAction Stop
    throw "服务 $Name 未在 ${TimeoutSeconds} 秒内进入 $Desired 状态 (当前: $($final.Status))"
}

function Detect-IdeaHardwareIds {
    $ids = New-Object System.Collections.Generic.List[string]
    try {
        $devices = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue)
        foreach ($dev in $devices) {
            $inst = [string]$dev.InstanceId
            $match = ($inst -like "ACPI\IDEA200C*") -or ($inst -like "ACPI\IDEA2011*")
            if (-not $match) {
                try {
                    $infProp = Get-PnpDeviceProperty -InstanceId $inst -KeyName "DEVPKEY_Device_DriverInfPath" -ErrorAction SilentlyContinue
                    if ($infProp -and $infProp.Data) {
                        $infName = [string]$infProp.Data
                        $oemInfPath = Join-Path $env:SystemRoot "INF\$infName"
                        if ($infName -like "oem*.inf" -and (Test-Path $oemInfPath)) {
                            $head = Get-Content -Path $oemInfPath -TotalCount 60 -ErrorAction SilentlyContinue | Out-String
                            if ($head -match "LNVProcessManagement") {
                                $match = $true
                            }
                        }
                    }
                } catch {
                }
            }
            if ($match) {
                try {
                    $hwProp = Get-PnpDeviceProperty -InstanceId $inst -KeyName "DEVPKEY_Device_HardwareIds" -ErrorAction SilentlyContinue
                    if ($hwProp -and $hwProp.Data) {
                        foreach ($hwid in @($hwProp.Data)) {
                            $val = ([string]$hwid).Trim()
                            if ($val -and (-not $ids.Contains($val))) {
                                $ids.Add($val)
                            }
                        }
                    }
                } catch {
                }
            }
        }
    } catch {
    }

    if ($ids.Count -eq 0) {
        foreach ($fb in @("ACPI\IDEA200C", "ACPI\VEN_IDEA&DEV_200C", "*IDEA200C")) {
            $ids.Add($fb)
        }
    }
    return @($ids)
}

try {
    Write-Host "============================================================"
    Write-Host "  FuckLenovoServices - 一键安装 / One-Click Installer"
    Write-Host "  Clean-room C++20 replacement for LenovoProcessManagement"
    Write-Host "============================================================"

    if (-not [Environment]::Is64BitOperatingSystem) {
        throw "仅支持 64 位 Windows 10/11 / Only 64-bit Windows 10/11 is supported."
    }

    $svc = Get-Service -Name "LenovoProcessManagement" -ErrorAction SilentlyContinue
    $flt = Get-Service -Name "LnvMSRIO" -ErrorAction SilentlyContinue
    if ((-not $svc) -or (-not $flt)) {
        Write-Host "[退出] 未检测到 LenovoProcessManagement 或 LnvMSRIO 服务。" -ForegroundColor Yellow
        Write-Host "       本机似乎未安装受影响的联想驱动，无需安装此补丁。"
        Finish-Script 0
    }

    $svcInfo = Get-CimInstance Win32_Service -Filter "Name='LenovoProcessManagement'"
    $currentPathName = [string]$svcInfo.PathName

    $builtSvc = Find-CandidateBinary "ThinkBookDispatcher.exe"
    $builtDes = Find-CandidateBinary "ThinkBookDES.exe"
    if ((-not $builtSvc) -or (-not $builtDes)) {
        $buildScript = Join-Path $PSScriptRoot "scripts\build_phase2.ps1"
        if (Test-Path $buildScript) {
            Write-Host "[1/6] 未找到预编译程序，正在从源码构建..."
            & $buildScript
            $builtSvc = Find-CandidateBinary "ThinkBookDispatcher.exe"
            $builtDes = Find-CandidateBinary "ThinkBookDES.exe"
        }
    }
    if ((-not $builtSvc) -or (-not $builtDes)) {
        throw "找不到 ThinkBookDispatcher.exe 或 ThinkBookDES.exe。请从 Release 压缩包运行，或在安装 MSVC 后运行。"
    }

    $driverStoreDir = Find-DriverStorePackageDir -CurrentServicePathName $currentPathName
    if (-not $driverStoreDir) {
        throw "未在 DriverStore 找到 lnvprocessmanagement.inf_amd64_* 官方驱动包目录。"
    }
    Write-Host "[1/6] 检测到官方驱动包: $driverStoreDir"
    Write-Host "      （不会修改 DriverStore 内的任何原文件）"

    if (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\nvlddmkm") {
        Write-Host ""
        Write-Host "[提示] 检测到 NVIDIA 独显驱动 (nvlddmkm)。" -ForegroundColor Yellow
        Write-Host "       本开源替代服务专注修复 CPU/Fn+Q/Modern ITS/Vantage/白名单调度并彻底消除句柄泄漏，"
        Write-Host "       剔除了原版冗余的 @*.exe 独显轮询逻辑（不影响 NVIDIA 驱动本身与常规游戏性能）。"
        Write-Host "       随时可双击 Uninstall.bat 一键恢复联想原厂服务。"
        Write-Host ""
    }

    Write-Host "[2/6] 执行安装前自检 (--self-test)..."
    & $builtSvc --self-test --require-lenovo-host
    if ($LASTEXITCODE -ne 0) {
        throw "ThinkBookDispatcher.exe --self-test 失败 (退出码 $LASTEXITCODE)，已中止且未改动系统。"
    }

    $desTestLog = Join-Path $env:TEMP "tbm_des_selftest.txt"
    if (Test-Path $desTestLog) { Remove-Item -Force $desTestLog }
    $desProc = Start-Process -FilePath $builtDes -ArgumentList @("--self-test", "--out", $desTestLog) -Wait -PassThru
    if ($desProc.ExitCode -ne 0) {
        if (Test-Path $desTestLog) { Get-Content -Path $desTestLog -Encoding UTF8 | ForEach-Object { Write-Host $_ } }
        throw "ThinkBookDES.exe --self-test 失败 (退出码 $($desProc.ExitCode))，已中止且未改动系统。"
    }

    $deployDir = Join-Path $InstallRoot "Dispatcher"
    $binDir    = Join-Path $InstallRoot "bin"
    $backupDir = Join-Path $InstallRoot "backups"
    New-Item -ItemType Directory -Force -Path $deployDir, $binDir, $backupDir | Out-Null

    $baselineFile = Join-Path $backupDir "factory_service_baseline.json"
    $regBackupFile = Join-Path $backupDir "factory_LenovoProcessManagement.reg"
    $restKeyPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"

    Write-Host "[3/6] 保存原厂服务基线备份..."
    if (-not (Test-Path $baselineFile)) {
        $factoryExe = Join-Path $driverStoreDir "LNVDispatcherService.exe"
        $factoryBinPath = $currentPathName
        $curExeCheck = Extract-ExePath $currentPathName
        if ($curExeCheck -and ($curExeCheck.ToLowerInvariant().EndsWith("thinkbookdispatcher.exe"))) {
            $factoryBinPath = $factoryExe
        } elseif ([string]::IsNullOrWhiteSpace($factoryBinPath)) {
            $factoryBinPath = $factoryExe
        }

        $baseline = [pscustomobject]@{
            captured_at                  = (Get-Date -Format "o")
            driverstore_dir              = $driverStoreDir
            factory_bin_path             = $factoryBinPath
            factory_start_type           = $svc.StartType.ToString()
            device_install_existed_before = (Test-Path $restKeyPath)
        }
        $baseline | ConvertTo-Json -Depth 4 | Set-Content -Path $baselineFile -Encoding UTF8

        & reg.exe export "HKLM\SYSTEM\CurrentControlSet\Services\LenovoProcessManagement" $regBackupFile /y | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "导出注册表备份失败 ($LASTEXITCODE)"
        }
        Write-Host "      已备份至 $backupDir"
    } else {
        Write-Host "      已存在原厂备份，跳过覆盖（幂等升级）"
    }

    Write-Host "[4/6] 停止旧服务、清理残留伴侣进程并部署文件..."
    if ($svc.Status -ne "Stopped") {
        Stop-Service -Name "LenovoProcessManagement" -Force -ErrorAction SilentlyContinue
        [void](Wait-ServiceState -Name "LenovoProcessManagement" -Desired "Stopped" -TimeoutSeconds 20)
    }

    $staleTargets = @(Get-CimInstance Win32_Process | Where-Object {
        $n = [string]$_.Name
        ($n -ieq "LNV_DES.exe") -or ($n -ieq "ThinkBookDES.exe") -or ($n -match '^DEL.*\.tmp$')
    })
    foreach ($t in $staleTargets) {
        $p = [string]$t.ExecutablePath
        $isCandidate = ($t.Name -ieq "LNV_DES.exe") -or ($t.Name -ieq "ThinkBookDES.exe") -or ($p -like "*lnvprocessmanagement.inf_*") -or ($p -like "$InstallRoot*")
        if ($isCandidate) {
            Write-Host "      结束旧进程 PID=$($t.ProcessId) Name=$($t.Name)"
            Stop-Process -Id $t.ProcessId -Force -ErrorAction SilentlyContinue
        }
    }
    if ($staleTargets.Count -gt 0) { Start-Sleep -Seconds 1 }

    if ($flt.Status -ne "Running") {
        Start-Service -Name "LnvMSRIO" -ErrorAction SilentlyContinue
        [void](Wait-ServiceState -Name "LnvMSRIO" -Desired "Running" -TimeoutSeconds 15)
    }

    $companionFiles = @(
        "Lenovo.CertificateValidation.Native.dll",
        "LenovoIPF.dll",
        "LenovoFouceUI.dll",
        "Lenovo.Event.dll",
        "LnvEvtProvider.dll",
        "WinMSRIO.dll",
        "PCConfig.xml",
        "Performance.xml",
        "ThirdPartyNotices.txt"
    )
    foreach ($fname in $companionFiles) {
        $srcFile = Join-Path $driverStoreDir $fname
        if (Test-Path $srcFile) {
            Copy-Item -Path $srcFile -Destination (Join-Path $deployDir $fname) -Force
        }
    }

    $deployedSvc = Join-Path $deployDir "ThinkBookDispatcher.exe"
    $deployedDes = Join-Path $deployDir "ThinkBookDES.exe"
    Copy-Item -Path $builtSvc -Destination $deployedSvc -Force
    Copy-Item -Path $builtDes -Destination $deployedDes -Force

    foreach ($toolName in @("HandleAuditor.exe", "ProcessSpawner.exe")) {
        $tPath = Find-CandidateBinary $toolName
        if ($tPath) {
            Copy-Item -Path $tPath -Destination (Join-Path $binDir $toolName) -Force
        }
    }

    foreach ($helperScript in @("uninstall.ps1", "Uninstall.bat", "verify.ps1")) {
        $hSrc = Join-Path $PSScriptRoot $helperScript
        if (Test-Path $hSrc) {
            Copy-Item -Path $hSrc -Destination (Join-Path $InstallRoot $helperScript) -Force
        }
    }

    Write-Host "[5/6] 切换 LenovoProcessManagement 服务路径并启动..."
    $scCmd = 'sc.exe config LenovoProcessManagement binPath= "\"' + $deployedSvc + '\""'
    & cmd.exe /c $scCmd | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe config 失败 ($LASTEXITCODE)"
    }
    Set-Service -Name "LenovoProcessManagement" -StartupType Automatic
    Start-Service -Name "LenovoProcessManagement"
    [void](Wait-ServiceState -Name "LenovoProcessManagement" -Desired "Running" -TimeoutSeconds 20)

    Start-Sleep -Seconds 5
    $liveSvc = Get-Service -Name "LenovoProcessManagement"
    $liveDisp = Get-Process -Name "ThinkBookDispatcher" -ErrorAction SilentlyContinue | Select-Object -First 1
    if (($liveSvc.Status -ne "Running") -or (-not $liveDisp)) {
        throw "ThinkBookDispatcher 启动后未保持运行状态，请检查 C:\ProgramData\ThinkBookManager\ThinkBookDispatcher.log"
    }

    Write-Host "[6/6] 配置防 Windows Update 覆盖策略..."
    if (-not $SkipWindowsUpdateLock) {
        $denyKeyPath = Join-Path $restKeyPath "DenyDeviceIDs"
        if (-not (Test-Path $restKeyPath)) {
            New-Item -Path $restKeyPath -Force | Out-Null
        }
        if (-not (Test-Path $denyKeyPath)) {
            New-Item -Path $denyKeyPath -Force | Out-Null
        }
        New-ItemProperty -Path $restKeyPath -Name "DenyDeviceIDs" -PropertyType DWord -Value 1 -Force | Out-Null
        New-ItemProperty -Path $restKeyPath -Name "DenyDeviceIDsRetroactive" -PropertyType DWord -Value 0 -Force | Out-Null

        $existingVals = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
        $maxNum = 0
        $denyItem = Get-Item $denyKeyPath
        foreach ($vName in $denyItem.GetValueNames()) {
            $vData = [string]$denyItem.GetValue($vName)
            if ($vData) { [void]$existingVals.Add($vData.Trim()) }
            $parsed = 0
            if ([int]::TryParse($vName, [ref]$parsed) -and $parsed -gt $maxNum) {
                $maxNum = $parsed
            }
        }

        $detectedIds = Detect-IdeaHardwareIds
        $addedIdsFile = Join-Path $backupDir "installed_deny_ids.json"
        $recorded = New-Object System.Collections.Generic.List[string]
        if (Test-Path $addedIdsFile) {
            try {
                $prev = Get-Content -Path $addedIdsFile -Raw -Encoding UTF8 | ConvertFrom-Json
                foreach ($p in @($prev)) {
                    if ($p -and (-not $recorded.Contains([string]$p))) {
                        $recorded.Add([string]$p)
                    }
                }
            } catch {
            }
        }

        foreach ($hwid in $detectedIds) {
            if (-not $existingVals.Contains($hwid)) {
                $maxNum++
                New-ItemProperty -Path $denyKeyPath -Name ([string]$maxNum) -PropertyType String -Value $hwid -Force | Out-Null
                [void]$existingVals.Add($hwid)
                if (-not $recorded.Contains($hwid)) {
                    $recorded.Add($hwid)
                }
                Write-Host "      已锁定硬件 ID: $hwid"
            } else {
                Write-Host "      硬件 ID 已锁定: $hwid"
            }
        }
        ConvertTo-Json -InputObject @($recorded) | Set-Content -Path $addedIdsFile -Encoding UTF8
    } else {
        Write-Host "      已按参数 -SkipWindowsUpdateLock 跳过策略锁定"
    }

    $liveDes = Get-Process -Name "ThinkBookDES" -ErrorAction SilentlyContinue | Select-Object -First 1
    Write-Host ""
    Write-Host "安装成功 / Installation Complete!" -ForegroundColor Green
    Write-Host ("  Service: LenovoProcessManagement = {0} ({1})" -f $liveSvc.Status, $liveSvc.StartType)
    Write-Host ("  ThinkBookDispatcher PID={0} Handles={1} PM={2:N2} MB" -f $liveDisp.Id, $liveDisp.Handles, ($liveDisp.PM / 1MB))
    if ($liveDes) {
        Write-Host ("  ThinkBookDES        PID={0} Handles={1} PM={2:N2} MB" -f $liveDes.Id, $liveDes.Handles, ($liveDes.PM / 1MB))
    } else {
        Write-Host "  ThinkBookDES        尚未启动（登录桌面后将自动拉起）"
    }
    Write-Host "  日志路径: C:\ProgramData\ThinkBookManager\ThinkBookDispatcher.log"
    Write-Host "  恢复原厂: 双击 $InstallRoot\Uninstall.bat"
    Finish-Script 0
} catch {
    Write-Host ""
    Write-Host ("[错误] 安装失败: {0}" -f $_.Exception.Message) -ForegroundColor Red
    Finish-Script 1
}
