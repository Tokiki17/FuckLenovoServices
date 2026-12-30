#Requires -RunAsAdministrator
param(
    [string]$InstallRoot = "C:\Program Files\ThinkBookManager",
    [switch]$RestoreRegistry,
    [switch]$LeaveDisabled,
    [switch]$KeepFiles,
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

function Find-FallbackFactoryExe {
    $repoDir = Join-Path $env:SystemRoot "System32\DriverStore\FileRepository"
    if (-not (Test-Path $repoDir)) { return $null }
    $best = $null
    $bestTicks = [int64]0
    $dirs = Get-ChildItem -Path $repoDir -Directory -Filter "lnvprocessmanagement.inf_amd64_*" -ErrorAction SilentlyContinue
    foreach ($d in $dirs) {
        $exe = Join-Path $d.FullName "LNVDispatcherService.exe"
        if (Test-Path $exe) {
            $ticks = (Get-Item $exe).LastWriteTimeUtc.Ticks
            if ((-not $best) -or ($ticks -gt $bestTicks)) {
                $best = $exe
                $bestTicks = $ticks
            }
        }
    }
    return $best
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

try {
    Write-Host "============================================================"
    Write-Host "  FuckLenovoServices - 一键恢复原厂 / One-Click Uninstall"
    Write-Host "============================================================"

    $backupDir = Join-Path $InstallRoot "backups"
    $baselineFile = Join-Path $backupDir "factory_service_baseline.json"
    $regBackupFile = Join-Path $backupDir "factory_LenovoProcessManagement.reg"
    $addedIdsFile = Join-Path $backupDir "installed_deny_ids.json"

    $baseline = $null
    if (Test-Path $baselineFile) {
        $baseline = Get-Content -Path $baselineFile -Raw -Encoding UTF8 | ConvertFrom-Json
    }

    Write-Host "[1/4] 停止 LenovoProcessManagement 与桌面伴侣进程..."
    $svc = Get-Service -Name "LenovoProcessManagement" -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne "Stopped") {
        Stop-Service -Name "LenovoProcessManagement" -Force -ErrorAction SilentlyContinue
        [void](Wait-ServiceState -Name "LenovoProcessManagement" -Desired "Stopped" -TimeoutSeconds 20)
    }

    $companions = @(Get-CimInstance Win32_Process | Where-Object {
        $n = [string]$_.Name
        $p = [string]$_.ExecutablePath
        ($n -ieq "ThinkBookDES.exe") -or (($n -ieq "LNV_DES.exe") -and ($p -like "$InstallRoot*"))
    })
    foreach ($c in $companions) {
        Write-Host "      结束伴侣进程 PID=$($c.ProcessId) Name=$($c.Name)"
        $pObj = Stop-Process -Id $c.ProcessId -Force -PassThru -ErrorAction SilentlyContinue
        if ($pObj) {
            try { [void]$pObj.WaitForExit(3000) } catch { }
        }
    }

    Write-Host "[2/4] 恢复原厂服务路径与启动类型..."
    if ($RestoreRegistry -and (Test-Path $regBackupFile)) {
        Write-Host "      导入备份注册表 $regBackupFile"
        & reg.exe import $regBackupFile | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "reg.exe import 失败 ($LASTEXITCODE)"
        }
    }

    $factoryBinPath = $null
    if ($baseline -and $baseline.factory_bin_path) {
        $factoryBinPath = [string]$baseline.factory_bin_path
    } else {
        $factoryBinPath = Find-FallbackFactoryExe
    }
    if (-not $factoryBinPath) {
        throw "未找到原厂 LNVDispatcherService.exe，无法恢复。"
    }

    if ($factoryBinPath.Contains(" ") -and (-not $factoryBinPath.StartsWith('"'))) {
        $scCmd = 'sc.exe config LenovoProcessManagement binPath= "\"' + $factoryBinPath + '\""'
    } else {
        $scCmd = "sc.exe config LenovoProcessManagement binPath= $factoryBinPath"
    }
    & cmd.exe /c $scCmd | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe config 恢复失败 ($LASTEXITCODE)"
    }

    if ($LeaveDisabled) {
        Set-Service -Name "LenovoProcessManagement" -StartupType Disabled
        Write-Host "      已恢复原厂路径并设为 Disabled（不启动原厂泄漏服务）"
    } else {
        Set-Service -Name "LenovoProcessManagement" -StartupType Automatic
        Start-Service -Name "LenovoProcessManagement" -ErrorAction SilentlyContinue
        Write-Host "      已恢复原厂路径并设为 Automatic，已尝试启动"
    }

    Write-Host "[3/4] 清理本项目添加的 Windows Update 阻止项..."
    $restKeyPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"
    $denyKeyPath = Join-Path $restKeyPath "DenyDeviceIDs"
    $idsToRemove = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)

    if (Test-Path $addedIdsFile) {
        try {
            $arr = Get-Content -Path $addedIdsFile -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($item in @($arr)) {
                if ($item) { [void]$idsToRemove.Add(([string]$item).Trim()) }
            }
        } catch {
        }
    } else {
        foreach ($fb in @("ACPI\IDEA200C", "ACPI\VEN_IDEA&DEV_200C", "*IDEA200C")) {
            [void]$idsToRemove.Add($fb)
        }
    }

    if (Test-Path $denyKeyPath) {
        $denyItem = Get-Item $denyKeyPath
        foreach ($vName in $denyItem.GetValueNames()) {
            $vData = ([string]$denyItem.GetValue($vName)).Trim()
            if ($idsToRemove.Contains($vData)) {
                Remove-ItemProperty -Path $denyKeyPath -Name $vName -Force
                Write-Host "      已移除锁定项: $vData"
            }
        }

        $remainingNames = @((Get-Item $denyKeyPath).GetValueNames())
        if ($remainingNames.Count -eq 0) {
            Remove-Item -Path $denyKeyPath -Force
            $existedBefore = $false
            if ($baseline -and ($null -ne $baseline.device_install_existed_before)) {
                $existedBefore = [bool]$baseline.device_install_existed_before
            }
            if (-not $existedBefore -and (Test-Path $restKeyPath)) {
                Remove-ItemProperty -Path $restKeyPath -Name "DenyDeviceIDs" -ErrorAction SilentlyContinue
                Remove-ItemProperty -Path $restKeyPath -Name "DenyDeviceIDsRetroactive" -ErrorAction SilentlyContinue
                $rItem = Get-Item $restKeyPath
                if (($rItem.Property.Count -eq 0) -and ((Get-ChildItem $restKeyPath).Count -eq 0)) {
                    Remove-Item -Path $restKeyPath -Force -ErrorAction SilentlyContinue
                    $diParent = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall"
                    if ((Test-Path $diParent) -and ((Get-Item $diParent).Property.Count -eq 0) -and ((Get-ChildItem $diParent).Count -eq 0)) {
                        Remove-Item -Path $diParent -Force -ErrorAction SilentlyContinue
                    }
                }
            }
        }
    }

    Write-Host "[4/4] 清理部署目录..."
    if ((-not $KeepFiles) -and (Test-Path $InstallRoot)) {
        $selfLower = $PSScriptRoot.ToLowerInvariant().TrimEnd('\')
        $rootLower = $InstallRoot.ToLowerInvariant().TrimEnd('\')
        if (($selfLower -eq $rootLower) -or $selfLower.StartsWith($rootLower + '\')) {
            Write-Host "      当前脚本位于安装目录内，将在窗口关闭后自动删除 $InstallRoot"
            $delCmd = 'ping -n 3 127.0.0.1 >nul & rmdir /s /q "' + $InstallRoot + '"'
            Start-Process -FilePath "cmd.exe" -ArgumentList @("/c", $delCmd) -WindowStyle Hidden | Out-Null
        } else {
            Remove-Item -Path $InstallRoot -Recurse -Force
            Write-Host "      已删除 $InstallRoot"
        }
    } else {
        Write-Host "      已保留 $InstallRoot"
    }

    $finalSvc = Get-Service -Name "LenovoProcessManagement" -ErrorAction SilentlyContinue
    Write-Host ""
    Write-Host "卸载与恢复完成 / Uninstall Complete!" -ForegroundColor Green
    if ($finalSvc) {
        Write-Host ("  LenovoProcessManagement = {0} ({1})" -f $finalSvc.Status, $finalSvc.StartType)
    }
    Finish-Script 0
} catch {
    Write-Host ""
    Write-Host ("[错误] 卸载失败: {0}" -f $_.Exception.Message) -ForegroundColor Red
    Finish-Script 1
}
