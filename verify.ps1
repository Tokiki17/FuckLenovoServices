param(
    [switch]$RunStressTest,
    [int]$CmdCount = 500,
    [int]$PyCount = 500
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Write-Host "=== FuckLenovoServices Health Check ==="

$svc = Get-Service -Name "LenovoProcessManagement" -ErrorAction SilentlyContinue
$flt = Get-Service -Name "LnvMSRIO" -ErrorAction SilentlyContinue
if ($svc) {
    $svcInfo = Get-CimInstance Win32_Service -Filter "Name='LenovoProcessManagement'"
    Write-Host ("Service: LenovoProcessManagement = {0} ({1})" -f $svc.Status, $svc.StartType)
    Write-Host ("Path:    {0}" -f $svcInfo.PathName)
} else {
    Write-Host "Service: LenovoProcessManagement NOT FOUND" -ForegroundColor Red
}
if ($flt) {
    Write-Host ("Driver:  LnvMSRIO = {0} ({1})" -f $flt.Status, $flt.StartType)
} else {
    Write-Host "Driver:  LnvMSRIO NOT FOUND" -ForegroundColor Red
}

$disp = Get-Process -Name "ThinkBookDispatcher" -ErrorAction SilentlyContinue | Select-Object -First 1
$des  = Get-Process -Name "ThinkBookDES" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($disp) {
    Write-Host ("Disp:    PID={0} Handles={1} PM={2:N2} MB WS={3:N2} MB Threads={4}" -f $disp.Id, $disp.Handles, ($disp.PM / 1MB), ($disp.WS / 1MB), $disp.Threads.Count)
} else {
    Write-Host "Disp:    ThinkBookDispatcher NOT RUNNING" -ForegroundColor Yellow
}
if ($des) {
    Write-Host ("DES:     PID={0} Handles={1} PM={2:N2} MB WS={3:N2} MB Threads={4}" -f $des.Id, $des.Handles, ($des.PM / 1MB), ($des.WS / 1MB), $des.Threads.Count)
} else {
    Write-Host "DES:     ThinkBookDES NOT RUNNING" -ForegroundColor Yellow
}

$cSamples = (Get-Counter "\Objects\Processes","\Objects\Events","\Process(_Total)\Handle Count","\Memory\Available MBytes").CounterSamples
$liveProcCount = (Get-Process).Count
Write-Host ("System:  LiveProcesses={0}" -f $liveProcCount)
foreach ($s in $cSamples) {
    $leaf = ($s.Path -split '\\')[-2..-1] -join '\'
    Write-Host ("         {0} = {1:N0}" -f $leaf, $s.CookedValue)
}

$denyPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions\DenyDeviceIDs"
$restPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"
if ((Test-Path $restPath) -and (Test-Path $denyPath)) {
    $rProps = Get-ItemProperty -Path $restPath -ErrorAction SilentlyContinue
    $dItem = Get-Item -Path $denyPath
    $vals = New-Object System.Collections.Generic.List[string]
    foreach ($n in $dItem.GetValueNames()) {
        $vals.Add([string]$dItem.GetValue($n))
    }
    Write-Host ("WU Lock: DenyDeviceIDs={0} Retroactive={1} IDs=[{2}]" -f $rProps.DenyDeviceIDs, $rProps.DenyDeviceIDsRetroactive, ($vals -join ", "))
} else {
    Write-Host "WU Lock: NOT CONFIGURED"
}

$logFile = "C:\ProgramData\ThinkBookManager\ThinkBookDispatcher.log"
if (Test-Path $logFile) {
    Write-Host ""
    Write-Host "--- Log Tail ($logFile) ---"
    Get-Content -Path $logFile -Tail 15 -Encoding UTF8 | ForEach-Object { Write-Host $_ }
}

if ($RunStressTest) {
    if (-not $disp) {
        throw "ThinkBookDispatcher is not running; cannot run stress test."
    }
    $candidates = @(
        (Join-Path $PSScriptRoot "bin\ProcessSpawner.exe"),
        (Join-Path $PSScriptRoot "build\tools\ProcessSpawner.exe"),
        (Join-Path $PSScriptRoot "tools\ProcessSpawner.exe")
    )
    $spawner = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $spawner) {
        throw "ProcessSpawner.exe not found under bin\, build\tools\, or tools\."
    }

    Write-Host ""
    Write-Host "=== Running Short-Lived Process Stress Test ==="
    $preH = (Get-Process -Id $disp.Id).Handles
    $preObj = [double]((Get-Counter "\Objects\Processes").CounterSamples[0].CookedValue)
    Write-Host ("[pre]     disp_handles={0} obj_processes={1:N0}" -f $preH, $preObj)

    $cmdExe = Join-Path $env:SystemRoot "System32\cmd.exe"
    if ($CmdCount -gt 0) {
        $cmdOut = & $spawner $cmdExe "/c exit" $CmdCount 25
        Write-Host ("[cmd]     {0}" -f $cmdOut)
    }
    $pyCmd = Get-Command python -ErrorAction SilentlyContinue
    if ($PyCount -gt 0 -and $pyCmd) {
        $pyOut = & $spawner $pyCmd.Source '-X utf8 -B -c "pass"' $PyCount 25
        Write-Host ("[python]  {0}" -f $pyOut)
    }

    Start-Sleep -Seconds 5
    $p5H = (Get-Process -Id $disp.Id).Handles
    $p5Obj = [double]((Get-Counter "\Objects\Processes").CounterSamples[0].CookedValue)
    Write-Host ("[post_5s] disp_handles={0} (delta={1:+0;-0;0}) obj_processes={2:N0} (delta={3:+0;-0;0})" -f $p5H, ($p5H - $preH), $p5Obj, ($p5Obj - $preObj))

    Start-Sleep -Seconds 25
    $p30H = (Get-Process -Id $disp.Id).Handles
    $p30Obj = [double]((Get-Counter "\Objects\Processes").CounterSamples[0].CookedValue)
    Write-Host ("[post_30s] disp_handles={0} (delta={1:+0;-0;0}) obj_processes={2:N0} (delta={3:+0;-0;0})" -f $p30H, ($p30H - $preH), $p30Obj, ($p30Obj - $preObj))
}
