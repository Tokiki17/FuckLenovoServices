param(
    [Parameter(Mandatory = $true)][string]$Tag,
    [int]$CmdCount = 500,
    [int]$PyCount = 500,
    [int]$Concurrency = 25,
    [int]$DispatcherPid = 0,
    [int]$PerfPid = 0,
    [Parameter(Mandatory = $true)][string]$OutPrefix
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
function Resolve-ToolPath([string]$Name) {
    $candidates = @(
        (Join-Path $RootDir "build\tools\$Name"),
        (Join-Path $RootDir "tools\$Name"),
        (Join-Path $RootDir "bin\$Name")
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    return $null
}

$Auditor = Resolve-ToolPath "HandleAuditor.exe"
$Spawner = Resolve-ToolPath "ProcessSpawner.exe"
$pyCmd = Get-Command python -ErrorAction SilentlyContinue
$PythonExe = if ($pyCmd) { $pyCmd.Source } else { $null }

if (-not $Auditor) { throw "Missing HandleAuditor.exe (checked build\tools, tools, bin)" }
if (-not $Spawner) { throw "Missing ProcessSpawner.exe (checked build\tools, tools, bin)" }

function Get-ProcMetric([int]$TargetPid, [string]$FallbackName) {
    $p = $null
    if ($TargetPid -gt 0) {
        $p = Get-Process -Id $TargetPid -ErrorAction SilentlyContinue
    } elseif ($FallbackName) {
        $p = Get-Process -Name $FallbackName -ErrorAction SilentlyContinue | Select-Object -First 1
    }
    if (-not $p) { return $null }
    return [pscustomobject]@{
        pid            = $p.Id
        name           = $p.ProcessName
        handles        = $p.Handles
        pm_bytes       = $p.PM
        ws_bytes       = $p.WS
        cpu_seconds    = $p.CPU
        thread_count   = $p.Threads.Count
    }
}

function Take-Sample([string]$PhaseLabel) {
    $counters = @(
        "\Objects\Processes",
        "\Objects\Threads",
        "\Objects\Events",
        "\Process(_Total)\Handle Count",
        "\Memory\Available MBytes",
        "\Memory\Committed Bytes"
    )
    $raw = (Get-Counter -Counter $counters).CounterSamples
    $cMap = @{}
    foreach ($s in $raw) {
        $leaf = ($s.Path -split '\\')[-2..-1] -join '\'
        $cMap[$leaf] = [double]$s.CookedValue
    }

    $dispMetric = if ($DispatcherPid -gt 0) { Get-ProcMetric -TargetPid $DispatcherPid -FallbackName "" } else { $null }
    $perfMetric = if ($PerfPid -gt 0) { Get-ProcMetric -TargetPid $PerfPid -FallbackName "Performance" } else { Get-ProcMetric -TargetPid 0 -FallbackName "Performance" }
    $vantageMetric = Get-ProcMetric -TargetPid 0 -FallbackName "LenovoVantageService"
    $desMetric = Get-ProcMetric -TargetPid 0 -FallbackName "ThinkBookDES"
    if (-not $desMetric) {
        $desMetric = Get-ProcMetric -TargetPid 0 -FallbackName "LNV_DES"
    }

    $dispJsonPath = $null
    if ($DispatcherPid -gt 0 -and $dispMetric) {
        $dispJsonPath = "${OutPrefix}_${PhaseLabel}_disp.json"
        & $Auditor --pid $DispatcherPid $dispJsonPath
        if ($LASTEXITCODE -ne 0) { throw "HandleAuditor --pid $DispatcherPid failed ($LASTEXITCODE)" }
    }

    $perfJsonPath = $null
    if ($perfMetric) {
        $perfJsonPath = "${OutPrefix}_${PhaseLabel}_perf.json"
        & $Auditor --pid $perfMetric.pid $perfJsonPath
        if ($LASTEXITCODE -ne 0) { throw "HandleAuditor --pid $($perfMetric.pid) failed ($LASTEXITCODE)" }
    }

    return [pscustomobject]@{
        phase            = $PhaseLabel
        timestamp        = (Get-Date -Format o)
        counters         = $cMap
        live_proc_count  = (Get-Process).Count
        dispatcher       = $dispMetric
        performance_exe  = $perfMetric
        vantage_service  = $vantageMetric
        lnv_des          = $desMetric
        disp_audit_file  = $dispJsonPath
        perf_audit_file  = $perfJsonPath
    }
}

Write-Output "[$Tag] Sampling pre-workload baseline..."
$pre = Take-Sample "pre"

$cmdResult = $null
if ($CmdCount -gt 0) {
    Write-Output "[$Tag] Spawning $CmdCount x cmd.exe /c exit (concurrency=$Concurrency)..."
    $cmdExe = Join-Path $env:SystemRoot "System32\cmd.exe"
    $cmdOut = & $Spawner $cmdExe "/c exit" $CmdCount $Concurrency
    if ($LASTEXITCODE -ne 0) { throw "ProcessSpawner cmd failed: $cmdOut" }
    $cmdResult = $cmdOut | ConvertFrom-Json
    Write-Output "[$Tag] cmd result: $cmdOut"
}

$pyResult = $null
if ($PyCount -gt 0) {
    if ($PythonExe) {
        Write-Output "[$Tag] Spawning $PyCount x python.exe -X utf8 -B -c pass (concurrency=$Concurrency)..."
        $pyOut = & $Spawner $PythonExe '-X utf8 -B -c "pass"' $PyCount $Concurrency
        if ($LASTEXITCODE -ne 0) { throw "ProcessSpawner python failed: $pyOut" }
        $pyResult = $pyOut | ConvertFrom-Json
        Write-Output "[$Tag] python result: $pyOut"
    } else {
        Write-Output "[$Tag] python.exe not found in PATH; skipping Python workload ($PyCount requested)."
    }
}

Write-Output "[$Tag] Waiting 5s for post_5s sample..."
Start-Sleep -Seconds 5
$post5 = Take-Sample "post_5s"

Write-Output "[$Tag] Waiting 25s (30s total) for post_30s sample..."
Start-Sleep -Seconds 25
$post30 = Take-Sample "post_30s"

$summary = [pscustomobject]@{
    tag         = $Tag
    cmd_count   = $CmdCount
    py_count    = $PyCount
    concurrency = $Concurrency
    cmd_run     = $cmdResult
    python_run  = $pyResult
    samples     = [pscustomobject]@{
        pre      = $pre
        post_5s  = $post5
        post_30s = $post30
    }
}

$summaryPath = "${OutPrefix}_summary.json"
$summary | ConvertTo-Json -Depth 10 | Set-Content -Encoding UTF8 $summaryPath
Write-Output "[$Tag] Saved summary to $summaryPath"
