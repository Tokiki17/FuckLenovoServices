$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$buildSvc = Join-Path $PSScriptRoot 'build_service.ps1'
$buildDes = Join-Path $PSScriptRoot 'build_des.ps1'
$outDir   = Join-Path $repoRoot 'build\phase2'
$logsDir  = Join-Path $repoRoot 'logs'
$svcExe   = Join-Path $outDir 'ThinkBookDispatcher.exe'
$desExe   = Join-Path $outDir 'ThinkBookDES.exe'
$desLog   = Join-Path $logsDir 'des_selftest.txt'
. (Join-Path $PSScriptRoot 'find_msvc.ps1')
$msvc     = Find-MsvcToolchain
$dumpbin  = $msvc.DumpBin

New-Item -ItemType Directory -Force -Path $logsDir | Out-Null

Write-Host '=== [1/4] Building ThinkBookDispatcher.exe ==='
& $buildSvc
if ($LASTEXITCODE -ne 0) {
    throw "build_service.ps1 failed with exit code $LASTEXITCODE"
}

Write-Host "`n=== [2/4] Building ThinkBookDES.exe ==="
& $buildDes
if ($LASTEXITCODE -ne 0) {
    throw "build_des.ps1 failed with exit code $LASTEXITCODE"
}

Write-Host "`n=== [3/4] Running non-elevated --self-test verification ==="
& $svcExe --self-test
if ($LASTEXITCODE -ne 0) {
    throw "ThinkBookDispatcher.exe --self-test failed with exit code $LASTEXITCODE"
}

if (Test-Path $desLog) {
    Remove-Item -Force $desLog
}
$desProc = Start-Process -FilePath $desExe -ArgumentList @('--self-test', '--out', $desLog) -Wait -PassThru
if ($desProc.ExitCode -ne 0) {
    throw "ThinkBookDES.exe --self-test failed with exit code $($desProc.ExitCode)"
}
if (-not (Test-Path $desLog)) {
    throw "Expected self-test log not created: $desLog"
}
Get-Content -Path $desLog -Encoding UTF8 | ForEach-Object { Write-Host $_ }

Write-Host "`n=== [4/4] Binary SHA-256, PE Subsystem & Imports Summary ==="
$forbiddenDes = @(
    'LenovoCamera.dll',
    'amdadlx64.dll',
    'LenovoIPF.dll',
    'SetWindowsHookExW',
    'SetWindowsHookExA',
    'TerminateThread'
)
$forbiddenSvc = @(
    'LenovoCamera.dll',
    'amdadlx64.dll',
    'WinMSRIO.dll',
    'nvapi64.dll',
    'TerminateThread'
)

function Show-BinarySummary {
    param(
        [string]$Path,
        [string]$ExpectedSubsystem,
        [string[]]$ForbiddenTokens
    )
    $item = Get-Item $Path
    $sha  = (Get-FileHash -Path $Path -Algorithm SHA256).Hash
    $hdr  = & $dumpbin /NOLOGO /HEADERS $Path | Out-String
    $imp  = & $dumpbin /NOLOGO /IMPORTS $Path | Out-String

    $subMatch = [regex]::Match($hdr, 'subsystem\s*\(([^)]+)\)')
    $subText  = if ($subMatch.Success) { $subMatch.Groups[1].Value.Trim() } else { 'UNKNOWN' }
    if ($subText -ne $ExpectedSubsystem) {
        throw "$($item.Name) subsystem mismatch: got '$subText', expected '$ExpectedSubsystem'"
    }

    $dlls = [System.Collections.Generic.List[string]]::new()
    foreach ($line in ($imp -split "`r?`n")) {
        if ($line -match '^\s{4}(\S+\.dll)\s*$' -or $line -match '^\s{4}(\S+\.DLL)\s*$') {
            $dlls.Add($Matches[1])
        }
    }

    foreach ($tok in $ForbiddenTokens) {
        if ($imp -match [regex]::Escape($tok)) {
            throw "$($item.Name) contains forbidden import token: $tok"
        }
    }

    Write-Host "File:      $($item.FullName)"
    Write-Host "Size:      $($item.Length) bytes"
    Write-Host "SHA-256:   $sha"
    Write-Host "Subsystem: $subText"
    Write-Host "Imports:   $($dlls -join ', ')"
    Write-Host "Forbidden: NONE"
    Write-Host ''
}

Show-BinarySummary -Path $svcExe -ExpectedSubsystem 'Windows CUI' -ForbiddenTokens $forbiddenSvc
Show-BinarySummary -Path $desExe -ExpectedSubsystem 'Windows GUI' -ForbiddenTokens $forbiddenDes

Write-Host 'PASS: Phase 2 build, self-tests, PE checks, and forbidden-import scans succeeded.'
