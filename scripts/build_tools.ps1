$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'find_msvc.ps1')
$msvc = Find-MsvcToolchain

$repoRoot = Split-Path -Parent $PSScriptRoot
$toolsDir = Join-Path $repoRoot 'tools'
$outDir   = Join-Path $repoRoot 'build\tools'
$objDir   = Join-Path $outDir 'obj'

New-Item -ItemType Directory -Force -Path $outDir, $objDir | Out-Null

$cxxFlags = '/nologo /std:c++20 /EHsc /O2 /W4 /WX /DUNICODE /D_UNICODE'
$vcvars   = $msvc.VcVars64

$batPath = Join-Path $objDir 'build_tools.bat'
$lines = New-Object System.Collections.Generic.List[string]
$lines.Add('@echo off')
$lines.Add("call `"$vcvars`" >nul || exit /b 1")
$lines.Add("cl.exe $cxxFlags /Fo`"$objDir\HandleAuditor.obj`" /Fe`"$outDir\HandleAuditor.exe`" `"$toolsDir\HandleAuditor.cpp`" advapi32.lib kernel32.lib psapi.lib || exit /b 1")
$lines.Add("cl.exe $cxxFlags /Fo`"$objDir\ProcessSpawner.obj`" /Fe`"$outDir\ProcessSpawner.exe`" `"$toolsDir\ProcessSpawner.cpp`" kernel32.lib || exit /b 1")

Set-Content -Path $batPath -Value $lines -Encoding ASCII

Write-Host "Building diagnostic tools with MSVC $($msvc.ToolVersion)..."
cmd.exe /c "`"$batPath`""
if ($LASTEXITCODE -ne 0) {
    throw "Tools build failed with exit code $LASTEXITCODE"
}

Write-Host "Built:"
Write-Host "  $outDir\HandleAuditor.exe"
Write-Host "  $outDir\ProcessSpawner.exe"
