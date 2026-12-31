param(
    [string]$Version = "v1.1.0",
    [switch]$SkipBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$distRoot = Join-Path $repoRoot "dist"
$pkgName  = "FixLenovoServices-$Version-win-x64"
$stageDir = Join-Path $distRoot $pkgName
$zipPath  = Join-Path $distRoot "$pkgName.zip"

if (-not $SkipBuild) {
    Write-Host "=== [1/4] Building Phase 2 binaries & self-tests ==="
    & (Join-Path $PSScriptRoot "build_phase2.ps1")
    if ($LASTEXITCODE -ne 0) { throw "build_phase2.ps1 failed ($LASTEXITCODE)" }

    Write-Host "`n=== [2/4] Building diagnostic tools ==="
    & (Join-Path $PSScriptRoot "build_tools.ps1")
    if ($LASTEXITCODE -ne 0) { throw "build_tools.ps1 failed ($LASTEXITCODE)" }
}

Write-Host "`n=== [3/4] Validating PowerShell 5.1 syntax for end-user scripts ==="
$ps51 = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
foreach ($scriptName in @("install.ps1", "uninstall.ps1", "verify.ps1")) {
    $sp = Join-Path $repoRoot $scriptName
    $checkCmd = '$errs = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("' + $sp.Replace('"', '\"') + '", [ref]$null, [ref]$errs); if ($errs -and $errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_.ToString() }; exit 1 }'
    & $ps51 -NoProfile -NonInteractive -Command $checkCmd
    if ($LASTEXITCODE -ne 0) {
        throw "PowerShell 5.1 parse check failed for $scriptName"
    }
    Write-Host "  [PASS] PS 5.1 parse: $scriptName"
}

Write-Host "`n=== [4/4] Staging & zipping clean redistributable package ==="
if (Test-Path $distRoot) {
    Get-ChildItem -Path $distRoot -Filter "LenovoDispatcherFix-*" -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force; Get-ChildItem -Path $distRoot -Filter "FuckLenovoServices-*" -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
}
if (Test-Path $stageDir) { Remove-Item -Path $stageDir -Recurse -Force }
if (Test-Path $zipPath)  { Remove-Item -Path $zipPath -Force }

$stageBin = Join-Path $stageDir "bin"
New-Item -ItemType Directory -Force -Path $stageBin | Out-Null

$copyMap = @(
    @{ Src = (Join-Path $repoRoot "build\phase2\ThinkBookDispatcher.exe"); Dst = (Join-Path $stageBin "ThinkBookDispatcher.exe") },
    @{ Src = (Join-Path $repoRoot "build\phase2\ThinkBookDES.exe");        Dst = (Join-Path $stageBin "ThinkBookDES.exe") },
    @{ Src = (Join-Path $repoRoot "build\tools\HandleAuditor.exe");        Dst = (Join-Path $stageBin "HandleAuditor.exe") },
    @{ Src = (Join-Path $repoRoot "build\tools\ProcessSpawner.exe");       Dst = (Join-Path $stageBin "ProcessSpawner.exe") },
    @{ Src = (Join-Path $repoRoot "Install.bat");                          Dst = (Join-Path $stageDir "Install.bat") },
    @{ Src = (Join-Path $repoRoot "Uninstall.bat");                        Dst = (Join-Path $stageDir "Uninstall.bat") },
    @{ Src = (Join-Path $repoRoot "install.ps1");                          Dst = (Join-Path $stageDir "install.ps1") },
    @{ Src = (Join-Path $repoRoot "uninstall.ps1");                        Dst = (Join-Path $stageDir "uninstall.ps1") },
    @{ Src = (Join-Path $repoRoot "verify.ps1");                           Dst = (Join-Path $stageDir "verify.ps1") },
    @{ Src = (Join-Path $repoRoot "README.md");                            Dst = (Join-Path $stageDir "README.md") },
    @{ Src = (Join-Path $repoRoot "LICENSE");                              Dst = (Join-Path $stageDir "LICENSE") }
)

foreach ($entry in $copyMap) {
    if (-not (Test-Path $entry.Src)) {
        throw "Missing staging input: $($entry.Src)"
    }
    Copy-Item -Path $entry.Src -Destination $entry.Dst -Force
}

# Assert zero proprietary Lenovo binaries were staged.
$forbiddenPatterns = @("LNV*", "Lenovo*", "WinMSRIO*", "PCConfig.xml", "Performance.xml", "ThirdPartyNotices.txt")
foreach ($pat in $forbiddenPatterns) {
    $hits = @(Get-ChildItem -Path $stageDir -Recurse -Filter $pat -ErrorAction SilentlyContinue)
    if ($hits.Count -gt 0) {
        throw "Refusing to package proprietary file(s): $($hits.FullName -join ', ')"
    }
}

$hashLines = New-Object System.Collections.Generic.List[string]
Get-ChildItem -Path $stageDir -Recurse -File | Sort-Object FullName | ForEach-Object {
    $rel = $_.FullName.Substring($stageDir.Length + 1).Replace('\', '/')
    $sha = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $hashLines.Add("$sha  $rel")
}
$hashLines | Set-Content -Path (Join-Path $stageDir "SHA256SUMS.txt") -Encoding ASCII

Compress-Archive -Path "$stageDir\*" -DestinationPath $zipPath -CompressionLevel Optimal -Force

$zipSize = (Get-Item $zipPath).Length
$zipSha  = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash
Write-Host ""
Write-Host "Package ready:"
Write-Host "  $zipPath"
Write-Host "  Size:    $zipSize bytes"
Write-Host "  SHA-256: $zipSha"
