# Portable MSVC toolchain discovery (supports VS 2022 / VS 18 Community, Pro, Enterprise, and BuildTools).
function Find-MsvcToolchain {
    $vsBasePaths = New-Object System.Collections.Generic.List[string]

    $vswhereCandidates = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'),
        (Join-Path $env:ProgramFiles 'Microsoft Visual Studio\Installer\vswhere.exe')
    )
    foreach ($vswhere in $vswhereCandidates) {
        if ($vswhere -and (Test-Path $vswhere)) {
            $found = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
            if ($found) {
                foreach ($line in @($found)) {
                    $trimmed = ([string]$line).Trim()
                    if ($trimmed -and (Test-Path $trimmed) -and (-not $vsBasePaths.Contains($trimmed))) {
                        $vsBasePaths.Add($trimmed)
                    }
                }
            }
        }
    }

    $scanRoot = Join-Path $env:ProgramFiles 'Microsoft Visual Studio'
    if (Test-Path $scanRoot) {
        foreach ($verDir in (Get-ChildItem -Path $scanRoot -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending)) {
            foreach ($edDir in (Get-ChildItem -Path $verDir.FullName -Directory -ErrorAction SilentlyContinue)) {
                if (-not $vsBasePaths.Contains($edDir.FullName)) {
                    $vsBasePaths.Add($edDir.FullName)
                }
            }
        }
    }

    foreach ($base in $vsBasePaths) {
        $vcvars = Join-Path $base 'VC\Auxiliary\Build\vcvars64.bat'
        $msvcRoot = Join-Path $base 'VC\Tools\MSVC'
        if ((Test-Path $vcvars) -and (Test-Path $msvcRoot)) {
            $toolDir = Get-ChildItem -Path $msvcRoot -Directory -ErrorAction SilentlyContinue |
                Sort-Object Name -Descending |
                Where-Object { Test-Path (Join-Path $_.FullName 'bin\Hostx64\x64\dumpbin.exe') } |
                Select-Object -First 1
            if ($toolDir) {
                return [pscustomobject]@{
                    InstallPath = $base
                    VcVars64    = $vcvars
                    DumpBin     = Join-Path $toolDir.FullName 'bin\Hostx64\x64\dumpbin.exe'
                    ClExe       = Join-Path $toolDir.FullName 'bin\Hostx64\x64\cl.exe'
                    ToolVersion = $toolDir.Name
                }
            }
        }
    }

    throw 'MSVC x64 Build Tools (vcvars64.bat / dumpbin.exe) not found. Install Visual Studio or Build Tools with C++ desktop workload.'
}
