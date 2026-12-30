$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$srcDir   = Join-Path $repoRoot 'src\service'
$outDir   = Join-Path $repoRoot 'build\phase2'
$objDir   = Join-Path $outDir 'obj_service'
. (Join-Path $PSScriptRoot 'find_msvc.ps1')
$msvc   = Find-MsvcToolchain
$vcvars = $msvc.VcVars64

New-Item -ItemType Directory -Force -Path $outDir | Out-Null
New-Item -ItemType Directory -Force -Path $objDir | Out-Null

$cppFiles = @(
    'logging.cpp',
    'cert_validator.cpp',
    'config_policy.cpp',
    'msrio_minifilter.cpp',
    'ipf_pdh_engine.cpp',
    'power_dytc_its.cpp',
    'wmi_bridge.cpp',
    'pipe_rpc_servers.cpp',
    'des_launcher.cpp',
    'service_main.cpp'
)

$cxxFlags = '/nologo /std:c++20 /EHsc /O2 /GL /Gy /Gw /W4 /WX /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX'
$cFlags   = '/nologo /TC /W3 /O2 /Gy /Gw /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX'
$libs     = 'advapi32.lib kernel32.lib user32.lib rpcrt4.lib fltlib.lib powrprof.lib wbemuuid.lib ole32.lib oleaut32.lib wtsapi32.lib userenv.lib bcrypt.lib crypt32.lib wintrust.lib ntdll.lib'

$batPath = Join-Path $objDir 'build_cmd.bat'
$lines = [System.Collections.Generic.List[string]]::new()
$lines.Add('@echo off')
$lines.Add("call `"$vcvars`" >nul || exit /b 1")
$lines.Add("midl.exe /nologo /amd64 /out `"$objDir`" /h lenovo_pm.h /sstub lenovo_pm_s.c /client none `"$srcDir\lenovo_pm.idl`" || exit /b 1")
$lines.Add("cl.exe $cFlags /c /I`"$objDir`" /Fo`"$objDir\lenovo_pm_s.obj`" `"$objDir\lenovo_pm_s.c`" || exit /b 1")

$objList = [System.Collections.Generic.List[string]]::new()
$objList.Add("`"$objDir\lenovo_pm_s.obj`"")

foreach ($f in $cppFiles) {
    $base = [System.IO.Path]::GetFileNameWithoutExtension($f)
    $obj  = "$objDir\$base.obj"
    $src  = "$srcDir\$f"
    $lines.Add("cl.exe $cxxFlags /c /I`"$srcDir`" /I`"$objDir`" /Fo`"$obj`" `"$src`" || exit /b 1")
    $objList.Add("`"$obj`"")
}

$exeOut = Join-Path $outDir 'ThinkBookDispatcher.exe'
$objsJoined = $objList -join ' '
$lines.Add("link.exe /nologo /LTCG /OPT:REF /OPT:ICF /OUT:`"$exeOut`" $objsJoined $libs || exit /b 1")

Set-Content -Path $batPath -Value $lines -Encoding ASCII

cmd.exe /c "`"$batPath`""
if ($LASTEXITCODE -ne 0) {
    throw "Build failed with exit code $LASTEXITCODE"
}

Write-Host "Built $exeOut"
& $exeOut --self-test
if ($LASTEXITCODE -ne 0) {
    throw "Self-test failed with exit code $LASTEXITCODE"
}
Write-Host "Self-test PASSED (exit code 0)"
