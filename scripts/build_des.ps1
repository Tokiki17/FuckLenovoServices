$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'find_msvc.ps1')
$msvc = Find-MsvcToolchain

$RepoRoot = Split-Path -Parent $PSScriptRoot
$SrcDir = Join-Path $RepoRoot 'src\des'
$OutDir = Join-Path $RepoRoot 'build\phase2'
$ObjDir = Join-Path $OutDir 'obj_des'
$LogsDir = Join-Path $RepoRoot 'logs'
$ExePath = Join-Path $OutDir 'ThinkBookDES.exe'
$SelfTestLog = Join-Path $LogsDir 'des_selftest.txt'
$Vcvars = $msvc.VcVars64
$Dumpbin = $msvc.DumpBin

New-Item -ItemType Directory -Force -Path $OutDir, $ObjDir, $LogsDir | Out-Null

$IdlPath = Join-Path $SrcDir 'lenovo_pm_client.idl'
$StubC = Join-Path $ObjDir 'lenovo_pm_client_c.c'
$StubObj = Join-Path $ObjDir 'lenovo_pm_client_c.obj'

$CppFiles = @(
    'igcl_opst.cpp',
    'display_ipf_ops.cpp',
    'foreground_rawinput.cpp',
    'pipe_rpc_client.cpp',
    'des_main.cpp'
)

$CompileCmds = [System.Collections.Generic.List[string]]::new()
$CompileCmds.Add("call `"$Vcvars`" >nul")
$CompileCmds.Add("midl.exe /nologo /amd64 /out `"$ObjDir`" `"$IdlPath`"")
$CompileCmds.Add("cl.exe /nologo /TC /W3 /O2 /Gy /Gw /DUNICODE /D_UNICODE /c `"$StubC`" /Fo`"$StubObj`"")

$ObjList = [System.Collections.Generic.List[string]]::new()
$ObjList.Add("`"$StubObj`"")

foreach ($cpp in $CppFiles) {
    $srcPath = Join-Path $SrcDir $cpp
    $objName = [System.IO.Path]::ChangeExtension($cpp, '.obj')
    $objPath = Join-Path $ObjDir $objName
    $ObjList.Add("`"$objPath`"")
    $CompileCmds.Add(
        "cl.exe /nologo /std:c++20 /EHsc /O2 /GL /Gy /Gw /W4 /WX /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX /I`"$SrcDir`" /I`"$ObjDir`" /c `"$srcPath`" /Fo`"$objPath`""
    )
}

$LinkLine = "link.exe /nologo /LTCG /OPT:REF /OPT:ICF /SUBSYSTEM:WINDOWS /ENTRY:wmainCRTStartup /OUT:`"$ExePath`" $($ObjList -join ' ') advapi32.lib kernel32.lib user32.lib rpcrt4.lib ole32.lib ntdll.lib"
$CompileCmds.Add($LinkLine)

$CmdBatch = $CompileCmds -join ' && '
Write-Host "Building ThinkBookDES.exe..."
cmd.exe /d /s /c $CmdBatch
if ($LASTEXITCODE -ne 0) {
    throw "Build failed with exit code $LASTEXITCODE"
}

Write-Host "`nVerifying PE headers via dumpbin /HEADERS..."
$Headers = & $Dumpbin /NOLOGO /HEADERS $ExePath | Out-String
if ($Headers -notmatch 'subsystem\s*\(\s*Windows GUI\s*\)') {
    throw "PE subsystem check failed: expected Windows GUI."
}
Write-Host "PASS: PE subsystem is Windows GUI."

Write-Host "`nVerifying PE imports via dumpbin /IMPORTS..."
$Imports = & $Dumpbin /NOLOGO /IMPORTS $ExePath | Out-String
$Forbidden = @(
    'LenovoCamera.dll',
    'amdadlx64.dll',
    'LenovoIPF.dll',
    'SetWindowsHookExW',
    'SetWindowsHookExA',
    'TerminateThread'
)
foreach ($sym in $Forbidden) {
    if ($Imports -match [regex]::Escape($sym)) {
        throw "Forbidden import detected: $sym"
    }
}
Write-Host "PASS: Zero forbidden imports detected."

Write-Host "`nRunning ThinkBookDES.exe --self-test --out $SelfTestLog ..."
if (Test-Path $SelfTestLog) {
    Remove-Item -Force $SelfTestLog
}
$Proc = Start-Process -FilePath $ExePath -ArgumentList @('--self-test', '--out', $SelfTestLog) -Wait -PassThru
if (-not (Test-Path $SelfTestLog)) {
    throw "Self-test output file was not created: $SelfTestLog"
}
Get-Content -Path $SelfTestLog -Encoding UTF8 | ForEach-Object { Write-Host $_ }
if ($Proc.ExitCode -ne 0) {
    throw "Self-test failed with exit code $($Proc.ExitCode)"
}
Write-Host "PASS: ThinkBookDES.exe built cleanly and --self-test exited 0."
