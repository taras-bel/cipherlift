$ErrorActionPreference = 'Continue'
$dir = $PSScriptRoot
Set-Location $dir

$vcvars = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) { Write-Host 'vcvars64.bat not found'; exit 1 }

# Import libraries are generated from the OpenSSL DLLs when missing.
if (-not (Test-Path "$dir\lib\libssl_3.lib") -or -not (Test-Path "$dir\lib\libcrypto_3.lib")) {
    Write-Host '--- generating import libraries from the OpenSSL DLLs ---'
    & powershell -NoProfile -ExecutionPolicy Bypass -File "$dir\gen_libs.ps1"
}

$cmd = "`"$vcvars`" >nul 2>&1 && cl /EHsc /std:c++17 /O2 /nologo /Fe:`"$dir\cipherlift.exe`" cipherlift.cpp ws2_32.lib `"$dir\lib\libssl_3.lib`" `"$dir\lib\libcrypto_3.lib`""
& cmd.exe /c $cmd 2>&1
if ($LASTEXITCODE -eq 0) {
    Write-Host '[OK] cipherlift.exe built'
    Get-Item "$dir\cipherlift.exe" | Select-Object Name, Length
} else {
    Write-Host "[FAIL] exit $LASTEXITCODE"
}
