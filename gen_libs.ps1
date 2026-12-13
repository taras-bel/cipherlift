$ErrorActionPreference = 'Continue'
$dir = 'D:\kali_blackarch_tools\implemented\cpp\cipherlift'
$pyDlls = 'C:\Users\user\AppData\Local\Programs\Python\Python311\DLLs'
$vcvars = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat'

if (-not (Test-Path $vcvars)) { Write-Host 'vcvars not found'; exit 1 }

foreach ($dll in @('libssl-3.dll', 'libcrypto-3.dll')) {
    $base = [System.IO.Path]::GetFileNameWithoutExtension($dll) -replace '-', '_'
    $expFile = Join-Path $dir "build\$base.exports.txt"
    $defFile = Join-Path $dir "lib\$base.def"
    $libFile = Join-Path $dir "lib\$base.lib"

    Write-Host "=== $dll ==="
    $cmd = "`"$vcvars`" >nul 2>&1 && dumpbin /exports `"$pyDlls\$dll`""
    cmd.exe /c $cmd | Out-File $expFile -Encoding ASCII

    $names = @()
    foreach ($l in Get-Content $expFile) {
        if ($l -match '^\s+\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+(\S+)\s*$') {
            $names += $matches[1]
        }
    }
    Write-Host ("  exports: " + $names.Count)

    $def = "LIBRARY $dll`r`nEXPORTS`r`n" + ($names -join "`r`n")
    Set-Content -Path $defFile -Value $def -Encoding ASCII

    $cmd = "`"$vcvars`" >nul 2>&1 && lib /def:`"$defFile`" /machine:x64 /out:`"$libFile`""
    cmd.exe /c $cmd 2>&1 | Select-Object -Last 4
    if (Test-Path $libFile) { Write-Host ("  [OK] " + $libFile) } else { Write-Host '  [FAIL]' }
}
