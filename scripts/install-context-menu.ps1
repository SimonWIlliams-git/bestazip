# BESTAZIP (baz) — Install Windows Explorer Context Menu (HKCU only — NO Admin required!)
# Adds right-click entries for:
#   - Any file or folder: "Comprimi con baz (.baz)" & "Comprimi con baz (Max + Lossless-Media)"
#   - Any .baz archive : "Apri in BESTAZIP GUI", "Estrai qui con baz", "Verifica integrita baz", "Converti in .zip"
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$runner = Join-Path $scriptDir "baz-context-action.ps1"
if (-not (Test-Path -LiteralPath $runner)) {
    throw "Missing runner script: $runner"
}

$psExe = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
$iconPath = Join-Path $env:USERPROFILE ".cargo\bin\baz.exe"
if (-not (Test-Path -LiteralPath $iconPath)) {
    $iconPath = $psExe
}

function Set-MenuEntry {
    param(
        [string]$RegPath,
        [string]$Label,
        [string]$Action,
        [string]$Icon
    )
    New-Item -Path $RegPath -Force | Out-Null
    Set-ItemProperty -Path $RegPath -Name "(Default)" -Value $Label
    if ($Icon) {
        Set-ItemProperty -Path $RegPath -Name "Icon" -Value $Icon
    }
    $cmdPath = Join-Path $RegPath "command"
    New-Item -Path $cmdPath -Force | Out-Null
    $cmdLine = "`"$psExe`" -NoProfile -ExecutionPolicy Bypass -File `"$runner`" -Action $Action -Target `"%1`""
    Set-ItemProperty -Path $cmdPath -Name "(Default)" -Value $cmdLine
}

# 1. Right-click on any file (*) or folder (Directory)
foreach ($scope in @("*", "Directory")) {
    $base = "Registry::HKEY_CURRENT_USER\Software\Classes\$scope\shell"
    Set-MenuEntry -RegPath "$base\BESTAZIPPack" `
        -Label "Comprimi con baz (.baz)" `
        -Action "pack" `
        -Icon $iconPath
    Set-MenuEntry -RegPath "$base\BESTAZIPPackMax" `
        -Label "Comprimi con baz (Max + Lossless-Media)" `
        -Action "pack-max-lm" `
        -Icon $iconPath
}

# 2. Associate .baz extension in HKCU -> BESTAZIP.Archive
$extKey = "Registry::HKEY_CURRENT_USER\Software\Classes\.baz"
New-Item -Path $extKey -Force | Out-Null
Set-ItemProperty -Path $extKey -Name "(Default)" -Value "BESTAZIP.Archive"

$progId = "Registry::HKEY_CURRENT_USER\Software\Classes\BESTAZIP.Archive"
New-Item -Path $progId -Force | Out-Null
Set-ItemProperty -Path $progId -Name "(Default)" -Value "BESTAZIP Archive (.baz)"

$shellBase = "$progId\shell"
# Double-click opens BESTAZIP GUI
Set-MenuEntry -RegPath "$shellBase\open" `
    -Label "Apri con BESTAZIP GUI" `
    -Action "gui" `
    -Icon $iconPath
Set-MenuEntry -RegPath "$shellBase\BESTAZIPUnpack" `
    -Label "Estrai qui con baz" `
    -Action "unpack" `
    -Icon $iconPath
Set-MenuEntry -RegPath "$shellBase\BESTAZIPVerify" `
    -Label "Verifica integrita baz (BLAKE3)" `
    -Action "verify" `
    -Icon $iconPath
Set-MenuEntry -RegPath "$shellBase\BESTAZIPExportZip" `
    -Label "Converti in .zip standard" `
    -Action "export-zip" `
    -Icon $iconPath

Write-Host "BESTAZIP Windows context menu installed cleanly in HKCU (no Admin needed)!" -ForegroundColor Green
Write-Host "Right-click any folder/file or .baz archive in Explorer to use it." -ForegroundColor Cyan
Write-Host "Note: On Windows 11, classic entries appear under 'Mostra altre opzioni' (Shift+F10)." -ForegroundColor DarkGray
