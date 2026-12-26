# BESTAZIP (baz) — Uninstall Windows Explorer Context Menu (HKCU only)
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

$keysToRemove = @(
    "Registry::HKEY_CURRENT_USER\Software\Classes\*\shell\BESTAZIPPack",
    "Registry::HKEY_CURRENT_USER\Software\Classes\*\shell\BESTAZIPPackMax",
    "Registry::HKEY_CURRENT_USER\Software\Classes\Directory\shell\BESTAZIPPack",
    "Registry::HKEY_CURRENT_USER\Software\Classes\Directory\shell\BESTAZIPPackMax",
    "Registry::HKEY_CURRENT_USER\Software\Classes\BESTAZIP.Archive"
)

foreach ($k in $keysToRemove) {
    if (Test-Path -LiteralPath $k) {
        Remove-Item -LiteralPath $k -Recurse -Force
        Write-Host "Removed: $k" -ForegroundColor Yellow
    }
}

$extKey = "Registry::HKEY_CURRENT_USER\Software\Classes\.baz"
if (Test-Path -LiteralPath $extKey) {
    $val = (Get-ItemProperty -LiteralPath $extKey -ErrorAction SilentlyContinue)."(Default)"
    if ($val -eq "BESTAZIP.Archive") {
        Remove-Item -LiteralPath $extKey -Recurse -Force
        Write-Host "Removed: $extKey" -ForegroundColor Yellow
    }
}

Write-Host "BESTAZIP Windows context menu uninstalled cleanly from HKCU." -ForegroundColor Green
