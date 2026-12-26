# BESTAZIP (baz) — Safe Windows Explorer Context-Menu Action Runner
# Invoked via HKCU context menu with `-File` + explicit `-Action` & `-Target` arguments
# (zero shell string interpolation -> safe on paths containing spaces, quotes, '$', or ';').
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("pack", "pack-max-lm", "unpack", "verify", "export-zip", "gui")]
    [string]$Action,

    [Parameter(Mandatory = $true)]
    [string]$Target
)

$ErrorActionPreference = "Stop"

function Resolve-BazBin([string]$Name) {
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $cargoBin = Join-Path $env:USERPROFILE ".cargo\bin\$Name.exe"
    if (Test-Path $cargoBin) { return $cargoBin }
    throw "Cannot find '$Name.exe' in PATH or $cargoBin. Please install BESTAZIP first."
}

$targetPath = (Resolve-Path -LiteralPath $Target).Path
$parentDir = Split-Path -Path $targetPath -Parent
$leafName = Split-Path -Path $targetPath -Leaf
$baseName = [System.IO.Path]::GetFileNameWithoutExtension($leafName)

if ($Action -eq "gui") {
    $guiExe = Resolve-BazBin "baz-gui"
    Start-Process -FilePath $guiExe -ArgumentList @($targetPath)
    exit 0
}

$bazExe = Resolve-BazBin "baz"
$exitCode = 0

try {
    switch ($Action) {
        "pack" {
            $outArchive = Join-Path $parentDir "$leafName.baz"
            Write-Host "=== BESTAZIP: Packing '$leafName' -> '$outArchive' ===" -ForegroundColor Cyan
            & $bazExe pack $targetPath -o $outArchive --skip-locked
            $exitCode = $LASTEXITCODE
        }
        "pack-max-lm" {
            $outArchive = Join-Path $parentDir "$leafName.baz"
            Write-Host "=== BESTAZIP: Packing (Max + Lossless-Media) '$leafName' -> '$outArchive' ===" -ForegroundColor Cyan
            & $bazExe pack $targetPath -o $outArchive -l max --lossless-media --skip-locked
            $exitCode = $LASTEXITCODE
        }
        "unpack" {
            $outDir = Join-Path $parentDir $baseName
            Write-Host "=== BESTAZIP: Extracting '$leafName' -> '$outDir' ===" -ForegroundColor Cyan
            & $bazExe unpack $targetPath -o $outDir
            $exitCode = $LASTEXITCODE
        }
        "verify" {
            Write-Host "=== BESTAZIP: Verifying '$leafName' (BLAKE3 + XXH3) ===" -ForegroundColor Cyan
            & $bazExe verify $targetPath
            $exitCode = $LASTEXITCODE
            if ($exitCode -eq 0) {
                Write-Host ""
                & $bazExe info $targetPath
            }
        }
        "export-zip" {
            $outZip = Join-Path $parentDir "$baseName.zip"
            Write-Host "=== BESTAZIP: Exporting '$leafName' -> '$outZip' ===" -ForegroundColor Cyan
            & $bazExe export-zip $targetPath -o $outZip
            $exitCode = $LASTEXITCODE
        }
    }
} catch {
    Write-Host "ERROR: $_" -ForegroundColor Red
    $exitCode = 1
}

Write-Host ""
if ($exitCode -eq 0) {
    Write-Host "Completed successfully! Press any key to close..." -ForegroundColor Green
} else {
    Write-Host "Operation failed (exit code $exitCode). Press any key to close..." -ForegroundColor Red
}
$null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
exit $exitCode
