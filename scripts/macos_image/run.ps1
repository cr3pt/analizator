# FILE: scripts/macos_image/run.ps1
# One command (Windows 10/11, needs Docker Desktop): build the SYNTHETIC macOS test image in a container,
# then load the E01 into analizator (new case + scan of partition 2) and open it in the GUI.
#   powershell -ExecutionPolicy Bypass -File scripts\macos_image\run.ps1 [-Out DIR] [-NoScan] [-NoGui] [-BuildArgs @(...)]
param(
    [string]$Out = "",
    [switch]$NoScan,
    [switch]$NoGui,
    [string[]]$BuildArgs = @()
)
$ErrorActionPreference = "Stop"
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = Split-Path -Parent (Split-Path -Parent $Here)
$Name = "macos_synthetic"
if (-not $Out) { $Out = Join-Path (Join-Path $Repo "out") ("macos_image-" + (Get-Date -Format "yyyyMMdd-HHmmss")) }

function Invoke-Checked([string]$Exe, [string[]]$Arguments) {
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe failed (exit $LASTEXITCODE)" }
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw "Docker not found: install and start Docker Desktop" }
& docker info *> $null
if ($LASTEXITCODE -ne 0) { throw "Docker daemon is not running: start Docker Desktop" }

New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Out = (Resolve-Path $Out).Path
Write-Host "== 1/3 builder image (first run: a few minutes)"
Invoke-Checked docker @("build", "--platform", "linux/amd64", "-t", "analizator-macos-image", $Here)
Write-Host "== 2/3 synthetic image -> $Out"
Invoke-Checked docker (@("run", "--rm", "--platform", "linux/amd64", "-v", "${Out}:/out", "analizator-macos-image") + $BuildArgs)
$E01 = Join-Path $Out "$Name.E01"
if ($NoScan) { Write-Host "Done: $E01"; exit 0 }

$An = @()
if (Get-Command analizator -ErrorAction SilentlyContinue) { $An = @("analizator") }
else {
    $Uv = Get-Command uv -ErrorAction SilentlyContinue
    $UvPath = if ($Uv) { $Uv.Source } else { Join-Path $HOME ".local\bin\uv.exe" }
    if (-not (Test-Path $UvPath)) { throw "analizator not found (run .\install.ps1); image is in $Out" }
    $An = @($UvPath, "run", "--project", $Repo, "--python", "3.15", "--extra", "all", "analizator")
}
$Case = Join-Path $Out "sprawa"
Write-Host "== 3/3 analizator: scan of partition 2 -> case $Case"
$Exe = $An[0]; $Pre = @($An | Select-Object -Skip 1)
Invoke-Checked $Exe ($Pre + @("scan", "--case", $Case, "--partition", "2", $E01))
Write-Host "Image: $E01"
Write-Host "Case:  $Case"
if (-not $NoGui) { Invoke-Checked $Exe ($Pre + @("gui", "--case", $Case, $E01)) }
