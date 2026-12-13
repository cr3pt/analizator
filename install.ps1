# FILE: install.ps1
# T-041b: instalator dla Windows 10/11 (PowerShell 5.1+). Wykrywa wersje systemu, architekture,
# winget/scoop i uv, pokazuje plan i pyta o zgode. Nie wymaga uprawnien administratora i niczego
# nie zmienia w zabezpieczeniach systemu. Szczegoly: docs/INSTALL.md.
# Parsery dowodow dzialaja na Windows w sandboxie AppContainer (T-012e3d); bez sandboxa analizator
# odmawia otwierania dowodow (fail-closed), a --unsafe-no-sandbox jest na Windows odrzucany.
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$Yes,
    [string]$Extras = "",
    [switch]$NoGui,
    [switch]$Dev,
    [string]$Source = "",
    [ValidateSet("auto", "winget", "scoop", "script")][string]$UvMethod = "auto",
    [switch]$NoRules,
    [ValidatePattern('^[a-z0-9,-]*$')][string]$Rules = "",
    [switch]$AllRules
)
$ErrorActionPreference = "Stop"
$script:OrigPath = $env:PATH
$script:Uv = ""
Set-StrictMode -Version 3.0

$PyVer = "3.15"
# dmg (pyliblzfse) ma tylko zrodla i wymaga MSVC Build Tools, wiec nie jest domyslny na Windows.
$DefaultExtras = "fs,e01,apfs,yara,gui"
$Known = @("fs", "e01", "apfs", "yara", "gui", "dmg", "dev")

function Say([string]$m) { Write-Host $m }
function Warn([string]$m) { Write-Host "UWAGA: $m" -ForegroundColor Yellow }
function Fail([string]$m) { Write-Host "BLAD: $m" -ForegroundColor Red; exit 1 }
function Have([string]$n) { [bool](Get-Command $n -ErrorAction SilentlyContinue) }

# winget/scoop/astral.sh zmieniaja PATH w rejestrze, a nie w biezacym procesie: odswiezamy go
# i szukamy uv.exe w znanych miejscach, zeby kolejne kroki dzialaly bez nowej powloki.
function Update-PathFromRegistry {
    if ($env:OS -ne "Windows_NT") { return }
    $parts = @()
    foreach ($scope in "Machine", "User") {
        $v = [Environment]::GetEnvironmentVariable("Path", $scope)
        if ($v) { $parts += $v }
    }
    if ($parts) { $env:PATH = ($parts -join ";") + ";" + $env:PATH; $script:OrigPath = $env:PATH }
}

function Find-Uv {
    Update-PathFromRegistry
    $c = Get-Command uv -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($c) { return $c.Source }
    $cands = @((Join-Path $HOME ".local\bin\uv.exe"), (Join-Path $HOME "scoop\shims\uv.exe"))
    if ($env:LOCALAPPDATA) {
        $wg = Join-Path $env:LOCALAPPDATA "Microsoft\WinGet"
        $cands += Join-Path $wg "Links\uv.exe"
        $pk = Get-ChildItem (Join-Path $wg "Packages") -Directory -Filter "astral-sh.uv_*" -ErrorAction SilentlyContinue |
            Get-ChildItem -Filter uv.exe -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($pk) { $cands += $pk.FullName }
    }
    foreach ($p in $cands) { if (Test-Path $p -PathType Leaf) { return $p } }
    ""
}

function Resolve-Uv {
    if ($script:Uv -and (Test-Path $script:Uv)) { return }
    $script:Uv = Find-Uv
    if (-not $script:Uv) { Fail "uv nie znaleziony po instalacji; otworz nowe okno PowerShell i uruchom instalator ponownie" }
}

function Get-Environment {
    $isWin = ($env:OS -eq "Windows_NT") -or ($env:AI_FORCE_WINDOWS -eq "1")
    if (-not $isWin) { Fail "install.ps1 jest dla Windows; na macOS i Linuksie uzyj ./install.sh" }
    $arch = $env:AI_ARCH
    if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
    switch ($arch) { "AMD64" { $arch = "x86_64" } "ARM64" { $arch = "arm64" } }
    $build = [Environment]::OSVersion.Version.Build
    $name = "Windows 10"
    if ($build -ge 22000) { $name = "Windows 11" }
    $admin = $false
    if ($env:OS -eq "Windows_NT") {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $admin = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    $uvPath = Find-Uv
    [pscustomobject]@{
        Arch = $arch; Build = $build; Name = $name; Admin = $admin; Uv = $uvPath
        Winget = (Have "winget"); Scoop = (Have "scoop"); Cl = (Have "cl")
        Ps = $PSVersionTable.PSVersion.ToString()
    }
}

function Resolve-Extras([string]$list) {
    if (-not $list -or $list -eq "all") { $list = $DefaultExtras }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($x in $list.Split(",")) {
        $x = $x.Trim()
        if (-not $x) { continue }
        if ($Known -notcontains $x) { Fail "nieznany extra: $x" }
        if ($x -eq "gui" -and $NoGui) { continue }
        if (-not $out.Contains($x)) { $out.Add($x) }
    }
    ($out -join ",")
}

function Resolve-Source([string]$dir) {
    if (-not $dir) { $dir = $PSScriptRoot }
    $py = Join-Path $dir "pyproject.toml"
    if (-not (Test-Path $py) -or -not (Select-String -Path $py -Pattern '^name = "analizator"' -Quiet)) {
        Fail "brak zrodel analizatora w $dir; najpierw: git clone https://github.com/cr3pt/analizator; cd analizator; .\install.ps1"
    }
    (Resolve-Path $dir).Path
}

$Plan = New-Object System.Collections.Generic.List[object]
function Add-Step([string]$desc, [string]$cmd) { $Plan.Add([pscustomobject]@{ Desc = $desc; Cmd = $cmd }) }

function Add-UvStep($envInfo) {
    if ($envInfo.Uv) { return }
    $m = $UvMethod
    if ($m -eq "auto") {
        $m = "script"
        if ($envInfo.Scoop) { $m = "scoop" }
        if ($envInfo.Winget) { $m = "winget" }
    }
    switch ($m) {
        "winget" { Add-Step "uv z winget (dla biezacego uzytkownika)" "winget install --id astral-sh.uv -e --scope user --accept-source-agreements --accept-package-agreements" }
        "scoop" { Add-Step "uv ze scoop" "scoop install uv" }
        "script" {
            Add-Step "uv oficjalnym instalatorem astral.sh do $HOME\.local\bin (bez administratora, bez zmian w PATH)" `
                ('$t = Join-Path $env:TEMP "uv-install.ps1"; Invoke-WebRequest -UseBasicParsing https://astral.sh/uv/install.ps1 -OutFile $t; ' +
                 '$env:UV_NO_MODIFY_PATH = "1"; & powershell -NoProfile -ExecutionPolicy Bypass -File $t; Remove-Item $t')
        }
    }
}

function Add-AppSteps([string]$src, [string]$extras) {
    $src = $src.Replace("'", "''")  # w cudzyslowach pojedynczych
    Add-Step "Python $PyVer zarzadzany przez uv (bez zmian w Pythonie systemowym)" ('& $script:Uv python install ' + $PyVer)
    if ($Dev) {
        $flags = "--extra dev"
        foreach ($x in $extras.Split(",")) { if ($x) { $flags += " --extra $x" } }
        Add-Step "Srodowisko deweloperskie: $src\.venv z extras dev,$extras" "Set-Location '$src'; & `$script:Uv sync --python $PyVer $flags"
    } else {
        Add-Step "analizator[$extras] jako narzedzie uv (izolowany venv, skrot analizator.exe)" `
            "& `$script:Uv tool install --force --python $PyVer 'analizator[$extras] @ $src'"
        # uv sprawdza PATH procesu, a skrypt dopisal do niego ~/.local/bin: sprawdzamy PATH sprzed zmian.
        Add-Step "Dopisanie katalogu narzedzi uv do PATH uzytkownika (jesli go brakuje)" `
            '$env:PATH = $script:OrigPath; & $script:Uv tool update-shell; Add-LocalBin'

    }
}

# Reguly i bazy (T-042): jedyny krok z siecia poza instalacja pakietow; blad = ostrzezenie, nie przerwanie.
function Get-RulesArgs([string]$extras) {
    if ($Rules) { return ($Rules.Split(",") | Where-Object { $_ }) -join " " }
    $yara = $extras.Split(",") -contains "yara"
    if ($AllRules) { if ($yara) { return "--all" } else { return "sigma-core sigma-all attack-enterprise" } }
    if (-not $yara) { return "sigma-core attack-enterprise" }
    return ""
}

function Invoke-Rules([string]$src, [string]$ruleArgs) {
    $argv = @("rules", "update") + @($ruleArgs.Split(" ") | Where-Object { $_ })
    if ($Dev) { Push-Location $src; & $script:Uv run --python $PyVer analizator @argv; Pop-Location }
    else {
        $dir = & $script:Uv tool dir --bin
        $bin = Join-Path $dir "analizator.exe"
        if (-not (Test-Path $bin)) { $bin = Join-Path $dir "analizator" }  # testy na pwsh poza Windows
        & $bin @argv
    }
    if ($LASTEXITCODE) {
        Warn "czesc regul nie zostala pobrana; ponow pozniej: analizator rules update"
        $global:LASTEXITCODE = 0
    }
}

function Add-RulesStep([string]$src, [string]$extras) {
    if ($NoRules) { return }
    $ruleArgs = Get-RulesArgs $extras
    $desc = "SigmaHQ core, MITRE ATT&CK Enterprise (~55 MB)"
    if ($extras.Split(",") -contains "yara") { $desc = "YARA Forge core, $desc" }
    if ($Rules) { $desc = $Rules }
    $q = $src.Replace("'", "''")
    Add-Step "Reguly i bazy do analizy: $desc (siec tylko w tym kroku; YARA kompilowana w sandboxie workera)" `
        "Invoke-Rules '$q' '$ruleArgs'"
}

function Show-Notes {
    Say ""
    Say "Windows: parsery dowodow dzialaja w sandboxie AppContainer (profil analizator.worker, Job Object,"
    Say "bez procesow potomnych). Przy pierwszym uruchomieniu worker dopisuje prawo odczytu dla tego profilu"
    Say "do katalogow Pythona i venv. Bez sandboxa dowody nie sa otwierane; --unsafe-no-sandbox jest odrzucany."
}

function Show-Environment($e, [string]$src, [string]$extras) {
    Say "== Wykryte srodowisko"
    Say "System:      $($e.Name) (build $($e.Build)) $($e.Arch), PowerShell $($e.Ps)"
    $mgr = @()
    if ($e.Winget) { $mgr += "winget" }
    if ($e.Scoop) { $mgr += "scoop" }
    if (-not $mgr) { $mgr = @("brak") }
    Say "Menedzery:   $($mgr -join ', ')"
    $uvText = "brak"
    if ($e.Uv) { $uvText = $e.Uv }
    Say "uv:          $uvText"
    Say "Zrodla:      $src"
    $mode = "narzedzie"
    if ($Dev) { $mode = "deweloperski" }
    Say "Tryb:        $mode | extras: $extras"
    if ($e.Build -lt 17763) { Warn "Windows starszy niz 10 1809 nie byl sprawdzany" }
    if ($e.Admin) { Warn "PowerShell uruchomiony jako administrator; instalator tego nie potrzebuje" }
    if (($extras.Split(",") -contains "dmg") -and -not $e.Cl) {
        Warn "extra dmg kompiluje pyliblzfse: potrzebne Microsoft C++ Build Tools (cl.exe); bez nich instalacja sie nie uda"
    }
    if ($Dev -and -not $e.Cl) {
        Warn "-Dev: lz4 (extra dev) nie ma kola cp315 dla Windows i kompiluje sie ze zrodel: potrzebne Microsoft C++ Build Tools (cl.exe)"
    }
}

function Show-Plan {
    Say ""; Say "== Plan"
    $i = 1
    foreach ($s in $Plan) {
        $shown = $s.Cmd -replace '& \$script:Uv\b', 'uv' -replace "^Invoke-Rules '.*' '(.*)'$", 'analizator rules update $1'
        Say "$i. $($s.Desc)"; Say ("     > " + $shown.TrimEnd()); $i++
    }
}

function Confirm-Plan {
    if ($Yes) { return }
    if (-not [Environment]::UserInteractive -or [Console]::IsInputRedirected) {
        Fail "brak terminala do pytania o zgode; uzyj -Yes albo -DryRun"
    }
    $a = Read-Host "`nWykonac plan? [t/N]"
    if (@("t", "T", "tak", "y", "Y", "yes") -notcontains $a) { Say "Przerwano bez zmian."; exit 1 }
}

function Add-LocalBin { $env:PATH = (Join-Path $HOME ".local\bin") + [IO.Path]::PathSeparator + $script:OrigPath }

function Invoke-Plan {
    Add-LocalBin
    foreach ($s in $Plan) {
        Say ""; Say ">> $($s.Desc)"
        if ($s.Cmd -like '*$script:Uv*' -or $s.Cmd -like 'Invoke-Rules*') { Resolve-Uv }
        Invoke-Expression $s.Cmd
        if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { Fail "krok nie powiodl sie (kod $LASTEXITCODE): $($s.Cmd)" }
    }
}

function Test-Install([string]$src) {
    Say ""; Say "== Sprawdzenie"
    Resolve-Uv
    if ($Dev) { Push-Location $src; & $script:Uv run --python $PyVer analizator --version; Pop-Location }
    else {
        $dir = & $script:Uv tool dir --bin
        $bin = Join-Path $dir "analizator.exe"
        if (-not (Test-Path $bin)) { $bin = Join-Path $dir "analizator" }  # testy na pwsh poza Windows
        & $bin --version
    }
    if ($LASTEXITCODE -ne 0) { Fail "analizator --version nie dziala" }
    Say "Otworz nowe okno terminala, jesli PATH byl zmieniany."
}

$envInfo = Get-Environment
$extras = Resolve-Extras $Extras
$src = Resolve-Source $Source
Add-UvStep $envInfo
Add-AppSteps $src $extras
Add-RulesStep $src $extras
Show-Environment $envInfo $src $extras
Show-Plan
if ($DryRun) { Say ""; Say "-DryRun: niczego nie zmieniono."; exit 0 }
Confirm-Plan
Invoke-Plan
Test-Install $src
Show-Notes
