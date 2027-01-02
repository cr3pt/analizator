#!/usr/bin/env bash
# FILE: install.sh
# T-041a: instalator dla macOS i Linuksa. Wykrywa system, architekture, menedzer pakietow i brakujace
# narzedzia, pokazuje plan i pyta o zgode. Nie wylacza SIP, Gatekeepera ani zabezpieczen jadra;
# sudo tylko dla menedzera pakietow i tylko po zgodzie. Szczegoly: docs/INSTALL.md.
set -euo pipefail

PY_VER="3.15"
ALL_EXTRAS="fs,e01,apfs,yara,gui,dmg"
EXTRAS="all"; DRY=0; YES=0; DEV=0; NO_GUI=0; NO_SYSTEM=0; UV_METHOD="auto"; SRC=""
NO_RULES=0; RULES=""; WITHOUT=""; VM_MODE="auto"

usage() {
  cat <<'EOF'
Uzycie: ./install.sh [opcje]
  --dry-run          tylko wykryj srodowisko i pokaz plan, niczego nie instaluj
  --yes              nie pytaj o zgode (plan i tak jest wypisany)
  --extras LISTA     extras, np. fs,apfs,e01 (domyslnie: all = fs,e01,apfs,yara,gui,dmg)
  --no-gui           bez PySide6 i bibliotek Qt
  --dev              srodowisko deweloperskie w katalogu zrodel (uv sync + extras dev)
  --source KATALOG   katalog zrodel (domyslnie: katalog tego skryptu)
  --without-vm       pomin budowe offline VM (domyslnie na macOS arm64 i Linuksie 64-bit)
  --with-vm          wymagaj udanej budowy i testu offline VM
  --no-system        nie instaluj pakietow systemowych (tylko wypisz brakujace)
  --uv-method M      skad wziac uv, gdy go brak: auto|brew|pkg|pipx|script
Domyslnie instaluje i pobiera WSZYSTKO: ClamAV (z menedzera pakietow, jesli go brak) i wszystkie
reguly i bazy: YARA Forge extended+core, SigmaHQ all+core, MITRE ATT&CK, sygnatury ClamAV (~350 MB),
NSRL modern+iOS (~24 GB pobierania, import trwa godzinami). Wlasny zestaw = odejmowanie:
  --without LISTA    pomin zrodla albo rodzaje (yara, sigma, attack, nsrl, clamav), np. --without nsrl,clamav
  --no-nsrl          to samo co --without nsrl
  --no-clamav        bez ClamAV: nie instaluj pakietu i nie pobieraj sygnatur
  --no-rules         pomin reguly, bazy i instalacje lub aktualizacje ClamAV
  --rules LISTA      tylko te zrodla, np. yara-forge-core,sigma-core (lista: analizator rules list --available)
  --all-rules        (domyslne; zostawione dla starych skryptow)
EOF
}

say()  { printf '%s\n' "$*"; }
warn() { printf 'UWAGA: %s\n' "$*" >&2; }
die()  { printf 'BLAD: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
q()    { local s="${1//\'/\'\\\'\'}"; printf "'%s'" "$s"; }  # cytowanie do powloki, czytelne w planie

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --dry-run) DRY=1 ;;
      --yes|-y) YES=1 ;;
      --extras) [ $# -ge 2 ] || die "--extras wymaga wartosci"; EXTRAS="$2"; shift ;;
      --no-gui) NO_GUI=1 ;;
      --dev) DEV=1 ;;
      --source) [ $# -ge 2 ] || die "--source wymaga wartosci"; SRC="$2"; shift ;;
      --no-system) NO_SYSTEM=1 ;;
      --with-vm) VM_MODE="required" ;;
      --without-vm|--no-vm) VM_MODE="off" ;;
      --uv-method) [ $# -ge 2 ] || die "--uv-method wymaga wartosci"; UV_METHOD="$2"; shift ;;
      --no-rules) NO_RULES=1 ;;
      --rules) [ $# -ge 2 ] || die "--rules wymaga wartosci"; RULES="$2"; shift ;;
      --all-rules) ;;
      --without) [ $# -ge 2 ] || die "--without wymaga wartosci"; WITHOUT="${WITHOUT:+$WITHOUT,}$2"; shift ;;
      --no-nsrl) WITHOUT="${WITHOUT:+$WITHOUT,}nsrl" ;;
      --no-clamav) WITHOUT="${WITHOUT:+$WITHOUT,}clamav" ;;
      -h|--help) usage; exit 0 ;;
      *) usage >&2; die "nieznana opcja: $1" ;;
    esac
    shift
  done
  case "$UV_METHOD" in auto|brew|pkg|pipx|script) ;; *) die "zla wartosc --uv-method: $UV_METHOD" ;; esac
  case "$RULES" in *[!a-z0-9,-]*) die "zla wartosc --rules: $RULES (nazwy zrodel oddzielone przecinkami)" ;; esac
  case "$WITHOUT" in *[!a-z0-9,-]*) die "zla wartosc --without: $WITHOUT (nazwy lub rodzaje oddzielone przecinkami)" ;; esac
}

# --- wykrywanie (AI_UNAME_S, AI_UNAME_M, AI_OS_RELEASE: tylko dla testow) ---
detect() {
  OS="$(printf '%s' "${AI_UNAME_S:-$(uname -s)}")"
  ARCH="${AI_UNAME_M:-$(uname -m)}"
  case "$ARCH" in aarch64|arm64) ARCH=arm64 ;; amd64|x86_64) ARCH=x86_64 ;; esac
  PKG=""; DISTRO=""; OS_VER=""
  case "$OS" in
    Darwin) detect_macos ;;
    Linux) detect_linux ;;
    MINGW*|MSYS*|CYGWIN*) die "Windows: uzyj install.ps1 (Windows jako host nie jest wspierany)" ;;
    *) die "nieobslugiwany system: $OS" ;;
  esac
  CC_OK=0; { have cc || have gcc || have clang; } && CC_OK=1
  [ "$OS" = Darwin ] && ! xcode-select -p >/dev/null 2>&1 && CC_OK=0
  CLAMAV=""
  # Symulowany host używa tylko narzędzi z testowego PATH.
  local candidates=(freshclam)
  if [ -z "${AI_UNAME_S:-}" ]; then
    candidates+=(/opt/homebrew/bin/freshclam /usr/local/bin/freshclam)
  fi
  for c in "${candidates[@]}"; do
    if have "$c"; then CLAMAV="$(command -v "$c")"; break; fi
  done
  UV_BIN="$(command -v uv || true)"
  [ -z "$UV_BIN" ] && [ -x "$HOME/.local/bin/uv" ] && UV_BIN="$HOME/.local/bin/uv"
  return 0
}

detect_macos() {
  OS_VER="$(sw_vers -productVersion 2>/dev/null || echo '?')"
  DISTRO="macOS $OS_VER"
  for b in brew /opt/homebrew/bin/brew /usr/local/bin/brew; do
    if have "$b" || [ -x "$b" ]; then PKG=brew; BREW="$b"; BREW_Q="$b"; [ "$b" = brew ] || BREW_Q="$(q "$b")"; break; fi
  done
  if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 1 ]; then
    warn "powloka dziala pod Rosetta 2 (x86_64 na Apple Silicon); uruchom natywny terminal arm64"
  fi
  case "${OS_VER%%.*}" in
    ''|'?') ;;
    *) [ "${OS_VER%%.*}" -lt 13 ] 2>/dev/null && die "macOS $OS_VER jest za stary (minimum 13)" ;;
  esac
  return 0
}

detect_linux() {
  local rel="${AI_OS_RELEASE:-/etc/os-release}" id="" like=""
  if [ -r "$rel" ]; then
    id="$(sed -n 's/^ID=//p' "$rel" | tr -d '"')"; like="$(sed -n 's/^ID_LIKE=//p' "$rel" | tr -d '"')"
    DISTRO="$(sed -n 's/^PRETTY_NAME=//p' "$rel" | tr -d '"')"
  fi
  for f in $id $like; do
    case "$f" in
      debian|ubuntu) have apt-get && PKG=apt ;;
      fedora|rhel|centos) have dnf && PKG=dnf ;;
      arch) have pacman && PKG=pacman ;;
      suse|opensuse*|sles) have zypper && PKG=zypper ;;
      alpine) die "Alpine (musl) nie jest wspierany: brak kol binarnych pytsk3/libfsapfs dla musl" ;;
    esac
    [ -n "$PKG" ] && break
  done
  if [ -z "$PKG" ]; then
    for m in apt-get:apt dnf:dnf pacman:pacman zypper:zypper; do have "${m%%:*}" && { PKG="${m#*:}"; break; }; done
  fi
  local lsm="${AI_LSM_FILE:-/sys/kernel/security/lsm}"
  LANDLOCK="nieznany (securityfs niedostepny; sprawdze po instalacji)"
  if [ -r "$lsm" ]; then
    LANDLOCK="BRAK (skan w workerze z sandboxem nie ruszy)"; grep -qw landlock "$lsm" && LANDLOCK=wlaczony
  fi
  return 0
}

resolve_extras() {
  local e="$EXTRAS" out="" x
  [ "$e" = all ] && e="$ALL_EXTRAS"
  for x in ${e//,/ }; do
    case "$x" in fs|e01|apfs|yara|gui|dmg|dev) ;; *) die "nieznany extra: $x" ;; esac
    [ "$x" = gui ] && [ "$NO_GUI" = 1 ] && continue
    case ",$out," in *",$x,"*) ;; *) out="${out:+$out,}$x" ;; esac
  done
  EXTRAS="$out"
}

has_extra() { case ",$EXTRAS," in *",$1,"*) return 0 ;; esac; return 1; }

resolve_source() {
  [ -z "$SRC" ] && SRC="$(cd "$(dirname "$0")" && pwd)"
  grep -qs '^name = "analizator"' "$SRC/pyproject.toml" \
    || die "brak zrodel analizatora w $SRC; najpierw: git clone https://github.com/cr3pt/analizator && cd analizator && ./install.sh"
  SRC="$(cd "$SRC" && pwd)"
}

# --- pakiety systemowe ---
pkg_names() {  # $1 = grupa: build|gui|fetch
  case "$PKG:$1" in
    apt:build) echo build-essential ;;
    dnf:build|zypper:build) echo gcc gcc-c++ make ;;
    pacman:build) echo base-devel ;;
    apt:gui) echo "libglib2.0-0t64|libglib2.0-0" libegl1 libgl1 libfontconfig1 libdbus-1-3 libxkbcommon0 \
      libxkbcommon-x11-0 libxcb-cursor0 libxcb-icccm4 libxcb-keysyms1 libxcb-shape0 libwayland-cursor0 ;;
    dnf:gui) echo glib2 mesa-libEGL mesa-libGL fontconfig dbus-libs libxkbcommon libxkbcommon-x11 \
      xcb-util-cursor xcb-util-wm xcb-util-keysyms libwayland-cursor ;;
    pacman:gui) echo glib2 libglvnd fontconfig dbus libxkbcommon libxkbcommon-x11 xcb-util-cursor \
      xcb-util-wm xcb-util-keysyms wayland ;;
    zypper:gui) echo libglib-2_0-0 libEGL1 libGL1 fontconfig libdbus-1-3 libxkbcommon0 libxkbcommon-x11-0 \
      libxcb-cursor0 libxcb-icccm4 libxcb-keysyms1 libxcb-shape0 libwayland-cursor0 ;;
    *:fetch) echo curl ca-certificates ;;
    apt:clamav) echo clamav clamav-freshclam ;;
    dnf:clamav) echo clamav clamav-update ;;
    pacman:clamav|zypper:clamav) echo clamav ;;
    *:pipx) echo pipx ;;
  esac
}

pkg_installed() {
  case "$PKG" in
    apt) dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed' ;;
    dnf|zypper) rpm -q "$1" >/dev/null 2>&1 ;;
    pacman) pacman -Qq "$1" >/dev/null 2>&1 || pacman -Qqg "$1" >/dev/null 2>&1 ;;
    *) return 1 ;;
  esac
}

pkg_pick() {  # "a|b": pierwsza nazwa znana menedzerowi (np. libglib2.0-0t64 od Debiana 13 / Ubuntu 24.04)
  local alt
  for alt in ${1//|/ }; do
    [ "$PKG" = apt ] && apt-cache show "$alt" >/dev/null 2>&1 && { echo "$alt"; return 0; }
  done
  echo "${1%%|*}"
}

pkg_install_cmd() {
  case "$PKG" in
    apt) echo "apt-get update && apt-get install -y --no-install-recommends $*" ;;
    dnf) echo "dnf install -y $*" ;;
    pacman) echo "pacman -S --needed --noconfirm $*" ;;
    zypper) echo "zypper --non-interactive install $*" ;;
  esac
}

# --- plan ---
P_DESC=(); P_CMD=(); P_ROOT=()
add() { P_DESC+=("$1"); P_CMD+=("$2"); P_ROOT+=("${3:-0}"); }

needs_compiler() {
  has_extra dmg && return 0   # pyliblzfse ma tylko zrodla
  { has_extra fs || has_extra e01 || has_extra apfs; } && [ "$OS" = Linux ] && [ "$ARCH" != x86_64 ] \
    && [ "$ARCH" != arm64 ] && return 0
  return 1
}

plan_system() {
  local groups="" g p miss=""
  if [ "$OS" = Darwin ]; then
    if needs_compiler && [ "$CC_OK" = 0 ]; then
      add "Xcode Command Line Tools (kompilator dla pyliblzfse); okno instalatora Apple, potem uruchom ten skrypt ponownie" \
        "xcode-select --install; echo 'Po zakonczeniu instalacji CLT uruchom ./install.sh ponownie'; exit 3"
    fi
    return 0
  fi
  [ -z "$PKG" ] && { warn "nie rozpoznano menedzera pakietow; pakiety systemowe zainstaluj sam"; return 0; }
  needs_compiler && [ "$CC_OK" = 0 ] && groups="build"
  has_extra gui && groups="$groups gui"
  [ -z "$UV_BIN" ] && [ "$UV_METHOD" != pipx ] && ! have curl && ! have wget && groups="$groups fetch"
  [ -z "$UV_BIN" ] && [ "$UV_METHOD" = pipx ] && ! have pipx && groups="$groups pipx"
  for g in $groups; do
    for p in $(pkg_names "$g"); do
      case "$p" in *"|"*) p="$(pkg_pick "$p")" ;; esac
      pkg_installed "$p" || miss="$miss $p"
    done
  done
  miss="${miss# }"
  [ -z "$miss" ] && return 0
  if [ "$NO_SYSTEM" = 1 ]; then warn "brakujace pakiety systemowe (--no-system): $miss"; return 0; fi
  add "Pakiety systemowe ($PKG): $miss" "$(pkg_install_cmd "$miss")" 1
}

without() { case ",$WITHOUT," in *",$1,"*) return 0 ;; esac; return 1; }

wants_clamav() {  # pakiet ClamAV potrzebny, gdy jego sygnatury sa w zestawie regul
  [ "$NO_RULES" = 1 ] && return 1
  without clamav && return 1
  [ -n "$RULES" ] && { case ",$RULES," in *",clamav,"*) return 0 ;; esac; return 1; }
  return 0
}

plan_clamav() {  # libclamav + freshclam hosta (T-046); skan i tak idzie w workerze w sandboxie
  wants_clamav || return 0
  # freshclam alone does not prove that the engine is installed or up to date.
  # APT installs missing packages and upgrades the named packages to their candidates.
  if [ "$PKG" = apt ] && [ "$NO_SYSTEM" = 0 ]; then
    local packages; packages="$(pkg_names clamav)"
    add "ClamAV (apt): $packages (instalacja lub aktualizacja)" "$(pkg_install_cmd "$packages")" 1
    return 0
  fi
  if [ "$OS" = Darwin ]; then
    CLAMAV="podpisany pakiet Cisco dla macOS"
    return 0
  fi
  [ -n "$CLAMAV" ] && return 0
  local p; p="$(pkg_names clamav)"
  if [ -z "$PKG" ] || [ -z "$p" ] || [ "$NO_SYSTEM" = 1 ]; then
    warn "ClamAV pomijam (brak pakietu dla '${PKG:-?}' albo --no-system); zainstaluj recznie, potem: analizator rules update clamav"
    WITHOUT="${WITHOUT:+$WITHOUT,}clamav"; return 0
  fi
  add "ClamAV ($PKG): $p (libclamav + freshclam do sygnatur)" "$(pkg_install_cmd "$p")" 1
}

pick_uv_method() {
  local m="$UV_METHOD"
  if [ "$m" = auto ]; then
    m=script
    [ "$PKG" = brew ] && m=brew
    { [ "$PKG" = pacman ] || [ "$PKG" = dnf ]; } && m=pkg
  fi
  echo "$m"
}

plan_uv() {
  [ -n "$UV_BIN" ] && return 0
  local d; d="$(q "$HOME/.local/bin")"
  case "$(pick_uv_method)" in
    brew) add "uv z Homebrew" "$BREW_Q install uv" ;;
    pkg) [ "$PKG" = pacman ] || [ "$PKG" = dnf ] || die "--uv-method pkg: brak pakietu uv dla $PKG"
         add "uv z repozytorium dystrybucji ($PKG)" "$(pkg_install_cmd uv)" 1 ;;
    pipx) add "uv przez pipx (do $HOME/.local/bin)" "pipx install uv" ;;
    script) add "uv oficjalnym instalatorem astral.sh do $HOME/.local/bin (bez sudo, bez zmian w plikach powloki)" \
      "t=\$(mktemp) && { curl -LsSf https://astral.sh/uv/install.sh -o \"\$t\" || wget -qO \"\$t\" https://astral.sh/uv/install.sh; } && env UV_NO_MODIFY_PATH=1 UV_INSTALL_DIR=$d sh \"\$t\"; rc=\$?; rm -f \"\$t\"; exit \$rc" ;;
  esac
}

plan_app() {
  add "Python $PY_VER zarzadzany przez uv (bez zmian w Pythonie systemowym)" "uv python install $PY_VER"
  if [ "$DEV" = 1 ]; then
    local flags="--extra dev" x
    for x in ${EXTRAS//,/ }; do flags="$flags --extra $x"; done
    add "Srodowisko deweloperskie: $SRC/.venv z extras dev,$EXTRAS" "cd $(q "$SRC") && uv sync --python $PY_VER $flags"
  else
    local base="uv tool install --force --python $PY_VER $(q "analizator[$EXTRAS] @ $SRC")"
    local native="${ANALIZATOR_RUST_WHEEL:-}"
    local bundled=("$SRC"/rust/evtx/dist/analizator_evtx-0.17.0-cp315-cp315-*.whl)
    if [ -n "$native" ]; then
      [ -f "$native" ] && [[ "$native" == *.whl ]] || die "ANALIZATOR_RUST_WHEEL: podaj lokalny plik .whl"
      native="$(cd "$(dirname "$native")" && pwd)/${native##*/}"
      add "analizator[$EXTRAS] z lokalnym pakietem Rust" "$base --with $(q "$native")"
    elif [ "${ANALIZATOR_RUST:-auto}" != off ] && [ "${#bundled[@]}" = 1 ] && [ -f "${bundled[0]}" ]; then
      add "analizator[$EXTRAS] z dolaczonym pakietem Rust" \
        "$base --with $(q "${bundled[0]}") || { echo 'UWAGA: nie udalo sie zainstalowac pakietu Rust. Ponawiam bez rozszerzenia.' >&2; $base; }"
    elif have cargo && [ -f "$SRC/rust/evtx/Cargo.toml" ] && [ "${ANALIZATOR_RUST:-auto}" != off ]; then
      add "analizator[$EXTRAS] z lokalnym modulem Rust (w razie bledu wersja Python)" \
        "$base --with $(q "$SRC/rust/evtx") || { echo 'UWAGA: instalacja z Rust nie powiodla sie. Ponawiam bez rozszerzenia.' >&2; $base; }"
    else
      add "analizator[$EXTRAS] jako narzedzie uv (izolowany venv, skrot analizator)" "$base"
    fi
    add "Dopisanie katalogu narzedzi uv do PATH w plikach startowych powloki (jesli go brakuje)" \
      "d=\$(uv tool dir --bin); case \":\$AI_ORIG_PATH:\" in *\":\$d:\"*) echo \"\$d jest juz w PATH\" ;; *) env PATH=\"\$AI_ORIG_PATH\" \"\$(command -v uv)\" tool update-shell ;; esac"
  fi
}

rules_args() {  # argumenty `analizator rules update` (bez YARA, gdy brak extra yara: nie ma czym kompilowac)
  local w="$WITHOUT"
  has_extra yara || w="${w:+$w,}yara"
  if [ -n "$RULES" ]; then echo "${RULES//,/ }${w:+ --without $w}"; return 0; fi
  [ -n "$w" ] && echo "--without $w"
  return 0
}

plan_macos_clamav_install() {
  [ "$OS" = Darwin ] && [ "$NO_SYSTEM" = 0 ] && [ "$YES" = 0 ] || return 0
  wants_clamav || return 0
  local code='from analizator.rules.clamav_runtime import offer_install; offer_install()'
  local launcher
  if [ "$DEV" = 1 ]; then
    launcher="cd $(q "$SRC") && uv run --no-sync --python $PY_VER python"
  else
    launcher="\"\$(uv tool dir)/analizator/bin/python\""
  fi
  add "ClamAV na macOS: jesli brak, mozliwa instalacja podpisanego pakietu Cisco (osobne pytanie)" \
    "$launcher -I -c $(q "$code") || echo 'UWAGA: pominieto instalacje pakietu ClamAV' >&2"
}

plan_rules() {
  [ "$NO_RULES" = 1 ] && return 0
  local args cmd; args="$(rules_args)"
  if [ "$DEV" = 1 ]; then cmd="cd $(q "$SRC") && uv run --python $PY_VER analizator"
  else cmd="\"\$(uv tool dir --bin)/analizator\""; fi
  add "Reguly i bazy do analizy: $(rules_desc) (pobieranie baz; YARA kompilowana w sandboxie workera)" \
    "$cmd rules update${args:+ $args} || echo 'UWAGA: czesc regul nie zostala pobrana; ponow: analizator rules update' >&2"
}

plan_vm() {
  [ "$VM_MODE" != "off" ] || return 0
  local backend cmd
  case "$OS/$ARCH" in
    Darwin/arm64) backend="Apple Virtualization" ;;
    Linux/arm64|Linux/x86_64) backend="QEMU/KVM" ;;
    *) [ "$VM_MODE" != "required" ] || die "brak obslugi VM dla $OS/$ARCH"; return 0 ;;
  esac
  [ -x "$SRC/tools/vm/setup-native.sh" ] || die "brak tools/vm/setup-native.sh"
  cmd="$(q "$SRC/tools/vm/setup-native.sh")"
  if [ "$VM_MODE" = "auto" ]; then
    cmd="$cmd --if-needed || echo 'UWAGA: VM nie zostala aktywowana. Analiza VM nie ma zastepstwa na hoscie.' >&2"
  fi
  add "VM ($backend): zbuduj Linux, sprawdz trzy silniki i aktywuj sprawdzony obraz" "$cmd"
}

rules_desc() {
  [ -n "$RULES" ] && { echo "$RULES"; return 0; }
  local d=""
  has_extra yara && ! without yara && d="YARA Forge extended+core, "
  without sigma || d="${d}SigmaHQ all+core, "
  without attack || d="${d}MITRE ATT&CK (~50 MB), "
  without clamav || d="${d}sygnatury ClamAV (~350 MB), "
  without nsrl || d="${d}NSRL modern+iOS (~24 GB, import godzinami; pominiesz: --without nsrl), "
  echo "${d%, }"
}

show_env() {
  say "== Wykryte srodowisko"
  say "System:      $OS $ARCH (${DISTRO:-?})"
  say "Pakiety:     ${PKG:-brak rozpoznanego menedzera}"
  say "uv:          ${UV_BIN:-brak}"
  say "Kompilator:  $([ "$CC_OK" = 1 ] && echo jest || echo brak)"
  say "ClamAV:      ${CLAMAV:-brak}"
  say "Zrodla:      $SRC"
  say "Tryb:        $([ "$DEV" = 1 ] && echo deweloperski || echo narzedzie) | extras: ${EXTRAS:-brak}"
  [ "$OS" = Linux ] && say "Landlock:    $LANDLOCK"
  [ "$(id -u)" = 0 ] && warn "uruchomiono jako root: analizator trafi do katalogu domowego roota; lepiej zwykly uzytkownik (sudo zapytam sam)"
  return 0
}

show_plan() {
  local i
  say ""; say "== Plan"
  [ ${#P_DESC[@]} -eq 0 ] && { say "(nic do zrobienia)"; return 0; }
  for i in "${!P_DESC[@]}"; do
    say "$((i + 1)). ${P_DESC[$i]}$([ "${P_ROOT[$i]}" = 1 ] && echo '  [sudo]')"
    say "     \$ ${P_CMD[$i]}"
  done
}

confirm() {
  [ "$YES" = 1 ] && return 0
  { : </dev/tty; } 2>/dev/null || die "brak terminala do pytania o zgode; uzyj --yes albo --dry-run"
  local a; printf '\nWykonac plan? [t/N] ' >/dev/tty; read -r a </dev/tty || a=""
  case "$a" in t|T|tak|y|Y|yes) return 0 ;; esac
  say "Przerwano bez zmian."; exit 1
}

run_step() {  # $1 = indeks
  local cmd="${P_CMD[$1]}"
  say ""; say ">> ${P_DESC[$1]}"
  if [ "${P_ROOT[$1]}" = 1 ] && [ "$(id -u)" != 0 ]; then
    have sudo || die "krok wymaga uprawnien roota, a brak sudo. Wykonaj jako root: $cmd"
    sudo sh -c "$cmd"
  else
    bash -c "$cmd"
  fi
}

verify() {
  say ""; say "== Sprawdzenie"
  if [ "$DEV" = 1 ]; then
    (cd "$SRC" && uv run --python "$PY_VER" analizator --version) || die "analizator --version nie dziala"
    return 0
  fi
  local bin; bin="$(uv tool dir --bin)/analizator"
  "$bin" --version || die "$bin --version nie dziala"
  "$(uv tool dir)/analizator/bin/python" -c 'import sys; v = sys.version_info
print("Python", sys.version.split()[0]); sys.exit(v.releaselevel != "final")' \
    || warn "uv zainstalowal przedpremierowego Pythona; zaktualizuj uv (uv self update albo brew upgrade uv) i uruchom ponownie"
  if [ "$OS" = Linux ]; then
    "$(uv tool dir)/analizator/bin/python" -c \
      'from analizator.worker.sandbox_linux import landlock_abi as a; print("Landlock ABI", a())' \
      || warn "Landlock niedostepny: skan wymaga sandboxa (albo --unsafe-no-sandbox, odradzane)"
  fi
}

macos_clamav_notes() {
  wants_clamav || return 0
  local code='from analizator.rules.clamav_runtime import print_install_hint; import sys; print_install_hint(sys.argv[1])'
  if [ "$DEV" = 1 ]; then
    (cd "$SRC" && uv run --no-sync --python "$PY_VER" python -I -c "$code" "uv run analizator") ||
      warn "nie udalo sie sprawdzic obecnosci ClamAV"
  else
    "$(uv tool dir)/analizator/bin/python" -I -c "$code" analizator ||
      warn "nie udalo sie sprawdzic obecnosci ClamAV"
  fi
}

final_notes() {
  say ""; say "== Dalej"
  if [ "$DEV" = 1 ]; then
    say "Uruchamianie: cd $SRC && uv run analizator   (testy: uv run pytest)"
  else
    say "Uruchamianie: analizator (GUI) albo analizator --help. Nowe okno terminala, jesli PATH byl zmieniany."
  fi
  say "Katalog sprawy na macOS musi konczyc sie na .noindex (wylaczenie Spotlight)."
  if [ "$OS" = Darwin ]; then
    say "Full Disk Access (tylko do analizy zywego systemu lub /dev/rdiskN): Ustawienia systemowe >"
    say "  Prywatnosc i ochrona > Pelny dostep do dysku > dodaj Terminal. Instalator tego nie zmienia."
    say "SIP i Gatekeeper zostaja wlaczone; analizator ich nie wymaga wylaczac."
    macos_clamav_notes
  fi
}

main() {
  parse_args "$@"
  export AI_ORIG_PATH="$PATH"
  detect; resolve_extras; resolve_source
  export PATH="$HOME/.local/bin:$PATH"
  if [ "$PKG" = brew ] && [ "$BREW" != brew ]; then PATH="$(dirname "$BREW"):$PATH"; export PATH; fi
  plan_system; plan_clamav; plan_uv; plan_app; plan_macos_clamav_install; plan_rules; plan_vm
  show_env; show_plan
  if [ "$DRY" = 1 ]; then say ""; say "--dry-run: niczego nie zmieniono."; exit 0; fi
  confirm
  local i; for i in "${!P_CMD[@]}"; do run_step "$i"; done
  verify; final_notes
}

main "$@"
