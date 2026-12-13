# Syntetyczny obraz macOS do testów (scripts/macos_image)

Buduje dysk ~1 GiB: GPT z partycją EFI (FAT32, 200 MiB, start w sektorze 40 jak na Macu) i kontenerem
APFS „Macintosh HD” (opcjonalnie HFS+), z artefaktami macOS pod parsery analizatora. Wynik: RAW, E01
(ewfacquire, encase6, kompresja best), `SHA256SUMS` i `<name>.truth.txt` (ground truth).
Wszystkie dane są syntetyczne: fikcyjny użytkownik `jdoe`, domeny `*.example`, numer `+48000000001`,
„złośliwe” elementy to atrapy (Mach-O bez kodu, skrypty `exit 0`, adresy w domenach `.example`).

## Gotowy obraz (bez budowania)
Zbudowany obraz z 2026-12-13 leży w GitHub Release
[`test-data-macos-synthetic-2026-12-13`](https://github.com/cr3pt/analizator/releases/tag/test-data-macos-synthetic-2026-12-13)
(pre-release): `macos_synthetic.E01` (167 MB), `macos_synthetic.raw.zip`, `SHA256SUMS`, `README.md`
(ground truth i oczekiwane wyniki). Obrazu nie trzymamy w historii gita (rozmiar).
```sh
shasum -a 256 -c SHA256SUMS --ignore-missing            # Linux: sha256sum -c --ignore-missing
analizator scan --case ./sprawa --partition 2 macos_synthetic.E01   # oczekiwane 595 artefaktów, 0 błędów
```

## Jak to działa
Wolumin zapisuje prawdziwy sterownik Linuksa (linux-apfs-rw lub hfsplus) w jednorazowej VM qemu
(bez sieci; widzi tylko dysk woluminu i tar z danymi). `/actions.sh` w VM ustawia zegar na czas
każdego zdarzenia przed rozpakowaniem pliku, więc czasy narodzin (birth), mtime, xattr i usunięcia
odpowiadają scenariuszowi. Na APFS robiony jest też snapshot przed usunięciem plików.

| plik | rola |
|---|---|
| `build.py` | scenariusz, tar, initrd, VM, GPT, E01, sumy |
| `model.py` | `Plan`/`Item`: pliki, xattr, kroki w VM, ground truth |
| `artifacts_system.py`, `artifacts_user.py`, `artifacts_files.py` | artefakty scenariusza |
| `benign_data.py`, `benign_files.py` | łagodne tło (deterministyczne) |
| `binfmt.py` | .DS_Store, Mach-O (atrapa), FSEvents, JPEG/PNG/PDF/ZIP, xattr, Notes |
| `guest_init.sh`, `guest_xattr.c` | /init VM oraz statyczny pomocnik (xattr `osx.*`, snapshot APFS) |

## Jedną komendą (macOS, Windows, Linux; potrzebny Docker)
Z katalogu repo:
```sh
scripts/macos_image/run.sh                                                        # macOS / Linux
powershell -ExecutionPolicy Bypass -File scripts\macos_image\run.ps1             # Windows
```
Buduje obraz kontenera (`Dockerfile`: Ubuntu 24.04 amd64, jądro 6.8, apfs.ko z linux-apfs-rw o
przypiętym commicie), generuje RAW/E01 w `out/macos_image-<data>/`, a potem ładuje E01 do analizatora:
`scan --case out/.../sprawa --partition 2` i otwiera GUI z tą sprawą. Opcje: `--out DIR`, `--no-gui`,
`--no-scan`, po `--` opcje `build.py` (PowerShell: `-Out`, `-NoGui`, `-NoScan`, `-BuildArgs @(...)`).
Analizator: polecenie `analizator` z `install.sh`/`install.ps1`, a bez niego `uv run --extra all`.
Na Apple Silicon kontener amd64 działa w emulacji (Rosetta), więc budowa trwa dłużej.

## Wymagania bez Dockera (Ubuntu 24.04, root)
```sh
apt-get install -y qemu-system-x86 busybox-static apfsprogs gdisk dosfstools ewf-tools zstd cpio \
  linux-image-generic linux-headers-generic gcc make
K=$(ls /lib/modules | sort -V | tail -1)
git clone --depth 1 https://github.com/linux-apfs/linux-apfs-rw.git /tmp/linux-apfs-rw
make -C /tmp/linux-apfs-rw KERNELRELEASE=$K KERNEL_DIR=/lib/modules/$K/build
```
Moduł `apfs-dkms` z Ubuntu (0.3.2) wywraca jądro 6.8 (fortify_panic przy pierwszym mkdir), stąd
moduł z upstream. Moduł ładowany jest tylko w VM, nigdy w systemie hosta.

## Użycie
```sh
cd scripts/macos_image
python3 build.py /tmp/out --kernel /boot/vmlinuz-$K --apfs-module /tmp/linux-apfs-rw/apfs.ko
python3 build.py /tmp/out --fs hfsplus --kernel /boot/vmlinuz-$K      # wariant HFS+
```
Budowa trwa ok. 25 s (VM pod TCG, bez KVM).

## Ograniczenia
- Łagodne tło (benign_data.py, benign_files.py): ~240 wizyt, 51 wiadomości, 124 sesje aplikacji, 60 zdjęć, filmy, muzyka, poczta, podpisane aplikacje (podpis-atrapa).
- Jeden wolumin (bez podziału System/Data); brak Unified Logs, Biome, Spotlight, Keychain i BTM.
- Snapshot APFS widzi apfsck; libfsapfs 20201107 z apt nie czyta jego superbloku, analizator go nie listuje (T-010d).
- Usuniętych plików APFS nie odzyska `recover` (brak wsparcia); znajdzie je `carve --all`.
