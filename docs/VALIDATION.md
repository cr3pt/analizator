# VALIDATION (T-011v, T-008, T-020c): walidacja na prawdziwych bibliotekach i obrazach
Uruchom: `pip install -e ".[dev,fs,e01,gui]"` potem `pytest -m integration -v` (Linux: pakiet e2fsprogs; macOS: `brew install e2fsprogs`).
Testy same sie pomijaja (skip), gdy brakuje pytsk3/pyewf/PySide6 albo mke2fs/debugfs albo zmiennych srodowiskowych.

## T-011v: tests/test_tsk_real.py (ext4 zbudowany z plikow syntetycznych przez `mke2fs -d`)
- spis plikow, rodzaje (dir/symlink), rozmiary, nazwy UTF-8 zgodne ze stanem wzorcowym; brak bledow walk()
- mtime/atime = znane sekundy (mke2fs -d zachowuje sekundy, nie nanosekundy); btime (crtime) i ctime obecne
- read: odczyt z przesunieciem, na granicy konca i poza koncem pliku
- usuniety plik (debugfs rm) raportowany jako allocated=False
- partycja MBR z przesunieciem 1 MiB; obraz nie zmienia sie (SHA-256 przed/po)
- CLI end-to-end: ls -r, hash, scan, timeline, audit-verify na prawdziwym pytsk3
- stan wzorcowy obrazu potwierdzony niezaleznie przez debugfs (test_fixture_ground_truth_via_debugfs)

## T-008: tests/test_ewf_real.py (E01, opt-in)
Potrzebny prawdziwy obraz E01 i SHA-256 jego danych (np. opublikowany hash dostawcy obrazu albo `ewfexport -f raw` + `sha256sum`):
`ANALIZATOR_TEST_E01=/sciezka/obraz.E01 ANALIZATOR_TEST_E01_SHA256=<hex> pytest -m integration tests/test_ewf_real.py -v`
Test sprawdza hash danych przez EwfImage i zgodnosc zapisanych w obrazie MD5/SHA-1 (jesli pyewf je zwraca).
Niepotwierdzone bez tego testu: nazwy metod pyewf (seek_offset, read_buffer, get_hash_value, get_bytes_per_sector) i zachowanie na prawdziwych, wielosegmentowych obrazach oraz Ex01.

## T-020c: tests/test_gui_qt.py (PySide6, tryb offscreen)
`QT_QPA_PLATFORM=offscreen pytest tests/test_gui_qt.py -v`: leniwe rozwijanie drzewa, podglad hex/tekst/metadane, nazwy z sekwencjami sterujacymi, wszystkie QLabel w trybie PlainText, blad otwarcia obrazu bez awarii.
Nieweryfikowane bez uruchomienia: sam kod app.py (nie byl uruchomiony nigdzie), wyglad, zachowanie na macOS (Retina, natywne dialogi), duze katalogi (UI laduje dzieci w watku glownym).
Reczny test: `analizator gui obraz.dd --case katalog_case.noindex`, wybierz partycje, rozwin katalogi, zaznacz plik, sprawdz karty Hex/Text/Metadata/Artifacts.

## T-010b: tests/test_apfs_real.py (APFS, opt-in, obraz tworzony na macOS)
`sh scripts/make_apfs_fixture.sh /tmp/apfs-fixture` (hdiutil: GPT + kontener APFS z plikami syntetycznymi, wynik raw `.cdr`), potem:
`pip install -e ".[dev,apfs]" && ANALIZATOR_TEST_APFS=/tmp/apfs-fixture/apfs.cdr pytest -m integration tests/test_apfs_real.py -v`
Sprawdza: wykrycie APFS w partycji GPT, listing przez workera, odczyt pliku, xattr com.apple.quarantine, czasy (mtime, btime, added time), brak zmian obrazu.

## T-011w: tests/test_fs_more_real.py (FAT, NTFS, exFAT, HFS+ przez pytsk3)
Wymaga: `apt install mtools dosfstools ntfs-3g exfatprogs hfsprogs` (bez montowania). FAT: katalog, plik z zachowanym mtime (porownanie z `mdir`), usuniety plik (nieprzydzielony, pierwsza litera nadpisana), zawartosc przez SHA-256. NTFS: lista zgodna z `ntfsls`, odczyt z offsetem, alternatywne strumienie danych (ADS z `ntfscp -N`: `Zone.Identifier`, PE w `a.txt:evil.pdf`) jako wpisy `plik:strumien`, `scan` przez workera wykrywa PE udajacy PDF takze w ADS. FAT: dluga nazwa VFAT z polskimi znakami. exFAT i HFS+: tylko puste systemy plikow (otwarcie i typ), bo wypelnienie wymaga montowania jadra; wypelniony exFAT z hdiutil (macOS 27) w tests/test_mac_samples.py.

## Prawdziwe obrazy z dfvfs: tests/test_real_images.py (2026-12-08)
Obrazy z log2timeline/dfvfs (Apache-2.0, tests/data/README.md): APFS i HFS+ zapisane przez macOS 12, NTFS, FAT12, ext2 w E01 (EnCase).
- ten sam passwords.txt (SHA-256 02a2a6af...) i rozmiary plikow na wszystkich 5 systemach plikow, przez workera w sandboksie
- APFS/HFS+: xattr `myxattr`, resource fork jako `com.apple.ResourceFork`, symlink, nanosekundy w APFS
- FSEvents z .fseventsd zapisanych przez macOS: flagi zgodne z historia obrazu (tu wykryto i naprawiono blad maski flag)
- E01: zgodnosc zapisanego w obrazie MD5
- VHD dynamiczny (qemu): odczyt bajt w bajt zgodny z `qemu-img convert -O raw` (po poprawieniu sum kontrolnych w kopii, bo probka ma bledne), ext2 w srodku przez workera
- VMDK monolithicSparse (dfvfs) i streamOptimized (z qemu-img): odczyt zgodny z `qemu-img convert -O raw`, ext2 przez workera
- qcow2 (dfvfs v3; z qemu-img: v3 z kompresja zstd, v2 z klastrem 4 KiB): odczyt zgodny z `qemu-img convert -O raw`
- VHDX (z qemu-img: dynamiczny, staly, blok 1 MiB): odczyt zgodny z `qemu-img convert -O raw`; obraz z Hyper-V nadal niesprawdzony
- ext4 (dfvfs): te same pliki; xattr ext4 (w inode) i ext2 (blok zewnetrzny) zgodne z `debugfs ea_list`
- .sparseimage (HFS+ w GPT): partycja GPT i pliki HFS+ przez workera
- .sparseimage z hdiutil (macOS 27, APFS, pasma 4 KiB, 3 dodatkowe naglowki indeksu): pliki APFS przez workera; SHA-256 losowe.bin zgodne z Makiem przed wyzerowaniem (tests/test_mac_samples.py)
- BitLocker (T-058): 20 wolumenow z testow cryptsetup (Windows 10/11 i 7 To Go; AES-XTS/CBC 128/256, CBC + Elephant, sektory 4K, klucz startowy .BEK, clear key, dwa klucze odzyskiwania, haslo Unicode) odszyfrowane z SHA-256 zgodnym z cryptsetup; dfvfs bdetogo.raw (Windows 7 To Go, FAT): plik /passwords.txt czytany przez pytsk3. Obrazy poza repo: scripts/fetch_bitlocker_samples.sh

## NTFS – indeks katalogu i usunięte rekordy

`python -m pytest -q tests/test_ntfs_indexes.py -k directory_i30` wymaga pytsk3. Test wykorzystuje [obraz ntfs_idx.raw.gz](../tests/data/ntfs_idx.raw.gz) utworzony przez [skrypt ntfs-3g](../scripts/ntfs_index_fixture.sh). Skrypt tworzy 40 plików w katalogu `/d`, a następnie usuwa `f29` i `f30`.

Na pytsk3 20261210 lista 38 aktywnych nazw i numerów rekordów zgadza się z odczytem jednego bloku INDX atrybutu `$I30` po korekcie sektorów. TSK zwraca też obie nazwy jako nieprzydzielone. Natywny skaner `$MFT` odnajduje ścieżki `/d/f29` i `/d/f30` w rekordach 93 i 94 z danymi rezydentnymi. Sama obecność nazwy w wyniku TSK nie potwierdza jej odzyskania z wolnej części indeksu.

## Nadal niezwalidowane
NTFS (wielopoziomowe drzewa $I30, odzyskiwanie nazw z wolnej części INDX i ponowne użycie usuniętych rekordów na rzeczywistych woluminach), XFS (pytsk3 nie otwiera xfs.raw), APFS w GPT z hdiutil i added time (tests/test_apfs_real.py na macOS), snapshoty APFS (brak w libfsapfs-python 20261030), DMG/sparsebundle/.sparseimage z hdiutil na nowym macOS (T-008b), VHD stalego rozmiaru z Hyper-V.
Obrazy do tych formatow trzeba przygotowac na maszynie z odpowiednimi narzedziami (mkntfs/ntfs-3g, mkfs.vfat+mtools, hdiutil); wklej wynik `pytest -m integration -v`, a dopisze testy.
