# VALIDATION (T-011v): adapter pytsk3 na prawdziwych obrazach
Uruchom: `pip install -e ".[dev,fs]"` potem `pytest -m integration -v` (Linux: pakiet e2fsprogs; macOS: `brew install e2fsprogs`).
Testy same sie pomijaja (skip), gdy brakuje pytsk3 albo mke2fs/debugfs.

## Co sprawdza tests/test_tsk_real.py (ext4 zbudowany z plikow syntetycznych przez `mke2fs -d`)
- spis plikow, rodzaje (dir/symlink), rozmiary, nazwy UTF-8 zgodne ze stanem wzorcowym; brak bledow walk()
- mtime/atime = znane sekundy (mke2fs -d zachowuje sekundy, nie nanosekundy); btime (crtime) i ctime obecne
- read: odczyt z przesunieciem, na granicy konca i poza koncem pliku
- usuniety plik (debugfs rm) raportowany jako allocated=False
- partycja MBR z przesunieciem 1 MiB; obraz nie zmienia sie (SHA-256 przed/po)
- CLI end-to-end: ls -r, hash, scan, timeline, audit-verify na prawdziwym pytsk3
- stan wzorcowy obrazu potwierdzony niezaleznie przez debugfs (test_fixture_ground_truth_via_debugfs)

## Nadal niezwalidowane (T-011v otwarte dla tych formatow)
NTFS (ADS, $I30, usuniete wpisy), FAT/exFAT (czasy 2 s, LFN), HFS+ (resource forks, xattr), ext4 xattr, APFS (poza zakresem pytsk3).
Obrazy do tych formatow trzeba przygotowac na maszynie z odpowiednimi narzedziami (mkntfs/ntfs-3g, mkfs.vfat+mtools, hdiutil); wklej wynik `pytest -m integration -v`, a dopisze testy.
