# BENCHMARK (T-022)

Pomiar: `python scripts/bench.py WORKDIR --raw-gib 2 --files 20000` (2026-12-07).
Host: kontener Linux 6.18 x86_64, 4 CPU, Python 3.15.2, dysk kontenera (nie NVMe na hoscie).
Obraz 100 GB nie zmiescil sie w kontenerze: zmierzono 2 GiB RAW (pol losowe, pol zera) i ext4 1 GiB
(20 000 plikow 0,5-16 KiB w 40 katalogach + big.bin 256 MiB); liczby dla 100 GB to ekstrapolacja liniowa.

| Operacja | Wynik | 100 GB (ekstrapolacja) |
|---|---|---|
| hashlib md5 / sha1 / sha256 (512 MiB w RAM) | 672 / 1168 / 1225 MB/s | - |
| `hash_image` (md5+sha1+sha256 w jednym przebiegu) | 351 MB/s | ~5 min |
| `acquire --format raw` (bez weryfikacji) | 267 MB/s | ~6,5 min |
| `acquire --format e01` (zlib, bez weryfikacji) | 81 MB/s | ~21 min |
| walk przez workera / w procesie | 23 000 / 222 000 wpisow/s | 1 mln plikow: ~45 s / ~5 s |
| scan (13 detektorow) przez workera / w procesie | 885 / 1 198 plikow/s | 1 mln plikow: ~19 min / ~14 min |
| digests przez workera / w procesie | 30 / 50 MB/s | 100 GB plikow: ~56 min / ~33 min |

## Wnioski
- Przed T-022 kazdy odczyt pytsk3 w workerze byl osobna rundka IPC: TSK czyta po 64 KiB i wielokrotnie
  te same bloki metadanych (281 tys. zadan na jeden przebieg digests). Worker byl 16-18x wolniejszy:
  scan 70 plikow/s, digests 3,1 MB/s. Poprawka: `RemoteImage` trzyma LRU wyrownanych okien
  (256 KiB x 128 = 32 MiB, w limicie pamieci workera 1 GiB). Teraz scan 12,5x, digests 10x szybciej.
- walk przez workera: koszt to start workera (~0,3 s) i dekodowanie JSON kazdego wpisu w rodzicu.
  Dla 1 mln plikow ~45 s; akceptowalne, bez zmian.
- Hashowanie i akwizycja RAW sa ograniczone przez hashlib/dysk, nie przez Pythona.

## Historyczna decyzja T-022 o Rust

Poniższy wniosek dotyczył pomiaru z 7 grudnia 2026 r. Aktualne decyzje i wyniki zawiera [plan migracji Rust](PLAN-RUST.md).
Na razie NIE przepisujemy na Rust. Kandydaci, gdyby pomiary na prawdziwym sprzecie to potwierdzily:
1. Writer E01 (81 MB/s): najpierw kompresja zlib w puli watkow (zlib zwalnia GIL), potem ewentualnie Rust.
2. Odczyt plikow przez pytsk3 (callback Img_Info w Pythonie): stala sesja workera i wieksze okna.
Do zrobienia na Macu (Apple Silicon): ten sam skrypt na obrazie >= 100 GB z dysku NVMe.
