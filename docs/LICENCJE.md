# Licencje Analizatora

Przegląd dotyczy kodu z rewizji `034edb8`, deklaracji pakietów i wybranych danych zewnętrznych. Nie obejmuje wszystkich bibliotek natywnych wewnątrz kół Pythona ani kompletnego obrazu AppImage.

## Kod i pakiety

| Zakres | Podstawa | Co sprawdzić przy wydaniu |
|---|---|---|
| Kod główny | [Apache 2.0](../LICENSE) | Zachowaj tekst licencji i wymagane oznaczenia. Oznacz zmienione pliki zgodnie z pkt 4 [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0). |
| Integracja Volatility 3 | [Lokalna licencja modułu](../src/analizator/volbridge/LICENSE) i [VSL 1.0](https://github.com/volatilityfoundation/volatility3/blob/develop/LICENSE.txt) | Przy udostępnianiu dodatku innym VSL wymaga publicznego udostępnienia jego źródeł. Sprawdź dostęp bez logowania i zachowaj treść licencji lub wskazany w niej odnośnik. |
| Dane w archiwum źródłowym | [Pochodzenie próbek](../tests/data/README.md) oraz [reguł testowych](../tests/data/sigma/README.md) | Zachowaj informacje o autorach i sprawdź warunki dla każdego zestawu przy redystrybucji. |

Volatility 3 instaluje się osobno, ale sam moduł `volbridge` wchodzi do wheel.
W [metadanych pakietu](../pyproject.toml) wyrażenie `Apache-2.0 AND LicenseRef-VSL-1.0` opisuje oba składniki. Każdy zachowuje własną licencję. Przed udostępnieniem sprawdź też zakres integracji według definicji „Additions” w VSL. Sama obecność kodu w prywatnym repozytorium nie zapewnia publicznego dostępu.

## Reguły i bazy

- **SigmaHQ** stosuje [DRL 1.1](https://github.com/SigmaHQ/sigma/blob/master/LICENSE). [Warunki atrybucji](https://github.com/SigmaHQ/Detection-Rule-License) wymagają wskazania autora również przy prezentacji trafień. **Otwarta kwestia** — [silnik](../src/analizator/detect/sigma_match.py) zapisuje ID, tytuł i plik reguły bez pola `author`. [Podsumowanie CLI](../src/analizator/commands_sigma.py) grupuje trafienia po tytule. Przed udostępnianiem wyników powiąż trafienia z autorami z użytej wersji YAML. Obsługa automatyczna wymaga zmiany programu i weryfikacji widoków oraz eksportów.
- **YARA Forge** łączy reguły różnych autorów. Sprawdź nagłówki konkretnych plików i licencje źródłowe.
- **ClamAV** pobiera sygnatury przez FreshClam. Przed dołączeniem bazy do dystrybucji sprawdź warunki dostawcy dla danej wersji bazy. Deklaracja licencji silnika nie rozstrzyga warunków redystrybucji baz.
- **MITRE ATT&CK i NSRL** mają osobne źródła i warunki. Zachowaj wersję i pochodzenie wykorzystanych danych. Zobacz [MITRE](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) i [NIST](https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl).

`analizator rules list` pokazuje zainstalowane źródła. Manifest opisany w [instrukcji instalacji](INSTALL.md) pozwala ustalić wersje i sumy plików. Weryfikacja SHA-256 sprawdza zgodność z manifestem.

## Zależności

Wybrane deklaracje z lokalnego środowiska macOS z Pythonem 3.15, odczytane z metadanych zainstalowanych dystrybucji:

| Pakiet | Deklaracja |
|---|---|
| PySide6 i shiboken6 6.12.1 | LGPL-3.0-only lub GPL-2.0-only lub GPL-3.0-only |
| libewf-python 20260924, libfsapfs-python i libpff-python 20261030 | LGPL-3.0-or-later |
| pytsk3 20261210 | Apache-2.0 |
| cryptography 51.0.1 | Apache-2.0 lub BSD-3-Clause |
| pypdfium2 5.15.2 | BSD-3-Clause, Apache-2.0 oraz licencje zależności |
| Pillow 13.0.0, pillow-heif 1.9.0 | odpowiednio MIT-CMU i BSD-3-Clause |

Przy [pakowaniu](PACKAGING.md) wykonaj inwentaryzację dla rzeczywistej platformy i wybranych dodatków. Uwzględnij moduły Qt, kodeki, biblioteki współdzielone, ich teksty licencyjne i obowiązki dotyczące źródeł. Powyższa lista nie potwierdza zgodności całej dystrybucji.
