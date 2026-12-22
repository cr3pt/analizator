"""Offline ATT&CK tooltips. Only escaped text from a verified local catalogue reaches Qt."""
import re
from html import escape

from analizator.detect.attack import TECHNIQUES
from analizator.gui.i18n import language, tr
from analizator.rules.installed import attack_catalogue

NOTES = {
    "T1036.008": "Plik może udawać inny format. Porównaj nagłówek, rozszerzenie i źródło pobrania. Sprawdź, który program go otworzył.",
    "T1037.002": "Skrypt powiązany z logowaniem użytkownika macOS. Sprawdź właściciela, czas zmiany i zgodność z konfiguracją administratora.",
    "T1021": "Możliwe przejście między hostami przez usługi zdalne. Potwierdź sesję w dziennikach obu hostów i uprawnienia konta.",
    "T1040": "Możliwe przechwytywanie ruchu sieciowego. Powiąż aktywność procesu z interfejsem i zadaniami monitoringu.",
    "T1053.003": "Zadanie cron uruchamia polecenia cyklicznie. Ustal użytkownika, harmonogram i pochodzenie wskazanego pliku.",
    "T1053.005": "Zadanie harmonogramu Windows może odpowiadać za powtarzające się uruchomienia. Sprawdź autora, wyzwalacz i historię wykonań.",
    "T1059.001": "Aktywność interpretera PowerShell. Porównaj dzienniki skryptów, proces nadrzędny, konto i czas wykonania z pracami administracyjnymi.",
    "T1059.003": "Polecenie powłoki Windows. Odtwórz drzewo procesów i ustal, czy uruchomienie było interaktywne.",
    "T1059.004": "Polecenie powłoki Unix. Zestaw historię poleceń z dziennikami sesji, kontem i katalogiem roboczym.",
    "T1003.001": "Ślad dostępu do pamięci procesu LSASS. Zweryfikuj źródło zrzutu i uprawnienia procesu. Sam plik diagnostyczny nie przesądza o incydencie.",
    "T1055": "Podejrzenie wykonania kodu w innym procesie. Porównaj mapy pamięci, moduły i odpowiadające im pliki na dysku.",
    "T1055.001": "Podejrzane załadowanie biblioteki DLL w procesie. Zweryfikuj jej podpis, ścieżkę i zgodność z programem.",
    "T1055.012": "Obraz procesu w pamięci może różnić się od pliku uruchomionego z dysku. Sprawdź mapowania i pochodzenie procesu.",
    "T1014": "Możliwa manipulacja widocznością obiektów systemowych. Porównaj niezależne źródła danych o procesach i modułach.",
    "T1547.006": "Moduł lub rozszerzenie jądra ładowane przy starcie. Sprawdź podpis producenta i datę instalacji.",
    "T1105": "Możliwe pobranie narzędzia z innego systemu. Porównaj historię pobrań, ruch sieciowy i czas utworzenia pliku.",
    "T1218": "Program systemowy mógł wykonać obcy kod. Sprawdź jego argumenty, proces nadrzędny i pochodzenie plików wejściowych.",
    "T1027": "Zawartość pliku może być celowo trudna do odczytu. Zweryfikuj format, podpis i zgodność ze zwykłą kompresją danych.",
    "T1070.001": "Wyczyszczenie dziennika Windows. Ustal czas i konto oraz porównaj lokalne wpisy z kopiami zewnętrznymi.",
    "T1070.003": "Możliwe usunięcie historii poleceń. Sprawdź ustawienia powłoki i porównaj z zapisami sesji.",
    "T1070.004": "Ślad usunięcia pliku. Zestaw zdarzenie z koszem, dziennikiem systemu plików i wcześniejszymi kopiami.",
    "T1070.006": "Daty pliku mogą być zmienione. Porównaj niezależne znaczniki czasu, dzienniki i historię kopiowania.",
    "T1078": "Konto mogło zostać użyte poza zwykłym zakresem pracy. Zweryfikuj miejsce, czas i urządzenie logowania.",
    "T1098": "Zmiana ustawień istniejącego konta. Sprawdź nadane role, autora zmiany i zgodność z wnioskiem administracyjnym.",
    "T1110": "Seria nieudanych uwierzytelnień. Zbadaj rozkład prób według kont, czasu i źródeł oraz ewentualne późniejsze sukcesy.",
    "T1110.001": "Wiele nieudanych logowań do konta. Wyklucz błędnie skonfigurowaną usługę i sprawdź dalsze zdarzenia uwierzytelnienia.",
    "T1110.003": "Próby logowania na wiele kont z jednego źródła. Sprawdź, czy któreś zakończyło się sukcesem, i ustal źródło.",
    "T1136.001": "Utworzenie lokalnego konta. Sprawdź autora, przynależność do grup i pierwsze użycie.",
    "T1204.002": "Podejrzenie otwarcia szkodliwego pliku przez użytkownika. Skoreluj pobranie lub wiadomość z procesem aplikacji i aktywnością potomną.",
    "T1543.001": "Agent uruchamiany w sesji użytkownika macOS. Sprawdź plik konfiguracji, docelowy program i podpis.",
    "T1543.003": "Utworzenie lub zmiana usługi Windows. Sprawdź lokalizację pliku wykonywalnego, konto usługi i dziennik instalacji.",
    "T1543.004": "Usługa systemowa macOS. Porównaj konfigurację LaunchDaemon z historią instalacji pakietów i podpisem programu.",
    "T1546.004": "Zmiana konfiguracji startowej powłoki Unix. Sprawdź dodane polecenia, właściciela i czas modyfikacji.",
    "T1547.015": "Element logowania macOS uruchamia aplikację wraz z sesją. Zweryfikuj zgodę użytkownika i źródło aplikacji.",
    "T1548": "Podejrzenie uzyskania wyższych uprawnień. Porównaj poziom dostępu procesu z historią autoryzacji.",
    "T1548.003": "Użycie sudo lub zapisanej autoryzacji. Sprawdź konto, sesję i zgodność z uprawnieniami administracyjnymi.",
    "T1553.001": "Możliwa zmiana kontroli zaufania Gatekeeper. Sprawdź kwarantannę, podpis i historię uruchomienia aplikacji.",
    "T1553.004": "Dodanie zaufanego certyfikatu głównego. Porównaj wystawcę i datę instalacji z konfiguracją organizacji.",
    "T1557": "Podejrzenie ingerencji w komunikację. Porównaj konfigurację sieci, certyfikaty i dzienniki połączeń.",
    "T1564.001": "Ukryty plik lub katalog. Ustal właściciela, datę powstania i procesy korzystające z obiektu.",
    "T1574.004": "Podejrzana biblioteka dynamiczna macOS. Porównaj lokalizację i podpis z wersją dostawcy aplikacji.",
    "T1574.006": "Ślad zmiany środowiska konsolidatora dynamicznego. Sprawdź konfigurację procesu i załadowane biblioteki.",
}


def tooltip(value: str) -> str:
    ids = list(dict.fromkeys(re.findall(r"\bT[0-9]{4}(?:\.[0-9]{3})?\b", value.upper())))
    if not ids:
        return ""
    catalogue = attack_catalogue()
    blocks = []
    for tid in ids[:8]:
        entry = catalogue.get(tid)
        entry = entry if isinstance(entry, dict) else {}
        name, tactics = TECHNIQUES.get(tid, (tr("Unknown technique"), ()))
        lines = [f"{tid} — {entry.get('name') or name}"]
        for label, items in (("Tactics", entry.get("tactics") or tactics), ("Platforms", entry.get("platforms"))):
            if isinstance(items, list | tuple) and items:
                lines.append(tr(label) + " · " + ", ".join(str(item) for item in items))
        if entry.get("deprecated"):
            lines.append(tr("Deprecated technique"))
        desc = str(entry.get("description") or "")
        if language() == "pl" and tid in NOTES:
            lines.append(NOTES[tid])
        elif desc:
            lines.append(" ".join(desc.split())[:1800])
        else:
            lines.append(tr("Update attack-enterprise for the full description."))
        lines.append("https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/")
        blocks.append("<br>".join(escape(line) for line in lines))
    return "<qt>" + "<br><br>".join(blocks) + "</qt>"
