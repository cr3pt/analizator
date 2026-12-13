# FILE: scripts/macos_image/benign_data.py
"""Ordinary, benign user activity (background noise) for the scenario: deterministic, synthetic."""
import random

from model import ts

DAYS = ("2026-11-18", "2026-11-19", "2026-11-20", "2026-11-21", "2026-11-22")
SITES = [("https://www.wikipedia.org/", "Wikipedia"), ("https://pl.wikipedia.org/wiki/Kraków", "Kraków – Wikipedia"),
         ("https://github.com/", "GitHub"), ("https://github.com/python/cpython", "python/cpython"),
         ("https://docs.python.org/3/library/sqlite3.html", "sqlite3 — Python documentation"),
         ("https://developer.apple.com/documentation/", "Apple Developer Documentation"),
         ("https://support.apple.com/pl-pl/guide/mac-help/welcome/mac", "Podręcznik użytkownika Maca"),
         ("https://www.youtube.com/", "YouTube"), ("https://www.youtube.com/watch?v=synthetic01", "Kurs SQL – lekcja 1"),
         ("https://maps.example.com/route?from=Warszawa&to=Krakow", "Trasa Warszawa – Kraków"),
         ("https://www.bbc.com/news", "BBC News"), ("https://stackoverflow.com/questions/tagged/python", "Python – Stack Overflow"),
         ("https://news.ycombinator.com/", "Hacker News"), ("https://weather.example.org/warszawa", "Pogoda Warszawa"),
         ("https://shop.example.com/laptop-stand", "Podstawka pod laptopa – sklep"),
         ("https://bank.example.pl/login", "Bankowość internetowa"), ("https://mail.example.com/inbox", "Poczta – Odebrane"),
         ("https://calendar.example.com/week", "Kalendarz"), ("https://www.imdb.com/chart/top/", "Top 250 Movies"),
         ("https://translate.example.com/?sl=en&tl=pl", "Tłumacz")]
APPS = ["com.apple.Safari", "com.apple.mail", "com.apple.Notes", "com.apple.finder", "com.apple.MobileSMS",
        "com.google.Chrome", "com.microsoft.Word", "com.microsoft.Excel", "us.zoom.xos", "com.spotify.client",
        "com.apple.Terminal", "com.apple.Preview", "com.apple.iCal", "com.apple.Photos"]
CONTACTS = {"+48000000002": "Ania", "+48000000003": "Tomek", "kasia@example.com": "Kasia"}
CHATS = ["Cześć! Jak minął weekend?", "Super, byliśmy w górach.", "Spotkanie przesunięte na 14:00.", "OK, będę.",
         "Wyślesz mi prezentację?", "Już wysłałem mailem.", "Kupisz mleko po drodze?", "Jasne.",
         "Pamiętasz o urodzinach mamy w sobotę?", "Tak, mam już prezent.", "Dzięki za pomoc wczoraj!", "Nie ma sprawy :)",
         "O której jutro trening?", "18:30 jak zwykle.", "Widziałeś nowy odcinek?", "Jeszcze nie, bez spoilerów!"]
NOTES = [("Lista zadań", "Raport miesięczny, faktury, przegląd auta"), ("Przepis: pierogi", "Mąka 500 g, woda, sól, farsz ruski"),
         ("Pomysły na prezent", "Książka, słuchawki, voucher do SPA"), ("Spotkanie 21.11", "Budżet Q1, rekrutacja, onboarding"),
         ("Hasło do Wi-Fi gości", "SiecGosci / syntetyczne-haslo-123"), ("Książki do przeczytania", "Lalka, Solaris, Diuna")]
ZSH = ["ls -la", "cd ~/Projects/raport", "git status", "git pull", "python3 -m venv .venv", "source .venv/bin/activate",
       "pip install pandas", "python3 analiza.py", "git add -A", "git commit -m 'Aktualizacja raportu'", "git push",
       "brew update", "brew upgrade", "brew install wget", "open .", "top -o cpu", "df -h", "ping -c 3 example.com",
       "ssh-keygen -l -f ~/.ssh/id_ed25519.pub", "code .", "npm test", "clear", "history | tail"]
INSTALLS = [("2026-11-18 10:05:00", "Command Line Tools for Xcode", "16.0", "softwareupdated", "com.apple.pkg.CLTools_Executables"),
            ("2026-11-18 11:00:00", "Microsoft Word", "16.91", "installer", "com.microsoft.package.Microsoft_Word.app"),
            ("2026-11-18 11:05:00", "Microsoft Excel", "16.91", "installer", "com.microsoft.package.Microsoft_Excel.app"),
            ("2026-11-18 13:10:00", "Zoom", "6.3.0", "installer", "us.zoom.pkg.videomeeting"),
            ("2026-11-19 08:30:00", "XProtectPlistConfigData", "5280", "softwareupdated", "com.apple.pkg.XProtectPlistConfigData_10_15.16U4361"),
            ("2026-11-21 08:45:00", "Safari", "26.1.1", "softwareupdated", "com.apple.pkg.Safari26.1.1Auto")]


def _rng() -> random.Random:
    return random.Random(20261113)


def day_time(rng: random.Random, day: str, h0: int = 8, h1: int = 20) -> int:
    return ts(f"{day} {rng.randint(h0, h1 - 1):02d}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}")


def visits(n: int = 160, seed: int = 0) -> list[tuple[int, str, str]]:
    rng = _rng()
    rng.seed(20261113 + seed)
    return sorted((day_time(rng, rng.choice(DAYS)), *rng.choice(SITES)) for _ in range(n))


def messages() -> list[tuple[int, str, int, str]]:
    rng, out = _rng(), []
    for i, line in enumerate(CHATS * 3):
        out.append((day_time(rng, DAYS[i % len(DAYS)], 9, 22), rng.choice(list(CONTACTS)), i % 2, line))
    return sorted(out)


def notes() -> list[tuple[int, str, str]]:
    rng = _rng()
    return [(day_time(rng, rng.choice(DAYS)), title, body) for title, body in NOTES]


def app_usage(n: int = 120) -> list[tuple[str, int, int]]:
    rng = _rng()
    return sorted((rng.choice(APPS), day_time(rng, rng.choice(DAYS)), rng.randint(30, 3600)) for _ in range(n))


def zsh() -> list[tuple[int, str]]:
    rng = _rng()
    return sorted((day_time(rng, rng.choice(DAYS)), rng.choice(ZSH)) for _ in range(80))


def sudo_lines(host: str, user: str) -> list[tuple[int, str]]:
    rng, out = _rng(), []
    for cmd in ("/usr/sbin/softwareupdate -l", "/usr/bin/pmset -g", "/sbin/mount", "/usr/bin/log show --last 5m"):
        t = day_time(rng, rng.choice(DAYS))
        out.append((t, f"{host} sudo[{rng.randint(1000, 9999)}]:     {user} : TTY=ttys00{rng.randint(0, 3)} ; "
                       f"PWD=/Users/{user} ; USER=root ; COMMAND={cmd}"))
    return out
