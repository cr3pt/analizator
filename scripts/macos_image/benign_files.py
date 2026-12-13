# FILE: scripts/macos_image/benign_files.py
"""Benign user files and apps: documents, photos, videos, music, mail, signed apps, normal LaunchAgents."""
import plistlib
import random

import binfmt as b
from benign_data import DAYS, day_time
from model import HOME, USER, Plan, ts

APPS = [("Microsoft Word", "com.microsoft.Word", "UBF8T346G9"), ("Microsoft Excel", "com.microsoft.Excel", "UBF8T346G9"),
        ("zoom.us", "us.zoom.xos", "BJ4HAAB9B3"), ("Spotify", "com.spotify.client", "2FNC3A47ZF"),
        ("Google Chrome", "com.google.Chrome", "EQHXZ8M8AV"), ("Visual Studio Code", "com.microsoft.VSCode", "UBF8T346G9")]
DOCS = ["CV_Jan_Doe", "Raport_miesieczny_10_2026", "Raport_miesieczny_11_2026", "Umowa_najmu_wzor", "Faktura_FV_2026_11_001",
        "Plan_urlopu_2027", "Notatki_ze_spotkania", "Budzet_domowy", "Instrukcja_drukarki", "Prezentacja_Q4"]


def apps(p: Plan) -> None:
    t = ts("2026-11-18 11:00:00")
    for i, (name, ident, team) in enumerate(APPS):
        base = f"Applications/{name}.app/Contents"
        info = {"CFBundleIdentifier": ident, "CFBundleName": name, "CFBundleExecutable": name,
                "CFBundleShortVersionString": "1.0", "LSMinimumSystemVersion": "13.0"}
        p.root(f"{base}/Info.plist", plistlib.dumps(info), t + i * 300)
        p.root(f"{base}/MacOS/{name}", b.macho_signed(ident, team), t + i * 300, 0o755)
        p.root(f"{base}/_CodeSignature/CodeResources", plistlib.dumps({"files": {}, "files2": {}}), t + i * 300)
    agents = {"com.google.keystone.agent": ["/Users/jdoe/Library/Application Support/Google/GoogleUpdater/Current/"
                                            "GoogleUpdater.app/Contents/MacOS/GoogleUpdater", "--wake"],
              "com.spotify.webhelper": ["/Applications/Spotify.app/Contents/MacOS/Spotify", "--helper"]}
    for label, args in agents.items():
        job = {"Label": label, "ProgramArguments": args, "StartInterval": 3600, "RunAtLoad": False}
        p.add(f"{HOME}/Library/LaunchAgents/{label}.plist", plistlib.dumps(job), ts("2026-11-18 12:31:00"))
    zoom = {"Label": "us.zoom.ZoomDaemon", "ProgramArguments": ["/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"],
            "MachServices": {"us.zoom.ZoomDaemon": True}}
    p.root("Library/LaunchDaemons/us.zoom.ZoomDaemon.plist", plistlib.dumps(zoom), ts("2026-11-18 13:10:00"))
    p.root("Library/PrivilegedHelperTools/us.zoom.ZoomDaemon", b.macho_signed("us.zoom.ZoomDaemon", "BJ4HAAB9B3"),
           ts("2026-11-18 13:10:00"), 0o755)
    p.note("Łagodne tło: 6 podpisanych aplikacji w /Applications (Word, Excel, zoom.us, Spotify, Chrome, VS Code; "
           "Mach-O bez kodu z podpisem-atrapą), LaunchAgents Google Keystone i Spotify, LaunchDaemon Zoom")


def documents(p: Plan) -> None:
    rng = random.Random(7)
    d = f"{HOME}/Documents"
    for name in DOCS:
        t = day_time(rng, rng.choice(DAYS[:4]))
        p.add(f"{d}/{name}.pdf", b.pdf(name.replace("_", " ") + " (syntetyczny)"), t)
        p.add(f"{d}/{name}.docx", b.docx(name.replace("_", " ")), t + 60)
    rows = "\n".join(f"2026-11-{rng.randint(1, 22):02d};{rng.choice(['Biedronka', 'Orlen', 'Allegro', 'Czynsz'])};"
                     f"{rng.randint(10, 900)},{rng.randint(0, 99):02d}" for _ in range(200))
    p.add(f"{d}/Budzet_domowy.csv", "data;sklep;kwota\n" + rows + "\n", ts("2026-11-21 20:00:00"))
    p.add(f"{HOME}/Projects/raport/analiza.py", "import csv\n\nprint('analiza budzetu')\n", ts("2026-11-19 10:00:00"))
    p.add(f"{HOME}/Projects/raport/README.md", "# Raport\nSyntetyczny projekt.\n", ts("2026-11-19 10:01:00"))
    p.add(f"{HOME}/Desktop/Do zrobienia.txt", "- oddać książki\n- zadzwonić do serwisu\n", ts("2026-11-22 08:30:00"))
    p.note(f"Dokumenty: {len(DOCS)}× PDF + DOCX, Budzet_domowy.csv (200 wierszy), projekt ~/Projects/raport")


def media(p: Plan) -> None:
    rng = random.Random(11)
    for i in range(1, 61):
        t = day_time(rng, rng.choice(DAYS), 7, 21)
        p.add(f"{HOME}/Pictures/Photos Library.photoslibrary/originals/{i % 16:X}/IMG_{1000 + i}.JPG",
              b.photo(rng, rng.randint(600_000, 2_400_000), f"IMG_{1000 + i}"), t)
    for i in range(1, 4):
        p.add(f"{HOME}/Movies/Wakacje_{i}.mov", b.mov(rng, rng.randint(15, 25) << 20), ts(f"2026-11-1{8 + i} 18:00:00"))
    for i, song in enumerate(("Utwor_01", "Utwor_02", "Utwor_03", "Utwor_04", "Utwor_05"), 1):
        p.add(f"{HOME}/Music/Music/Media.localized/Music/Artysta Testowy/Album/{song}.m4a", b.m4a(rng, rng.randint(3, 6) << 20),
              ts("2026-11-18 20:00:00") + i)
    p.note("Multimedia: 60 zdjęć JPEG (0,6–2,4 MB, w Photos Library), 3 filmy .mov (15–25 MB), 5 utworów .m4a")


def mail(p: Plan) -> None:
    rng = random.Random(13)
    base = f"{HOME}/Library/Mail/V10/11111111-2222-3333-4444-555555555555/INBOX.mbox/Data/Messages"
    subjects = ["Faktura za listopad", "Potwierdzenie rezerwacji", "Newsletter: nowości", "Re: Spotkanie w czwartek",
                "Twoja paczka jest w drodze", "Zaproszenie na urodziny", "Raport do przejrzenia", "Wyciąg z konta"]
    for i, subj in enumerate(subjects * 3, 1):
        t = day_time(rng, rng.choice(DAYS))
        date = f"{DAYS[0]} 10:00:00 +0000"
        p.add(f"{base}/{100 + i}.emlx", b.emlx("kontakt@example.com", f"{USER}@example.com", subj, date,
                                                 f"Treść wiadomości {i} (syntetyczna)."), t)
    p.note("Mail: 24 wiadomości .emlx w ~/Library/Mail/V10/.../INBOX.mbox (do wyszukiwania pełnotekstowego)")


def finder_extra(p: Plan) -> None:
    t = ts("2026-11-22 08:31:00")
    p.add(f"{HOME}/Documents/.DS_Store", b.ds_store([b.iloc(f"{n}.pdf", 50 + 90 * (i % 5), 60 + 90 * (i // 5))
                                                     for i, n in enumerate(sorted(DOCS))]), t)
    trash_t = ts("2026-11-21 21:00:00")
    p.add(f"{HOME}/.Trash/stary_szkic.docx", b.docx("stary szkic"), trash_t)
    p.note("Finder: .DS_Store w Documents (10 plików); Kosz: stary_szkic.docx (łagodny) obok Installer_old.pkg")
