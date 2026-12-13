# FILE: scripts/macos_image/artifacts_files.py
"""User data of the scenario: Messages, Notes, KnowledgeC, TCC, Finder (.DS_Store, Trash), deleted and
mismatched files."""
from pathlib import Path

import binfmt as b
from artifacts_user import cocoa, sqlite_bytes
from model import HOME, Plan, ts

T_MSG = ts("2026-11-19 18:30:00")
T_DEL = ts("2026-11-22 16:45:00")


def messages(p: Plan) -> None:
    script = """CREATE TABLE handle (ROWID INTEGER PRIMARY KEY AUTOINCREMENT UNIQUE, id TEXT NOT NULL, country TEXT,
                  service TEXT NOT NULL, uncanonicalized_id TEXT, person_centric_id TEXT);
                CREATE TABLE chat (ROWID INTEGER PRIMARY KEY AUTOINCREMENT, guid TEXT UNIQUE NOT NULL, style INTEGER,
                  state INTEGER, chat_identifier TEXT, service_name TEXT, display_name TEXT);
                CREATE TABLE message (ROWID INTEGER PRIMARY KEY AUTOINCREMENT, guid TEXT UNIQUE NOT NULL, text TEXT,
                  attributedBody BLOB, handle_id INTEGER DEFAULT 0, service TEXT, date INTEGER, date_read INTEGER,
                  date_delivered INTEGER, is_from_me INTEGER DEFAULT 0, is_read INTEGER DEFAULT 0);
                CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER, message_date INTEGER DEFAULT 0);
                CREATE TABLE attachment (ROWID INTEGER PRIMARY KEY AUTOINCREMENT, guid TEXT UNIQUE NOT NULL,
                  created_date INTEGER, filename TEXT, mime_type TEXT, transfer_name TEXT, total_bytes INTEGER);
                CREATE TABLE message_attachment_join (message_id INTEGER, attachment_id INTEGER);"""
    peer = "+48000000001"   # fictional number
    msgs = [(T_MSG, 0, "Cześć, wysłałem Ci link do aktualizacji odtwarzacza"),
            (T_MSG + 60, 1, "OK, zainstaluję jutro"),
            (T_MSG + 120, 0, "Hasło do archiwum: test1234 (syntetyczne)")]
    rows = [("INSERT INTO handle (ROWID, id, country, service) VALUES (1, ?, 'pl', 'iMessage')", (peer,)),
            ("INSERT INTO chat (ROWID, guid, style, state, chat_identifier, service_name) VALUES (1, ?, 45, 3, ?, 'iMessage')",
             (f"iMessage;-;{peer}", peer))]
    for i, (t, me, txt) in enumerate(msgs, 1):
        ns = (t - b.COCOA) * 1_000_000_000
        rows += [("INSERT INTO message (ROWID, guid, text, handle_id, service, date, date_read, is_from_me, is_read) "
                  "VALUES (?, ?, ?, 1, 'iMessage', ?, ?, ?, 1)", (i, f"MSG-{i:04d}", txt, ns, ns + 5_000_000_000, me)),
                 ("INSERT INTO chat_message_join VALUES (1, ?, ?)", (i, ns))]
    rows += [("INSERT INTO attachment VALUES (1, 'ATT-1', ?, ?, 'image/png', 'screenshot.png', 1234)",
              (T_MSG - b.COCOA, "~/Library/Messages/Attachments/ab/01/ATT-1/screenshot.png")),
             ("INSERT INTO message_attachment_join VALUES (3, 1)", ())]
    p.add(f"{HOME}/Library/Messages/chat.db", sqlite_bytes(script, rows), T_MSG + 180)
    p.add(f"{HOME}/Library/Messages/Attachments/ab/01/ATT-1/screenshot.png", b.png(seed=7), T_MSG + 120)
    p.note(f"iMessage chat.db: 3 wiadomości z {peer} (fikcyjny), 1 załącznik PNG")


def notes(p: Plan) -> None:
    t = ts("2026-11-19 20:00:00")
    script = """CREATE TABLE ZICCLOUDSYNCINGOBJECT (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZTITLE1 TEXT,
                  ZCREATIONDATE1 TIMESTAMP, ZCREATIONDATE3 TIMESTAMP, ZMODIFICATIONDATE1 TIMESTAMP, ZNOTEDATA INTEGER,
                  ZMARKEDFORDELETION INTEGER);
                CREATE TABLE ZICNOTEDATA (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZNOTE INTEGER, ZDATA BLOB);"""
    rows = [("INSERT INTO ZICNOTEDATA VALUES (1, 9, 1, ?)", (b.note_blob("Lista zakupów: mleko, chleb. VPN: vpn.example.org"),)),
            ("INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES (1, 12, 'Lista zakupów', NULL, ?, ?, 1, 0)",
             (cocoa(t), cocoa(t + 600)))]
    p.add(f"{HOME}/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite", sqlite_bytes(script, rows), t + 600)
    p.note("Notes: 1 notatka „Lista zakupów” (2026-11-19 20:00 UTC)")


def knowledgec_tcc(p: Plan) -> None:
    script = """CREATE TABLE ZSOURCE (Z_PK INTEGER PRIMARY KEY, ZBUNDLEID VARCHAR, ZSOURCEID VARCHAR);
                CREATE TABLE ZOBJECT (Z_PK INTEGER PRIMARY KEY, ZSTREAMNAME VARCHAR, ZVALUESTRING VARCHAR,
                  ZVALUEINTEGER INTEGER, ZVALUEDOUBLE FLOAT, ZSTARTDATE TIMESTAMP, ZENDDATE TIMESTAMP,
                  ZSECONDSFROMGMT INTEGER, ZCREATIONDATE TIMESTAMP, ZSOURCE INTEGER);"""
    apps = [("com.apple.Safari", "2026-11-20 10:10:00", 600), ("com.apple.Terminal", "2026-11-20 10:20:00", 300),
            ("com.google.Chrome", "2026-11-21 14:00:00", 420), ("com.apple.MobileSMS", "2026-11-19 18:29:00", 240)]
    rows = []
    for i, (app, start, dur) in enumerate(apps, 1):
        s = ts(start)
        rows.append(("INSERT INTO ZOBJECT VALUES (?, '/app/usage', ?, NULL, NULL, ?, ?, 3600, ?, NULL)",
                     (i, app, cocoa(s), cocoa(s + dur), cocoa(s + dur))))
    p.root("private/var/db/CoreDuet/Knowledge/knowledgeC.db", sqlite_bytes(script, rows), ts("2026-11-21 14:08:00"))
    tcc = """CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, client_type INTEGER NOT NULL,
               auth_value INTEGER NOT NULL, auth_reason INTEGER NOT NULL, auth_version INTEGER NOT NULL,
               csreq BLOB, policy_id INTEGER, indirect_object_identifier_type INTEGER,
               indirect_object_identifier TEXT NOT NULL DEFAULT 'UNUSED', indirect_object_code_identity BLOB,
               flags INTEGER, last_modified INTEGER NOT NULL DEFAULT (CAST(strftime('%s','now') AS INTEGER)),
               PRIMARY KEY (service, client, client_type, indirect_object_identifier));"""
    ins = "INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version, last_modified) VALUES (?,?,?,?,?,1,?)"
    sys_rows = [(ins, ("kTCCServiceSystemPolicyAllFiles", "/Users/Shared/.helper/updater", 1, 2, 4, ts("2026-11-20 10:22:00"))),
                (ins, ("kTCCServiceAccessibility", "com.helper.updater", 0, 2, 4, ts("2026-11-20 10:22:30"))),
                (ins, ("kTCCServiceSystemPolicyAllFiles", "com.apple.Terminal", 0, 2, 4, ts("2026-11-18 12:00:00")))]
    p.root("Library/Application Support/com.apple.TCC/TCC.db", sqlite_bytes(tcc, sys_rows), ts("2026-11-20 10:22:30"))
    usr_rows = [(ins, ("kTCCServiceCamera", "us.zoom.xos", 0, 2, 3, ts("2026-11-19 09:00:00"))),
                (ins, ("kTCCServiceMicrophone", "com.helper.updater", 0, 0, 3, ts("2026-11-20 10:23:00")))]
    p.add(f"{HOME}/Library/Application Support/com.apple.TCC/TCC.db", sqlite_bytes(tcc, usr_rows), ts("2026-11-20 10:23:00"))
    p.note("KnowledgeC (systemowy): 4 sesje /app/usage; TCC systemowy: Full Disk Access dla /Users/Shared/.helper/updater "
           "i Accessibility dla com.helper.updater; TCC użytkownika: kamera zoom, odmowa mikrofonu dla com.helper.updater")


def finder(p: Plan) -> None:
    t = ts("2026-11-20 11:00:00")
    p.add(f"{HOME}/Desktop/.DS_Store", b.ds_store([b.iloc("plan_projektu.pdf", 120, 80), b.iloc("zrzut.png", 240, 80)]), t)
    p.add(f"{HOME}/Desktop/plan_projektu.pdf", b.pdf("Plan projektu (syntetyczny)"), t - 3600)
    p.add(f"{HOME}/Desktop/zrzut.png", b.png(seed=3), t - 1800)
    p.add(f"{HOME}/Downloads/.DS_Store", b.ds_store([b.iloc("PlayerUpdate_2026.dmg", 60, 60), b.iloc("raport_Q3.zip", 160, 60)]), t)
    trash_t = ts("2026-11-22 09:10:00")
    p.add(f"{HOME}/.Trash/Installer_old.pkg", b"SYNTHETIC-PKG-PLACEHOLDER\n", trash_t)
    p.add(f"{HOME}/.Trash/.DS_Store", b.ds_store(b.put_back("Installer_old.pkg", f"{HOME}/Downloads/", "Installer_old.pkg")), trash_t)
    p.note("Finder: .DS_Store na Desktop i Downloads (Iloc); Kosz: Installer_old.pkg z put-back -> ~/Downloads/")


def mismatch_and_deleted(p: Plan) -> None:
    d = f"{HOME}/Documents"
    p.add(f"{d}/faktura_11_2026.pdf", b.png(seed=5), ts("2026-11-21 09:00:00"))
    p.add(f"{d}/notatki.txt", b.zip_bytes({"secret.txt": b"syntetyczne dane\n"}), ts("2026-11-21 09:05:00"))
    p.add(f"{d}/obraz.jpg", b.macho_stub(), ts("2026-11-21 09:10:00"))
    p.note("Niezgodne rozszerzenia: Documents/faktura_11_2026.pdf = PNG, notatki.txt = ZIP, obraz.jpg = Mach-O (atrapa)")
    gone = {f"{HOME}/Pictures/IMG_0001.jpg": b.jpeg("IMG_0001 synthetic"),
            f"{HOME}/Pictures/IMG_0002.jpg": b.jpeg("IMG_0002 synthetic"),
            f"{d}/umowa_poufna.pdf": b.pdf("Umowa poufna (syntetyczna)"),
            f"{d}/eksport.zip": b.zip_bytes({"dane.csv": b"id;nazwa\n1;test\n"}),
            f"{HOME}/Pictures/diagram.png": b.png(64, 64, seed=11)}
    for path, data in gone.items():
        p.add(path, data, ts("2026-11-21 12:00:00"))
        p.delete(path, T_DEL)
    p.note("Usunięte 2026-11-22 16:45 UTC (rm, nie Kosz): " + ", ".join(Path(x).name for x in gone)
           + " — dane zostają w nieprzydzielonych blokach (carving: 2 JPEG, PDF, ZIP, PNG)")
