# FILE: src/analizator/preview/mysql_charsets.py
"""MySQL / MariaDB collation id -> character set (T-061a).

Generated from information_schema.COLLATIONS of MySQL 8.0.46 and MariaDB 10.11.14 (the ids agree);
name: (Python codec, mbminlen, mbmaxlen, collation ids). An empty codec = binary.
"""
from functools import cache

CHARSETS: dict[str, tuple[str, int, int, str]] = {
    "utf8mb4": ("utf-8", 1, 4, "45-46,224-247,255-271,273-275,277-294,296-298,300,303-323,608-610,1069-1070,1248,1270"),
    "utf8mb3": ("utf-8", 1, 3, "33,76,83,192-215,223,576-578,1057,1107,1216,1238"),
    "ucs2": ("utf-16-be", 2, 2, "35,90,128-151,159,640-642,1059,1114,1152,1174"),
    "utf16": ("utf-16-be", 2, 4, "54-55,101-124,672-674,1078-1079,1125,1147"),
    "utf32": ("utf-32-be", 4, 4, "60-61,160-183,736-738,1084-1085,1184,1206"),
    "latin1": ("cp1252", 1, 1, "5,8,15,31,47-49,94,1032,1071"),
    "latin2": ("iso8859_2", 1, 1, "2,9,21,27,77,1033,1101"),
    "cp1251": ("cp1251", 1, 1, "14,23,50-52,1074-1075"),
    "cp1250": ("cp1250", 1, 1, "26,34,44,66,99,1050,1090"),
    "latin7": ("iso8859_13", 1, 1, "20,41-42,79,1065,1103"),
    "cp1257": ("cp1257", 1, 1, "29,58-59,1082-1083"),
    "big5": ("big5", 1, 2, "1,84,1025,1108"),
    "dec8": ("latin_1", 1, 1, "3,69,1027,1093"),
    "cp850": ("cp850", 1, 1, "4,80,1028,1104"),
    "hp8": ("latin_1", 1, 1, "6,72,1030,1096"),
    "koi8r": ("koi8_r", 1, 1, "7,74,1031,1098"),
    "swe7": ("ascii", 1, 1, "10,82,1034,1106"),
    "ascii": ("ascii", 1, 1, "11,65,1035,1089"),
    "ujis": ("euc_jp", 1, 3, "12,91,1036,1115"),
    "sjis": ("shift_jis", 1, 2, "13,88,1037,1112"),
    "hebrew": ("iso8859_8", 1, 1, "16,71,1040,1095"),
    "tis620": ("tis_620", 1, 1, "18,89,1042,1113"),
    "euckr": ("euc_kr", 1, 2, "19,85,1043,1109"),
    "koi8u": ("koi8_u", 1, 1, "22,75,1046,1099"),
    "gb2312": ("gb2312", 1, 2, "24,86,1048,1110"),
    "greek": ("iso8859_7", 1, 1, "25,70,1049,1094"),
    "gbk": ("gbk", 1, 2, "28,87,1052,1111"),
    "latin5": ("iso8859_9", 1, 1, "30,78,1054,1102"),
    "armscii8": ("latin_1", 1, 1, "32,64,1056,1088"),
    "cp866": ("cp866", 1, 1, "36,68,1060,1092"),
    "keybcs2": ("latin_1", 1, 1, "37,73,1061,1097"),
    "macce": ("mac_latin2", 1, 1, "38,43,1062,1067"),
    "macroman": ("mac_roman", 1, 1, "39,53,1063,1077"),
    "cp852": ("cp852", 1, 1, "40,81,1064,1105"),
    "utf16le": ("utf-16-le", 2, 4, "56,62,1080,1086"),
    "cp1256": ("cp1256", 1, 1, "57,67,1081,1091"),
    "geostd8": ("latin_1", 1, 1, "92-93,1116-1117"),
    "cp932": ("cp932", 1, 2, "95-96,1119-1120"),
    "eucjpms": ("euc_jp", 1, 3, "97-98,1121-1122"),
    "gb18030": ("gb18030", 1, 4, "248-250"),
    "binary": ("", 1, 1, "63"),
}


@cache
def _ids() -> dict[int, str]:
    out: dict[int, str] = {}
    for name, (_codec, _mn, _mx, ids) in CHARSETS.items():
        for part in ids.split(","):
            lo, _, hi = part.partition("-")
            for i in range(int(lo), int(hi or lo) + 1):
                out[i] = name
    return out


def charset(collation_id: int) -> str:
    return _ids().get(collation_id, "binary" if collation_id == 63 else "utf8mb4")


def codec(name: str) -> str:
    return CHARSETS.get(name, ("utf-8", 1, 4, ""))[0]


def width(name: str) -> tuple[int, int]:
    _c, mn, mx, _i = CHARSETS.get(name, ("utf-8", 1, 4, ""))
    return mn, mx
