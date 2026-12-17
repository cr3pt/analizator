"""Text-only CLI output. Keep structured records intact for machine consumers."""


def printable(s: str) -> str:
    """Neutralise terminal control sequences coming from hostile file names."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in s)


def print_row(*fields: object) -> None:
    print("\t".join(printable(str(field)) for field in fields))
