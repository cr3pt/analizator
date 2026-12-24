"""Coalesce recorded sector numbers without inferring any unrecorded locations."""

MAX_BAD_LOGGED = 10_000


def sector_runs(sectors: list[int]) -> list[tuple[int, int]]:
    """Return ordered (zero-based start sector, sector count) pairs."""
    out: list[list[int]] = []
    for sector in sorted(set(sectors)):
        if out and out[-1][0] + out[-1][1] == sector:
            out[-1][1] += 1
        else:
            out.append([sector, 1])
    return [(start, count) for start, count in out]
