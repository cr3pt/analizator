"""Partition table detection: GPT, APM, MBR (incl. extended). Pure Python, read-only."""
from dataclasses import dataclass
from typing import TYPE_CHECKING

from analizator.contracts.types import Partition
from analizator.partitions.apm import parse_apm
from analizator.partitions.gpt import parse_gpt
from analizator.partitions.mbr import parse_mbr

if TYPE_CHECKING:
    from analizator.contracts.protocols import ImageSource


@dataclass(frozen=True, slots=True)
class PartitionTable:
    scheme: str | None
    partitions: tuple[Partition, ...]
    warnings: tuple[str, ...] = ()


def scan(src: "ImageSource") -> PartitionTable:
    info = src.info()
    for sector in dict.fromkeys([info.sector_size, 512, 4096]):
        res = parse_gpt(src, info.size, sector)
        if res:
            return PartitionTable("gpt", tuple(res[0]), tuple(res[1]))
    res = parse_apm(src)
    if res:
        return PartitionTable("apm", tuple(res[0]), tuple(res[1]))
    res = parse_mbr(src, info.sector_size)
    if res:
        return PartitionTable("mbr", tuple(res[0]), tuple(res[1]))
    return PartitionTable(None, (), ("no partition table found",))


__all__ = ["PartitionTable", "scan"]
