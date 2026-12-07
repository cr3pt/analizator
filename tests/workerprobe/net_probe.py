# FILE: tests/workerprobe/net_probe.py
"""Worker module for tests: creates a socket, which seccomp forbids under the sandbox."""
import socket

from analizator.worker.client import Channel


def main(inp, out):
    ch = Channel(inp, out)
    ch.hello("net_probe", "0")
    socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()
    ch.done()
    return 0
