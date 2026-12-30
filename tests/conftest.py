"""Shared test fixtures for the binary triage tool."""

import os
import struct
import sys

import pytest


def build_minimal_pe() -> bytes:
    """Build a tiny valid PE32 (i386) executable in memory."""
    out = bytearray()

    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    out += dos

    while len(out) < 0x80:
        out += b"\x00"

    out += b"PE\x00\x00"

    coff = struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 224, 0x0102)
    out += coff

    opt = bytearray(224)
    struct.pack_into("<H", opt, 0, 0x010B)
    struct.pack_into("<I", opt, 4, 0x1000)
    struct.pack_into("<I", opt, 16, 0x1000)
    struct.pack_into("<I", opt, 20, 0x1000)
    struct.pack_into("<I", opt, 28, 0x00400000)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x200)
    struct.pack_into("<HHHHHH", opt, 40, 4, 0, 0, 0, 4, 0)
    struct.pack_into("<I", opt, 56, 0x3000)
    struct.pack_into("<I", opt, 60, 0x200)
    struct.pack_into("<H", opt, 68, 2)
    struct.pack_into("<I", opt, 76, 0x100000)
    struct.pack_into("<I", opt, 80, 0x1000)
    struct.pack_into("<I", opt, 84, 0x100000)
    struct.pack_into("<I", opt, 88, 0x1000)
    struct.pack_into("<I", opt, 96, 16)
    out += opt

    section = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        0x1000, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020,
    )
    out += section

    while len(out) < 0x200:
        out += b"\x00"

    code = bytearray(0x200)
    code[0] = 0xC3
    out += code

    return bytes(out)


@pytest.fixture
def minimal_pe(tmp_path):
    p = tmp_path / "test.exe"
    p.write_bytes(build_minimal_pe())
    return str(p)


@pytest.fixture
def elf_binary():
    # Use the Python interpreter itself: a guaranteed ELF binary on Linux,
    # with no compiler dependency.
    return sys.executable


@pytest.fixture
def unknown_binary(tmp_path):
    p = tmp_path / "random.bin"
    p.write_bytes(os.urandom(256))
    return str(p)
