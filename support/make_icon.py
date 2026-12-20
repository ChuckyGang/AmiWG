#!/usr/bin/env python3
"""
Make out/AmiWG.info: a Workbench tool icon (2 bitplanes, the standard
4-colour Workbench palette) with AmiWG's tooltypes, all disabled in
parentheses so users can switch them on in the Information window.

The picture (a padlock over a network line) is drawn here, no source image.

Usage: python3 support/make_icon.py [output]
"""
import os
import struct
import sys

W, H = 40, 36
DEPTH = 2
WPL = (W + 15) // 16
# 0 = grey (background), 1 = black, 2 = white, 3 = blue

TOOLTYPES = [
    "(TUNNELS=ENVARC:AmiWG/Tunnels)",
    "(CONFIG=ENVARC:AmiWG/Tunnels/home.conf)",
    "(NOWINDOW)",
    "(DONOTWAIT)",
    "(DEBUG)",
    "(NOAMISSL)",
]


def draw():
    g = [[0] * W for _ in range(H)]

    def px(x, y, c):
        if 0 <= x < W and 0 <= y < H:
            g[y][x] = c

    def rect(x0, y0, x1, y1, c):
        for y in range(y0, y1 + 1):
            for x in range(x0, x1 + 1):
                px(x, y, c)

    # network line behind the lock
    rect(1, 24, 38, 25, 1)
    rect(1, 22, 3, 27, 3)
    rect(36, 22, 38, 27, 3)

    # shackle: a thick arch
    cx, top = 20, 3
    for y in range(top, 17):
        for x in range(9, 31):
            dx = (x - cx + 0.5) / 9.5
            dy = (y - (top + 9)) / 9.0
            r = dx * dx + dy * dy if y < top + 9 else dx * dx
            if 0.55 <= r <= 1.0:
                px(x, y, 1)
    # body
    rect(7, 15, 32, 33, 1)
    rect(8, 16, 31, 32, 3)
    rect(8, 16, 31, 17, 2)            # highlight
    # keyhole
    rect(18, 21, 21, 24, 1)
    rect(19, 25, 20, 29, 1)
    return g


def invert(grid):
    swap = {0: 0, 1: 2, 2: 1, 3: 3}
    return [[swap[c] for c in row] for row in grid]


def planes(grid):
    p0, p1 = bytearray(), bytearray()
    for row in grid:
        for w in range(WPL):
            b0 = b1 = 0
            for bit in range(16):
                x = w * 16 + bit
                if x < W:
                    c = row[x]
                    if c & 1: b0 |= 0x8000 >> bit
                    if c & 2: b1 |= 0x8000 >> bit
            p0 += struct.pack(">H", b0)
            p1 += struct.pack(">H", b1)
    return bytes(p0) + bytes(p1)


def image(grid):
    return struct.pack(">hhhhhIBBI", 0, 0, W, H, DEPTH, 1, 3, 0, 0) + planes(grid)


def gadget():
    return struct.pack(">IhhHHHHHIIIIIHI",
                       0, 0, 0, W, H,
                       0x0006,          # GADGIMAGE | GADGHIMAGE
                       0x0003,          # RELVERIFY | GADGIMMEDIATE
                       0x0001,          # BOOLGADGET
                       1, 1, 0, 0, 0, 0,
                       2)               # UserData: WB_DISKREVISION (OS 2+ icon)


def build():
    grid = draw()
    out = bytearray()
    out += struct.pack(">HH", 0xE310, 1)
    out += gadget()
    out += bytes([3, 0])                 # WBTOOL
    out += struct.pack(">IIIIII", 0, 1 if TOOLTYPES else 0, 0x80000000, 0x80000000, 0, 0)
    out += struct.pack(">I", 16384)
    assert len(out) == 78
    out += image(grid)
    out += image(invert(grid))
    if TOOLTYPES:
        out += struct.pack(">I", (len(TOOLTYPES) + 1) * 4)
        for t in TOOLTYPES:
            b = t.encode("latin-1") + b"\0"
            out += struct.pack(">I", len(b)) + b
    return bytes(out)


if __name__ == "__main__":
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(root, "out", "AmiWG.info")
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    data = build()
    with open(path, "wb") as f:
        f.write(data)
    print("wrote %s (%d bytes)" % (path, len(data)))
