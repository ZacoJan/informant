#!/usr/bin/env python3
"""Packs PNG files into Resources/AppIcon.icns, for use on any system.

Usage: make-icon.py DIR out.icns   (DIR has 16.png, 32.png, 64.png ... 1024.png,
rendered from Resources/icon.svg at those widths)
"""
import struct
import sys

# Type codes and the pixel size each one holds.
KINDS = [(b"icp4", 16), (b"icp5", 32), (b"ic11", 32), (b"ic12", 64), (b"ic07", 128), (b"ic13", 256),
         (b"ic08", 256), (b"ic14", 512), (b"ic09", 512), (b"ic10", 1024)]

body = b""
for kind, size in KINDS:
    png = open(f"{sys.argv[1]}/{size}.png", "rb").read()
    body += kind + struct.pack(">I", len(png) + 8) + png
open(sys.argv[2], "wb").write(b"icns" + struct.pack(">I", len(body) + 8) + body)
