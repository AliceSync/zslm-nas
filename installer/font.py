#!/usr/bin/env python3
"""Subset the installed Noto Sans CJK SC into alpha masks for the framebuffer."""
import struct
import sys
from pathlib import Path

from PIL import ImageFont

base = Path(__file__).resolve().parents[1]
font_path = "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"
letters = set(map(chr, range(32, 127))) | set("—·，。…：℃！／（）×→←√●✓•")
for source in (base / "cmd" / "installer").glob("*.go"):
    letters.update(c for c in source.read_text(encoding="utf-8") if c.isprintable())

with Path(sys.argv[1]).open("xb") as output:
    output.write(b"ZSLMFONT1")
    for size in (15, 17, 20, 26, 34, 42):
        font = ImageFont.truetype(font_path, size, index=2)
        assert "SC" in font.getname()[0]
        chars = set(letters)
        if size == 17:
            # Common Chinese SSIDs. Use escaped Unicode for other glyphs.
            for a in range(0xb0, 0xf8):
                for b in range(0xa1, 0xff):
                    chars.update(bytes([a, b]).decode("gb2312", errors="ignore"))
        for c in sorted(chars):
            mask, (x, y) = font.getmask2(c, "L", anchor="ls")
            advance = round(font.getlength(c))
            blob = bytes(mask)
            output.write(struct.pack("<IBBbbBB", ord(c), size, advance, x, y, *mask.size))
            output.write(blob)
