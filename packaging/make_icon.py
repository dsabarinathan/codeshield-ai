"""Write packaging/codeshield.ico: a dark blue shield with a white check. Pure Python, no Pillow."""
import struct
import zlib
from pathlib import Path

SIZE = 256
BLUE, TEAL, WHITE = (27, 58, 107), (15, 95, 92), (255, 255, 255)


def inside_shield(x, y, margin=0.0):
    # Normalized coords 0..1. Flat top with slight curve, sides straight, then curves to a bottom point.
    u, v = x / SIZE, y / SIZE
    top = 0.10 + margin + 0.03 * ((u - 0.5) * 2) ** 2
    if v < top or v > 0.94 - margin:
        return False
    half = 0.40 - margin
    if v > 0.52:  # taper to a point
        t = (v - 0.52) / (0.94 - margin - 0.52)
        half *= max(0.0, 1 - t ** 1.6)
    return abs(u - 0.5) <= half


def near_segment(px, py, ax, ay, bx, by, width):
    dx, dy = bx - ax, by - ay
    t = max(0, min(1, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    cx, cy = ax + t * dx, ay + t * dy
    return (px - cx) ** 2 + (py - cy) ** 2 <= width ** 2


def pixel(x, y):
    # 4x supersampling for smooth edges.
    acc = [0, 0, 0, 0]
    for sx in (0.125, 0.375, 0.625, 0.875):
        for sy in (0.125, 0.375, 0.625, 0.875):
            px, py = x + sx, y + sy
            if not inside_shield(px, py):
                continue
            color = BLUE if inside_shield(px, py, 0.035) else TEAL
            if (near_segment(px, py, 78, 128, 114, 166, 13) or near_segment(px, py, 114, 166, 182, 92, 13)):
                color = WHITE
            acc[0] += color[0]; acc[1] += color[1]; acc[2] += color[2]; acc[3] += 255
    n = 16
    return bytes([acc[0] // max(1, acc[3] // 255), acc[1] // max(1, acc[3] // 255),
                  acc[2] // max(1, acc[3] // 255), acc[3] // n]) if acc[3] else b"\0\0\0\0"


def png():
    rows = b"".join(b"\0" + b"".join(pixel(x, y) for x in range(SIZE)) for y in range(SIZE))

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", SIZE, SIZE, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))


def main():
    image = png()
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", 0, 0, 0, 0, 1, 32, len(image), 6 + 16)
    target = Path(__file__).with_name("codeshield.ico")
    target.write_bytes(header + entry + image)
    target.with_suffix(".png").write_bytes(image)
    print(target)


if __name__ == "__main__":
    main()
