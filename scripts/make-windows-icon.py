"""Build Platforms/Windows/src/Router.App/Router.ico from Resources/Router.icns (macOS, sips).

Sizes up to 48 px are 32-bit DIBs, which every Windows API reads; 256 px is PNG.
"""
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / 'Resources/Router.icns'
TARGET = ROOT / 'Platforms/Windows/src/Router.App/Router.ico'
SIZES = (16, 20, 24, 32, 40, 48, 64, 256)


def png(size, folder):
    out = Path(folder) / f'{size}.png'
    subprocess.run(['/usr/bin/sips', '-s', 'format', 'png', '-z', str(size), str(size), str(SOURCE), '--out', str(out)],
                   check=True, stdout=subprocess.DEVNULL)
    return out.read_bytes()


def rgba(data):
    """Pixels of an 8-bit RGBA or RGB, non-interlaced PNG, top row first."""
    assert data[:8] == b'\x89PNG\r\n\x1a\n'
    pos, chunks, header = 8, b'', None
    while pos < len(data):
        length, kind = struct.unpack('>I4s', data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + length]
        if kind == b'IHDR':
            header = struct.unpack('>IIBBBBB', body)
        elif kind == b'IDAT':
            chunks += body
        pos += 12 + length
    width, height, depth, color, _, _, interlace = header
    assert depth == 8 and color in (2, 6) and interlace == 0, header
    channels = 4 if color == 6 else 3
    raw, stride, rows, previous = zlib.decompress(chunks), width * channels, [], bytearray(width * channels)
    for y in range(height):
        kind, line = raw[y * (stride + 1)], bytearray(raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)])
        for x in range(stride):
            left = line[x - channels] if x >= channels else 0
            up, corner = previous[x], previous[x - channels] if x >= channels else 0
            if kind == 1:
                line[x] = (line[x] + left) & 255
            elif kind == 2:
                line[x] = (line[x] + up) & 255
            elif kind == 3:
                line[x] = (line[x] + (left + up) // 2) & 255
            elif kind == 4:
                p = left + up - corner
                pa, pb, pc = abs(p - left), abs(p - up), abs(p - corner)
                line[x] = (line[x] + (left if pa <= pb and pa <= pc else up if pb <= pc else corner)) & 255
        rows.append(bytes(line) if channels == 4 else b''.join(bytes(line[i:i + 3]) + b'\xff' for i in range(0, stride, 3)))
        previous = line
    return width, height, rows


def dib(data):
    width, height, rows = rgba(data)
    pixels = b''.join(b''.join(bytes((r[i + 2], r[i + 1], r[i], r[i + 3])) for i in range(0, len(r), 4)) for r in reversed(rows))
    mask = b'\x00' * (((width + 31) // 32) * 4 * height)
    return struct.pack('<IiiHHIIiiII', 40, width, height * 2, 1, 32, 0, len(pixels) + len(mask), 0, 0, 0, 0) + pixels + mask


def main():
    with tempfile.TemporaryDirectory() as folder:
        images = [(size, png(size, folder)) for size in SIZES]
    entries = [(size, data if size >= 256 else dib(data)) for size, data in images]
    offset = 6 + 16 * len(entries)
    head, body = struct.pack('<HHH', 0, 1, len(entries)), b''
    for size, data in entries:
        head += struct.pack('<BBBBHHII', size % 256, size % 256, 0, 0, 1, 32, len(data), offset + len(body))
        body += data
    TARGET.write_bytes(head + body)
    print(TARGET, len(head + body))


if __name__ == '__main__':
    sys.exit(main())
