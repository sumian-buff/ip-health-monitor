"""Build a multi-size Windows icon from the same original vector mark as the UI."""

import struct
from pathlib import Path

import style
from PySide6.QtCore import QBuffer, QIODevice
from PySide6.QtWidgets import QApplication


def create(path):
    _app = QApplication.instance() or QApplication([])
    sizes = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256]
    header = bytearray(struct.pack("<HHH", 0, 1, len(sizes)))
    body = bytearray()
    for n in sizes:
        image = style.status_pix(size=n, brand=True)
        buf = QBuffer()
        buf.open(QIODevice.OpenModeFlag.WriteOnly)
        if not image.save(buf, "PNG"):
            raise OSError("PNG")
        data = bytes(buf.data())
        header.extend(
            struct.pack(
                "<BBBBHHII", n % 256, n % 256, 0, 0, 1, 32, len(data), 6 + 16 * len(sizes) + len(body)
            )
        )
        body.extend(data)
    path.write_bytes(header + body)


if __name__ == "__main__":
    create(Path(__file__).with_name("iphealth.ico"))
