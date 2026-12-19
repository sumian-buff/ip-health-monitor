"""Compact native Qt components and scalable, high-contrast status marks."""

from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import (
    QColor,
    QFont,
    QIcon,
    QPainter,
    QPen,
    QPixmap,
    QPolygonF,
)
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
)

LIGHT = dict(
    bg="#f3f6f9",
    paper="#ffffff",
    shade="#f6f8fa",
    line="#dde4ea",
    ink="#162c3b",
    muted="#566b7b",
    faint="#728696",
    brand="#066858",
    onbrand="#ffffff",
    hover="#eaf1f4",
    selected="#def2ec",
    shadow="#bfcdd5",
    GREEN=("#056553", "#e4f5ed", "#0a946f"),
    YELLOW=("#875000", "#fff1d8", "#ce840b"),
    RED=("#ae273b", "#ffebed", "#d54657"),
    GRAY=("#455e72", "#eaf0f5", "#758ca0"),
)
DARK = dict(
    bg="#111b22",
    paper="#192630",
    shade="#20303a",
    line="#30424e",
    ink="#f1f6fb",
    muted="#b1c3d0",
    faint="#94aaba",
    brand="#69d6b8",
    onbrand="#0c352c",
    hover="#273f4b",
    selected="#1a423d",
    shadow="#102029",
    GREEN=("#88dfc4", "#163d35", "#32c69e"),
    YELLOW=("#f8c36f", "#49371f", "#f0ae42"),
    RED=("#ff9aa6", "#4b2833", "#f46d7f"),
    GRAY=("#cad9e4", "#273a49", "#94acbf"),
)
P = dict(LIGHT)
ICONS = {
    "check": "\ue73e",
    "refresh": "\ue72c",
    "history": "\ue81c",
    "settings": "\ue713",
    "dashboard": "\ue9d9",
    "review": "\ue8a1",
    "down": "\ue70d",
    "right": "\ue76c",
    "back": "\ue72b",
    "open": "\ue8a7",
    "pin": "\ue718",
    "eye": "\ue7b3",
    "more": "\ue712",
    "close": "\ue8bb",
    "plus": "\ue710",
    "lock": "\ue72e",
    "download": "\ue896",
    "shield": "\ue83d",
    "clock": "\ue823",
    "account": "\ue77b",
    "hardware": "\ue968",
    "warning": "\ue7ba",
    "info": "\ue946",
    "globe": "\ue774",
    "terminal": "\ue756",
    "help": "\ue897",
}


def setup(app, dark=None):
    if dark is None:
        dark = app.styleHints().colorScheme() == Qt.ColorScheme.Dark
    P.update(DARK if dark else LIGHT)
    f = QFont("Microsoft YaHei UI")
    f.setPixelSize(14)
    app.setFont(f)
    app.setStyleSheet(
        """
    QWidget {color:%(ink)s; font-family:'Microsoft YaHei UI'; font-size:14px; selection-background-color:%(brand)s;selection-color:%(onbrand)s;}
    QMainWindow, QDialog, QWidget#root, QWidget#page {background:%(bg)s;}
    QWidget#paper,QFrame#card {background:%(paper)s;}
    QFrame#card {border:1px solid %(line)s;border-radius:15px;}
    QFrame#sub {background:%(shade)s;border-radius:10px;}
    QFrame#divider {background:%(line)s;border:none;}
    QLabel {background:transparent;border:none;}
    QLabel[role=brand] {font-weight:700;font-size:16px;}
    QLabel[role=title] {font-size:20px;font-weight:700;}
    QLabel[role=hero] {font-size:23px;font-weight:700;}
    QLabel[role=lead] {font-size:16px;font-weight:600;}
    QLabel[role=strong] {font-weight:600;}
    QLabel[role=muted] {color:%(muted)s;font-size:13px;}
    QLabel[role=tiny] {color:%(muted)s;font-size:12px;}
    QLabel[role=mono] {font-family:'Consolas';font-size:15px;font-weight:600;}
    QLabel[role=accent] {color:%(brand)s;font-weight:600;}
    QPushButton,QToolButton {background:%(paper)s;color:%(ink)s;border:1px solid %(line)s;border-radius:8px;padding:7px 13px;min-height:19px;}
    QPushButton:hover,QToolButton:hover {background:%(hover)s;border:1px solid %(shadow)s;}
    QPushButton:pressed {background:%(selected)s;}
    QPushButton:disabled {color:%(faint)s;background:%(shade)s;}
    QPushButton[role=main] {background:%(brand)s;color:%(onbrand)s;border:1px solid %(brand)s;font-weight:600;}
    QPushButton[role=main]:hover {border:1px solid %(ink)s;}
    QPushButton[role=main]:disabled {background:%(hover)s;color:%(muted)s;border:1px solid %(line)s;}
    QPushButton[role=nav] {background:transparent;font-size:14px;color:%(muted)s;padding:6px 12px;border:1px solid transparent;}
    QPushButton[role=nav]:checked {background:%(selected)s;color:%(brand)s;font-weight:600;}
    QPushButton[role=flat], QPushButton[role=link] {background:transparent;border:1px solid transparent;padding:4px 7px;}
    QPushButton[role=link] {color:%(brand)s;font-size:13px;font-weight:600;}
    QPushButton[role=nav]:hover,QPushButton[role=flat]:hover,QPushButton[role=link]:hover {background:%(hover)s;}
    QPushButton:focus,QToolButton:focus,QComboBox:focus,QLineEdit:focus,QSpinBox:focus,QTextEdit:focus,QPlainTextEdit:focus,QCheckBox:focus {border:1px solid %(brand)s;}
    QLineEdit,QComboBox,QSpinBox,QPlainTextEdit,QTextEdit {background:%(paper)s;border:1px solid %(shadow)s;
       min-height:21px;padding:6px 9px;border-radius:7px;}
    QComboBox {padding-right:18px;}
    QComboBox QAbstractItemView {background:%(paper)s;border:1px solid %(line)s;outline:none;padding:3px;selection-background-color:%(selected)s;selection-color:%(brand)s;}
    QCheckBox {spacing:8px;padding:3px 0px;border:1px solid transparent;}
    QCheckBox::indicator {width:17px;height:17px;}
    QTableWidget,QListWidget {background:%(paper)s;color:%(ink)s;border:none;gridline-color:%(line)s;outline:none;alternate-background-color:%(shade)s;selection-background-color:%(selected)s;selection-color:%(brand)s;}
    QTableWidget::item {border:none;border-bottom:1px solid %(line)s;padding:5px 8px;}
    QHeaderView::section {background:%(shade)s;color:%(muted)s;font-weight:500;font-size:13px;text-align:left;border:none;padding:7px 8px;}
    QHeaderView {background:%(shade)s;}
    QScrollArea {border:0;background:transparent;}
    QScrollArea>QWidget>QWidget {background:transparent;}
    QScrollBar:vertical {background:transparent;width:10px;margin:2px 0;}
    QScrollBar::handle:vertical {background:%(shadow)s;border-radius:4px;min-height:30px;}
    QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical {height:0;}
    QScrollBar::add-page:vertical,QScrollBar::sub-page:vertical {background:transparent;}
    QMenu {background:%(paper)s;border:1px solid %(line)s;padding:5px;}
    QMenu::item {padding:8px 22px 8px 16px;border-radius:5px;}
    QMenu::item:selected {background:%(selected)s;color:%(brand)s;}
    QMenu::separator {height:1px;background:%(line)s;margin:4px 6px;}
    QToolTip {background:%(paper)s;color:%(ink)s;border:1px solid %(line)s;padding:5px;}
    """
        % P
    )


def icon_glyph(name, color=None, size=17):
    pix = QPixmap(size * 2, size * 2)
    pix.fill(Qt.GlobalColor.transparent)
    pix.setDevicePixelRatio(2)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
    font = QFont("Segoe Fluent Icons")
    font.setPixelSize(size - 1)
    p.setFont(font)
    p.setPen(QColor(color or P["muted"]))
    p.drawText(QRectF(0, 0, size, size), Qt.AlignmentFlag.AlignCenter, ICONS[name])
    p.end()
    return QIcon(pix)


def status_pix(color="GREEN", size=64, corner=False, due=0, brand=False):
    pix = QPixmap(size, size)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.scale(size / 64, size / 64)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#056957" if brand else P[color][2]))
    if brand:
        p.drawRoundedRect(QRectF(2, 2, 60, 60), 17, 17)
    else:
        p.drawEllipse(QRectF(2, 2, 60, 60))
    p.setPen(
        QPen(
            QColor("#ffffff"),
            6 if brand else 7,
            Qt.PenStyle.SolidLine,
            Qt.PenCapStyle.RoundCap,
            Qt.PenJoinStyle.RoundJoin,
        )
    )
    if brand:
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawArc(QRectF(14, 14, 36, 36), 65 * 16, 295 * 16)
        p.drawLine(32, 32, 47, 17)
        p.drawEllipse(QPointF(32, 32), 3.0, 3.0)
    elif color == "GREEN":
        p.drawPolyline(QPolygonF([QPointF(16, 32), QPointF(27, 43), QPointF(48, 21)]))
    elif color == "GRAY":
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawEllipse(QRectF(14, 14, 36, 36))
        p.drawLine(32, 22, 32, 33)
        p.drawLine(32, 33, 39, 37)
    elif color == "YELLOW":
        p.drawLine(32, 15, 32, 33)
        p.drawPoint(32, 45)
    else:
        p.drawLine(20, 20, 43, 43)
        p.drawLine(43, 20, 20, 43)
    if corner or due:
        z = 30 if due else 19
        p.setBrush(QColor("#ffc65c"))
        p.setPen(QPen(QColor("#273640"), 2))
        p.drawEllipse(QRectF(63 - z, 63 - z, z, z))
        if due:
            f = QFont("Segoe UI")
            f.setPixelSize(24)
            f.setBold(True)
            p.setFont(f)
            p.drawText(
                QRectF(63 - z, 62 - z, z, z), Qt.AlignmentFlag.AlignCenter, str(due) if due < 10 else "+"
            )
    p.end()
    return pix


def status_icon(color="GREEN", corner=False, due=0, brand=False):
    icon = QIcon()
    for size in [16, 20, 24, 32, 40, 48, 64, 128]:
        icon.addPixmap(status_pix(color, size, corner, due, brand))
    return icon


def box(parent=None, vertical=True, pad=0, gap=8):
    b = (QVBoxLayout if vertical else QHBoxLayout)(parent)
    b.setContentsMargins(*((pad,) * 4 if type(pad) is int else pad))
    b.setSpacing(gap)
    return b


def row(parent=None, pad=0, gap=8):
    return box(parent, False, pad, gap)


def card(pad=18, gap=9, sub=False):
    f = QFrame()
    f.setObjectName("sub" if sub else "card")
    return f, box(f, pad=pad, gap=gap)


def lab(text="", role="", wrap=False):
    w = QLabel(text)
    w.setTextFormat(Qt.TextFormat.PlainText)
    if role:
        w.setProperty("role", role)
    w.setWordWrap(wrap)
    if wrap:
        w.setMinimumWidth(1)
    return w


def btn(text, slot, role="", icon=None):
    b = QPushButton(text)
    b.setCursor(Qt.CursorShape.PointingHandCursor)
    if role:
        b.setProperty("role", role)
    if icon:
        b.setProperty("glyph", icon)
        b.setIcon(
            icon_glyph(
                icon, P["onbrand"] if role == "main" else P["brand"] if role == "link" else P["muted"]
            )
        )
    b.clicked.connect(lambda _=False: slot())
    b.setAutoDefault(False)
    return b


def badge(widget, text, color):
    fg, bg, _ = P[color]
    widget.setText(text)
    widget.setStyleSheet(
        f"background:{bg};color:{fg};border-radius:8px;font-weight:600;font-size:13px;padding:5px 10px;"
    )
    widget.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)


def divider():
    line = QFrame()
    line.setObjectName("divider")
    line.setFixedHeight(1)
    return line


def scroll(w):
    s = QScrollArea()
    s.setWidget(w)
    s.setWidgetResizable(True)
    s.setFrameShape(QFrame.Shape.NoFrame)
    s.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    return s
