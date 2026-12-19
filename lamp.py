"""An always-visible, movable, DPI-aware desktop traffic light without a taskbar button."""
import ctypes

from PySide6.QtCore import QPoint, QPointF, QRectF, QTimer, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPen, QLinearGradient, QRadialGradient, QFontMetricsF
from PySide6.QtWidgets import QApplication, QMenu, QWidget

from advice import guidance

PALETTE = {"GREEN": "#60E7AC", "YELLOW": "#FFD16B", "RED": "#FF7881", "GRAY": "#CED8E5"}
LIGHTS = ("RED", "YELLOW", "GREEN")


def constrain(rect, point, size):
    return QPoint(max(rect.left(), min(point.x(), rect.right() - size.width() + 1)),
                  max(rect.top(), min(point.y(), rect.bottom() - size.height() + 1)))


class Mini(QWidget):
    def __init__(self, ui):
        super().__init__(None, Qt.WindowType.Tool | Qt.WindowType.WindowStaysOnTopHint
                         | Qt.WindowType.FramelessWindowHint | Qt.WindowType.WindowDoesNotAcceptFocus)
        self.ui = ui
        self.setWindowTitle("IP 健康监测 · 桌面信号灯")
        self.setAccessibleName("IP 健康监测桌面信号灯")
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.tiny = self.placed = self.moving = self.hovering = False
        self.press = self.anchor = None
        self.alert_text=False
        self.color = "GRAY"
        self.label, self.line, self.details = "正在启动", "等候本机报告", ""
        self.badge = 0
        self.environment = False
        self.setFixedSize(186, 66)
        self.reset_position(False)
        app = QApplication.instance()
        for screen in app.screens():
            self.track(screen)
        app.screenAdded.connect(self.track)
        app.screenRemoved.connect(self.reposition)

    def track(self, screen):
        screen.availableGeometryChanged.connect(self.reposition)
        screen.geometryChanged.connect(self.reposition)
        self.reposition()

    def reposition(self, *_):
        QTimer.singleShot(90, self, self.keep_on_screen)

    def keep_on_screen(self):
        if self.moving:
            return
        screen = QApplication.screenAt(self.geometry().center())
        if not screen:
            self.reset_position(False)
            return
        self.move(constrain(screen.availableGeometry(), self.pos(), self.size()))

    def remember(self):
        self.ui.engine.post("lamp_layout", pos=dict(x=self.x(), y=self.y(), tiny=self.tiny))

    def reset_position(self, save=True):
        area = QApplication.primaryScreen().availableGeometry()
        pos = QPoint(area.right() - self.width() - 19, area.bottom() - self.height() - 22)
        self.move(constrain(area, pos, self.size()))
        if save:
            self.remember()

    def restore(self, saved):
        if self.placed:
            return
        self.placed = True
        if saved:
            self.tiny = saved["tiny"]
            self.setFixedWidth(38 if self.tiny and not self.alert_text else 186)
            self.move(saved["x"],saved["y"])
            self.keep_on_screen()
        else:
            self.reset_position(False)

    def compact(self):
        edge = self.x() + self.width()
        self.tiny = not self.tiny
        self.setFixedWidth(38 if self.tiny and not self.alert_text else 186)
        self.move(edge - self.width(), self.y())
        self.keep_on_screen()
        self.remember()
        self.update()

    def display(self):
        self.show()
        if not self.ui.testing:
            # Explorer's initial hidden launch may consume the first ShowWindow.
            user32 = ctypes.windll.user32
            native = ctypes.c_void_p(int(self.winId()))
            if not user32.IsWindowVisible(native):
                user32.ShowWindow(native, 4)
        self.keep_on_screen()

    def render(self, model):
        a = guidance(model)
        col = model.get("colors",{}).get("tray","GRAY")
        due = len(model.get("due",[]))
        env = model.get("colors",{}).get("topology")=="YELLOW" or model.get("colors",{}).get("environment")=="YELLOW"
        tip = a.label + "  ·  " + a.line + "\n" + a.why
        if env:
            tip += "\n另有 IPv6 环境提示，详见概览。"
        if due:
            tip += f"\n{due} 项人工复核到期。"
        tip += "\n单击查看步骤，按住拖动，右键切换大小。"
        if (col,a.label,a.line,due,env,tip)==(self.color,self.label,self.line,self.badge,self.environment,self.details):
            return
        self.color,self.label,self.line,self.badge,self.environment,self.details=col,a.label,a.line,due,env,tip
        alert=bool(model.get("enhanced") and col in ("RED","YELLOW"))
        if self.alert_text!=alert:
            self.alert_text=alert
            if self.tiny:
                edge=self.x()+self.width()
                self.setFixedWidth(186 if alert else 38)
                self.move(edge-self.width(),self.y())
                self.keep_on_screen()
        self.setToolTip(tip)
        self.setAccessibleDescription(tip)
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHints(QPainter.RenderHint.Antialiasing | QPainter.RenderHint.TextAntialiasing)
        frame = QRectF(2.5,2.5,self.width()-5,self.height()-6)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(4,11,21,75))
        p.drawRoundedRect(frame.translated(0,2),16,16)
        grad = QLinearGradient(0,0,0,self.height())
        grad.setColorAt(0,QColor("#233748" if self.hovering else "#203143"))
        grad.setColorAt(1,QColor("#122333" if self.hovering else "#122032"))
        accent = QColor(PALETTE[self.color])
        p.setPen(QPen(accent if self.hovering else QColor("#4D6276"),1))
        p.setBrush(grad)
        p.drawRoundedRect(frame,15,15)
        cx=19.0 if self.tiny and not self.alert_text else 20.5
        p.setPen(QPen(QColor("#405062"),0.8))
        p.setBrush(QColor("#091523"))
        p.drawRoundedRect(QRectF(cx-10.4,7.5,20.8,50),10,10)
        for i, key in enumerate(LIGHTS):
            center = QPointF(cx,16.8+i*15.6)
            active = key==self.color
            dim = ["#522F3C","#54452F","#16463F"][i]
            data = QColor(PALETTE[key]) if active else QColor("#455465" if self.color=="GRAY" else dim)
            p.setPen(Qt.PenStyle.NoPen)
            if active:
                halo = QRadialGradient(center,10.8)
                halo.setColorAt(0,data)
                v=QColor(data)
                v.setAlpha(0)
                halo.setColorAt(1,v)
                p.setBrush(halo)
                p.drawEllipse(center,10.8,10.8)
            p.setBrush(data)
            r = 5.9 if active else 5.2
            p.drawEllipse(center,r,r)
            if active:
                p.setBrush(QColor(255,255,255,148))
                p.drawEllipse(center+QPointF(-1.45,-1.65),1.8,1.5)
            if self.color=="GRAY" and i==1:
                p.setBrush(QColor("#CED8E5"))
                p.drawEllipse(center,2.7,2.7)
        if not self.tiny or self.alert_text:
            def draw_text(text, size, bold, rect, ink):
                font = QFont("Microsoft YaHei UI")
                font.setPixelSize(size)
                font.setWeight(QFont.Weight.DemiBold if bold else QFont.Weight.Normal)
                p.setFont(font)
                p.setPen(ink)
                safe=QFontMetricsF(font).elidedText(text,Qt.TextElideMode.ElideRight,rect.width())
                p.drawText(rect,Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,safe)
            draw_text(self.label,15,True,QRectF(41,9,113,23),accent)
            draw_text(self.line,12,False,QRectF(41,33,129,21),QColor("#EDF4FB"))
            if self.environment:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QColor("#FFD16B"))
                p.drawEllipse(QPointF(143,20.5),2.7,2.7)
            if self.badge:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QColor("#FFD16B"))
                p.drawRoundedRect(QRectF(152,12,23,18),8,8)
                draw_text(str(min(self.badge,99)),11,True,QRectF(157 if self.badge>=10 else 160,11.5,18,18),QColor("#122032"))
            else:
                p.setPen(QPen(QColor("#AFBECA"),1.7,Qt.PenStyle.SolidLine,Qt.PenCapStyle.RoundCap))
                p.drawLine(QPointF(165,16),QPointF(169,20))
                p.drawLine(QPointF(169,20),QPointF(165,24))
        p.end()

    def enterEvent(self, event):
        self.hovering=True
        self.update()

    def leaveEvent(self, event):
        self.hovering=False
        self.update()

    def mousePressEvent(self,event):
        if event.button()==Qt.MouseButton.LeftButton:
            self.press=event.globalPosition().toPoint()
            self.anchor=self.pos()
            self.moving=False
            event.accept()

    def mouseMoveEvent(self,event):
        if self.press is None or not event.buttons() & Qt.MouseButton.LeftButton:
            return
        mouse=event.globalPosition().toPoint()
        change=mouse-self.press
        if not self.moving and change.manhattanLength()<QApplication.startDragDistance():
            return
        self.moving=True
        self.setCursor(Qt.CursorShape.ClosedHandCursor)
        screen=QApplication.screenAt(mouse) or self.screen()
        self.move(constrain(screen.availableGeometry(), self.anchor+change, self.size()))
        event.accept()

    def mouseReleaseEvent(self,event):
        if event.button()==Qt.MouseButton.LeftButton and self.press is not None:
            moved=self.moving
            self.press=self.anchor=None
            self.moving=False
            self.setCursor(Qt.CursorShape.PointingHandCursor)
            if moved:
                self.keep_on_screen()
                self.remember()
            else:
                self.ui.show_advice()
            event.accept()

    def contextMenuEvent(self,event):
        menu=QMenu(self)
        menu.addAction("为什么亮灯",self.ui.show_advice)
        menu.addAction("打开概览",lambda:self.ui.open_main(0))
        menu.addAction("立即核验",lambda:self.ui.engine.post("refresh"))
        menu.addAction("人工复核",lambda:self.ui.open_main(1))
        menu.addSeparator()
        menu.addAction("显示文字" if self.tiny else "只显示灯",self.compact)
        menu.addAction("回到右下角",lambda:self.reset_position())
        menu.addAction("暂时隐藏",self.ui.toggle_mini)
        menu.addAction("桌面灯设置",lambda:self.ui.open_main(3))
        menu.exec(event.globalPos())
        menu.deleteLater()
        event.accept()
