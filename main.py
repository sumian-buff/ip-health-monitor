"""IP 健康监测 · Windows interactive desktop entry point."""

from __future__ import annotations

import ctypes
import sys
from pathlib import Path

import localdata as ld
import style
import win32api
import win32con
from monitor import Monitor as Engine
from PySide6.QtWidgets import QApplication
from window import Window, singleton


def main():
    event = singleton()
    if event is None:
        return 0
    ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("IPHealthMonitor.Client.40")
    # No remote control command line and no WebEngine. Only --tray is meaningful.
    app = QApplication([sys.argv[0]])
    app.setApplicationName(ld.TITLE)
    app.setApplicationVersion(ld.VERSION)
    app.setQuitOnLastWindowClosed(False)
    style.setup(app)
    app.setWindowIcon(style.status_icon(brand=True))
    engine = Engine()
    ui = Window(engine, tray_start="--tray" in sys.argv[1:], session=event)

    def halted(exc_type, exc, tb):
        # Persist a bounded fault location, never exception strings, paths, request or local variables.
        try:
            frame = tb
            while frame and frame.tb_next:
                frame = frame.tb_next
            where = Path(frame.tb_frame.f_code.co_filename).name if frame else "app"
            safe = dict(
                error=exc_type.__name__, module=where, line=frame.tb_lineno if frame else 0, at=ld.now()
            )
            if engine.storage:
                ld.atomic(engine.storage.root / "ui-error.json", ld.canonical(safe))
            ui.mini.render({"error":"UI"})
            ui.tray.setIcon(style.status_icon("GRAY"))
            ui.tray.setToolTip("IP 健康监测 · 界面异常，请重新打开")
            ui.status.setText("界面更新异常，请查看本机状态。")
        except Exception:
            pass

    sys.excepthook = halted
    app.aboutToQuit.connect(lambda: engine.post("stop"))
    app.commitDataRequest.connect(lambda *_: engine.post("stop"))
    import gate
    ipc=gate.Server(engine)
    engine.start()
    ipc.start()
    code = app.exec()
    ipc.close()
    engine.post("stop")
    engine.join(13)
    event.Close()
    return code


if __name__ == "__main__":
    try:
        exit_code = main()
    except Exception as exc:
        win32api.MessageBox(
            0,
            "启动未完成，未变更系统网络设置。请检查本机权限或安装文件。\n" + type(exc).__name__,
            ld.TITLE,
            win32con.MB_OK | win32con.MB_ICONWARNING,
        )
        exit_code = 1
    raise SystemExit(exit_code)
