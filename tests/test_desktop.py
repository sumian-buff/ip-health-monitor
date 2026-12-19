"""Hidden Qt verification, no real tray messages or production credentials."""

from conftest import *
from fakes import FakeHost
from test_engine import until, done
from engine import Engine
import os
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication
import style, window, dialogs, surface


@pytest.fixture(scope="module")
def app():
    qt = QApplication.instance() or QApplication([])
    qt.setQuitOnLastWindowClosed(False)
    style.setup(qt, False)
    return qt


def test_native_shell(tmp_path, app):
    host = FakeHost(tmp_path)
    e = Engine(tmp_path, host)
    e.start()
    ui = None
    try:
        until(lambda: e.latest)
        e.stable_at = 0
        until(lambda: e.latest.get("colors", {}).get("tray") == "GREEN", 4)
        ui = window.Window(e, testing=True)
        ui.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        ui.show()
        ui.pulse()
        assert ui.ready and "美国" in ui.model["text"][0]
        assert "未验证" in ui.model["text"][2]
        assert ADDR not in repr(ui.model)
        for dark in (True, False):
            style.setup(app, dark)
            for w, h in [(676, 474), (876, 648), (1080, 716)]:
                ui.resize(w, h)
                for idx in range(4):
                    ui.switch(idx)
                    app.processEvents()
                    assert ui.pages[idx].isVisible()
                    assert not ui.grab().isNull()
        ui.mini.render(ui.model)
        assert ui.mini.height() < 178 and ui.mini.width() <= 400
        m = dict(ui.model, guard_expires=time.monotonic() - 0.01)
        assert window.stale_model(m)["colors"]["tray"] == "GRAY"
        assert window.stale_model(ui.model, force=True)["colors"]["tray"] == "GRAY"
        assert ui.model["colors"]["tray"] == "GREEN"
        ui.switch(1)
        dlg = dialogs.Review(ui, "MUSE")
        dialogs.pick(dlg.result, "UNEXPECTED")
        dlg.country.setText("ru")
        dlg.save()
        until(lambda: bool(e.latest.get("issues")))
        ui.pulse()
        assert ui.model["colors"]["tray"] == "YELLOW" and ui.model["colors"]["route"] == "GREEN"
        assert ui.pages[1].resolve.isEnabled()
        assert ui.pages[1].rows[0]["binding"] == "UNKNOWN"
        assert len(host.requests) == 2
    finally:
        if ui:
            ui.shutdown()
            ui.app.removeNativeEventFilter(ui.natives)
            ui.deleteLater()
            app.processEvents()
        done(e)


def test_icon(app):
    for color in ("GREEN", "RED", "YELLOW", "GRAY"):
        for n in [0, 1, 12]:
            i = style.status_icon(color, True, n)
            assert len(i.availableSizes()) >= 6
            assert not i.pixmap(16, 16).isNull()
