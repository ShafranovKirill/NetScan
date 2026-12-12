import os
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
from types import SimpleNamespace
from PySide6.QtWidgets import QApplication, QLabel, QListWidget, QPushButton, QWidget

from netscan.throne_page import ThronePage

APP = QApplication.instance() or QApplication([])


def test_quiet_startup_then_scan_only_and_reconnect():
    window = QWidget()
    window.routes = SimpleNamespace(api_controls=QWidget(), refresh=lambda: calls.append('check'))
    window.heading = QLabel
    window.button = lambda name, fn: QPushButton(name)
    window.task_running = lambda: False
    window.nav = QListWidget()
    window.nav.addItems(['Home', 'Scan', 'Routes', 'Subscriptions', 'Throne'])
    window.scan_connect, window.share = QPushButton(), QPushButton()
    calls = []
    page = ThronePage(window)
    page.startup()
    assert calls == ['check'] and page.dialog is None
    page.connection_changed(True, 'OK')
    assert page.dialog is None
    page.connection_changed(False, 'Нет связи')
    assert page.dialog is None
    page.connection_changed(False, 'Нужен ключ', needs_key=True)
    assert page.dialog.isVisible()
    page.dialog.reject()
    assert page.offline and window.nav.currentRow() == 1
    assert window.share.isHidden()
    page.open_connection()
    page.connection_changed(True, 'OK')
    assert not page.offline and page.dialog is None and window.nav.currentRow() == 0
    assert not window.share.isHidden()
    window.close()


def test_startup_uses_scan_only_until_user_requests_throne(monkeypatch):
    from netscan import throne_page
    calls = []
    window = QWidget()
    window.heading = QLabel
    window.button = lambda name, fn: QPushButton(name)
    window.task_running = lambda: False
    window.nav = QListWidget()
    window.nav.addItems(['Home', 'Scan', 'Routes', 'Subscriptions', 'Throne'])
    window.scan_connect, window.share = QPushButton(), QPushButton()
    window.routes = SimpleNamespace(api_controls=QWidget(), api_port=SimpleNamespace(value=lambda: 9095),
                                    refresh=lambda: calls.append('refresh'))
    page = ThronePage(window)
    checks = iter((False, False, True))
    monkeypatch.setattr(throne_page, 'api_listening', lambda port: next(checks))
    monkeypatch.setattr(throne_page, 'launch_throne', lambda: calls.append('launch') or True)
    page.startup()
    assert page.offline and window.nav.currentRow() == 1
    assert calls == [] and page.dialog is None
    page.request_connection()
    assert calls == ['launch', 'refresh'] and page.dialog is None
    page.connection_changed(True, 'OK')
    assert not page.offline
    window.close()
