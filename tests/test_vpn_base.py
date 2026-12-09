import os
from types import SimpleNamespace
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication, QWidget

from netscan import chain_checks, connection_ui, native_picker

APP = QApplication.instance() or QApplication([])


@pytest.fixture
def setup(tmp_path, monkeypatch):
    window = QWidget()
    window.settings = QSettings(str(tmp_path / 'settings.ini'), QSettings.Format.IniFormat)
    window.routes = SimpleNamespace(client_options=lambda: ('127.0.0.1:9095', ''))
    window.options = lambda: None
    window.include_credentials = SimpleNamespace(isChecked=lambda: False)
    tasks = []

    def queue(work, ok, fail):
        tasks.append((work, ok))
        return True

    window.run_task = queue
    window.task_running = lambda: False
    client = SimpleNamespace(
        owned=SimpleNamespace(settings=SimpleNamespace(group=lambda: 'fixture')),
        request=lambda *_: {'groups': [
            dict(id=1, name='Локальные', subscription=False),
            dict(id=2, name='Подписка', subscription=True)]},
        profiles=lambda: [dict(id=11, group=1, name='Локальный', type='http'),
                          dict(id=21, group=2, name='Первый', type='vless'),
                          dict(id=22, group=2, name='Второй', type='trojan')])
    monkeypatch.setattr(native_picker, 'Throne', lambda *_: client)
    monkeypatch.setattr(connection_ui, 'http_profile', lambda *args, **kw: 8)
    calls = []

    def save(client, hop, node, stop):
        calls.append((hop, node))
        return 42, 'Готовый профиль'

    monkeypatch.setattr(chain_checks, 'create_xray_profile', save)
    dialog = native_picker.VpnPicker(window, '10.0.0.1:3128', window)
    dialog.show()
    APP.processEvents()

    def run_next():
        work, done = tasks.pop(0)
        done(work())

    run_next()
    yield dialog, calls, run_next
    dialog.close()
    window.close()


def test_immediate_selection_from_another_group_without_check(setup):
    dialog, calls, run_next = setup
    assert dialog.tabs.tabText(0) == 'Подписка'
    assert dialog.list.topLevelItem(0).text(1) == 'vless'
    dialog.tabs.setCurrentIndex(1)
    dialog.select.click()
    run_next()
    assert dialog.selection == (42, 'Готовый профиль', 'xray')
    assert calls == [(8, 11)]


def test_choose_while_group_check_is_active(setup, monkeypatch):
    dialog, calls, run_next = setup
    checked = []
    monkeypatch.setattr(chain_checks, 'check_xray_nodes', lambda *args: checked.append(args[2]), raising=False)
    dialog.check.click()
    dialog.list.setCurrentItem(dialog.list.topLevelItem(1))
    assert dialog.select.isEnabled()
    dialog.select.click()
    run_next()  # cancelled group check
    assert not checked
    run_next()  # queued save
    assert calls == [(8, 22)]
    assert dialog.result() == dialog.DialogCode.Accepted


def test_optional_group_check_records_each_result(setup, monkeypatch):
    dialog, _, run_next = setup
    order = []
    def check(client, hop, nodes, stop, report):
        order.extend(nodes)
        for node in nodes:
            report(node, '45 мс' if node == 21 else 'Таймаут', node == 21)
    monkeypatch.setattr(chain_checks, 'check_xray_nodes', check, raising=False)
    dialog.check.click()
    run_next()
    assert order == [21, 22]
    assert dialog.rows[21].text(2) == 'Доступен'
    assert dialog.rows[22].text(2) == 'Ошибка'
    assert dialog.rows[21].foreground(2).color() != dialog.rows[22].foreground(2).color()
    dialog.tabs.setCurrentIndex(1)
    dialog.tabs.setCurrentIndex(0)
    assert dialog.rows[21].toolTip(2) == '45 мс'


def test_check_selected_server_only(setup, monkeypatch):
    dialog, _, run_next = setup
    tested = []
    def check(client, hop, nodes, stop, report):
        tested.extend(nodes)
        report(nodes[0], '32 мс', True)
    monkeypatch.setattr(chain_checks, 'check_xray_nodes', check, raising=False)
    dialog.list.setCurrentItem(dialog.rows[22])
    dialog.check_one.click()
    run_next()
    assert tested == [22]
    assert dialog.rows[22].text(2) == 'Доступен'
    assert dialog.rows[21].text(2) == 'Не проверен'


def test_reopen_restores_chosen_subscription_and_server(setup):
    dialog, _, run_next = setup
    dialog.list.setCurrentItem(dialog.rows[22])
    dialog.select.click()
    run_next()
    reopened = native_picker.VpnPicker(dialog.window, dialog.source, dialog.window)
    reopened.show()
    APP.processEvents()
    run_next()
    assert reopened.tabs.currentIndex() == 0
    assert reopened.list.currentItem() is reopened.rows[22]
    reopened.close()


def test_reopen_restores_other_group(setup):
    dialog, _, run_next = setup
    dialog.tabs.setCurrentIndex(1)
    dialog.select.click()
    run_next()
    reopened = native_picker.VpnPicker(dialog.window, dialog.source, dialog.window)
    reopened.show()
    APP.processEvents()
    run_next()
    assert reopened.tabs.currentIndex() == 1
    assert reopened.list.currentItem() is reopened.rows[11]
    reopened.close()
