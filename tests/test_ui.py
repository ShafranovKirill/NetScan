import os
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
import pytest
from PySide6.QtCore import QSettings, QItemSelectionModel
from PySide6.QtWidgets import QApplication
from netscan.core import Result
from netscan import ui

APP = QApplication.instance() or QApplication([])


@pytest.fixture
def window(tmp_path, monkeypatch):
    monkeypatch.setattr(ui, 'load_credentials', lambda: ('', ''))
    monkeypatch.setattr(ui, 'load_history', lambda: [])
    monkeypatch.setattr(ui, 'local_networks', lambda: [])
    monkeypatch.setattr(ui, 'save_history', lambda results: None)
    settings = QSettings(str(tmp_path / 'test.ini'), QSettings.Format.IniFormat)
    window = ui.Window(settings=settings)
    yield window
    window.close()
    import shiboken6
    shiboken6.delete(window)
    APP.processEvents()


def test_queue_order_results_and_filter(window, tmp_path):
    window.add_text('10.0.1.1/24\n10.0.2.1/24')
    window.networks.setCurrentRow(1); window.move(-1)
    assert window.networks.item(0).text() == '10.0.2.0/24'
    window.add_result(Result('10.0.2.1:3128', '10.0.2.0/24', 'OK', google='OK', example='OK'))
    window.add_result(Result('10.0.2.2:3128', '10.0.2.0/24', 'Нужна авторизация'))
    window.only_working.setChecked(True)
    assert not window.table.isRowHidden(0)
    assert window.table.isRowHidden(1)
    window.table.selectRow(0); window.copy_address()
    assert APP.clipboard().text() == '10.0.2.1:3128'
    window.password.setText('temporary-secret'); window.save()
    window.settings.sync()
    assert 'temporary-secret' not in (tmp_path / 'test.ini').read_text()


def test_mask_and_ipv4_validation(window):
    assert window.mask.value() == 24
    assert window.port.value() == 3128
    window.mask.setValue(25); window.save()
    assert window.settings.value('mask') == 25
    window.mask.setValue(24)
    window.input.setText('192.168.10.17'); window.add_input()
    assert window.networks.item(0).text() == '192.168.10.0/24'
    window.mask.setValue(32)
    window.input.setText('192.168.10.17'); window.add_input()
    assert window.networks.item(1).text() == '192.168.10.17/32'
    for invalid in ['256.0.0.1', '192.168', '192.168.1.1/24', '01.2.3.4']:
        window.input.setText(invalid); window.add_input()
        assert window.networks.count() == 2
        assert 'четырёх' in window.input_hint.text() or 'Неверный' in window.input_hint.text()


def test_sidebar_and_default_scan(window, monkeypatch):
    assert window.pages.currentIndex() == ui.HOME
    window.nav.setCurrentRow(ui.SCAN)
    window.scan_tabs.setCurrentIndex(2)
    assert window.pages.currentIndex() == ui.SCAN
    assert window.scan_tabs.count() == 3
    assert window.scan_navigation.currentItem().text() == 'Параметры'
    calls = []
    monkeypatch.setattr(window, "launch", calls.append)
    window.start_scan()
    assert calls == [["10.133.51.0/24"]]
    assert window.worker is None


def test_socks5_mode_checks_one_address_without_recording_it(window, monkeypatch):
    calls = []

    def check(address, port, **kwargs):
        calls.append((address, port, kwargs))
        return Result(f'{address}:{port}', f'{address}/32', 'Тест пройден', google='OK', example='OK')

    def run_task(work, done, failed):
        done(work())
        return True

    monkeypatch.setattr(ui, 'check_socks5_proxy', check)
    monkeypatch.setattr(window, 'run_task', run_task)
    monkeypatch.setattr(window, 'launch', lambda *args: pytest.fail('Unexpected HTTP scan'))
    window.nav.setCurrentRow(ui.SCAN)
    window.scan_mode.setCurrentIndex(1)
    assert not window.scan_tabs.isHidden()
    assert not window.start.isHidden()
    window.scan_navigation.items['settings'].click()
    assert window.scan_tabs.currentIndex() == 2
    assert not window.socks5_panel.isHidden()
    window.socks5_address.setText('192.0.2.0/24')
    window.socks5_start.click()
    assert not calls
    window.socks5_address.setText('192.0.2.10')
    window.socks5_start.click()
    assert calls == [('192.0.2.10', 1080, {'username': '', 'password': '', 'connect_timeout': .8})]
    assert 'Тест пройден' in window.socks5_status.text()
    assert window.table.rowCount() == 0
    window.scan_mode.setCurrentIndex(0)
    assert window.socks5_panel.isHidden()


def test_socks5_scans_selected_subnets_into_results(window, monkeypatch):
    probes = []
    saved = []

    def check(address, port, **kwargs):
        probes.append((address, port, kwargs))
        if address == '192.0.2.10':
            return Result(f'{address}:{port}', '', 'Интернет проверен', google='OK', example='OK')
        return Result(f'{address}:{port}', '', 'TCP-порт открыт')

    monkeypatch.setattr('netscan.core.check_socks5_proxy', check)
    monkeypatch.setattr(ui, 'save_history', lambda results: saved.append(list(results)))
    classic = Result('192.0.2.1:3128', '192.0.2.1/32', 'Интернет проверен', google='OK', example='OK')
    window.add_result(classic)
    window.add_text('192.0.2.10\n192.0.2.11\n192.0.2.12')
    window.networks.item(0).setSelected(True)
    window.networks.item(1).setSelected(True)
    window.port.setValue(8111)
    window.username.setText('http-user')
    window.password.setText('http-test-password')
    window.nav.setCurrentRow(ui.SCAN)
    window.scan_mode.setCurrentIndex(1)
    window.scan_tabs.setCurrentIndex(1)
    window.start.click()
    assert window.worker.wait(3000)
    APP.processEvents()

    assert window.scan_tabs.currentIndex() == 0
    assert window.progress.value() == 100
    assert sorted((ip, port) for ip, port, _ in probes) == [('192.0.2.10', 1080), ('192.0.2.11', 1080)]
    assert all('username' not in options and 'password' not in options for _, _, options in probes)
    assert window.table.rowCount() == 1
    assert window.table.item(0, 0).text() == '192.0.2.10:1080'
    assert window.results[0].subnet == '192.0.2.10/32'
    assert saved == [[classic]]

    window.scan_mode.setCurrentIndex(0)
    assert window.table.item(0, 0).text() == classic.address
    window.scan_mode.setCurrentIndex(1)
    assert window.table.item(0, 0).text() == '192.0.2.10:1080'


def test_credentials_only_saved_on_explicit_choice(window, monkeypatch):
    saved = []
    monkeypatch.setattr(ui, 'save_credentials', lambda user, password: saved.append((user, password)))
    window.username.setText('test-user'); window.password.setText('test-password')
    window.save_parameters()
    assert not saved
    window.remember.setChecked(True); window.save_parameters()
    assert saved == [('test-user', 'test-password')]


def test_gui_process_exits_cleanly():
    import subprocess
    import sys
    env = {**os.environ, 'QT_QPA_PLATFORM': 'offscreen', 'NETSCAN_SMOKE_TEST': '1', 'NETSCAN_NO_CREDENTIALS': '1', 'NETSCAN_NO_HISTORY': '1'}
    process = subprocess.run([sys.executable, '-m', 'netscan'], env=env, timeout=15, capture_output=True)
    assert process.returncode == 0, process.stderr.decode(errors='replace')


def add_working(window, address, auth='Не требуется'):
    window.add_result(Result(address, '192.168.1.0/24', 'Интернет проверен', google='OK', example='OK', auth=auth))


def test_copy_all_working_and_multi_selection(window):
    add_working(window, '192.168.1.10:3128')
    add_working(window, '192.168.1.11:3128')
    window.add_result(Result('192.168.1.12:3128', '192.168.1.0/24', 'Нужна авторизация'))
    window.copy_address()
    assert APP.clipboard().text().splitlines() == ['192.168.1.10:3128', '192.168.1.11:3128']
    window.table.selectRow(0)
    window.table.selectionModel().select(window.table.model().index(1,0), QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows)
    window.copy_address()
    assert len(APP.clipboard().text().splitlines()) == 2
    assert '192.168.1.12' not in APP.clipboard().text()


def test_saved_results_load_and_clear(tmp_path, monkeypatch):
    result = Result('192.168.1.10:3128', '192.168.1.0/24', 'Интернет проверен', google='OK', example='OK')
    monkeypatch.setattr(ui, 'load_credentials', lambda: ('', ''))
    monkeypatch.setattr(ui, 'load_history', lambda: [result])
    saved = []
    monkeypatch.setattr(ui, 'save_history', lambda results: saved.append(list(results)))
    w = ui.Window(settings=QSettings(str(tmp_path / 'history.ini'), QSettings.Format.IniFormat))
    try:
        assert w.results == [result]
        assert 'Сохранённые' in w.state.text()
        w.clear_results()
        assert w.results == [] and saved == [[]]
    finally:
        w.close()
        import shiboken6
        shiboken6.delete(w)


def test_restart_remembers_view_selection_and_verified_source(window, monkeypatch):
    from netscan.source_ui import CLASSIC, SourceDialog
    import shiboken6

    monkeypatch.delenv('NETSCAN_NO_HISTORY', raising=False)
    window.add_text('192.0.2.0/24\n198.51.100.0/24\n203.0.113.0/24')
    window.networks.item(0).setSelected(True)
    window.networks.item(2).setSelected(True)
    window.primary.setEditText('198.51.100.0/24')
    window.only_working.setChecked(True)
    window.include_credentials.setChecked(False)
    window.scan_mode.setCurrentIndex(1)
    window.scan_tabs.setCurrentIndex(1)
    dialog = SourceDialog(window, CLASSIC)
    dialog.show()
    dialog.found('http', '192.0.2.3:3128')
    dialog.reject()
    window.close()
    window.settings.sync()

    result = Result('192.0.2.4:3128', '192.0.2.0/24', 'Нет ответа')
    monkeypatch.setattr(ui, 'load_history', lambda: [result])
    restored = ui.Window(settings=QSettings(window.settings.fileName(), QSettings.Format.IniFormat))
    try:
        assert restored.scan_mode.currentIndex() == restored.scan_tabs.currentIndex() == 1
        assert restored.primary.currentText() == '198.51.100.0/24'
        assert {item.text() for item in restored.networks.selectedItems()} == {'192.0.2.0/24', '203.0.113.0/24'}
        assert restored.only_working.isChecked() and not restored.include_credentials.isChecked()
        assert restored.classic_results == [result] and not restored.socks5_results
        assert restored.worker is None and restored.source_worker is None
        assert restored.connection_panel.address == CLASSIC and not restored.approved_sources
        picker = SourceDialog(restored, CLASSIC)
        picker.select_item(picker.addresses['192.0.2.3:3128'][0])
        assert picker.address == '192.0.2.3:3128'
        restored.scan_mode.setCurrentIndex(0)
        assert restored.table.isRowHidden(0)
        restored.clear_results()
        assert not restored.settings.contains('connection/last_verified_http')
    finally:
        restored.close()
        shiboken6.delete(restored)


def test_source_history_respects_opt_out(window, monkeypatch):
    from netscan.source_ui import CLASSIC, SourceDialog

    monkeypatch.setenv('NETSCAN_NO_HISTORY', '1')
    window.settings.setValue('connection/last_verified_http', '192.0.2.5:3128')
    dialog = SourceDialog(window, CLASSIC)
    dialog.show()
    assert '192.0.2.5:3128' not in dialog.addresses
    dialog.found('http', '192.0.2.3:3128')
    assert window.settings.value('connection/last_verified_http') == '192.0.2.5:3128'
    dialog.reject()


def test_hidden_selection_falls_back_to_visible_working(window):
    add_working(window, '192.168.1.10:3128')
    window.add_result(Result('192.168.1.12:3128', '192.168.1.0/24', 'Нужна авторизация'))
    window.table.selectRow(1)
    window.only_working.setChecked(True)
    window.copy_address()
    assert APP.clipboard().text() == '192.168.1.10:3128'


def test_one_scan_button_stops_and_restarts(window, monkeypatch):
    import threading

    entered = threading.Event()
    def probe(ip, subnet, options, stop):
        entered.set()
        stop.wait(timeout=2)
        return None

    monkeypatch.setattr('netscan.core.test_proxy', probe)
    window.settings.setValue('primary_network', '192.0.2.1/32')
    window.nav.setCurrentRow(ui.SCAN)
    for _ in range(2):
        entered.clear()
        window.start.click()
        assert entered.wait(1)
        assert window.start.text() == 'Остановить'
        window.start.click()
        assert not window.start.isEnabled()
        assert window.worker.wait(3000)
        APP.processEvents()
        assert window.start.isEnabled()
        assert window.start.text() == 'Начать поиск'


def wait_for_closed_window(window):
    import time
    from PySide6.QtTest import QTest

    deadline = time.monotonic() + 2
    while window.isVisible() and time.monotonic() < deadline:
        QTest.qWait(20)
    assert not window.isVisible()


def test_first_close_cancels_scan_and_closes_after_last_task(window, monkeypatch):
    from threading import Event

    entered = Event()
    release_task = Event()
    task_results = []
    def probe(ip, subnet, options, stop):
        entered.set()
        stop.wait(timeout=2)

    monkeypatch.setenv('NETSCAN_SMOKE_TEST', '1')
    monkeypatch.setattr('netscan.core.test_proxy', probe)
    window.settings.setValue('primary_network', '192.0.2.1/32')
    window.nav.setCurrentRow(ui.SCAN)
    window.show()
    window.start.click()
    assert entered.wait(1)
    assert window.run_task(lambda: release_task.wait(2), task_results.append, task_results.append)
    try:
        assert not window.close()
        assert window.worker.scanner.stop.is_set()
        assert window.worker.wait(1000)
        APP.processEvents()
        assert window.isVisible()
        assert not window.run_task(lambda: None, task_results.append, task_results.append)
        window.toggle_scan()
        assert window.worker is None
    finally:
        release_task.set()
    wait_for_closed_window(window)
    assert window.task is None and not task_results


def test_close_drains_source_and_live_status_together(window, monkeypatch):
    from threading import Event

    entered = Event()
    def probe(ip, subnet, options, stop):
        entered.set()
        stop.wait(timeout=2)

    monkeypatch.setenv('NETSCAN_SMOKE_TEST', '1')
    monkeypatch.setattr('netscan.source_checks.test_proxy', probe)
    window.nav.setCurrentRow(ui.SCAN)
    window.show()
    worker = window.source_scan_worker([('http', '192.0.2.1', 3128)], '192.0.2.0/24')
    worker.start()
    assert entered.wait(1)
    live = window.connection_panel.live
    live.status_pending = True
    assert not window.close()
    assert worker.stop.is_set() and live.stop.is_set()
    assert not live.timer.isActive() and not live.status_timer.isActive()
    assert worker.wait(1000)
    APP.processEvents()
    assert window.isVisible()
    live.status_pending = False
    wait_for_closed_window(window)
    assert window.source_worker is None


def test_home_quick_actions_use_fixed_proxy_and_priority(window, monkeypatch):
    calls = []
    monkeypatch.setattr(window, 'launch', lambda *args, **kwargs: calls.append((args, kwargs)))
    window.add_text('192.0.2.0/24')
    window.port.setValue(8111)

    window.check_classic()
    args, kwargs = calls.pop()
    assert args[0] == ['10.0.0.1/32']
    assert args[1].port == 3128
    assert kwargs['quick'] == 'classic'

    window.find_available()
    args, kwargs = calls.pop()
    assert args[0] == ['10.133.51.0/24']
    window.scan_all.setChecked(True)
    assert args[1].port == 8111
    assert kwargs['quick'] == 'first'

    window.primary.setEditText('192.0.2.42')
    window.save_parameters()
    window.find_available()
    args, _ = calls.pop()
    assert args[0] == ['192.0.2.0/24']


def test_mobile_preset_and_manual_override(window):
    window.routes.mobile.setChecked(True)
    window.routes.direct.setPlainText('cdns.yandex.ru')
    window.routes.overrides['yandex.ru'] = {'id': 42, 'name': 'Прокси'}
    policy = window.routes.policy()
    assert len(policy) > 800
    assert policy['yandex.ru'] == 42
    assert 'cdns.yandex.ru' not in policy
    assert policy['ozon.ru'] is None  # resolved to the selected HTTP source on apply


def test_edit_filtered_route_and_protect_existing_domain(window):
    routes = window.routes
    routes.overrides = {
        'first.example': {'id': -2, 'name': 'Напрямую'},
        'second.example': {'id': 42, 'name': 'Профиль'},
    }
    routes.render_rules()
    routes.search.setText('профиль')
    assert routes.rules.isRowHidden(0) and not routes.rules.isRowHidden(1)
    routes.domain.setText('first.example')
    routes.outbound.setCurrentIndex(1)
    routes.assign.click()
    assert routes.overrides['first.example']['id'] == -2
    routes.rules.selectRow(1)
    routes.edit.click()
    assert routes.domain.text() == 'second.example'
    routes.set_outbounds([])
    routes.assign.click()
    assert routes.overrides['second.example']['id'] == 42
    routes.outbound.setCurrentIndex(1)
    routes.domain.setText('first.example')
    routes.assign.click()
    assert len(routes.overrides) == 2
    routes.domain.setText('renamed.example')
    routes.assign.click()
    assert routes.overrides['renamed.example']['id'] == -1
    assert 'second.example' not in routes.overrides
    routes.search.setText('renamed')
    routes.rules.selectRow(1)
    routes.remove.click()
    assert list(routes.overrides) == ['first.example']


def test_paste_throne_settings_keeps_key_out_of_settings(window, monkeypatch):
    saved = []
    monkeypatch.setattr('netscan.routes_ui.save_throne_key', saved.append)
    monkeypatch.setattr(window, 'task_running', lambda: False)
    monkeypatch.setattr(window, 'run_task', lambda run, done, failed: done(((({'version': 'test'}, []), []), 'synthetic-key')))
    APP.clipboard().setText("export THRONE_ADDR='127.0.0.1:19095'\nexport THRONE_KEY='synthetic-key'")
    window.routes.paste_api()
    assert window.routes.client_options() == ('127.0.0.1:19095', 'synthetic-key')
    assert saved == ['synthetic-key']
    assert 'synthetic-key' not in open(window.settings.fileName(), encoding='utf-8').read()
    APP.clipboard().clear()


def test_defaults_restore_advanced_preferences(window, monkeypatch):
    from PySide6.QtWidgets import QMessageBox

    window.only_working.setChecked(True)
    window.scan_all.setChecked(True)
    window.port.setValue(8111)
    window.routes.mobile.setChecked(True)
    monkeypatch.setattr(QMessageBox, 'question', lambda *args: QMessageBox.StandardButton.Yes)
    window.reset_defaults()
    assert not window.only_working.isChecked()
    assert not window.scan_all.isChecked()
    assert window.port.value() == 3128 and window.routes.basic.isChecked()
    assert not window.routes.mobile.isChecked()


def test_chain_picker_filters_nodes_by_subscription_and_name(window, monkeypatch):
    from netscan.chain_checks import ChainDialog
    nodes = [
        ({'id': 42, 'group': 1, 'name': 'West'}, 'Campus'),
        ({'id': 43, 'group': 2, 'name': 'West'}, 'Mobile'),
        ({'id': 44, 'group': 2, 'name': 'East'}, 'Mobile'),
    ]
    monkeypatch.setattr(window, 'run_task', lambda run, done, failed: done(({1: "Campus", 2: "Mobile", 3: "Empty"}, nodes)))
    picker = ChainDialog(window, None, window, first_hop='10.0.0.1:3128')
    picker.groups.setCurrentIndex(picker.groups.findData(2))
    picker.search.setText('west')
    assert picker.visible_ids() == {43}
    picker.search.setText('unknown')
    assert not picker.start.isEnabled()
    key = 'Mobile · West (#43)'
    picker.show_row(key, '192.0.2.1', True)
    row = picker.rows[key]
    assert picker.list.item(row, 2).text() == 'Доступен'
    assert picker.list.item(row, 2).foreground().color().name() == '#77d79e'
    picker.show_row(key, 'Истекло время проверки', False)
    assert picker.list.item(row, 1).text() == 'Истекло время проверки'
    assert picker.list.item(row, 2).text() == 'Ошибка'
    assert picker.list.item(row, 2).foreground().color().name() == '#ff9898'
    picker.close()


@pytest.mark.parametrize('success', [1, 2, 3, 5, None])
def test_source_search_approved_list(window, monkeypatch, success):
    from netscan.source_ui import CLASSIC, SourceDialog

    calls = []

    def probe(host, port, scheme):
        calls.append((scheme, host, port))
        return Result(f'{host}:{port}', '', '', google='OK', example='OK' if len(calls) == success else '—')

    def http(host, subnet, options, stop):
        assert not options.username and not options.password
        return probe(host, options.port, 'http')

    monkeypatch.setattr('netscan.source_checks.test_proxy', http)
    monkeypatch.setattr('netscan.source_checks.check_socks5_proxy',
                        lambda host, port, **kwargs: probe(host, port, 'socks5'))
    window.settings.setValue('primary_network', '192.0.2.0/24')
    dialog = SourceDialog(window, CLASSIC, auto_search=True)
    dialog.show()
    APP.processEvents()
    assert dialog.worker is None
    dialog.entries.setPlainText('socks5://192.0.2.5:9999\n198.51.100.2:8111\n'
                                'http://192.0.2.3:1080\n192.0.2.3:1080')
    dialog.search.click()
    assert dialog.worker.wait(2000)
    APP.processEvents()
    expected = [('http', '192.0.2.3', 1080), ('http', '198.51.100.2', 8111), ('socks5', '192.0.2.5', 9999)]
    assert calls == (expected * 2)[:success]
    assert window.source_worker is None and dialog.search.isEnabled()
    if success in (3, None):
        assert dialog.list.count() == 0
        assert ('SOCKS5' if success else 'Ни один') in dialog.progress.text()
        dialog.reject()
    else:
        dialog.select_item(dialog.list.currentItem())
        assert dialog.address == f'{calls[-1][1]}:{calls[-1][2]}'
    assert not dialog.isVisible()


@pytest.mark.parametrize('invalid', ['', '192.0.2.0/24', 'http://user:secret@192.0.2.2:80',
                                     '192.0.2.1:0', '192.0.2.1:65536', 'example.com:3128'])
def test_source_rejects_invalid_list(window, invalid):
    from netscan.source_ui import CLASSIC, SourceDialog

    dialog = SourceDialog(window, CLASSIC)
    dialog.show()
    dialog.entries.setPlainText('192.0.2.1:3128\n' + invalid if invalid else '')
    dialog.search.click()
    assert dialog.worker is None and not window.approved_sources
    assert 'secret' not in dialog.progress.text()
    dialog.reject()


def test_source_session_repeat_cancel_and_clear(window, monkeypatch):
    from threading import Event
    from netscan.source_ui import CLASSIC, SourceDialog

    entered = Event()
    calls = []

    def probe(host, subnet, options, stop):
        calls.append(host)
        entered.set()
        stop.wait(2)

    monkeypatch.setattr('netscan.source_checks.test_proxy', probe)
    window.approved_sources = [('http', '192.0.2.1', 3128), ('http', '192.0.2.2', 3128)]
    dialog = SourceDialog(window, CLASSIC, auto_search=True)
    dialog.show()
    APP.processEvents()
    assert entered.wait(1)
    worker = dialog.worker
    dialog.reject()
    assert worker.wait(1000)
    APP.processEvents()
    assert calls == ['192.0.2.1']
    assert window.source_worker is None
    editor = SourceDialog(window, CLASSIC)
    assert '192.0.2.1' in editor.entries.toPlainText()
    editor.entries.clear()
    assert not window.approved_sources
    editor.reject()


def test_source_accepts_manual_address_immediately(window):
    from netscan.source_ui import CLASSIC, SourceDialog

    dialog = SourceDialog(window, CLASSIC)
    dialog.show()
    dialog.ip.setText('bad ip')
    dialog.confirm()
    assert dialog.error.isVisible()
    dialog.ip.setText('192.0.2.1')
    dialog.port.setValue(8111)
    dialog.confirm()
    assert dialog.result() == dialog.DialogCode.Accepted
    assert dialog.address == '192.0.2.1:8111'


def test_global_route_displays_actual_fixed_exit_and_group_override(window):
    from netscan.throne import ROUTE
    managed = dict(id=14, name=ROUTE, active=True, academic_targets=[44])
    current = {'route': managed}
    profiles = [dict(id=44, name='HTTP-выход', address='192.0.2.3:3128', type='http', group=1)]
    window.routes.snapshot_received(((current, [managed]), profiles))
    assert '192.0.2.3:3128' in window.routes.status.text()
    assert window.routes.enabled
    current['route'] = dict(id=9, name='Маршрут подписки')
    window.routes.snapshot_received(((current, [managed]), profiles))
    assert 'свой маршрут' in window.routes.status.text()


def test_port_inventory_uses_selected_subnet_and_reports_tcp_state(window, monkeypatch):
    attempted = []

    async def probe(ip, port, timeout):
        attempted.append((ip, port, timeout))
        return 'open' if port == 1111 else 'timeout'

    monkeypatch.setattr('netscan.port_inventory._connect', probe)
    window.add_text('192.0.2.10\n192.0.2.11')
    window.networks.item(1).setSelected(True)
    window.nav.setCurrentRow(ui.SCAN)
    window.scan_mode.setCurrentIndex(2)
    assert window.inventory_options.parallel.value() == 500
    window.inventory_options.ports.setText('1111, 7777')
    window.start.click()
    assert window.worker.wait(3000)
    APP.processEvents()
    assert sorted(attempted) == [('192.0.2.11', 1111, 1.), ('192.0.2.11', 7777, 1.)]
    model = window.inventory_results.model
    assert [row.status for row in model.rows] == ['open']
    assert model.counts == {'open': 1, 'timeout': 1}
    assert model.data(model.index(0, 2), 0) == 'Не проверен'
    assert 'Таймаут: 1' in window.state.text()
    assert window.start.text() == 'Начать поиск'
    assert window.worker is None

def test_manual_internet_check_tracks_source_row_and_live_filter(window, monkeypatch):
    from netscan.port_inventory import PortResult

    captured = []
    calls = []

    def probe(ip, port, **kwargs):
        calls.append((ip, port, kwargs))
        return Result(f'{ip}:{port}', '', 'SOCKS5', google='OK', example='OK')

    monkeypatch.setattr(ui, 'check_selected_proxy', probe)
    monkeypatch.setattr(window, 'run_task', lambda work, done, failed: captured.append((work, done, failed)))
    window.scan_mode.setCurrentIndex(2)
    view = window.inventory_results
    view.model.append([PortResult('192.0.2.1', 7777, 'open'), PortResult('192.0.2.2', 1080, 'open')])
    assert not calls and not view.check.isEnabled()
    view.table.selectRow(1)
    view.check.click()
    assert len(captured) == 1 and not view.check.isEnabled()
    assert view.model.data(view.model.index(1, 2), 0) == 'Проверяем…'
    view.table.selectRow(0)
    window.inventory_options.only_internet.setChecked(True)
    assert window.settings.value('inventory/only_internet', type=bool)
    assert view.proxy.rowCount() == 0
    work, done, failed = captured.pop()
    window.scan_mode.setCurrentIndex(0)
    done(work())
    window.scan_mode.setCurrentIndex(2)
    assert calls == [('192.0.2.2', 1080, {'connect_timeout': 1.0})]
    assert view.proxy.rowCount() == 1
    assert view.proxy.index(0, 0).data() == '192.0.2.2'
    assert view.proxy.index(0, 2).data() == 'Есть интернет'
    window.inventory_options.only_internet.setChecked(False)
    view.table.selectRow(0)
    view.check.click()
    work, done, failed = captured.pop()
    done(Result('192.0.2.1:7777', '', 'Проверка', google='Таймаут'))
    assert 'Таймаут' in view.proxy.index(0, 3).data()
    view.table.selectRow(0)
    view.check.click()
    work, done, failed = captured.pop()
    view.model.clear()
    view.model.append([PortResult('192.0.2.3', 7777, 'open')])
    failed('Ошибка запроса')
    assert view.proxy.index(0, 2).data() == 'Не проверен'


def test_throne_key_recovered_when_vault_unlocks(window, monkeypatch):
    from netscan import routes_ui

    monkeypatch.delenv('NETSCAN_NO_CREDENTIALS', raising=False)
    monkeypatch.delenv('THRONE_KEY', raising=False)
    monkeypatch.delenv('THRONE_KEY_FILE', raising=False)
    attempts = iter((False, True))
    authenticated = []

    def read_key():
        if not next(attempts):
            raise RuntimeError(routes_ui.THRONE_VAULT_WAIT)
        return 'synthetic-key'

    class FakeThrone:
        def __init__(self, address, key):
            authenticated.append(key)

        def snapshot(self, *, route_details):
            return {'version': 'test'}, []

        def profiles(self):
            return []

    def run_task(work, done, failed):
        try:
            result = work()
        except routes_ui.ThroneError as exc:
            failed(str(exc))
        else:
            done(result)

    monkeypatch.setattr(routes_ui, 'load_throne_key', read_key)
    monkeypatch.setattr(routes_ui, 'Throne', FakeThrone)
    monkeypatch.setattr(window, 'run_task', run_task)
    window.routes.refresh()
    assert window.routes.waiting_for_vault and window.throne_page.dialog is None
    assert authenticated == []

    window.routes.poll()
    assert window.routes.connected and not window.routes.waiting_for_vault
    assert window.routes.client_options()[1] == 'synthetic-key'
    assert authenticated == ['synthetic-key']
    assert 'synthetic-key' not in open(window.settings.fileName(), encoding='utf-8').read()


def test_saved_vpn_survives_profile_list_without_it(window, monkeypatch):
    from types import SimpleNamespace
    from netscan import connection_ui

    panel = window.connection_panel
    window.settings.setValue('connection/vpn_instance', 'test-instance')
    panel.set_chain(42, 'Saved VPN', 'xray')
    reopened = QSettings(window.settings.fileName(), QSettings.Format.IniFormat)
    assert reopened.value('connection/native_name') == 'Saved VPN'
    assert reopened.value('connection/native_id', type=int) == 42

    profiles = []
    client = SimpleNamespace(
        snapshot=lambda **kwargs: ({'state': 'stopped'}, []),
        profiles=lambda: list(profiles),
        owned=SimpleNamespace(settings=SimpleNamespace(group=lambda: 'test-instance')),
    )
    monkeypatch.setattr(connection_ui, 'Throne', lambda *args: client)
    monkeypatch.setattr(window, 'run_task', lambda run, done, failed: done(run()))
    monkeypatch.setattr(panel.live, 'refresh', lambda: None)
    panel.refresh()
    assert panel.vpn_label.text() == 'Saved VPN'
    assert not panel.vpn_available
    assert not panel.remove_vpn.isEnabled()

    profiles.append({'id': 42, 'type': 'xray', 'name': 'Saved VPN'})
    panel.refresh()
    assert panel.vpn_label.text() == 'Saved VPN'
    assert panel.vpn_available


def test_subscriptions_only_offer_list_refresh(window):
    from PySide6.QtGui import QAction
    from PySide6.QtWidgets import QPushButton

    page = window.subscriptions
    captions = {widget.text() for widget in page.findChildren(QPushButton) + page.findChildren(QAction)}
    assert 'Обновить список' in captions
    assert 'Обновить подписку' not in captions
    assert 'Обновить средствами Throne' not in captions


def test_home_shows_diagnostics_without_hover(window):
    live = window.connection_panel.live
    live.display(live.serial, ('Доступен', 'TUN\nЧерез Throne · нет ответа в срок', True, False))
    assert not live.label.isHidden()
    assert live.label.text() == 'Через Throne · нет ответа в срок'
    assert live.compare.isEnabled()


@pytest.mark.parametrize('enabled', [True, False])
def test_home_compare_uses_active_listener_and_system(window, monkeypatch, enabled):
    from netscan import home_status
    from PySide6.QtCore import QEventLoop, QTimer

    status = dict(state='running', tun=True, inbound=dict(enabled=enabled, port=2092))
    calls = []

    class LocalThrone:
        def request(self, method, path):
            assert (method, path) == ('GET', 'status')
            return status

    monkeypatch.setattr(home_status, 'Throne', lambda *args: LocalThrone())
    monkeypatch.setattr(home_status, 'check_path', lambda proxy: calls.append(proxy) or 'доступен')
    monkeypatch.setenv('NETSCAN_SMOKE_TEST', '1')
    window.show()
    live = window.connection_panel.live
    loop = QEventLoop()
    live.completed.connect(loop.quit)
    QTimer.singleShot(2000, loop.quit)
    live.compare.click()
    loop.exec()
    assert not live.busy
    assert calls == (['http://127.0.0.1:2092', None] if enabled else [None])
    assert 'Системный маршрут · доступен' in live.label.text()
    assert ('Локальный вход Throne выключен' in live.label.text()) == (not enabled)


def test_local_defaults_preserve_all_65_subnets_once(tmp_path, monkeypatch):
    from netscan import networks
    monkeypatch.setattr(networks.QStandardPaths, 'writableLocation', lambda _: str(tmp_path))
    seed = tmp_path / 'NetScan' / 'subnets.txt'
    seed.parent.mkdir()
    entries = [f'10.0.{i}.0/24' for i in reversed(range(65))]
    seed.write_text('\n'.join(entries), encoding='utf-8')
    monkeypatch.setattr(ui, 'load_credentials', lambda: ('', ''))
    monkeypatch.setattr(ui, 'load_history', lambda: [])
    monkeypatch.setattr(ui, 'save_history', lambda results: None)
    settings = QSettings(str(tmp_path / 'seed.ini'), QSettings.Format.IniFormat)
    for expected in (entries, entries[1:]):
        view = ui.Window(settings=settings)
        assert [view.networks.item(i).text() for i in range(view.networks.count())] == expected
        view.networks.takeItem(0)
        view.save()
        view.close()
        view.deleteLater()


def test_home_details_discard_changed_session(window, monkeypatch):
    from netscan import home_status
    from PySide6.QtCore import QEventLoop, QTimer
    states = iter([dict(state='running', profile=dict(id=i, name='VPN')) for i in (1, 2)])

    class Local:
        def request(self, method, path):
            assert path == 'status'
            return next(states)

    monkeypatch.setattr(home_status, 'Throne', lambda *args: Local())
    monkeypatch.setattr(home_status, 'connection_details', lambda *args: {'IP выхода профиля': '192.0.2.1'})
    monkeypatch.setenv('NETSCAN_SMOKE_TEST', '1')
    window.show()
    live = window.connection_panel.live
    loop = QEventLoop()
    live.completed.connect(loop.quit)
    QTimer.singleShot(2000, loop.quit)
    live.details.click()
    loop.exec()
    assert live.dialog.isVisible() and live.repeat.isEnabled()
    assert 'изменилось' in live.feedback.text()
    assert all(field.text() == '—' for field in live.fields.values())
    live.dialog.close()


def test_home_details_clear_when_throne_switches_after_test(window):
    from netscan.home_status import session_identity
    live = window.connection_panel.live
    live.dialog.show()
    state = dict(state='running', profile=dict(id=1, name='VPN'))
    rows = {'IP выхода профиля': '192.0.2.1'}
    live.display(0, ('', 'VPN\nДоступен', True, True, rows, session_identity(state)))
    live.display_status(live.status_epoch, state)
    assert live.fields['IP выхода профиля'].text() == '192.0.2.1'
    live.display_status(live.status_epoch, dict(state, profile=dict(id=2, name='VPN')))
    assert live.fields['IP выхода профиля'].text() == '—'
    assert not live.speed.isEnabled()
    live.dialog.close()


def test_parallel_ranges_are_visible_and_match_controls(window):
    for form, field, mode, default in (
        (window.scan_form, window.parallel, 'HTTP и SOCKS5', 12),
        (window.inventory_options.layout(), window.inventory_options.parallel, 'TCP', 500),
    ):
        limits = f'{field.minimum()}–{field.maximum()}'
        assert limits in form.labelForField(field).text()
        field.setValue(2)
        assert field.toolTip() == field.accessibleDescription()
        assert mode in field.toolTip() and limits in field.toolTip()
        assert f'По умолчанию {default}.' in field.toolTip()
