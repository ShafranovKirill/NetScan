"""Local Throne connection, startup choice and scoped cleanup."""
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QPixmap
from qfluentwidgets import PrimaryPushButton
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QMessageBox, QPushButton, QVBoxLayout, QWidget

from netscan.appearance import section
from netscan.connection_ui import capture, restore
from netscan.throne import Throne, ThroneError, find_cli


def api_listening(port):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=.15):
            return True
    except OSError:
        return False


def launch_throne():
    try:
        directory = Path(find_cli()).resolve().parent
    except ThroneError:
        return False
    for name in ('Throne.exe', 'Throne', 'throne'):
        binary = directory / name
        if binary.is_file():
            break
    else:
        return False
    if sys.platform.startswith('linux'):
        for entry in Path('/proc').iterdir():
            if entry.name.isdecimal():
                try:
                    if (entry / 'exe').samefile(binary):
                        return False
                except OSError:
                    continue
    env = os.environ.copy()
    if getattr(sys, 'frozen', False):
        if env.get('LD_LIBRARY_PATH_ORIG'):
            env['LD_LIBRARY_PATH'] = env['LD_LIBRARY_PATH_ORIG']
        else:
            env.pop('LD_LIBRARY_PATH', None)
    args = [str(binary)]
    if sys.platform.startswith('linux') and directory == Path('/opt/Throne'):
        args.append('-appdata')
        env['PATH'] = str(directory) + os.pathsep + env.get('PATH', '')
    try:
        subprocess.Popen(args, cwd=directory, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=os.name != 'nt')
    except OSError:
        return False
    return True


class ThronePage(QWidget):
    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.dialog = None
        self.offline = False
        self.checking_startup = False
        layout = QVBoxLayout(self)
        layout.setSpacing(14)
        layout.addWidget(window.heading('Throne'))
        self.status = QLabel('Проверяем подключение…')
        self.status.setWordWrap(True)
        self.status.setObjectName('routeStatus')
        layout.addWidget(self.status)
        setup, body = section('Подключение к локальному Throne')
        body.addWidget(window.routes.api_controls)
        layout.addWidget(setup)
        recovery, tools = section('Восстановление настроек')
        actions = QHBoxLayout()
        actions.addWidget(window.button('Вернуться к прежнему подключению', lambda: window.connection_panel.restore_original()))
        actions.addWidget(window.button('Убрать добавленное NetScan', self.preview_reset))
        actions.addStretch()
        tools.addLayout(actions)
        layout.addWidget(recovery)
        self.result = QLabel()
        self.result.setWordWrap(True)
        layout.addWidget(self.result)
        layout.addStretch()

    def startup(self):
        if getattr(self.window, 'closing', False):
            return
        if self.window.task_running():
            QTimer.singleShot(200, self.startup)
            return
        self.checking_startup = True
        port_field = getattr(self.window.routes, 'api_port', None)
        if port_field and not api_listening(port_field.value()):
            self.checking_startup = False
            self.status.setText('Сканирование через текущее сетевое подключение.')
            self.set_offline(True)
            return
        self.window.routes.refresh()

    def wait_for_api(self, port, deadline):
        if getattr(self.window, 'closing', False):
            return
        if api_listening(port) or time.monotonic() >= deadline:
            self.window.routes.refresh()
        else:
            QTimer.singleShot(300, lambda: self.wait_for_api(port, deadline))

    def open_connection(self):
        if self.dialog:
            self.dialog.raise_()
            return
        dialog = QDialog(self.window)
        self.dialog = dialog
        dialog.setWindowTitle('Подключение к Throne')
        dialog.setWindowModality(Qt.WindowModality.WindowModal)
        dialog.setMinimumWidth(420)
        layout = QVBoxLayout(dialog)
        logo = QLabel()
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        logo.setPixmap(QPixmap(str(Path(__file__).with_name('data') / 'brand.png')).scaled(
            140, 80, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
        layout.setContentsMargins(25, 20, 25, 22)
        layout.setSpacing(12)
        layout.addWidget(logo)
        layout.addWidget(self.window.heading('Подключить Throne'))
        guide = QLabel('В Throne откройте Settings → Integration Settings → Throne API. '
                       'Включите API для этого компьютера, нажмите Copy for scripts, затем OK.')
        guide.setWordWrap(True)
        layout.addWidget(guide)
        self.dialog_status = QLabel(self.status.text())
        self.dialog_status.setWordWrap(True)
        layout.addWidget(self.dialog_status)
        connect = PrimaryPushButton('Вставить настройки и подключить')
        connect.setObjectName('primary')
        connect.clicked.connect(self.paste)
        layout.addWidget(connect)
        layout.addWidget(self.window.button('Простое сканирование сети', dialog.reject))
        dialog.finished.connect(self.finished)
        dialog.open()

    def request_connection(self):
        port = self.window.routes.api_port.value()
        if api_listening(port):
            self.window.routes.refresh()
        elif launch_throne():
            self.status.setText('Запускаем Throne…')
            self.wait_for_api(port, time.monotonic() + 8)
        else:
            self.window.routes.refresh()

    def paste(self):
        self.window.routes.paste_api()
        self.dialog_status.setText(self.window.routes.api_state.text())

    def finished(self, result):
        self.dialog.deleteLater()
        self.dialog = None
        self.set_offline(result != QDialog.DialogCode.Accepted)

    def set_offline(self, offline):
        w = self.window
        self.offline = offline
        for index in (0, 2, 3, 4):
            item = w.nav.item(index)
            item.setHidden(offline)
            flags = item.flags()
            item.setFlags(flags & ~Qt.ItemFlag.ItemIsEnabled if offline else flags | Qt.ItemFlag.ItemIsEnabled)
        w.scan_connect.setVisible(offline)
        w.share.setVisible(not offline)
        if offline:
            w.nav.setCurrentRow(1)
        elif w.nav.currentRow() == 1:
            w.nav.setCurrentRow(0)

    def connection_changed(self, connected, message, *, needs_key=False):
        if getattr(self.window, 'closing', False):
            return
        self.status.setText(message)
        initial = self.checking_startup
        if connected or needs_key:
            self.checking_startup = False
        if connected and initial and self.window.nav.currentRow() == 0:
            self.window.pending_page = 0
        if not connected and needs_key and not self.dialog:
            self.open_connection()
        if self.dialog:
            self.dialog_status.setText(message)
            if connected:
                self.dialog.accept()
        elif connected and self.offline:
            self.set_offline(False)

    def preview_reset(self):
        w = self.window
        opts = w.routes.client_options()

        previous = w.settings.value('throne/previous', -1, type=int)
        original = json.loads(w.settings.value('connection/original', '{}'))

        def preview():
            client = Throne(*opts)
            ledger = client.owned
            before, target = ledger.restoration(original, previous)
            return before, target, ledger.plan(before, target)

        def ready(value):
            before, target, plan = value
            if not plan:
                self.result.setText('Нет подтверждённых объектов NetScan, доступных для удаления.')
                return
            names = {'routes': 'Маршрут', 'groups': 'Группа', 'profiles': 'Профиль'}
            dialog = QMessageBox(QMessageBox.Icon.Question, 'Очистка Throne',
                                 f'Удалить объекты NetScan ({len(plan)})? Список доступен в подробностях.',
                                 QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel, self)
            lines = [f'{names[kind]} · {name}' for kind, _, name in plan]
            if before != target:
                lines.insert(0, 'Сначала будет восстановлено предыдущее подключение или маршрут.')
            dialog.setDetailedText('\n'.join(lines))
            dialog.setDefaultButton(QMessageBox.StandardButton.Cancel)
            def confirmed(code):
                dialog.deleteLater()
                if code == QMessageBox.StandardButton.Yes:
                    def remove():
                        client = Throne(*opts)
                        if capture(client) != before:
                            raise ThroneError('Подключение изменилось. Проверьте список заново.')
                        actual_before, actual_target = client.owned.restoration(original, previous)
                        if (before, target) != (actual_before, actual_target):
                            raise ThroneError('Настройки изменились. Проверьте список заново.')
                        if before != target:
                            restore(client, target)
                        return client.owned.remove(plan)
                    w.run_task(remove,
                               lambda count: self.result.setText(f'Удалено объектов: {count}'), self.result.setText)
            dialog.finished.connect(confirmed)
            dialog.open()
        if not w.run_task(preview, ready, self.result.setText):
            self.result.setText('Дождитесь завершения текущей операции.')
