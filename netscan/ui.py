from __future__ import annotations
import csv
import os
import ipaddress
import sys
from dataclasses import asdict
from pathlib import Path
from PySide6.QtCore import Qt, QSettings, QThread, Signal, QTimer, QRegularExpression
from PySide6.QtGui import QColor, QIcon, QRegularExpressionValidator, QPalette
from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QLabel, QPushButton,
    QLineEdit, QListWidget, QAbstractItemView, QTableWidget, QTableWidgetItem,
    QVBoxLayout, QHBoxLayout, QFormLayout, QSpinBox, QDoubleSpinBox, QSplitter,
    QGroupBox, QFileDialog, QMessageBox, QProgressBar, QHeaderView, QCheckBox, QStackedWidget, QFrame, QMenu, QComboBox, QScrollArea)
from netscan.core import (Options, Scanner, Result, normalize_networks, host_count, MAX_HOSTS,
                          proxy_download_speed)
from netscan.networks import DEFAULT_PRIMARY, local_networks, prioritize
from netscan.routes_ui import RoutesPage
from netscan.subscriptions import SubscriptionsPage
from netscan.connection_ui import ConnectionPanel
from netscan.throne import Throne, ThroneError
from netscan import __version__
from netscan.preferences import load_credentials, save_credentials
from netscan.sharing import make_links, make_throne_links, write_links
from netscan.history import load_history, save_history


class Worker(QThread):
    result = Signal(object)
    progress = Signal(int, int, str)
    summary = Signal(str)

    def __init__(self, scanner, networks):
        super().__init__()
        self.scanner, self.networks = scanner, networks

    def run(self):
        try:
            message = self.scanner.run(self.networks, self.result.emit, self.progress.emit)
        except Exception:
            message = 'Ошибка проверки. Проверьте параметры и повторите запуск.'
        finally:
            self.scanner.options.username = ''
            self.scanner.options.password = ''
        self.summary.emit(message)


class Task(QThread):
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, work, parent):
        super().__init__(parent)
        self.work = work

    def run(self):
        try:
            self.succeeded.emit(self.work())
        except ThroneError as exc:
            self.failed.emit(str(exc))
        except Exception:
            self.failed.emit('Операция не завершена. Проверьте подключение и повторите.')
        finally:
            self.work = None


HOME, SCAN, SUBNETS, ROUTES, SUBSCRIPTIONS, SETTINGS = range(6)


class Window(QMainWindow):
    throne_previous = Signal(int)

    def __init__(self, settings=None):
        super().__init__()
        self.setWindowTitle('NetScan')
        self.resize(1180, 760)
        self.setMinimumSize(1000, 680)
        self.settings = settings if settings is not None else QSettings('NetScan', 'NetScan')
        self.worker = None
        self.task = None
        self.task_callbacks = None
        self.pending_page = None
        self.quick = ''
        self.quick_result = None
        self.throne_previous.connect(self.save_previous_route)
        self.results = []
        self.last_summary = ''
        icon_root = Path(getattr(sys, '_MEIPASS', Path(__file__).parent.parent / 'packaging'))
        self.setWindowIcon(QIcon(str(icon_root / 'netscan.png')))
        root = QWidget(); self.setCentralWidget(root)
        shell = QHBoxLayout(root); shell.setContentsMargins(0, 0, 0, 0); shell.setSpacing(0)
        sidebar = QFrame(); sidebar.setObjectName('sidebar'); sidebar.setFixedWidth(200)
        side = QVBoxLayout(sidebar); side.setContentsMargins(16, 24, 16, 18); side.setSpacing(16)
        brand = QLabel('NetScan'); brand.setObjectName('brand'); side.addWidget(brand)
        self.nav = QListWidget(); self.nav.setObjectName('navigation')
        self.nav.addItems(['Главная', 'Сканирование', 'Подсети', 'Маршруты', 'Подписки', 'Параметры'])
        self.nav.setFixedHeight(315); side.addWidget(self.nav)
        side.addStretch()
        self.queue_summary = QLabel(); self.queue_summary.setObjectName('muted'); self.queue_summary.setWordWrap(True)
        side.addWidget(self.queue_summary)
        version = QLabel(f'Версия {__version__}'); version.setObjectName('muted'); side.addWidget(version)
        shell.addWidget(sidebar)
        content = QWidget(); content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(28, 24, 28, 22); content_layout.setSpacing(16)
        self.pages = QStackedWidget(); content_layout.addWidget(self.pages, 1)
        shell.addWidget(content, 1)

        home_page = QWidget()
        home = QVBoxLayout(home_page)
        home.addWidget(self.heading('Главная'))
        home.setSpacing(16)
        diagnostics_title = QLabel('Проверка прокси')
        diagnostics_title.setObjectName('sectionTitle')
        home.addWidget(diagnostics_title)
        home_controls = QHBoxLayout()
        self.classic = self.button('Проверить классический прокси', self.check_classic)
        self.classic.setToolTip('Одна проверка HTTP-прокси 10.0.0.1:3128')
        self.find_first = self.button('Найти доступный адрес', self.find_available)
        self.classic.setMinimumHeight(44)
        self.find_first.setMinimumHeight(44)
        home_controls.addWidget(self.classic)
        home_controls.addWidget(self.find_first)
        home_controls.addStretch()
        home.addLayout(home_controls)
        self.home_result = QLabel()
        self.home_result.setWordWrap(True)
        self.home_result.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        home.addWidget(self.home_result)
        self.home_priority = QLabel()
        self.home_priority.setObjectName('muted')
        home.addWidget(self.home_priority)
        home.addStretch()
        self.pages.addWidget(home_page)

        scan_page = QWidget(); scan = QVBoxLayout(scan_page); scan.setContentsMargins(0, 0, 0, 0); scan.setSpacing(16)
        scan.addWidget(self.heading('Сканирование'))
        self.scan_all = QCheckBox('Включить остальные подсети из очереди')
        self.scan_all.setChecked(self.settings.value('scan_all', False, type=bool))
        self.scan_all.toggled.connect(lambda value: self.settings.setValue('scan_all', value))
        self.scan_scope = QLabel()
        scope_row = QHBoxLayout()
        scope_row.addWidget(self.scan_scope, 1)
        scope_row.addWidget(self.scan_all)
        scan.addLayout(scope_row)
        top = QHBoxLayout()
        self.count = QLabel('0 рабочих · 0 найдено'); self.count.setObjectName('counter')
        top.addWidget(self.count, 1)
        self.only_working = QCheckBox('Только рабочие'); self.only_working.toggled.connect(self.filter_rows)
        top.addWidget(self.only_working); scan.addLayout(top)
        self.table = QTableWidget(0, 9)
        self.table.setHorizontalHeaderLabels(['Прокси', 'Состояние', 'Google', 'Example', 'Авторизация', 'HTTP', 'мс', 'Время', 'Мбит/с'])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.table.setAlternatingRowColors(True); self.table.verticalHeader().hide()
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setToolTip('Рабочий прокси подтвердил доступ к Google и Example.com по HTTPS с проверкой сертификатов.')
        scan.addWidget(self.table, 1)
        self.empty = QLabel('Список пуст. Добавьте подсети и начните поиск.'); self.empty.setObjectName('muted'); scan.addWidget(self.empty)
        sharing = QHBoxLayout()
        self.share = QPushButton('Экспорт в VPN-клиент ▾')
        client_menu = QMenu(self.share)
        client_menu.addAction('Throne — импортировать', lambda: self.import_to_throne(False))
        client_menu.addAction('Throne — импортировать и включить маршруты', lambda: self.import_to_throne(True))
        client_menu.addSeparator()
        client_menu.addAction('Throne — скопировать профили', lambda: self.copy_links(native=True))
        self.neko_copy = client_menu.addAction('Nekoray — скопировать HTTP-ссылки', lambda: self.copy_links(native=False))
        client_menu.addSeparator()
        client_menu.addAction('Throne — сохранить TXT', lambda: self.export_links(native=True))
        self.neko_file = client_menu.addAction('Nekoray — сохранить TXT', lambda: self.export_links(native=False))
        self.share.setMenu(client_menu)
        self.share.setObjectName('primary'); sharing.addWidget(self.share)
        sharing.addWidget(self.button('Копировать адреса', self.copy_address))
        self.recheck = self.button('Перепроверить', self.retest); sharing.addWidget(self.recheck)
        self.speed = self.button('Скорость', self.measure_speed)
        self.speed.setToolTip('Скачать до 5 МБ через один выбранный HTTP-прокси')
        sharing.addWidget(self.speed)
        sharing.addStretch()
        export_button = QPushButton('Экспорт ▾')
        export_menu = QMenu(export_button)
        export_menu.addAction('Профили Throne в TXT', self.export_links)
        export_menu.addAction('Таблица CSV', self.export)
        export_menu.addSeparator()
        self.clear_action = export_menu.addAction('Очистить результаты', self.clear_results)
        export_button.setMenu(export_menu); sharing.addWidget(export_button); scan.addLayout(sharing)
        share_options = QHBoxLayout()
        self.include_credentials = QCheckBox('С логином и паролем'); self.include_credentials.setChecked(True)
        self.include_credentials.setToolTip('Используются текущие логин и пароль из «Параметров», включая сохранённые результаты. Оба формата включают эти данные при включённой галочке. Base64 не скрывает пароль. Передавайте их только нужному приложению.')
        share_options.addWidget(self.include_credentials)
        self.share_hint = QLabel('Выделите строки или скопируйте все рабочие. В клиенте — Ctrl+V.')
        self.share_hint.setObjectName('muted'); self.share_hint.setWordWrap(True)
        share_options.addWidget(self.share_hint, 1); scan.addLayout(share_options)
        self.pages.addWidget(scan_page)

        subnet_page = QWidget(); subnet = QVBoxLayout(subnet_page); subnet.setContentsMargins(0, 0, 0, 0); subnet.setSpacing(16)
        subnet.addWidget(self.heading('Подсети'))
        subtitle = QLabel('Верхние строки проверяются первыми. Перетаскивайте их, чтобы изменить порядок.'); subtitle.setObjectName('muted'); subtitle.setWordWrap(True); subnet.addWidget(subtitle)
        self.config = QWidget(); box = QVBoxLayout(self.config); box.setContentsMargins(0, 0, 0, 0); box.setSpacing(12)
        entry_labels = QHBoxLayout(); entry_labels.addWidget(QLabel('IPv4-адрес'), 1); mask_label = QLabel('Маска'); mask_label.setFixedWidth(90); entry_labels.addWidget(mask_label); entry_labels.addSpacing(192); box.addLayout(entry_labels)
        entry = QHBoxLayout()
        self.input = QLineEdit(); self.input.setPlaceholderText('192.168.1.0'); self.input.setMaxLength(15)
        octet = r'(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)'
        self.input.setValidator(QRegularExpressionValidator(QRegularExpression(rf'{octet}\.{octet}\.{octet}\.{octet}'), self.input))
        self.input.returnPressed.connect(self.add_input); entry.addWidget(self.input, 1)
        self.mask = QSpinBox(); self.mask.setRange(0, 32); self.mask.setValue(24); self.mask.setPrefix('/'); self.mask.setFixedWidth(90)
        self.mask.setToolTip('/24 — подсеть, /32 — один адрес'); entry.addWidget(self.mask)
        entry.addWidget(self.button('Один IP', lambda: self.mask.setValue(32)))
        entry.addWidget(self.button('Добавить', self.add_input)); box.addLayout(entry)
        self.input_hint = QLabel('Подсеть будет приведена к её сетевому адресу. Для одного устройства выберите /32.'); self.input_hint.setObjectName('muted'); self.input_hint.setWordWrap(True); box.addWidget(self.input_hint)
        self.networks = QListWidget(); self.networks.setObjectName('networks')
        self.networks.setDragDropMode(QAbstractItemView.DragDropMode.InternalMove)
        self.networks.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.networks.model().rowsMoved.connect(lambda *args: self.save())
        box.addWidget(self.networks, 1)
        saved = self.settings.value('networks', [])
        if isinstance(saved, str): saved = [saved]
        if not self.settings.contains('subnets_seeded'):
            seed = local_networks()
            if seed:
                saved = list(dict.fromkeys([*(saved or []), *seed]))
                self.settings.setValue('networks', saved)
                self.settings.setValue('subnets_seeded', True)
        for network in saved or []:
            self.networks.addItem(network)
        row = QHBoxLayout()
        row.addWidget(self.button('↑ Выше', lambda: self.move(-1)))
        row.addWidget(self.button('↓ Ниже', lambda: self.move(1)))
        row.addWidget(self.button('Удалить', self.remove)); row.addStretch()
        row.addWidget(self.button('Импорт .txt', self.import_networks)); box.addLayout(row)
        subnet.addWidget(self.config, 1); self.pages.addWidget(subnet_page)

        self.routes = RoutesPage(self)
        self.pages.addWidget(self.routes)
        self.subscriptions = SubscriptionsPage(self)
        self.pages.addWidget(self.subscriptions)

        params_page = QWidget(); params_layout = QVBoxLayout(params_page); params_layout.setContentsMargins(0, 0, 0, 0); params_layout.setSpacing(20)
        params_layout.addWidget(self.heading('Параметры'))
        self.params = QWidget(); form = QFormLayout(self.params); form.setContentsMargins(0, 0, 0, 0); form.setHorizontalSpacing(28); form.setVerticalSpacing(14)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        self.port = QSpinBox(); self.port.setRange(1, 65535); self.port.setValue(3128)
        self.parallel = QSpinBox(); self.parallel.setRange(1, 64); self.parallel.setValue(12)
        self.timeout = QDoubleSpinBox(); self.timeout.setRange(.2, 5); self.timeout.setSingleStep(.2); self.timeout.setValue(.8); self.timeout.setSuffix(' с')
        self.limit = QSpinBox(); self.limit.setRange(0, 10000); self.limit.setSpecialValueText('Без ограничения')
        for label, field in [('Порт прокси', self.port), ('Одновременных проверок', self.parallel), ('Ожидание ответа порта', self.timeout), ('Остановиться после рабочих', self.limit)]:
            field.setMaximumWidth(310); form.addRow(label, field)
        self.primary = QComboBox()
        self.primary.setEditable(True)
        self.primary.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.primary.setMaximumWidth(310)
        self.primary.setEditText(self.settings.value('primary_network', DEFAULT_PRIMARY))
        self.primary.lineEdit().setPlaceholderText(DEFAULT_PRIMARY)
        form.addRow('Основная подсеть', self.primary)
        self.username = QLineEdit(); self.username.setPlaceholderText('Логин сети')
        self.password = QLineEdit(); self.password.setEchoMode(QLineEdit.EchoMode.Password); self.password.setPlaceholderText('Пароль сети')
        try:
            username, password = ('', '') if os.environ.get('NETSCAN_NO_CREDENTIALS') == '1' else load_credentials()
            self.username.setText(username); self.password.setText(password)
        except RuntimeError:
            pass
        for label, field in [('Логин', self.username), ('Пароль', self.password)]:
            field.setMaximumWidth(310); form.addRow(label, field)
        self.remember = QCheckBox('Запомнить в хранилище паролей'); form.addRow('', self.remember)
        show_password = QCheckBox('Показать пароль')
        show_password.toggled.connect(lambda shown: self.password.setEchoMode(QLineEdit.EchoMode.Normal if shown else QLineEdit.EchoMode.Password)); form.addRow('', show_password)
        note = QLabel('Авторизация используется только по запросу прокси. Параметры подключения на главной применяются через Throne.'); note.setObjectName('muted'); note.setWordWrap(True); form.addRow(note)
        params_layout.addWidget(self.params)
        self.show_neko = QCheckBox('Показывать Nekoray в меню экспорта')
        self.show_neko.toggled.connect(self.set_nekoray)
        self.show_neko.setChecked(self.settings.value('show_nekoray', False, type=bool))
        self.set_nekoray(self.show_neko.isChecked())
        form.addRow('', self.show_neko)
        params_layout.addWidget(self.button('Вернуть настройки NetScan по умолчанию', self.reset_defaults),
                                alignment=Qt.AlignmentFlag.AlignLeft)
        params_layout.addStretch()
        params_layout.addWidget(self.button('Сохранить параметры', self.save_parameters), alignment=Qt.AlignmentFlag.AlignLeft)
        params_layout.addWidget(self.routes.api_controls)
        self.settings_notice = QLabel(''); self.settings_notice.setObjectName('muted'); params_layout.addWidget(self.settings_notice)
        settings_scroll = QScrollArea()
        settings_scroll.setWidgetResizable(True)
        settings_scroll.setFrameShape(QFrame.Shape.NoFrame)
        settings_scroll.setWidget(params_page)
        self.pages.addWidget(settings_scroll)

        self.state = QLabel('Готово'); self.state.setObjectName('muted'); content_layout.addWidget(self.state)
        self.progress = QProgressBar(); self.progress.setRange(0, 100); self.progress.setValue(0); self.progress.setFixedHeight(8); self.progress.setTextVisible(False); content_layout.addWidget(self.progress)
        controls = QHBoxLayout()
        self.start = self.button('Начать поиск', self.start_scan); self.start.setObjectName('primary')
        self.pause = self.button('Пауза', self.toggle_pause); self.pause.setEnabled(False)
        self.stop = self.button('Остановить', self.stop_scan); self.stop.setEnabled(False)
        controls.addWidget(self.start); controls.addWidget(self.pause); controls.addWidget(self.stop); controls.addStretch()
        content_layout.addLayout(controls)
        self.nav.currentRowChanged.connect(self.change_page)
        self.connection_panel = ConnectionPanel(self)
        self.connection_panel.layout().setContentsMargins(22, 18, 22, 20)
        self.connection_panel.layout().setSpacing(13)
        home.insertWidget(1, self.connection_panel)
        self.ru_switch = QCheckBox('RU-сервисы напрямую')
        self.ru_switch.setObjectName('routeSwitch')
        self.ru_switch.clicked.connect(self.toggle_home_routes)
        home.insertWidget(2, self.ru_switch)
        self.nav.setCurrentRow(HOME)
        for name, field in [('port', self.port), ('parallel', self.parallel), ('timeout', self.timeout), ('limit', self.limit), ('mask', self.mask)]:
            value = self.settings.value(name)
            if value is not None:
                try: field.setValue(float(value) if name == 'timeout' else int(value))
                except (TypeError, ValueError): pass
        self.refresh_queue()
        if os.environ.get('NETSCAN_NO_HISTORY') != '1':
            try:
                restored = load_history()
                for result in restored:
                    self.add_result(result)
                if restored:
                    self.state.setText('Сохранённые результаты • перед использованием можно перепроверить')
            except (OSError, ValueError):
                self.state.setText('Не удалось загрузить сохранённые результаты')

    def change_page(self, index):
        self.pages.setCurrentIndex(index)
        self.start.setVisible(index == SCAN)
        scanning = bool(self.worker and self.worker.isRunning())
        self.pause.setVisible(scanning or index == SCAN)
        self.stop.setVisible(scanning or index == SCAN)
        self.progress.setVisible(scanning or index == SCAN)
        self.pending_page = None
        if self.task_running() and index in (HOME, ROUTES, SUBSCRIPTIONS):
            self.pending_page = index
            return
        if index == ROUTES:
            self.routes.refresh()
        elif index == SUBSCRIPTIONS:
            self.subscriptions.refresh()
        elif index == HOME and self.isVisible():
            self.connection_panel.refresh()

    def showEvent(self, event):
        super().showEvent(event)
        if self.nav.currentRow() == HOME and os.environ.get('NETSCAN_SMOKE_TEST') != '1':
            QTimer.singleShot(0, self.connection_panel.refresh)

    def toggle_home_routes(self, checked):
        self.ru_switch.setChecked(self.routes.applied_basic())
        if self.task_running():
            self.state.setText('Дождитесь завершения текущей операции.')
            return
        self.routes.basic.setChecked(checked)
        if checked and not self.routes.selected_services:
            self.routes.select_default_services()
        try:
            policy = self.routes.policy()
        except ValueError as exc:
            self.state.setText(str(exc))
            return
        if policy:
            self.routes.activate()
        else:
            self.routes.deactivate()

    def set_nekoray(self, visible):
        self.neko_copy.setVisible(visible)
        self.neko_file.setVisible(visible)
        self.settings.setValue('show_nekoray', visible)

    def reset_defaults(self):
        if self.task_running() or (self.worker and self.worker.isRunning()):
            self.state.setText('Дождитесь завершения текущей операции.')
            return
        if QMessageBox.question(self, 'Сбросить настройки NetScan?',
                                'Восстановить параметры поиска, видимость Nekoray и наборы маршрутов?') != QMessageBox.StandardButton.Yes:
            return
        self.port.setValue(3128)
        self.parallel.setValue(12)
        self.timeout.setValue(.8)
        self.limit.setValue(0)
        self.mask.setValue(24)
        self.primary.setEditText(DEFAULT_PRIMARY)
        self.show_neko.setChecked(False)
        self.scan_all.setChecked(False)
        self.routes.basic.setChecked(True)
        self.routes.select_default_services()
        self.routes.mobile.setChecked(False)
        self.routes.direct.clear()
        self.routes.overrides.clear()
        self.routes.render_rules()
        self.routes.save()
        self.save()
        self.settings_notice.setText('Настройки NetScan восстановлены. Новые правила можно применить в «Маршрутах».')

    def save_previous_route(self, route_id):
        self.settings.setValue('throne/previous', route_id)
        self.settings.sync()

    def task_running(self):
        return self.task is not None

    def run_task(self, work, success, failure):
        if self.task_running():
            return False
        self.task_callbacks = success, failure
        self.task = Task(work, self)
        self.task.succeeded.connect(self.task_succeeded)
        self.task.failed.connect(self.task_failed)
        self.task.finished.connect(self.task_finished)
        self.task.start()
        return True

    def task_succeeded(self, value):
        self.task_callbacks[0](value)

    def task_failed(self, message):
        self.task_callbacks[1](message)

    def task_finished(self):
        self.task.deleteLater()
        self.task = None
        self.task_callbacks = None
        if self.pending_page == self.nav.currentRow():
            self.change_page(self.pending_page)

    def measure_speed(self):
        selected = self.table.selectionModel().selectedRows()
        if len(selected) != 1 or self.table.isRowHidden(selected[0].row()):
            self.state.setText('Выберите один адрес для замера скорости.')
            return
        if self.worker and self.worker.isRunning():
            self.state.setText('Дождитесь завершения поиска перед замером скорости.')
            return
        row = selected[0].row()
        address = self.results[row].address
        options = self.options()

        def run():
            try:
                return f'{proxy_download_speed(address, options):.2f}'
            except ValueError as exc:
                raise ThroneError(str(exc)) from None
            except Exception:
                raise ThroneError('Не удалось скачать тестовые данные через этот прокси.') from None

        def done(speed):
            self.table.item(row, 8).setText(speed)
            self.state.setText(f'{address} • загрузка {speed} Мбит/с')

        if self.run_task(run, done, self.state.setText):
            self.table.item(row, 8).setText('—')
            self.state.setText(f'Замеряем скорость {address}…')

    def import_to_throne(self, apply_routes):
        results = self.selected_results(working_only=True)
        if not results:
            self.state.setText('Выберите рабочие прокси для импорта в Throne.')
            return
        try:
            policy = self.routes.policy() if apply_routes else {}
        except (RuntimeError, ValueError) as exc:
            self.state.setText(str(exc))
            return
        basic = self.routes.basic.isChecked()
        credentials = (self.username.text(), self.password.text()) if self.include_credentials.isChecked() else ('', '')
        options = self.routes.client_options()
        previous = self.settings.value('throne/previous', -1, type=int)

        def run():
            client = Throne(*options)
            added, failed = client.import_proxies(results, *credentials)
            note = f'Импортировано в Throne: {added} • ошибок: {failed}'
            try:
                if policy:
                    snapshot = client.activate(policy, previous, self.throne_previous.emit)
                    note += ' • маршруты включены'
                else:
                    snapshot = client.snapshot()
                return note, (snapshot, client.profiles())
            except ThroneError as exc:
                return f'{note} • {exc}', None

        def done(value):
            note, snapshot = value
            self.state.setText(note)
            if snapshot:
                if policy:
                    self.settings.setValue('throne/applied_basic', basic)
                self.routes.snapshot_received(snapshot)

        if self.run_task(run, done, self.state.setText):
            self.state.setText('Импортируем профили в Throne…')

    def heading(self, text):
        label = QLabel(text); label.setObjectName('heading'); return label

    def refresh_queue(self):
        number = self.networks.count()
        self.queue_summary.setText(f'В очереди: {number} подсетей\nПорт {self.port.value()}')
        priority = self.settings.value('primary_network', DEFAULT_PRIMARY)
        self.scan_scope.setText(f'Основная подсеть  {priority}')
        self.home_priority.setText(f'Первая подсеть быстрого поиска — {priority}')
        choices = prioritize(self.queue(), priority)
        if choices != [self.primary.itemText(i) for i in range(self.primary.count())]:
            current = self.primary.currentText()
            self.primary.clear()
            self.primary.addItems(choices)
            self.primary.setEditText(current or priority)
        self.empty.setText('Список пуст. Добавьте подсети и начните поиск.' if not number else 'Результаты появятся после начала поиска.')

    def save_parameters(self):
        try:
            self.primary.setEditText(self.primary_network())
        except ValueError:
            self.settings_notice.setText('Укажите одну IPv4-подсеть в формате 10.133.51.0/24.')
            return
        if self.remember.isChecked():
            try:
                save_credentials(self.username.text(), self.password.text())
            except RuntimeError as exc:
                self.error(str(exc)); return
        self.save()
        self.settings_notice.setText('Параметры сохранены.' + (' Учётные данные — в хранилище паролей.' if self.remember.isChecked() else ' Пароль не записан в настройки.'))

    def button(self, text, callback):
        button = QPushButton(text); button.clicked.connect(callback); return button

    def error(self, text):
        QMessageBox.warning(self, 'NetScan', text)

    def add_text(self, text):
        try:
            names = normalize_networks(text)
            current = {self.networks.item(i).text() for i in range(self.networks.count())}
            for name in names:
                if name not in current:
                    self.networks.addItem(name); current.add(name)
            self.save()
        except ValueError as exc:
            self.error(str(exc))

    def add_input(self):
        address = self.input.text().strip()
        if not self.input.hasAcceptableInput():
            self.input_hint.setText('Введите IPv4-адрес из четырёх чисел от 0 до 255.')
            self.input.setProperty('invalid', True); self.input.style().unpolish(self.input); self.input.style().polish(self.input)
            self.input.setFocus(); return
        try:
            ipaddress.IPv4Address(address)
        except ValueError:
            self.input_hint.setText('Неверный IPv4-адрес. Проверьте каждое число.'); return
        self.add_text(f'{address}/{self.mask.value()}')
        self.input.clear(); self.input.setProperty('invalid', False); self.input.style().unpolish(self.input); self.input.style().polish(self.input)
        self.input_hint.setText('Адрес добавлен. Верхние строки проверяются первыми.')

    def import_networks(self):
        name, _ = QFileDialog.getOpenFileName(self, 'Импорт подсетей', '', 'Текст (*.txt);;Все файлы (*)')
        if name:
            try:
                self.add_text(Path(name).read_text(encoding='utf-8-sig'))
            except (OSError, UnicodeError):
                self.error('Не удалось прочитать файл UTF-8.')

    def move(self, delta):
        row = self.networks.currentRow(); target = row + delta
        if row >= 0 and 0 <= target < self.networks.count():
            item = self.networks.takeItem(row); self.networks.insertItem(target, item); self.networks.setCurrentRow(target); self.save()

    def remove(self):
        for item in self.networks.selectedItems():
            self.networks.takeItem(self.networks.row(item))
        self.save()

    def save(self):
        self.settings.setValue('networks', [self.networks.item(i).text() for i in range(self.networks.count())])
        for name, field in [('port', self.port), ('parallel', self.parallel), ('timeout', self.timeout), ('limit', self.limit), ('mask', self.mask)]:
            self.settings.setValue(name, field.value())
        try:
            self.settings.setValue('primary_network', self.primary_network())
        except ValueError:
            pass
        self.refresh_queue()

    def primary_network(self):
        entered = self.primary.currentText().strip()
        values = normalize_networks(entered if '/' in entered else entered + '/24')
        if len(values) != 1:
            raise ValueError('Укажите одну основную подсеть.')
        return values[0]

    def queue(self):
        return [self.networks.item(i).text() for i in range(self.networks.count())]

    def options(self):
        return Options(port=self.port.value(), concurrency=self.parallel.value(),
                       connect_timeout=self.timeout.value(), limit=self.limit.value(),
                       username=self.username.text(), password=self.password.text())

    def start_scan(self):
        networks = self.queue()
        priority = self.settings.value('primary_network', DEFAULT_PRIMARY)
        self.launch(prioritize(networks, priority) if self.scan_all.isChecked() else [priority])

    def check_classic(self):
        options = self.options()
        options.port = 3128
        self.launch(['10.0.0.1/32'], options, quick='classic')

    def find_available(self):
        priority = self.settings.value('primary_network', DEFAULT_PRIMARY)
        networks = prioritize(self.queue(), priority) if self.scan_all.isChecked() else [priority]
        self.launch(networks, self.options(), quick='first')

    def launch(self, networks, options=None, quick=''):
        if (self.worker and self.worker.isRunning()) or self.task_running():
            return
        if not networks:
            self.nav.setCurrentRow(SUBNETS)
            self.input.setFocus()
            self.state.setText('Добавьте хотя бы одну подсеть или адрес.')
            return
        if host_count(networks) > MAX_HOSTS:
            self.error(f'За один запуск — не более {MAX_HOSTS} адресов. Разделите список.')
            return
        if self.remember.isChecked():
            try:
                save_credentials(self.username.text(), self.password.text())
            except RuntimeError as exc:
                self.error(str(exc))
                return
        self.save()
        self.quick = quick
        self.quick_result = None
        if quick:
            self.home_result.setText('Проверяем 10.0.0.1:3128…' if quick == 'classic' else 'Ищем первый рабочий прокси…')
            self.nav.setCurrentRow(HOME)
        else:
            self.results = []
            self.table.setRowCount(0)
            self.count.setText('0 рабочих · 0 найдено')
            self.empty.hide()
            self.nav.setCurrentRow(SCAN)
        options = options or self.options()
        if quick:
            options.limit = 1
        scanner = Scanner(options)
        self.worker = Worker(scanner, networks)
        self.worker.result.connect(self.scan_result)
        self.worker.progress.connect(self.update_progress)
        self.worker.summary.connect(self.got_summary)
        self.worker.finished.connect(self.finished)
        self.config.setEnabled(False); self.params.setEnabled(False)
        self.start.setEnabled(False); self.recheck.setEnabled(False); self.clear_action.setEnabled(False)
        self.classic.setEnabled(False); self.find_first.setEnabled(False); self.speed.setEnabled(False)
        self.pause.setEnabled(True); self.stop.setEnabled(True)
        self.progress.setValue(0); self.state.setText('Поиск запущен…')
        self.pause.show(); self.stop.show(); self.progress.show()
        self.worker.start()

    def scan_result(self, result):
        if self.quick:
            if self.quick != 'classic' and not result.working:
                return
            self.quick_result = result
            for row, previous in enumerate(self.results):
                if previous.address == result.address:
                    self.results.pop(row)
                    self.table.removeRow(row)
                    break
        self.add_result(result)

    def add_result(self, result):
        self.results.append(result)
        row = self.table.rowCount(); self.table.insertRow(row)
        values = [result.address, result.status, result.google, result.example, result.auth, result.http, str(result.elapsed_ms), result.checked, '—']
        for col, value in enumerate(values):
            item = QTableWidgetItem(value)
            if col == 1:
                item.setForeground(QColor('#5ee6b3' if result.working else '#f3c47a'))
            self.table.setItem(row, col, item)
        self.table.setRowHidden(row, self.only_working.isChecked() and not result.working)
        self.count.setText(f'{sum(r.working for r in self.results)} рабочих · {len(self.results)} найдено')
        self.empty.hide()

    def filter_rows(self):
        for row, result in enumerate(self.results):
            self.table.setRowHidden(row, self.only_working.isChecked() and not result.working)

    def update_progress(self, done, total, network):
        self.progress.setValue(round(done / total * 100) if total else 0)
        mode = 'Пауза' if self.worker.scanner.paused.is_set() else 'Проверка'
        self.state.setText(f'{mode}: {network} • {done:,} / {total:,} адресов')

    def got_summary(self, message):
        self.last_summary = message

    def finished(self):
        self.config.setEnabled(True); self.params.setEnabled(True)
        self.start.setEnabled(True); self.recheck.setEnabled(True); self.clear_action.setEnabled(True)
        self.classic.setEnabled(True); self.find_first.setEnabled(True); self.speed.setEnabled(True)
        self.pause.setEnabled(False); self.stop.setEnabled(False); self.pause.setText('Пауза')
        if self.quick:
            if self.quick_result:
                self.home_result.setText(f'{self.quick_result.address} • {self.quick_result.status}')
            elif self.last_summary == 'Остановлено':
                self.home_result.setText('Проверка остановлена.')
            elif self.quick == 'classic':
                self.home_result.setText('10.0.0.1:3128 недоступен с текущего подключения.')
            else:
                self.home_result.setText('Рабочий HTTP-прокси в очереди не найден.')
            self.quick = ''
        self.state.setText(f'{self.last_summary} • {sum(r.working for r in self.results)} рабочих прокси')
        if self.last_summary == 'Завершено':
            self.progress.setValue(100)
        self.persist_results()
        self.change_page(self.nav.currentRow())

    def toggle_pause(self):
        scanner = self.worker.scanner
        if scanner.paused.is_set():
            scanner.paused.clear(); self.pause.setText('Пауза'); self.state.setText('Поиск продолжен…')
        else:
            scanner.paused.set(); self.pause.setText('Продолжить'); self.state.setText('Пауза • уже начатые проверки завершаются')

    def stop_scan(self):
        self.worker.scanner.stop.set(); self.state.setText('Остановка • ожидаем завершения текущих запросов…')
        self.stop.setEnabled(False)

    def retest(self):
        if not self.results:
            self.error('Пока нет найденных адресов.'); return
        self.launch(list(dict.fromkeys(r.address.split(':')[0] + '/32' for r in self.results)))

    def selected_results(self, working_only=False):
        visible = [row for row in range(len(self.results)) if not self.table.isRowHidden(row)]
        selected = {index.row() for index in self.table.selectionModel().selectedRows()} & set(visible)
        rows = [row for row in visible if row in selected] if selected else visible
        return [self.results[row] for row in rows if not working_only or self.results[row].working]

    def copy_address(self):
        selected = self.selected_results(working_only=True)
        if not selected:
            self.state.setText('Выберите рабочие прокси или дождитесь результатов.'); return
        QApplication.clipboard().setText('\n'.join(result.address for result in selected))
        self.state.setText(f'Скопировано адресов: {len(selected)}')

    def links_text(self, native=True):
        selected = self.selected_results(working_only=True)
        if not selected:
            self.state.setText('Нет выбранных рабочих прокси для передачи.'); return ''
        username = self.username.text() if self.include_credentials.isChecked() else ''
        password = self.password.text() if self.include_credentials.isChecked() else ''
        try:
            return (make_throne_links if native else make_links)(selected, username=username, password=password)
        except ValueError:
            self.state.setText('Не удалось сформировать ссылки. Перепроверьте выбранные прокси.'); return ''

    def copy_links(self, checked=False, native=True):
        links = self.links_text(native=native)
        if links:
            QApplication.clipboard().setText(links)
            self.state.setText('Профили скопированы • вставьте в Throne через Ctrl+V' if native else 'HTTP-ссылки скопированы • вставьте в Nekoray')

    def export_links(self, checked=False, native=True):
        links = self.links_text(native=native)
        if not links: return
        name, _ = QFileDialog.getSaveFileName(self, 'Профили Throne' if native else 'HTTP-ссылки Nekoray', 'netscan-throne.txt' if native else 'netscan-nekoray.txt', 'Текст (*.txt)')
        if not name: return
        try:
            write_links(name, links)
            self.state.setText('Ссылки сохранены • импортируйте файл в клиент')
        except OSError:
            self.error('Не удалось сохранить файл.')

    def persist_results(self):
        if os.environ.get('NETSCAN_NO_HISTORY') == '1': return
        try:
            save_history(self.results)
        except (OSError, ValueError):
            self.state.setText('Результаты доступны в окне, но не удалось сохранить историю.')

    def clear_results(self):
        if self.task_running() or (self.worker and self.worker.isRunning()): return
        self.results = []; self.table.setRowCount(0); self.count.setText('0 рабочих · 0 найдено')
        self.refresh_queue(); self.empty.show(); self.persist_results()
        self.state.setText('Сохранённые результаты очищены')

    def export(self):
        selected = self.selected_results()
        if not selected:
            self.error('Нет результатов для экспорта.'); return
        name, _ = QFileDialog.getSaveFileName(self, 'Экспорт результатов', 'netscan-results.csv', 'CSV (*.csv)')
        if not name: return
        try:
            with open(name, 'w', encoding='utf-8-sig', newline='') as out:
                writer = csv.DictWriter(out, fieldnames=list(asdict(selected[0])))
                writer.writeheader()
                for result in selected:
                    writer.writerow(asdict(result))
        except OSError:
            self.error('Не удалось сохранить файл.')

    def closeEvent(self, event):
        if self.worker and self.worker.isRunning():
            self.stop_scan(); event.ignore()
            self.state.setText('Останавливаем поиск. Закройте окно после завершения проверок.')
        else:
            if self.task_running():
                self.state.setText('Дождитесь завершения текущей операции.')
                event.ignore()
                return
            self.persist_results()
            self.routes.save()
            self.routes.key.clear()
            self.password.clear()
            self.save()
            event.accept()


STYLE = '''
QWidget { background: #111821; color: #e4eaf1; font-family: "Segoe UI", "Noto Sans", sans-serif; font-size: 13px; }
QFrame#connectionPanel { background: #192630; border: 1px solid #345047; border-radius: 12px; }
QFrame#connectionPanel QLabel { background: transparent; color: #b7c8c3; }
QCheckBox#routeSwitch { font-weight: 600; padding: 10px 0; }
QCheckBox#routeSwitch::indicator { width: 23px; height: 19px; border-radius: 5px; }
QLabel#sectionTitle { font-size: 17px; font-weight: 600; padding-top: 12px; }
QFrame#sidebar { background: #0b1118; border-right: 1px solid #223040; }
QLabel#brand { background: transparent; color: #e8f5f2; font-size: 25px; font-weight: 700; padding: 0 10px 18px; }
QLabel#heading { font-size: 25px; font-weight: 600; padding-bottom: 4px; }
QLabel#muted { color: #8999ac; background: transparent; }
QLabel#counter { color: #b5c3d1; font-size: 14px; }
QListWidget#navigation { background: transparent; border: none; outline: none; }
QListWidget#navigation::item { padding: 12px 14px; margin: 3px 0; border-radius: 7px; color: #9caec0; }
QListWidget#navigation::item:selected { background: #183830; color: #81e3bd; }
QListWidget#navigation::item:hover { background: #172331; }
QLineEdit, QPlainTextEdit, QComboBox, QSpinBox, QDoubleSpinBox { background: #192430; border: 1px solid #344456; border-radius: 6px; padding: 9px; selection-background-color: #285f51; }
QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus { border-color: #62cfa7; }
QLineEdit[invalid="true"] { border-color: #e5a277; }
QPushButton { background: #1c2a38; border: 1px solid #344658; border-radius: 6px; padding: 10px 14px; }
QPushButton:hover { background: #293c4e; }
QPushButton:disabled { color: #607183; border-color: #283746; }
QPushButton#primary { background: #6cd6af; border-color: #6cd6af; color: #092b20; font-weight: 700; padding: 11px 24px; }
QPushButton#primary:hover { background: #90e7c5; }
QPushButton#primary:disabled { background: #244c40; border-color: #244c40; color: #708e82; }
QTableWidget { background: #131e29; alternate-background-color: #172431; gridline-color: #263646; border: 1px solid #293a4b; border-radius: 7px; }
QHeaderView::section { background: #1d2b3a; border: none; color: #a9bacb; padding: 10px 8px; font-weight: 600; }
QTableWidget::item { padding: 8px 6px; }
QTableWidget::item:selected { background: #245445; color: white; }
QProgressBar { background: #22313f; border: none; border-radius: 4px; }
QProgressBar::chunk { background: #6cd6af; border-radius: 4px; }
QListWidget#networks { background: #131e29; border: 1px solid #293a4b; border-radius: 7px; outline: none; }
QListWidget#networks::item { padding: 13px; border-bottom: 1px solid #223141; }
QListWidget#networks::item:selected { background: #245445; }
QCheckBox { spacing: 8px; }
QCheckBox::indicator { width: 15px; height: 15px; border: 1px solid #52677c; border-radius: 3px; background: #182430; }
QCheckBox::indicator:checked { background: #6cd6af; border-color: #6cd6af; }
QToolTip { background: #223345; border: 1px solid #43576c; color: #e4edf6; }
'''



def main():
    app = QApplication(sys.argv)
    app.setStyle('Fusion')
    palette = app.palette()
    for role in (QPalette.ColorRole.Text, QPalette.ColorRole.WindowText, QPalette.ColorRole.ButtonText):
        palette.setColor(role, QColor('#e4eaf1'))
    palette.setColor(QPalette.ColorRole.Base, QColor('#192430'))
    palette.setColor(QPalette.ColorRole.Button, QColor('#1c2a38'))
    palette.setColor(QPalette.ColorRole.Highlight, QColor('#245445'))
    app.setPalette(palette)
    app.setStyleSheet(STYLE)
    window = Window(); window.show()
    if os.environ.get('NETSCAN_SMOKE_TEST') == '1':
        QTimer.singleShot(200, app.quit)
    code = app.exec()
    # Dispose Qt ownership cycles before QApplication teardown.
    import shiboken6
    shiboken6.delete(window)
    sys.exit(code)
