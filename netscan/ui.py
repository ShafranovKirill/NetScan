from __future__ import annotations
import csv
import os
import ipaddress
import sys
from dataclasses import asdict
from pathlib import Path
from PySide6.QtCore import Qt, QSize, QSettings, QThread, Signal, QTimer, QRegularExpression
from PySide6.QtGui import QPixmap, QIcon, QRegularExpressionValidator, QColor
from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QLabel,
    QListWidget, QAbstractItemView, QTableWidget, QTableWidgetItem,
    QVBoxLayout, QHBoxLayout, QFormLayout, QSplitter,
    QGroupBox, QFileDialog, QMessageBox, QProgressBar, QHeaderView, QTabWidget, QStackedWidget, QFrame, QMenu, QComboBox, QScrollArea)
from qfluentwidgets import (CheckBox as QCheckBox, DoubleSpinBox as QDoubleSpinBox, FluentIcon,
                            LineEdit as QLineEdit, PushButton as QPushButton, SpinBox as QSpinBox, Theme)
from netscan.appearance import apply_theme
from netscan.core import (Options, Scanner, Result, normalize_networks, host_count, MAX_HOSTS, SOCKS5_PORT,
                          check_socks5_proxy, proxy_download_speed)
from netscan.networks import DEFAULT_PRIMARY, local_networks, prioritize
from netscan.routes_ui import RoutesPage
from netscan.throne_page import ThronePage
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


HOME, SCAN, ROUTES, SUBSCRIPTIONS, THRONE = range(5)


class Window(QMainWindow):
    throne_previous = Signal(int)

    def __init__(self, settings=None):
        super().__init__()
        self.setWindowTitle('NetScan')
        self.resize(1180, 760)
        self.setMinimumSize(1000, 680)
        self.settings = settings if settings is not None else QSettings('NetScan', 'NetScan')
        self.source_worker = None
        self.worker = None
        self.task = None
        self.task_callbacks = None
        self.pending_page = None
        self.quick = ''
        self.quick_result = None
        self.throne_previous.connect(self.save_previous_route)
        self.classic_results = []
        self.socks5_results = []
        self.results = self.classic_results
        self.last_summary = ''
        self.setWindowIcon(QIcon(str(Path(__file__).with_name('data') / 'icon.png')))
        root = QWidget(); self.setCentralWidget(root)
        shell = QHBoxLayout(root); shell.setContentsMargins(0, 0, 0, 0); shell.setSpacing(0)
        sidebar = QFrame(); sidebar.setObjectName('sidebar'); sidebar.setFixedWidth(208)
        side = QVBoxLayout(sidebar); side.setContentsMargins(16, 24, 16, 18); side.setSpacing(16)
        brand = QLabel()
        brand.setAlignment(Qt.AlignmentFlag.AlignCenter)
        brand.setAccessibleName('NetScan')
        brand.setPixmap(QPixmap(str(Path(__file__).with_name('data') / 'brand.png')).scaled(
            150, 100, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
        side.addWidget(brand)
        self.nav = QListWidget(); self.nav.setObjectName('navigation')
        self.nav.addItems(['Главная', 'Сканирование', 'Маршруты', 'Подписки', 'Throne'])
        self.nav.setIconSize(QSize(18, 18))
        for index, icon in enumerate((FluentIcon.HOME, FluentIcon.SEARCH, FluentIcon.GLOBE,
                                      FluentIcon.LIBRARY, FluentIcon.LINK)):
            self.nav.item(index).setIcon(icon.icon(Theme.DARK))
            self.nav.item(index).setSizeHint(QSize(160, 43))
        self.nav.setFixedHeight(252); side.addWidget(self.nav)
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
        home_header = QHBoxLayout()
        home_header.addWidget(self.heading('Подключение'), 1)
        home.addLayout(home_header)
        home.setSpacing(16)
        diagnostics = QWidget()
        diagnostic_layout = QVBoxLayout(diagnostics)
        diagnostic_layout.setContentsMargins(0, 3, 0, 0)
        diagnostics_title = self.button('Проверка сети', lambda: diagnostics.setVisible(diagnostics.isHidden()))
        diagnostics.hide()
        diagnostics_title.setIcon(FluentIcon.SEARCH.icon(Theme.DARK))
        self.quick_diagnostics = diagnostics
        home_controls = QHBoxLayout()
        self.classic = self.button('Проверить классический прокси', self.check_classic)
        self.classic.setToolTip('Одна проверка HTTP-прокси 10.0.0.1:3128')
        self.find_first = self.button('Найти доступный адрес', self.find_available)
        self.classic.setMinimumHeight(44)
        self.find_first.setMinimumHeight(44)
        home_controls.addWidget(self.classic)
        home_controls.addWidget(self.find_first)
        home_controls.addStretch()
        diagnostic_layout.addLayout(home_controls)
        self.home_result = QLabel()
        self.home_result.setWordWrap(True)
        self.home_result.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        diagnostic_layout.addWidget(self.home_result)
        self.home_priority = QLabel()
        self.home_priority.setObjectName('muted')
        diagnostic_layout.addWidget(self.home_priority)
        self.pages.addWidget(home_page)

        scan_page = QWidget(); scan = QVBoxLayout(scan_page); scan.setContentsMargins(0, 0, 0, 0); scan.setSpacing(16)
        scan_shell = QWidget()
        scan_frame = QVBoxLayout(scan_shell)
        scan_header = QHBoxLayout()
        scan_header.addWidget(self.heading('Сканирование'), 1)
        self.scan_mode = QComboBox()
        self.scan_mode.setAccessibleName('Режим сканирования')
        self.scan_mode.addItems(['Классика (HTTP)', 'SOCKS5'])
        scan_header.addWidget(self.scan_mode)
        self.scan_connect = self.button('Подключить Throne', lambda: self.throne_page.open_connection())
        self.scan_connect.hide()
        scan_header.addWidget(self.scan_connect)
        scan_frame.addLayout(scan_header)
        self.scan_tabs = QTabWidget()
        self.scan_tabs.setDocumentMode(True)
        scan_frame.addWidget(self.scan_tabs, 1)
        self.pages.addWidget(scan_shell)
        self.scan_all = QCheckBox('Включить остальные подсети из очереди')
        self.scan_all.setChecked(self.settings.value('scan_all', False, type=bool))
        self.scan_all.toggled.connect(lambda value: self.settings.setValue('scan_all', value))
        self.scan_scope = QLabel()
        scope_row = QHBoxLayout()
        scope_row.addWidget(self.scan_scope, 1)
        scope_row.addWidget(self.scan_all)
        scan.addLayout(scope_row)
        scan.addWidget(diagnostics_title, alignment=Qt.AlignmentFlag.AlignLeft)
        scan.addWidget(diagnostics)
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
        self.share = self.button('Добавить в Throne', lambda: self.import_to_throne())
        self.share.setObjectName('primary')
        sharing.addWidget(self.share)
        self.recheck = self.button('Перепроверить', self.retest); sharing.addWidget(self.recheck)
        self.speed = self.button('Скорость', self.measure_speed)
        self.speed.setToolTip('Скачать до 5 МБ через один выбранный HTTP-прокси')
        sharing.addWidget(self.speed)
        sharing.addStretch()
        export_button = QPushButton('Экспорт ▾')
        export_menu = QMenu(export_button)
        self.neko_copy = export_menu.addAction('Nekoray — скопировать HTTP-ссылки', lambda: self.copy_links(native=False))
        self.neko_file = export_menu.addAction('Nekoray — сохранить TXT', lambda: self.export_links(native=False))
        self.csv_action = export_menu.addAction('Таблица CSV', self.export)
        export_menu.addSeparator()
        self.clear_action = export_menu.addAction('Очистить результаты', self.clear_results)
        export_button.setMenu(export_menu); sharing.addWidget(export_button); scan.addLayout(sharing)
        share_options = QHBoxLayout()
        self.include_credentials = QCheckBox('С логином и паролем'); self.include_credentials.setChecked(True)
        self.include_credentials.setToolTip('Используются текущие логин и пароль из «Параметров», включая сохранённые результаты. Оба формата включают эти данные при включённой галочке. Base64 не скрывает пароль. Передавайте их только нужному приложению.')
        share_options.addWidget(self.include_credentials)
        share_options.addStretch()
        scan.addLayout(share_options)
        self.scan_tabs.addTab(scan_page, 'Результаты')

        subnet_page = QWidget(); subnet = QVBoxLayout(subnet_page); subnet.setContentsMargins(0, 0, 0, 0); subnet.setSpacing(16)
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
        self.networks.itemSelectionChanged.connect(self.refresh_scan_scope)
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
        subnet.addWidget(self.config, 1); self.scan_tabs.addTab(subnet_page, 'Подсети')

        self.routes = RoutesPage(self)
        self.pages.addWidget(self.routes)
        self.subscriptions = SubscriptionsPage(self)
        self.pages.addWidget(self.subscriptions)

        params_page = QWidget(); params_layout = QVBoxLayout(params_page); params_layout.setContentsMargins(0, 0, 0, 0); params_layout.setSpacing(20)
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
        self.settings_notice = QLabel(''); self.settings_notice.setObjectName('muted'); params_layout.addWidget(self.settings_notice)
        settings_scroll = QScrollArea()
        settings_scroll.setWidgetResizable(True)
        settings_scroll.setFrameShape(QFrame.Shape.NoFrame)
        settings_scroll.setWidget(params_page)
        self.scan_tabs.addTab(settings_scroll, 'Параметры')
        self.socks5_check_tab = self.scan_tabs.addTab(self.build_socks5_panel(), 'Проверка адреса')
        self.scan_tabs.setTabVisible(self.socks5_check_tab, False)
        self.throne_page = ThronePage(self)
        self.pages.addWidget(self.throne_page)
        self.startup_checked = False

        self.state = QLabel(''); self.state.setObjectName('muted'); content_layout.addWidget(self.state)
        self.progress = QProgressBar(); self.progress.setRange(0, 100); self.progress.setValue(0); self.progress.setFixedHeight(8); self.progress.setTextVisible(False); content_layout.addWidget(self.progress)
        controls = QHBoxLayout()
        self.start = self.button('Начать поиск', self.start_scan); self.start.setObjectName('primary')
        self.pause = self.button('Пауза', self.toggle_pause); self.pause.setEnabled(False)
        self.stop = self.button('Остановить', self.stop_scan); self.stop.setEnabled(False)
        controls.addWidget(self.start); controls.addWidget(self.pause); controls.addWidget(self.stop); controls.addStretch()
        content_layout.addLayout(controls)
        self.scan_mode.currentIndexChanged.connect(self.change_scan_mode)
        self.nav.currentRowChanged.connect(self.change_page)
        self.connection_panel = ConnectionPanel(self)
        self.connection_panel.mode.setFixedWidth(158)
        self.connection_panel.mode.setToolTip('Способ подключения')
        self.connection_panel.mode.setAccessibleName('Способ подключения')
        home_header.addWidget(self.connection_panel.mode)
        home.addWidget(self.connection_panel, 1)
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
        self.refresh_scan_controls()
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

    def refresh_scan_controls(self):
        scan_page = self.nav.currentRow() == SCAN
        scanning = bool(self.worker and self.worker.isRunning())
        self.start.setVisible(scan_page)
        self.pause.setVisible(scanning or scan_page)
        self.stop.setVisible(scanning or scan_page)
        self.progress.setVisible(scanning or scan_page)

    def change_scan_mode(self, index):
        socks5 = index == 1
        self.results = self.socks5_results if socks5 else self.classic_results
        self.table.setRowCount(0)
        for result in self.results:
            self.add_result_row(result)
        self.update_result_count()
        self.scan_tabs.setTabVisible(self.socks5_check_tab, socks5)
        self.share.setVisible(not socks5)
        self.speed.setVisible(not socks5)
        self.include_credentials.setVisible(not socks5)
        self.csv_action.setVisible(not socks5)
        self.set_nekoray_actions(not socks5 and self.show_neko.isChecked())
        self.start.setText(f'Искать SOCKS5 на порту {SOCKS5_PORT}' if socks5 else 'Начать поиск')
        self.start.setToolTip('Поиск без авторизации. Для прокси с паролем используйте «Проверка адреса».' if socks5 else '')
        self.port.setEnabled(not socks5)
        self.refresh_scan_scope()
        self.refresh_scan_controls()

    def build_socks5_panel(self):
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        form = QFormLayout()
        self.socks5_address = QLineEdit()
        self.socks5_address.setPlaceholderText('192.0.2.10')
        self.socks5_address.returnPressed.connect(self.start_socks5_check)
        self.socks5_port = QSpinBox()
        self.socks5_port.setRange(1, 65535)
        self.socks5_port.setValue(SOCKS5_PORT)
        self.socks5_username = QLineEdit()
        self.socks5_username.setPlaceholderText('Если требуется')
        self.socks5_password = QLineEdit()
        self.socks5_password.setEchoMode(QLineEdit.EchoMode.Password)
        for label, field in [('IPv4-адрес прокси', self.socks5_address), ('Порт', self.socks5_port),
                             ('Логин', self.socks5_username), ('Пароль', self.socks5_password)]:
            field.setMaximumWidth(310)
            form.addRow(label, field)
        layout.addLayout(form)
        self.socks5_start = self.button('Проверить адрес', self.start_socks5_check)
        self.socks5_start.setObjectName('primary')
        layout.addWidget(self.socks5_start, alignment=Qt.AlignmentFlag.AlignLeft)
        self.socks5_status = QLabel()
        self.socks5_status.setWordWrap(True)
        self.socks5_status.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.socks5_status)
        layout.addStretch()
        return panel

    def start_socks5_check(self):
        if self.task_running() or (self.worker and self.worker.isRunning()):
            self.socks5_status.setText('Дождитесь завершения текущей проверки.')
            return
        try:
            address = str(ipaddress.IPv4Address(self.socks5_address.text().strip()))
        except ValueError:
            self.socks5_status.setText('Впишите один IPv4-адрес прокси.')
            self.socks5_address.setFocus()
            return
        username = self.socks5_username.text()
        password = self.socks5_password.text()
        if password and not username:
            self.socks5_status.setText('Укажите логин для пароля.')
            return
        if len(username.encode()) > 255 or len(password.encode()) > 255:
            self.socks5_status.setText('Длина логина и пароля — до 255 байт на поле.')
            return
        port = self.socks5_port.value()
        connect_timeout = self.timeout.value()
        self.socks5_start.setEnabled(False)
        self.socks5_status.setText(f'Проверяем {address}:{port}…')
        self.run_task(
            lambda: check_socks5_proxy(address, port, username=username, password=password,
                                       connect_timeout=connect_timeout),
            self.show_socks5_result, self.finish_socks5_check,
        )

    def show_socks5_result(self, result):
        message = f'{result.address} · {result.status}'
        if result.google != '—' or result.example != '—':
            message += f'\nGoogle: {result.google} · Example: {result.example}'
        self.finish_socks5_check(message)

    def finish_socks5_check(self, message):
        self.socks5_status.setText(message)
        self.socks5_start.setEnabled(True)

    def showEvent(self, event):
        super().showEvent(event)
        if not self.startup_checked and os.environ.get('NETSCAN_SMOKE_TEST') != '1':
            self.startup_checked = True
            QTimer.singleShot(0, self.throne_page.startup)

    def set_nekoray(self, visible):
        self.set_nekoray_actions(visible and self.scan_mode.currentIndex() == 0)
        self.settings.setValue('show_nekoray', visible)

    def set_nekoray_actions(self, visible):
        self.neko_copy.setVisible(visible)
        self.neko_file.setVisible(visible)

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
            if self.results is self.classic_results:
                self.table.item(row, 8).setText(speed)
            self.state.setText(f'{address} • загрузка {speed} Мбит/с')

        if self.run_task(run, done, self.state.setText):
            self.table.item(row, 8).setText('—')
            self.state.setText(f'Замеряем скорость {address}…')

    def import_to_throne(self):
        results = self.selected_results(working_only=True)
        if not results:
            self.state.setText('Выберите рабочие прокси для импорта в Throne.')
            return
        credentials = (self.username.text(), self.password.text()) if self.include_credentials.isChecked() else ('', '')
        options = self.routes.client_options()
        def run():
            client = Throne(*options)
            added, failed = client.import_proxies(results, *credentials)
            return f'Импортировано в Throne: {added} • ошибок: {failed}'

        if self.run_task(run, self.state.setText, self.state.setText):
            self.state.setText('Импортируем профили в Throne…')

    def heading(self, text):
        label = QLabel(text); label.setObjectName('heading'); return label

    def refresh_queue(self):
        number = self.networks.count()
        self.queue_summary.setText(f'Подсетей в очереди · {number}')
        priority = self.settings.value('primary_network', DEFAULT_PRIMARY)
        self.refresh_scan_scope()
        self.home_priority.setText(f'Первая подсеть быстрого поиска — {priority}')
        choices = prioritize(self.queue(), priority)
        if choices != [self.primary.itemText(i) for i in range(self.primary.count())]:
            current = self.primary.currentText()
            self.primary.clear()
            self.primary.addItems(choices)
            self.primary.setEditText(current or priority)
        self.empty.setText('Список пуст. Добавьте подсети и начните поиск.' if not number else 'Результаты появятся после начала поиска.')

    def refresh_scan_scope(self):
        selected = len(self.networks.selectedItems()) if self.scan_mode.currentIndex() == 1 else 0
        self.scan_all.setEnabled(not selected)
        priority = self.settings.value('primary_network', DEFAULT_PRIMARY)
        self.scan_scope.setText(f'Выбрано подсетей: {selected}' if selected else f'Основная подсеть  {priority}')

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
        scope = prioritize(networks, priority) if self.scan_all.isChecked() else [priority]
        if self.scan_mode.currentIndex() == 1:
            selected = {item.text() for item in self.networks.selectedItems()}
            self.launch([network for network in networks if network in selected] or scope, socks5=True)
        else:
            self.launch(scope)

    def source_scan_worker(self, subnet):
        options = self.options()
        options.limit = 0
        worker = Worker(Scanner(options), [subnet])
        self.source_worker = worker
        worker.finished.connect(self.source_scan_finished)
        return worker

    def source_scan_finished(self):
        self.source_worker = None

    def check_classic(self):
        options = self.options()
        options.port = 3128
        self.launch(['10.0.0.1/32'], options, quick='classic')

    def find_available(self):
        priority = self.settings.value('primary_network', DEFAULT_PRIMARY)
        networks = prioritize(self.queue(), priority) if self.scan_all.isChecked() else [priority]
        self.launch(networks, self.options(), quick='first')

    def launch(self, networks, options=None, quick='', *, socks5=False):
        if (self.worker and self.worker.isRunning()) or self.task_running():
            return
        self.scan_mode.setCurrentIndex(int(socks5))
        if not networks:
            self.nav.setCurrentRow(SCAN)
            self.scan_tabs.setCurrentIndex(1)
            self.input.setFocus()
            self.state.setText('Добавьте хотя бы одну подсеть или адрес.')
            return
        if host_count(networks) > MAX_HOSTS:
            self.error(f'За один запуск — не более {MAX_HOSTS} адресов. Разделите список.')
            return
        if not socks5 and self.remember.isChecked():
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
            self.nav.setCurrentRow(SCAN)
            self.scan_tabs.setCurrentIndex(0)
            self.quick_diagnostics.show()
        else:
            self.results.clear()
            self.table.setRowCount(0)
            self.count.setText('0 рабочих · 0 найдено')
            self.empty.hide()
            self.nav.setCurrentRow(SCAN)
        if socks5:
            self.scan_tabs.setCurrentIndex(0)
            options = Options(port=SOCKS5_PORT, concurrency=self.parallel.value(),
                              connect_timeout=self.timeout.value(), limit=self.limit.value())
        else:
            options = options or self.options()
        if quick:
            options.limit = 1
        scanner = Scanner(options, socks5=socks5)
        self.worker = Worker(scanner, networks)
        self.worker.result.connect(self.scan_result)
        self.worker.progress.connect(self.update_progress)
        self.worker.summary.connect(self.got_summary)
        self.worker.finished.connect(self.finished)
        self.config.setEnabled(False); self.params.setEnabled(False)
        self.scan_mode.setEnabled(False)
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
        self.add_result_row(result)
        self.update_result_count()

    def add_result_row(self, result):
        row = self.table.rowCount(); self.table.insertRow(row)
        values = [result.address, result.status, result.google, result.example, result.auth, result.http, str(result.elapsed_ms), result.checked, '—']
        for col, value in enumerate(values):
            item = QTableWidgetItem(value)
            if col == 1:
                item.setForeground(QColor('#5ee6b3' if result.working else '#f3c47a'))
            self.table.setItem(row, col, item)
        self.table.setRowHidden(row, self.only_working.isChecked() and not result.working)

    def update_result_count(self):
        self.count.setText(f'{sum(r.working for r in self.results)} рабочих · {len(self.results)} найдено')
        self.empty.setVisible(not self.results)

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
        self.scan_mode.setEnabled(True)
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
        self.update_result_count()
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
        self.launch(list(dict.fromkeys(r.address.split(':')[0] + '/32' for r in self.results)),
                    socks5=self.scan_mode.currentIndex() == 1)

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
            save_history(self.classic_results)
        except (OSError, ValueError):
            self.state.setText('Результаты доступны в окне, но не удалось сохранить историю.')

    def clear_results(self):
        if self.task_running() or (self.worker and self.worker.isRunning()): return
        self.results.clear(); self.table.setRowCount(0); self.update_result_count()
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
        live = self.connection_panel.live
        if live.busy or live.status_pending:
            live.again = False
            live.timer.stop()
            live.status_timer.stop()
            live.stop.set()
            self.state.setText('Завершаем проверку подключения…')
            QTimer.singleShot(200, self.close)
            event.ignore()
            return
        if self.source_worker and self.source_worker.isRunning():
            self.source_worker.scanner.stop.set()
            self.source_worker.finished.connect(self.close)
            event.ignore()
            return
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
            self.socks5_password.clear()
            self.save()
            event.accept()

def main():
    app = QApplication(sys.argv)
    app.setApplicationName("NetScan")
    app.setDesktopFileName("netscan")
    apply_theme(app)
    window = Window(); window.show()
    if os.environ.get('NETSCAN_SMOKE_TEST') == '1':
        QTimer.singleShot(200, app.quit)
    code = app.exec()
    # Dispose Qt ownership cycles before QApplication teardown.
    import shiboken6
    shiboken6.delete(window)
    sys.exit(code)
