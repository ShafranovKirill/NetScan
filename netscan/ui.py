from __future__ import annotations
import os
import ipaddress
import sys
from pathlib import Path
from PySide6.QtCore import Qt, QSize, QSettings, QThread, Signal, QTimer, QRegularExpression
from PySide6.QtGui import QPixmap, QIcon, QRegularExpressionValidator, QColor
from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QLabel,
    QListWidget, QAbstractItemView, QTableWidget, QTableWidgetItem,
    QVBoxLayout, QHBoxLayout, QFormLayout, QSplitter,
    QGroupBox, QFileDialog, QMessageBox, QProgressBar, QHeaderView, QStackedWidget, QFrame, QComboBox, QScrollArea)
from qfluentwidgets import (CheckBox as QCheckBox, DoubleSpinBox as QDoubleSpinBox, FluentIcon, Pivot, PrimaryPushButton,
                            LineEdit as QLineEdit, PushButton as QPushButton, SpinBox as QSpinBox, Theme)
from netscan.appearance import apply_theme, table_message
from netscan.core import (Options, Scanner, Result, normalize_networks, host_count, MAX_HOSTS, SOCKS5_PORT,
                          check_selected_proxy, check_socks5_proxy, proxy_download_speed)
from netscan.inventory_ui import InventoryOptions, InventoryResults, InventoryWorker, parallel_label
from netscan.networks import DEFAULT_PRIMARY, local_networks, prioritize
from netscan.source_ui import SourceDialog
from netscan.source_checks import SourceWorker
from netscan.routes_ui import RoutesPage
from netscan.throne_page import ThronePage
from netscan.subscriptions import SubscriptionsPage
from netscan.connection_ui import ConnectionPanel
from netscan.throne import Throne, ThroneError
from netscan import __version__
from netscan.preferences import load_credentials, save_credentials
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
        self.approved_sources = []
        self.source_worker = None
        self.worker = None
        self.task = None
        self.task_callbacks = None
        self.pending_page = None
        self.closing = False
        self.close_timer = QTimer(self)
        self.close_timer.setInterval(50)
        self.close_timer.timeout.connect(self.close_when_idle)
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
            126, 78, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
        side.addWidget(brand)
        self.nav = QListWidget(); self.nav.setObjectName('navigation')
        self.nav.addItems(['Главная', 'Сканирование', 'Маршруты', 'Подписки', 'Throne'])
        self.nav.setIconSize(QSize(18, 18))
        for index, icon in enumerate((FluentIcon.HOME, FluentIcon.SEARCH, FluentIcon.GLOBE,
                                      FluentIcon.LIBRARY, FluentIcon.LINK)):
            self.nav.item(index).setIcon(icon.icon(Theme.DARK))
            self.nav.item(index).setSizeHint(QSize(160, 43))
        self.nav.setSpacing(2)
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
        self.scan_mode.addItems(['Классика (HTTP)', 'SOCKS5', 'Все порты'])
        scan_header.addWidget(self.scan_mode)
        self.scan_connect = self.button('Подключить Throne', lambda: self.throne_page.request_connection())
        self.scan_connect.hide()
        scan_header.addWidget(self.scan_connect)
        scan_frame.addLayout(scan_header)
        self.scan_navigation = Pivot()
        scan_frame.addWidget(self.scan_navigation)
        self.scan_tabs = QStackedWidget()
        scan_frame.addWidget(self.scan_tabs, 1)
        self.pages.addWidget(scan_shell)
        self.scan_all = QCheckBox('Включить остальные подсети из очереди')
        self.scan_all.setChecked(self.settings.value('scan_all', False, type=bool))
        self.scan_all.toggled.connect(lambda value: self.settings.setValue('scan_all', value))
        self.scan_scope = QLabel()
        scope_row = QHBoxLayout()
        scope_row.addWidget(self.scan_scope, 1)
        scan.addLayout(scope_row)
        self.diagnostics_title = diagnostics_title
        scan.addWidget(diagnostics_title, alignment=Qt.AlignmentFlag.AlignLeft)
        scan.addWidget(diagnostics)
        top = QHBoxLayout()
        self.count = QLabel('0 рабочих · 0 найдено'); self.count.setObjectName('counter')
        top.addWidget(self.count, 1)
        self.only_working = QCheckBox('Только рабочие'); self.only_working.toggled.connect(self.filter_rows)
        scan.addLayout(top)
        self.table = QTableWidget(0, 9)
        self.table.setShowGrid(False)
        self.table.setHorizontalHeaderLabels(['Прокси', 'Состояние', 'Google', 'Example', 'Авторизация', 'HTTP', 'мс', 'Время', 'Мбит/с'])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.table.setAlternatingRowColors(True); self.table.verticalHeader().hide()
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setToolTip('Рабочий прокси подтвердил доступ к Google и Example.com по HTTPS с проверкой сертификатов.')
        scan.addWidget(self.table, 1)
        self.inventory_results = InventoryResults()
        self.inventory_results.check.clicked.connect(self.check_inventory_selection)
        scan.addWidget(self.inventory_results, 1)
        self.inventory_results.hide()
        self.empty = table_message(self.table, 'Здесь появятся результаты проверки')
        sharing = QHBoxLayout()
        self.share = self.button('Добавить в Throne', lambda: self.import_to_throne())
        self.share.setObjectName('primary')
        sharing.addWidget(self.share)
        self.speed = self.button('Скорость', self.measure_speed)
        self.speed.setToolTip('Скачать до 5 МБ через один выбранный HTTP-прокси')
        sharing.addWidget(self.speed)
        sharing.addStretch()
        self.clear_action = self.button('Очистить', self.clear_results)
        sharing.addWidget(self.clear_action)
        scan.addLayout(sharing)
        self.scan_tabs.addWidget(scan_page)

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
        subnet.addWidget(self.config, 1); self.scan_tabs.addWidget(subnet_page)

        self.routes = RoutesPage(self)
        self.pages.addWidget(self.routes)
        self.subscriptions = SubscriptionsPage(self)
        self.pages.addWidget(self.subscriptions)

        params_page = QWidget(); params_layout = QVBoxLayout(params_page); params_layout.setContentsMargins(0, 0, 0, 0); params_layout.setSpacing(20)
        self.params = QFrame()
        self.params.setObjectName('connectionStep')
        form = QFormLayout(self.params); form.setContentsMargins(18, 14, 18, 14); form.setHorizontalSpacing(28); form.setVerticalSpacing(10)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        self.port = QSpinBox(); self.port.setRange(1, 65535); self.port.setValue(3128)
        self.parallel = QSpinBox(); self.parallel.setRange(1, 2000); self.parallel.setValue(12)
        parallel_title = parallel_label(self.parallel, 'Одновременных проверок', 'HTTP и SOCKS5')
        self.timeout = QDoubleSpinBox(); self.timeout.setRange(.2, 5); self.timeout.setSingleStep(.2); self.timeout.setValue(.8); self.timeout.setSuffix(' с')
        self.limit = QSpinBox(); self.limit.setRange(0, 10000); self.limit.setSpecialValueText('Без ограничения')
        for label, field in [('Порт прокси', self.port), (parallel_title, self.parallel), ('Ожидание ответа порта', self.timeout), ('Остановиться после рабочих', self.limit)]:
            field.setMaximumWidth(310); form.addRow(label, field)
        self.primary = QComboBox()
        self.primary.setEditable(True)
        self.primary.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.primary.setMaximumWidth(310)
        self.primary.setEditText(self.settings.value('primary_network', DEFAULT_PRIMARY))
        self.primary.lineEdit().setPlaceholderText(DEFAULT_PRIMARY)
        form.addRow('Основная подсеть', self.primary)
        access = QLabel('Авторизация')
        access.setObjectName('stepHeading')
        form.addRow(access)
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
        self.include_credentials = QCheckBox('Добавлять логин и пароль при импорте в Throne')
        self.include_credentials.setChecked(self.settings.value('include_credentials', True, type=bool))
        self.only_working.setChecked(self.settings.value('only_working', False, type=bool))
        for setting in (self.scan_all, self.only_working, self.include_credentials):
            form.addRow(setting)
        self.scan_form = form
        self.proxy_fields = (self.port, self.parallel, self.timeout, self.limit, access, self.username,
                             self.password, self.remember, show_password, note, self.only_working)
        self.inventory_options = InventoryOptions(self.settings)
        self.inventory_options.only_internet.toggled.connect(self.inventory_results.filter_internet)
        self.inventory_results.filter_internet(self.inventory_options.only_internet.isChecked())
        form.insertRow(0, self.inventory_options)
        self.inventory_options.hide()
        self.socks5_panel = self.build_socks5_panel()
        self.socks5_panel.hide()
        params_layout.addWidget(self.socks5_panel)
        params_layout.addStretch()
        settings_page = QWidget()
        settings_layout = QVBoxLayout(settings_page)
        settings_layout.setContentsMargins(0, 0, 0, 0)
        settings_scroll = QScrollArea()
        settings_scroll.setWidgetResizable(True)
        settings_scroll.setFrameShape(QFrame.Shape.NoFrame)
        settings_scroll.setWidget(params_page)
        settings_layout.addWidget(settings_scroll, 1)
        footer = QHBoxLayout()
        footer.addWidget(self.button('Сбросить настройки', self.reset_defaults))
        self.settings_notice = QLabel('')
        self.settings_notice.setWordWrap(True)
        self.settings_notice.setObjectName('muted')
        footer.addWidget(self.settings_notice, 1)
        save = PrimaryPushButton('Сохранить параметры')
        save.clicked.connect(self.save_parameters)
        footer.addWidget(save)
        settings_layout.addLayout(footer)
        self.scan_tabs.addWidget(settings_page)
        for key, title, page in [('results', 'Результаты', scan_page), ('subnets', 'Подсети', subnet_page),
                                 ('settings', 'Параметры', settings_page)]:
            page.setObjectName(key)
            self.scan_navigation.addItem(key, title, lambda checked=False, page=page: self.scan_tabs.setCurrentWidget(page))
        self.scan_navigation.setCurrentItem('results')
        self.scan_tabs.currentChanged.connect(
            lambda index: self.scan_navigation.setCurrentItem(self.scan_tabs.widget(index).objectName()))
        self.throne_page = ThronePage(self)
        self.pages.addWidget(self.throne_page)
        self.startup_checked = False

        self.state = QLabel(''); self.state.setObjectName('muted'); content_layout.addWidget(self.state)
        self.progress = QProgressBar(); self.progress.setRange(0, 100); self.progress.setValue(0); self.progress.setFixedHeight(8); self.progress.setTextVisible(False); content_layout.addWidget(self.progress)
        self.start = PrimaryPushButton('Начать поиск')
        self.start.clicked.connect(self.toggle_scan)
        scan_header.addWidget(self.start)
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

        # Restore the view after loading HTTP history into its own model.
        for key, widget in [('scan_mode', self.scan_mode), ('scan_tab', self.scan_tabs)]:
            try:
                index = int(self.settings.value(key, 0))
            except (TypeError, ValueError):
                continue
            if 0 <= index < widget.count():
                widget.setCurrentIndex(index)
        selected = self.settings.value('selected_rows', '', type=str).split(',')
        for row in selected:
            if row.isdecimal() and len(row) < 10 and int(row) < self.networks.count():
                self.networks.item(int(row)).setSelected(True)

    def change_page(self, index):
        if self.closing:
            return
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
        self.progress.setVisible(bool(self.worker and self.worker.isRunning()) and self.nav.currentRow() == SCAN)

    def change_scan_mode(self, index):
        socks5 = index == 1
        self.results = self.socks5_results if socks5 else self.classic_results
        self.table.setRowCount(0)
        for result in self.results:
            self.add_result_row(result)
        self.update_result_count()
        self.socks5_panel.setVisible(socks5)
        inventory = index == 2
        self.inventory_results.setVisible(inventory)
        self.inventory_options.setVisible(inventory)
        for field in self.proxy_fields:
            self.scan_form.setRowVisible(field, not inventory)
        self.table.setVisible(not inventory)
        self.count.setVisible(not inventory)
        self.empty.setVisible(not inventory and not self.results)
        self.diagnostics_title.setVisible(not inventory)
        if inventory:
            self.quick_diagnostics.hide()
        self.share.setVisible(index == 0)
        self.speed.setVisible(index == 0)
        self.include_credentials.setVisible(index == 0)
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
        if self.closing or self.task_running() or self.worker is not None:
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

    def reset_defaults(self):
        if self.closing or self.task_running() or self.worker is not None:
            self.state.setText('Дождитесь завершения текущей операции.')
            return
        if QMessageBox.question(self, 'Сбросить настройки NetScan?',
                                'Восстановить параметры поиска и наборы маршрутов?') != QMessageBox.StandardButton.Yes:
            return
        self.port.setValue(3128)
        self.inventory_options.reset()
        self.inventory_options.save()
        self.parallel.setValue(500)
        self.timeout.setValue(.8)
        self.limit.setValue(0)
        self.mask.setValue(24)
        self.primary.setEditText(DEFAULT_PRIMARY)
        self.only_working.setChecked(False)
        self.networks.clearSelection()
        self.scan_mode.setCurrentIndex(0)
        self.include_credentials.setChecked(True)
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
        if self.closing or self.task_running():
            return False
        self.task_callbacks = success, failure
        self.task = Task(work, self)
        self.task.succeeded.connect(self.task_succeeded)
        self.task.failed.connect(self.task_failed)
        self.task.finished.connect(self.task_finished)
        self.task.start()
        return True

    def task_succeeded(self, value):
        if not self.closing:
            self.task_callbacks[0](value)

    def task_failed(self, message):
        if not self.closing:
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
        selected = len(self.networks.selectedItems()) if self.scan_mode.currentIndex() in (1, 2) else 0
        self.scan_all.setEnabled(not selected)
        priority = self.settings.value('primary_network', DEFAULT_PRIMARY)
        self.scan_scope.setText(f'Выбрано подсетей: {selected}' if selected else f'Основная подсеть  {priority}')

    def save_parameters(self):
        if self.scan_mode.currentIndex() == 2:
            try:
                self.inventory_options.save()
            except ValueError as exc:
                self.settings_notice.setText(str(exc))
                return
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
        self.settings.setValue('networks', self.queue())
        self.settings.setValue('selected_rows', ','.join(str(self.networks.row(item)) for item in self.networks.selectedItems()))
        self.settings.setValue('scan_mode', self.scan_mode.currentIndex())
        self.settings.setValue('scan_tab', self.scan_tabs.currentIndex())
        self.settings.setValue('only_working', self.only_working.isChecked())
        self.settings.setValue('include_credentials', self.include_credentials.isChecked())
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
        if self.scan_mode.currentIndex() in (1, 2):
            selected = {item.text() for item in self.networks.selectedItems()}
            scope = [network for network in networks if network in selected] or scope
            if self.scan_mode.currentIndex() == 2:
                self.launch_inventory(scope)
            else:
                self.launch(scope, socks5=True)
        else:
            self.launch(scope)

    def launch_inventory(self, networks):
        if self.closing or self.task_running() or self.worker is not None:
            return
        try:
            scanner = self.inventory_options.save()
        except ValueError as exc:
            self.scan_tabs.setCurrentIndex(2)
            self.settings_notice.setText(str(exc))
            return
        self.inventory_results.model.clear()
        self.scan_tabs.setCurrentIndex(0)
        self.worker = InventoryWorker(scanner, networks, self)
        self.worker.batch.connect(self.inventory_results.model.append)
        self.worker.progress.connect(self.inventory_progress)
        self.worker.summary.connect(self.got_summary)
        self.worker.finished.connect(self.finished)
        self.begin_worker()

    def inventory_progress(self, done, total):
        self.progress.setValue(round(done * 100 / total) if total else 0)
        if self.closing or self.worker.scanner.stop.is_set():
            return
        counts = self.inventory_results.model.progress_text()
        self.state.setText(f'Проверено TCP-портов: {done:,} / {total:,}  {counts}')

    def check_inventory_selection(self):
        view = self.inventory_results
        index = view.selected_source()
        if self.closing or self.scan_mode.currentIndex() != 2 or not index.isValid() or self.task_running() or view.busy:
            return
        endpoint = view.model.rows[index.row()]
        timeout = self.inventory_options.timeout.value()
        view.busy = True
        view.refresh_selection()
        view.model.set_outcome(index, 'Проверяем…')

        def finish(state, detail):
            view.model.set_outcome(index, state, detail)
            view.busy = False
            view.refresh_selection()

        def completed(result):
            detail = result.status
            if result.google != '—' or result.example != '—':
                detail += f' · Google: {result.google} · Example: {result.example}'
            finish('Есть интернет' if result.working else 'Не подтверждён', detail)

        self.run_task(lambda: check_selected_proxy(endpoint.ip, endpoint.port, connect_timeout=timeout),
                      completed, lambda message: finish('Ошибка', message))

    def source_scan_worker(self, sources, primary):
        worker = SourceWorker(sources, primary, self.timeout.value())
        if self.closing:
            worker.stop.set()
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
        if self.closing or self.worker is not None or self.task_running():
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
        self.begin_worker()

    def begin_worker(self):
        self.config.setEnabled(False); self.params.setEnabled(False)
        self.scan_mode.setEnabled(False)
        self.start.setText('Остановить')
        self.clear_action.setEnabled(False)
        self.classic.setEnabled(False); self.find_first.setEnabled(False); self.speed.setEnabled(False)
        self.progress.setValue(0); self.state.setText('Поиск запущен…')
        self.progress.show()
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
        if self.closing or self.worker.scanner.stop.is_set():
            return
        mode = 'Пауза' if self.worker.scanner.paused.is_set() else 'Проверка'
        self.state.setText(f'{mode}: {network} • {done:,} / {total:,} адресов')

    def got_summary(self, message):
        self.last_summary = message

    def finished(self):
        worker = self.worker
        self.worker = None
        worker.deleteLater()
        if self.closing:
            return
        self.config.setEnabled(True); self.params.setEnabled(True)
        self.scan_mode.setEnabled(True)
        self.start.setText('Начать поиск')
        self.start.setEnabled(True); self.clear_action.setEnabled(True)
        self.classic.setEnabled(True); self.find_first.setEnabled(True); self.speed.setEnabled(True)
        if isinstance(worker, InventoryWorker):
            model = self.inventory_results.model
            self.state.setText(f'{self.last_summary} · проверено TCP-портов: {sum(model.counts.values())}  {model.progress_text()}')
            self.refresh_scan_controls()
            return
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

    def toggle_scan(self):
        if self.closing:
            return
        if self.worker is not None:
            self.stop_scan()
        else:
            self.start_scan()

    def stop_scan(self):
        if self.worker is None:
            return
        self.worker.scanner.stop.set(); self.state.setText('Остановка • ожидаем завершения текущих запросов…')
        self.start.setText('Остановка…')
        self.start.setEnabled(False)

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

    def persist_results(self):
        if os.environ.get('NETSCAN_NO_HISTORY') == '1': return
        try:
            save_history(self.classic_results)
        except (OSError, ValueError):
            self.state.setText('Результаты доступны в окне, но не удалось сохранить историю.')

    def clear_results(self):
        if self.closing or self.task_running() or self.worker is not None: return
        if self.scan_mode.currentIndex() == 2:
            self.inventory_results.model.clear()
            self.state.clear()
            return
        if self.results is self.classic_results:
            self.settings.remove('connection/last_verified_http')
        self.results.clear(); self.table.setRowCount(0); self.update_result_count()
        self.refresh_queue(); self.empty.show(); self.persist_results()
        self.state.setText('Сохранённые результаты очищены')

    def background_work_pending(self):
        live = self.connection_panel.live
        return (self.worker is not None or self.source_worker is not None or
                self.task is not None or live.busy or live.status_pending)

    def close_when_idle(self):
        if not self.background_work_pending():
            self.close_timer.stop()
            self.close()

    def closeEvent(self, event):
        if not self.closing:
            self.closing = True
            self.pending_page = None
            self.centralWidget().setEnabled(False)
            live = self.connection_panel.live
            live.timer.stop()
            live.status_timer.stop()
            live.again = False
            live.status_epoch += 1
            live.stop.set()
            live.detail_stop.set()
            live.hide()
            self.routes.timer.stop()
            for dialog in self.findChildren(SourceDialog):
                if dialog.isVisible():
                    dialog.reject()
            if self.worker is not None:
                self.worker.scanner.stop.set()
            if self.source_worker is not None:
                self.source_worker.stop.set()
        if self.background_work_pending():
            self.state.setText('Завершаем проверки…')
            if not self.close_timer.isActive():
                self.close_timer.start()
            event.ignore()
            return
        self.close_timer.stop()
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
