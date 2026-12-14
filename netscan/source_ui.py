"""Choose and verify the academic HTTP proxy."""
import ipaddress
import os

from PySide6.QtCore import QSize, Qt, QTimer
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QPlainTextEdit, QVBoxLayout, QWidget
from qfluentwidgets import LineEdit, PrimaryPushButton, PushButton, SpinBox

from netscan.networks import DEFAULT_PRIMARY
from netscan.source_checks import approved_sources


CLASSIC = '10.0.0.1:3128'


class SourceDialog(QDialog):
    def __init__(self, window, current, auto_search=False):
        super().__init__(window)
        self.window = window
        self.address = None
        self.worker = None
        self.subnet = window.settings.value('primary_network', DEFAULT_PRIMARY)
        self.setWindowTitle('Источник интернета')
        self.resize(570, 580)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(12)
        header = QHBoxLayout()
        header.addWidget(window.heading('Источник интернета'), 1)
        self.search = PushButton('Найти автоматически')
        self.search.clicked.connect(self.start_search)
        header.addWidget(self.search)
        layout.addLayout(header)
        layout.addWidget(QLabel('Разрешённые прокси · по одному в строке · только на этот сеанс'))
        self.entries = QPlainTextEdit()
        self.entries.setAccessibleName('Разрешённые прокси')
        self.entries.setMaximumHeight(90)
        self.entries.setPlaceholderText('http://192.0.2.1:3128\nsocks5://192.0.2.2:1080')
        self.entries.setPlainText('\n'.join(f'{scheme}://{ip}:{port}' for scheme, ip, port in window.approved_sources))
        self.entries.textChanged.connect(self.invalidate_sources)
        layout.addWidget(self.entries)
        self.progress = QLabel('Без схемы используется HTTP. Проверка без авторизации. SOCKS5 можно только проверить.')
        self.progress.setWordWrap(True)
        layout.addWidget(self.progress)
        self.list = QListWidget()
        self.list.setAccessibleName('Источники интернета')
        layout.addWidget(self.list, 1)
        self.addresses = {}
        self.history_enabled = os.environ.get('NETSCAN_NO_HISTORY') != '1'
        previous = window.settings.value('connection/last_verified_http', '') if self.history_enabled else ''
        if self.history_enabled and not previous:
            previous = next((r.address for r in reversed(window.classic_results) if r.working), '')
        if previous:
            try:
                scheme, host, port = approved_sources(previous)[0]
                previous = f'{host}:{port}' if scheme == 'http' else ''
            except (AttributeError, ValueError):
                previous = ''
        self.add_address(current, 'Классический прокси' if current == CLASSIC else 'Сохранённый источник', 'Выбран')
        if previous and previous != current:
            self.add_address(previous, 'Ранее прошёл проверку', 'HTTP')
        if CLASSIC not in self.addresses:
            self.add_address(CLASSIC, 'Классический прокси', '')
        self.list.itemActivated.connect(self.select_item)
        self.list.itemClicked.connect(self.select_item)
        layout.addWidget(QLabel('Ввести адрес вручную'))
        fields = QHBoxLayout()
        self.ip = LineEdit()
        self.ip.setAccessibleName('IP-адрес источника')
        self.ip.setPlaceholderText('Например, 10.0.0.1')
        self.port = SpinBox()
        self.port.setAccessibleName('Порт прокси')
        self.port.setRange(1, 65535)
        host, port = current.rsplit(':', 1)
        self.ip.setText(host)
        self.port.setValue(int(port))
        fields.addWidget(self.ip, 1)
        fields.addWidget(self.port)
        layout.addLayout(fields)
        self.error = QLabel()
        self.error.setWordWrap(True)
        self.error.hide()
        layout.addWidget(self.error)
        actions = QHBoxLayout()
        actions.addStretch()
        cancel = PushButton('Отмена')
        cancel.clicked.connect(self.reject)
        actions.addWidget(cancel)
        select = PrimaryPushButton('Выбрать адрес')
        select.clicked.connect(self.confirm)
        actions.addWidget(select)
        layout.addLayout(actions)
        self.ip.returnPressed.connect(self.confirm)
        if auto_search and window.approved_sources:
            QTimer.singleShot(0, self.start_search)
        elif auto_search:
            self.entries.setFocus()

    def invalidate_sources(self):
        # Never reuse a previous approval after the user edits or clears the list.
        self.window.approved_sources = []

    def start_search(self):
        if not self.isVisible() or self.worker or self.window.closing:
            return
        if self.window.worker or self.window.source_worker:
            self.progress.setText('Дождитесь окончания текущей проверки.')
            return
        try:
            sources = approved_sources(self.entries.toPlainText())
            self.worker = self.window.source_scan_worker(sources, self.subnet)
        except ValueError as exc:
            self.progress.setText(str(exc))
            return
        self.window.approved_sources = sources
        self.search.setEnabled(False)
        self.entries.setReadOnly(True)
        self.error.hide()
        self.list.clear()
        self.addresses.clear()
        self.worker.found.connect(self.found)
        self.worker.progress.connect(self.progress.setText)
        self.worker.summary.connect(self.progress.setText)
        self.worker.finished.connect(self.worker.deleteLater)
        self.worker.finished.connect(self.released)
        self.worker.start()

    def released(self):
        self.worker = None
        if not self.isVisible():
            self.deleteLater()
        else:
            self.entries.setReadOnly(False)
            self.search.setEnabled(True)

    def add_address(self, address, label, status):
        if address in self.addresses:
            item, indicator = self.addresses[address]
        else:
            item = QListWidgetItem()
            item.setSizeHint(QSize(0, 58))
            item.setData(Qt.ItemDataRole.UserRole, address)
            self.list.addItem(item)
            row = QWidget()
            row.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            line = QHBoxLayout(row)
            line.setContentsMargins(12, 4, 12, 4)
            labels = QVBoxLayout()
            labels.setSpacing(0)
            labels.addWidget(QLabel(label))
            labels.addWidget(QLabel(address))
            line.addLayout(labels, 1)
            indicator = QLabel()
            line.addWidget(indicator)
            self.list.setItemWidget(item, row)
            self.addresses[address] = (item, indicator)
        indicator.setText(status)
        item.setData(Qt.ItemDataRole.AccessibleTextRole, f'{label}, {address}, {status}')
        return item

    def found(self, scheme, address):
        if scheme == 'socks5':
            self.progress.setText(f'SOCKS5 {address} подтвердил доступ в интернет. Для подключения здесь нужен HTTP.')
            return
        if not self.isVisible():
            return
        if self.history_enabled:
            self.window.settings.setValue('connection/last_verified_http', address)
        item = self.add_address(address, 'HTTP-прокси', 'Доступен')
        self.list.setCurrentItem(item)
        host, port = address.rsplit(':', 1)
        self.ip.setText(host)
        self.port.setValue(int(port))
        self.progress.setText(f'Интернет доступен через {address}. Выберите источник для подключения.')

    def select_item(self, item):
        self.address = item.data(Qt.ItemDataRole.UserRole)
        self.accept()

    def confirm(self):
        try:
            host = ipaddress.IPv4Address(self.ip.text().strip())
        except ValueError:
            self.error.setText('Введите IPv4-адрес, например 10.0.0.1.')
            self.error.show()
            self.ip.setFocus()
            return
        self.address = f'{host}:{self.port.value()}'
        self.accept()

    def done(self, result):
        if self.worker:
            self.worker.stop.set()
        super().done(result)
