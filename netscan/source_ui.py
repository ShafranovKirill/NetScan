"""Choose the first HTTP proxy from the primary subnet or enter it manually."""
import ipaddress

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QStackedWidget, QVBoxLayout, QWidget
from qfluentwidgets import LineEdit, PrimaryPushButton, PushButton, SpinBox

from netscan.networks import DEFAULT_PRIMARY


CLASSIC = '10.0.0.1:3128'


class SourceDialog(QDialog):
    def __init__(self, window, current):
        super().__init__(window)
        self.window = window
        self.address = None
        self.add_vpn = False
        self.worker = None
        self.setWindowTitle('Источник интернета')
        self.resize(500, 450)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self.pages = QStackedWidget()
        outer.addWidget(self.pages)
        page = QWidget()
        self.pages.addWidget(page)
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(12)
        layout.addWidget(window.heading('Выберите источник'))
        self.subnet = window.settings.value('primary_network', DEFAULT_PRIMARY)
        self.progress = QLabel(f'Ищем прокси в сети {self.subnet}…')
        layout.addWidget(self.progress)
        self.list = QListWidget()
        layout.addWidget(self.list, 1)
        self.addresses = set()
        self.add_address(CLASSIC, 'Классический')
        if current != CLASSIC:
            self.add_address(current, 'Последний выбор')
        self.list.itemClicked.connect(self.pick)
        self.list.itemDoubleClicked.connect(lambda item: (self.pick(item), self.confirm()))
        layout.addWidget(QLabel('Или введите адрес вручную'))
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
        select = PrimaryPushButton('Дальше')
        select.clicked.connect(self.confirm)
        actions.addWidget(select)
        layout.addLayout(actions)
        self.ip.returnPressed.connect(self.confirm)
        vpn_page = QWidget()
        self.pages.addWidget(vpn_page)
        vpn_layout = QVBoxLayout(vpn_page)
        vpn_layout.setContentsMargins(24, 22, 24, 20)
        vpn_layout.setSpacing(12)
        vpn_layout.addWidget(window.heading('Добавить VPN?'))
        self.selected = QLabel()
        self.selected.setWordWrap(True)
        vpn_layout.addWidget(self.selected)
        hint = QLabel('Если VPN не нужен, оставьте только источник интернета.')
        hint.setWordWrap(True)
        vpn_layout.addWidget(hint)
        vpn_layout.addStretch()
        next_vpn = PushButton('Выбрать VPN из Throne')
        next_vpn.clicked.connect(self.with_vpn)
        vpn_layout.addWidget(next_vpn)
        finish = PrimaryPushButton('Продолжить без VPN')
        finish.clicked.connect(self.accept)
        vpn_layout.addWidget(finish)
        back = PushButton('Назад к источникам')
        back.clicked.connect(lambda: self.pages.setCurrentIndex(0))
        vpn_layout.addWidget(back)
        QTimer.singleShot(0, self.start_search)

    def start_search(self):
        if not self.isVisible() or self.pages.currentIndex() != 0:
            return
        if self.window.worker and self.window.worker.isRunning():
            self.progress.setText('Сканер уже работает. Можно ввести адрес вручную.')
            return
        if self.window.source_worker and self.window.source_worker.isRunning():
            self.window.source_worker.finished.connect(self.start_search)
            return
        self.worker = self.window.source_scan_worker(self.subnet)
        self.worker.result.connect(self.found)
        self.worker.progress.connect(self.scanned)
        self.worker.summary.connect(self.complete)
        self.worker.finished.connect(self.worker.deleteLater)
        self.worker.finished.connect(self.released)
        self.worker.start()

    def released(self):
        self.worker = None
        if not self.isVisible():
            self.deleteLater()

    def add_address(self, address, label):
        if address not in self.addresses:
            self.addresses.add(address)
            item = QListWidgetItem(f'{label}    {address}')
            item.setData(Qt.ItemDataRole.UserRole, address)
            self.list.addItem(item)

    def found(self, result):
        if result.working:
            self.add_address(result.address, 'Найден в сети')

    def scanned(self, done, total, subnet):
        self.progress.setText(f'Поиск в {subnet} · проверено {done} из {total}')

    def complete(self, message):
        self.progress.setText(f'Поиск завершён · {self.subnet}' if message in ('Завершено', 'Достигнут лимит') else message)

    def pick(self, item):
        host, port = item.data(Qt.ItemDataRole.UserRole).rsplit(':', 1)
        self.ip.setText(host)
        self.port.setValue(int(port))

    def confirm(self):
        try:
            host = ipaddress.IPv4Address(self.ip.text().strip())
        except ValueError:
            self.error.setText('Введите IPv4-адрес, например 10.0.0.1.')
            self.error.show()
            self.ip.setFocus()
            return
        self.address = f'{host}:{self.port.value()}'
        self.selected.setText(f'Источник интернета: {self.address}')
        self.pages.setCurrentIndex(1)

    def with_vpn(self):
        self.add_vpn = True
        self.accept()

    def done(self, result):
        if self.worker:
            self.worker.scanner.stop.set()
        super().done(result)
