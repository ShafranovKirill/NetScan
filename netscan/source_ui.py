"""Choose and verify the academic HTTP proxy."""
import ipaddress

from PySide6.QtCore import QSize, Qt, QTimer
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QVBoxLayout, QWidget
from qfluentwidgets import LineEdit, PrimaryPushButton, PushButton, SpinBox

from netscan.networks import DEFAULT_PRIMARY


CLASSIC = '10.0.0.1:3128'


class SourceDialog(QDialog):
    def __init__(self, window, current, auto_search=False):
        super().__init__(window)
        self.window = window
        self.address = None
        self.worker = None
        self.matched = None
        self.subnet = window.settings.value('primary_network', DEFAULT_PRIMARY)
        self.setWindowTitle('Источник интернета')
        self.resize(570, 465)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(12)
        header = QHBoxLayout()
        header.addWidget(window.heading('Источник интернета'), 1)
        self.search = PushButton('Найти автоматически')
        self.search.clicked.connect(self.start_search)
        header.addWidget(self.search)
        layout.addLayout(header)
        self.progress = QLabel(f'Сначала проверим {CLASSIC}, затем сеть {self.subnet}.')
        self.progress.setWordWrap(True)
        layout.addWidget(self.progress)
        self.list = QListWidget()
        self.list.setAccessibleName('Источники интернета')
        layout.addWidget(self.list, 1)
        self.addresses = {}
        self.add_address(CLASSIC, 'Классический прокси', 'Выбран' if current == CLASSIC else '')
        if current != CLASSIC:
            self.add_address(current, 'Сохранённый источник', 'Выбран')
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
        if auto_search:
            QTimer.singleShot(0, self.start_search)

    def start_search(self):
        if not self.isVisible() or self.worker:
            return
        if any(worker and worker.isRunning() for worker in (self.window.worker, self.window.source_worker)):
            self.progress.setText('Сканер уже работает. Дождитесь окончания или введите адрес вручную.')
            return
        self.search.setEnabled(False)
        self.matched = None
        for address, (item, indicator) in list(self.addresses.items()):
            if indicator.text() in ('Недоступен', 'Доступен'):
                indicator.clear()
                item.setData(Qt.ItemDataRole.AccessibleTextRole, address)
        self.scan(classic=True)

    def scan(self, classic):
        self.classic = classic
        self.scan_summary = None
        network = '10.0.0.1/32' if classic else self.subnet
        self.progress.setText(f'Проверяем {CLASSIC}…' if classic else f'Ищем первый доступный прокси в {network}…')
        self.worker = self.window.source_scan_worker(network)
        self.worker.scanner.options.limit = 1
        if classic:
            self.worker.scanner.options.port = 3128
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
        elif self.classic and not self.matched and self.scan_summary == 'Завершено':
            self.scan(classic=False)
        else:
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

    def found(self, result):
        if result.working:
            self.matched = result.address
            item = self.add_address(result.address, 'Классический прокси' if self.classic else 'Прокси из подсети', 'Доступен')
            self.list.setCurrentItem(item)
            host, port = result.address.rsplit(':', 1)
            self.ip.setText(host)
            self.port.setValue(int(port))

    def scanned(self, done, total, subnet):
        if not self.classic and not self.matched:
            self.progress.setText(f'Поиск в {subnet} · проверено {done} из {total}')

    def complete(self, message):
        self.scan_summary = message
        if self.matched:
            self.progress.setText(f'Интернет доступен через {self.matched}. Выберите источник для подключения.')
        elif self.classic and message == 'Завершено':
            self.add_address(CLASSIC, 'Классический прокси', 'Недоступен')
        elif message == 'Завершено':
            self.progress.setText('Доступный источник не найден. Можно повторить поиск или ввести адрес вручную.')
        else:
            self.progress.setText(message)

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
            self.worker.scanner.stop.set()
        super().done(result)
