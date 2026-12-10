from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt, QThread, Signal
from PySide6.QtWidgets import QFormLayout, QHeaderView, QVBoxLayout, QWidget
from qfluentwidgets import ComboBox, DoubleSpinBox, LineEdit, SpinBox, TableView

from netscan.port_inventory import DEFAULT_PORTS, PortInventory, parse_ports


STATUS = {'open': 'Открыт', 'closed': 'Закрыт', 'timeout': 'Таймаут',
          'unreachable': 'Недоступен', 'error': 'Ошибка соединения'}


class InventoryWorker(QThread):
    batch = Signal(object)
    progress = Signal(object, object)
    summary = Signal(str)

    def __init__(self, scanner, networks, parent):
        super().__init__(parent)
        self.scanner = scanner
        self.networks = networks

    def run(self):
        try:
            message = self.scanner.run(self.networks, self.batch.emit, self.progress.emit)
        except ValueError as exc:
            message = str(exc)
        except Exception:
            message = 'Ошибка TCP-проверки'
        self.summary.emit(message)


class InventoryOptions(QWidget):
    def __init__(self, settings):
        super().__init__()
        self.settings = settings
        layout = QFormLayout(self)
        self.ports = LineEdit()
        self.parallel = SpinBox()
        self.parallel.setRange(1, 500)
        self.timeout = DoubleSpinBox()
        self.timeout.setRange(.2, 5)
        self.timeout.setSingleStep(.1)
        self.timeout.setSuffix(' с')
        self.reset()
        self.ports.setText(settings.value('inventory/ports', self.ports.text()))
        self.parallel.setValue(settings.value('inventory/concurrency', 500, type=int))
        self.timeout.setValue(settings.value('inventory/timeout', 1., type=float))
        for title, field in [('TCP-порты', self.ports), ('Одновременных соединений', self.parallel),
                             ('Ожидание соединения', self.timeout)]:
            layout.addRow(title, field)

    def reset(self):
        self.ports.setText(', '.join(map(str, DEFAULT_PORTS)))
        self.parallel.setValue(500)
        self.timeout.setValue(1.)

    def save(self):
        ports = parse_ports(self.ports.text())
        self.settings.setValue('inventory/ports', ', '.join(map(str, ports)))
        self.settings.setValue('inventory/concurrency', self.parallel.value())
        self.settings.setValue('inventory/timeout', self.timeout.value())
        return PortInventory(ports=ports, concurrency=self.parallel.value(), timeout=self.timeout.value())


class PortTableModel(QAbstractTableModel):
    def __init__(self, parent):
        super().__init__(parent)
        self.rows = []

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else 3

    def data(self, index, role):
        if index.isValid() and role == Qt.ItemDataRole.DisplayRole:
            row = self.rows[index.row()]
            return (row.ip, row.port, STATUS[row.status])[index.column()]

    def headerData(self, section, orientation, role):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return ('Адрес', 'Порт', 'Состояние TCP')[section]
        return super().headerData(section, orientation, role)

    def append(self, rows):
        if rows:
            self.beginInsertRows(QModelIndex(), len(self.rows), len(self.rows) + len(rows) - 1)
            self.rows.extend(rows)
            self.endInsertRows()

    def clear(self):
        self.beginResetModel()
        self.rows.clear()
        self.endResetModel()


class InventoryResults(QWidget):
    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.model = PortTableModel(self)
        proxy = QSortFilterProxyModel(self)
        proxy.setSourceModel(self.model)
        proxy.setFilterKeyColumn(2)
        statuses = ['', *STATUS.values()]
        selector = ComboBox()
        selector.addItems(['Все состояния', *STATUS.values()])
        selector.currentIndexChanged.connect(lambda index: proxy.setFilterFixedString(statuses[index]))
        layout.addWidget(selector)
        table = TableView()
        table.setModel(proxy)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        table.verticalHeader().hide()
        layout.addWidget(table)
