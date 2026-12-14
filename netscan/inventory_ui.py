from collections import Counter

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, QSortFilterProxyModel, Qt, QThread, Signal
from PySide6.QtWidgets import QAbstractItemView, QFormLayout, QHeaderView, QVBoxLayout, QWidget
from qfluentwidgets import BodyLabel, CheckBox, PushButton, DoubleSpinBox, LineEdit, SpinBox, TableView

from netscan.port_inventory import DEFAULT_CONCURRENCY, DEFAULT_PORTS, MAX_CONCURRENCY, PortInventory, parse_ports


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


def parallel_label(field, title, mode):
    limits = f'{field.minimum()}–{field.maximum()}'
    hint = f'{mode} · Допустимо {limits}. По умолчанию {field.value()}.'
    field.setToolTip(hint)
    field.setAccessibleDescription(hint)
    return f'{title} ({limits})'


class InventoryOptions(QWidget):
    def __init__(self, settings):
        super().__init__()
        self.settings = settings
        layout = QFormLayout(self)
        self.ports = LineEdit()
        self.parallel = SpinBox()
        self.parallel.setRange(1, MAX_CONCURRENCY)
        self.timeout = DoubleSpinBox()
        self.timeout.setRange(.2, 5)
        self.timeout.setSingleStep(.1)
        self.timeout.setSuffix(' с')
        self.only_internet = CheckBox('Только с интернетом')
        self.reset()
        parallel_title = parallel_label(self.parallel, 'Одновременных соединений', 'TCP')
        self.ports.setText(settings.value('inventory/ports', self.ports.text()))
        self.parallel.setValue(settings.value('inventory/concurrency', DEFAULT_CONCURRENCY, type=int))
        self.timeout.setValue(settings.value('inventory/timeout', 1., type=float))
        for title, field in [('TCP-порты', self.ports), (parallel_title, self.parallel),
                             ('Ожидание соединения', self.timeout)]:
            layout.addRow(title, field)
        self.only_internet.setChecked(settings.value('inventory/only_internet', False, type=bool))
        self.only_internet.toggled.connect(lambda checked: settings.setValue('inventory/only_internet', checked))
        layout.addRow(self.only_internet)

    def reset(self):
        self.ports.setText(', '.join(map(str, DEFAULT_PORTS)))
        self.parallel.setValue(DEFAULT_CONCURRENCY)
        self.timeout.setValue(1.)
        self.only_internet.setChecked(False)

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
        self.counts = Counter()
        self.outcomes = {}

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else 4

    def data(self, index, role):
        if index.isValid() and index.column() == 3 and role == Qt.ItemDataRole.ToolTipRole:
            return self.outcomes.get(index.row(), ('', ''))[1]
        if index.isValid() and role == Qt.ItemDataRole.DisplayRole:
            row = self.rows[index.row()]
            outcome, detail = self.outcomes.get(index.row(), ('Не проверен', ''))
            return (row.ip, row.port, outcome, detail)[index.column()]

    def headerData(self, section, orientation, role):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return ('Адрес', 'Порт', 'Интернет', 'Результат проверки')[section]
        return super().headerData(section, orientation, role)

    def append(self, rows):
        self.counts.update(row.status for row in rows)
        rows = [row for row in rows if row.status == 'open']
        if rows:
            self.beginInsertRows(QModelIndex(), len(self.rows), len(self.rows) + len(rows) - 1)
            self.rows.extend(rows)
            self.endInsertRows()

    def set_outcome(self, index, state, detail=''):
        if index.isValid():
            self.outcomes[index.row()] = state, detail
            self.dataChanged.emit(self.index(index.row(), 2), self.index(index.row(), 3))

    def progress_text(self):
        return ' · '.join(f'{STATUS[key]}: {self.counts[key]}' for key in STATUS if self.counts[key])

    def clear(self):
        self.beginResetModel()
        self.rows.clear()
        self.counts.clear()
        self.outcomes.clear()
        self.endResetModel()


class InventoryResults(QWidget):
    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.model = PortTableModel(self)
        self.proxy = QSortFilterProxyModel(self)
        self.proxy.setSourceModel(self.model)
        self.proxy.setFilterKeyColumn(2)
        self.filter_hint = BodyLabel('Включён фильтр «Только с интернетом». Отключите его в параметрах, чтобы выбрать адрес для проверки.')
        self.filter_hint.setWordWrap(True)
        self.filter_hint.hide()
        layout.addWidget(self.filter_hint)
        self.table = TableView()
        self.table.setModel(self.proxy)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        self.table.setColumnWidth(0, 150)
        self.table.setColumnWidth(1, 80)
        self.table.setColumnWidth(2, 145)
        self.table.verticalHeader().hide()
        layout.addWidget(self.table)
        self.check = PushButton('Проверить интернет')
        self.check.setEnabled(False)
        layout.addWidget(self.check, alignment=Qt.AlignmentFlag.AlignLeft)
        self.table.selectionModel().selectionChanged.connect(self.refresh_selection)
        self.busy = False

    def filter_internet(self, checked):
        self.filter_hint.setVisible(checked)
        self.proxy.setFilterFixedString('Есть интернет' if checked else '')

    def selected_source(self):
        rows = self.table.selectionModel().selectedRows()
        if len(rows) == 1:
            return QPersistentModelIndex(self.proxy.mapToSource(rows[0]))
        return QPersistentModelIndex()

    def refresh_selection(self):
        self.check.setEnabled(not self.busy and self.selected_source().isValid())
