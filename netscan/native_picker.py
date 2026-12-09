"""Choose and test a native Throne chain with the selected HTTP entry."""
import threading

from PySide6.QtCore import QTimer, Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QTreeWidget, QTreeWidgetItem, QVBoxLayout
from qfluentwidgets import PrimaryPushButton, PushButton

from netscan.chain_checks import check_exit
from netscan.throne import Throne, ThroneError


class NativeChainPicker(QDialog):
    progress = Signal(int, str, bool)

    def __init__(self, window, source, parent):
        super().__init__(parent)
        self.window, self.source = window, source
        self.selection = None
        self.stop = threading.Event()
        self.rows = {}
        self.setWindowTitle('Выбрать VPN')
        self.resize(820, 540)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.addWidget(QLabel(f'Цепочки Throne с источником {source}'))
        self.list = QTreeWidget()
        self.list.setRootIsDecorated(False)
        self.list.setHeaderLabels(['Цепочка и группа', 'Проверка'])
        self.list.setColumnWidth(0, 495)
        layout.addWidget(self.list, 1)
        self.note = QLabel('Загружаем цепочки…')
        self.note.setWordWrap(True)
        layout.addWidget(self.note)
        actions = QHBoxLayout()
        self.reload = PushButton('Обновить')
        self.reload.clicked.connect(self.load)
        actions.addWidget(self.reload)
        actions.addStretch()
        close = PushButton('Закрыть')
        close.clicked.connect(self.reject)
        actions.addWidget(close)
        self.select = PrimaryPushButton('Выбрать VPN')
        self.select.setEnabled(False)
        self.select.clicked.connect(self.accept_selection)
        actions.addWidget(self.select)
        layout.addLayout(actions)
        self.list.currentItemChanged.connect(lambda item, _: self.select.setEnabled(item is not None))
        self.progress.connect(self.show_result)
        QTimer.singleShot(0, self.load)

    def load(self):
        opts = self.window.routes.client_options()
        self.rows.clear()
        self.list.clear()
        self.reload.setEnabled(False)
        self.note.setText('Загружаем цепочки…')

        def loaded(chains):
            if self.stop.is_set():
                return
            for profile, group, hops in chains:
                item = QTreeWidgetItem([f'{profile["name"]}   ·   {group}', 'В очереди'])
                item.setToolTip(0, ' → '.join(hop['name'] for hop in hops))
                item.setData(0, Qt.ItemDataRole.UserRole, (profile['id'], profile['name']))
                self.list.addTopLevelItem(item)
                self.rows[profile['id']] = item
            if chains:
                self.note.setText('Проверяем цепочки по очереди…')
                QTimer.singleShot(25, self.check)
            else:
                self.reload.setEnabled(True)
                self.note.setText(f'В Throne создайте профиль Chain Proxy. Первым добавьте HTTP {self.source}, затем VPN. Сохраните цепочку и нажмите «Обновить».')

        if not self.window.run_task(lambda: Throne(*opts).native_chains(self.source), loaded, self.failed):
            self.failed('Дождитесь окончания текущей операции и обновите список.')

    def check(self):
        if self.stop.is_set():
            return
        if self.window.task_running():
            QTimer.singleShot(50, self.check)
            return
        opts, ids = self.window.routes.client_options(), list(self.rows)

        def run():
            client = Throne(*opts)
            for ident in ids:
                if self.stop.is_set():
                    break
                try:
                    value = check_exit(client, ident, self.stop)
                    message = value or 'Выход в интернет не подтверждён'
                except ThroneError as exc:
                    value, message = '', str(exc)
                if not self.stop.is_set():
                    self.progress.emit(ident, message, bool(value))

        self.window.run_task(run, lambda _: self.failed('Проверка завершена.'), self.failed)

    def show_result(self, ident, detail, success):
        row = self.rows.get(ident)
        if row is not None:
            row.setText(1, 'Доступен' if success else 'Ошибка')
            row.setForeground(1, QColor('#65d39b' if success else '#ff8787'))
            row.setToolTip(1, detail)

    def failed(self, message):
        self.note.setText(message)
        self.reload.setEnabled(True)

    def accept_selection(self):
        if item := self.list.currentItem():
            self.selection = item.data(0, Qt.ItemDataRole.UserRole)
            self.accept()

    def done(self, result):
        self.stop.set()
        super().done(result)


def choose_native_chain(window, source, parent):
    dialog = NativeChainPicker(window, source, parent)
    dialog.exec()
    # Workers can finish after the user closes the dialog.
    def dispose():
        if window.task_running():
            QTimer.singleShot(100, dispose)
        else:
            dialog.deleteLater()
    dispose()
    return dialog.selection
