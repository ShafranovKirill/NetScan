"""Local Throne connection, startup choice and scoped cleanup."""
from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QMessageBox, QPushButton, QVBoxLayout, QWidget

from netscan.throne import Throne


class ThronePage(QWidget):
    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.dialog = None
        self.offline = False
        layout = QVBoxLayout(self)
        layout.addWidget(window.heading('Throne'))
        self.status = QLabel('Проверяем подключение…')
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        layout.addWidget(window.routes.api_controls)
        actions = QHBoxLayout()
        actions.addWidget(window.button('Вернуть обычное подключение', lambda: window.connection_panel.restore_original()))
        actions.addWidget(window.button('Убрать добавленное NetScan', self.preview_reset))
        actions.addStretch()
        layout.addLayout(actions)
        self.result = QLabel()
        self.result.setWordWrap(True)
        layout.addWidget(self.result)
        layout.addStretch()

    def startup(self):
        if self.window.task_running():
            QTimer.singleShot(200, self.startup)
            return
        self.open_connection()
        self.window.routes.refresh()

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
        layout.addWidget(self.window.heading('Подключить Throne'))
        guide = QLabel('В Throne откройте Settings → Integration Settings → Throne API. '
                       'Включите API для этого компьютера, нажмите Copy for scripts, затем OK.')
        guide.setWordWrap(True)
        layout.addWidget(guide)
        self.dialog_status = QLabel(self.status.text())
        self.dialog_status.setWordWrap(True)
        layout.addWidget(self.dialog_status)
        connect = QPushButton('Вставить настройки и подключить')
        connect.setObjectName('primary')
        connect.clicked.connect(self.paste)
        layout.addWidget(connect)
        layout.addWidget(self.window.button('Только сканирование', dialog.reject))
        dialog.finished.connect(self.finished)
        dialog.open()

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
            flags = item.flags()
            item.setFlags(flags & ~Qt.ItemFlag.ItemIsEnabled if offline else flags | Qt.ItemFlag.ItemIsEnabled)
        w.scan_connect.setVisible(offline)
        if offline:
            w.nav.setCurrentRow(1)
        elif w.nav.currentRow() == 1:
            w.nav.setCurrentRow(0)

    def connection_changed(self, connected, message):
        self.status.setText(message)
        if self.dialog:
            self.dialog_status.setText(message)
            if connected:
                self.dialog.accept()

    def preview_reset(self):
        w = self.window
        opts = w.routes.client_options()

        def ready(plan):
            if not plan:
                self.result.setText('Нет подтверждённых объектов NetScan, доступных для удаления.')
                return
            names = {'routes': 'Маршрут', 'groups': 'Группа', 'profiles': 'Профиль'}
            dialog = QMessageBox(QMessageBox.Icon.Question, 'Очистка Throne',
                                 f'Удалить объекты NetScan ({len(plan)})? Список доступен в подробностях.',
                                 QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel, self)
            dialog.setDetailedText('\n'.join(f'{names[kind]} · {name}' for kind, _, name in plan))
            dialog.setDefaultButton(QMessageBox.StandardButton.Cancel)
            def confirmed(code):
                dialog.deleteLater()
                if code == QMessageBox.StandardButton.Yes:
                    w.run_task(lambda: Throne(*opts).owned.remove(plan),
                               lambda count: self.result.setText(f'Удалено объектов: {count}'), self.result.setText)
            dialog.finished.connect(confirmed)
            dialog.open()
        if not w.run_task(lambda: Throne(*opts).owned.plan(), ready, self.result.setText):
            self.result.setText('Дождитесь завершения текущей операции.')
