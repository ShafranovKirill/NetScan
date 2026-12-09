"""Choose an Xray VPN server from any Throne subscription or local group."""
import threading

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QTabBar, QTreeWidget, QTreeWidgetItem, QVBoxLayout
from qfluentwidgets import PrimaryPushButton, PushButton

from netscan.chain_checks import XRAY_NODE_TYPES
from netscan.throne import Throne, ThroneError


class VpnPicker(QDialog):
    tested = Signal(int, str, bool)

    def __init__(self, window, source, parent):
        super().__init__(parent)
        self.window, self.source = window, source
        self.selection = None
        self.profiles = []
        self.rows = {}
        self.results = {}
        self.pending = None
        self.busy = 'load'
        self.closing = False
        self.stop = threading.Event()
        self.setWindowTitle('Добавить VPN')
        self.resize(820, 530)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)
        title = QLabel('Выберите сервер VPN')
        title.setObjectName('stepHeading')
        layout.addWidget(title)
        self.tabs = QTabBar()
        self.tabs.setExpanding(False)
        self.tabs.setUsesScrollButtons(True)
        self.tabs.setAccessibleName('Подписки и группы Throne')
        self.tabs.currentChanged.connect(self.render)
        layout.addWidget(self.tabs)
        self.list = QTreeWidget()
        self.list.setRootIsDecorated(False)
        self.list.setHeaderLabels(['Сервер', 'Тип профиля', 'Доступность'])
        self.list.setColumnWidth(0, 360)
        self.list.setColumnWidth(1, 150)
        self.list.currentItemChanged.connect(self.update_buttons)
        self.list.itemDoubleClicked.connect(lambda *_: self.choose())
        layout.addWidget(self.list, 1)
        self.note = QLabel('Загружаем подписки и группы Throne…')
        self.note.setWordWrap(True)
        self.note.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.note)
        actions = QHBoxLayout()
        self.check_one = PushButton('Проверить сервер')
        self.check_one.clicked.connect(lambda: self.check_group(single=True))
        actions.addWidget(self.check_one)
        self.check = PushButton('Проверить группу')
        self.check.clicked.connect(self.check_group)
        actions.addWidget(self.check)
        actions.addStretch()
        close = PushButton('Отмена')
        close.clicked.connect(self.reject)
        actions.addWidget(close)
        self.select = PrimaryPushButton('Выбрать сервер')
        self.select.clicked.connect(self.choose)
        actions.addWidget(self.select)
        layout.addLayout(actions)
        self.tested.connect(self.show_result)
        self.update_buttons()
        QTimer.singleShot(0, self.load)

    def load(self):
        api = self.window.routes.client_options()

        def run():
            client = Throne(*api)
            groups = [g for g in client.request('GET', 'groups')['groups'] if not g.get('archived')]
            groups.sort(key=lambda g: not g.get('subscription'))
            return client.owned.settings.group(), groups, client.profiles()

        def loaded(reply):
            self.instance, groups, self.profiles = reply
            self.pref = f'{self.instance}/vpn_picker'
            settings = self.window.settings
            if (not settings.contains(self.pref + '/node')
                    and settings.value('connection/vpn_instance') == self.instance
                    and settings.value('connection/vpn_kind') == 'xray'):
                previous, separator, _ = settings.value('connection/native_name', '').rpartition(' через ')
                matches = [p for p in self.profiles if p['name'] == previous and p['type'] in XRAY_NODE_TYPES]
                if separator and len(matches) == 1:
                    settings.setValue(self.pref + '/group', matches[0]['group'])
                    settings.setValue(self.pref + '/node', matches[0]['id'])
            saved_group = settings.value(self.pref + '/group', -1, type=int)
            self.tabs.blockSignals(True)
            for group in groups:
                index = self.tabs.addTab(group['name'])
                self.tabs.setTabData(index, group['id'])
                self.tabs.setTabToolTip(index, group['name'])
                if group['id'] == saved_group:
                    self.tabs.setCurrentIndex(index)
            self.tabs.blockSignals(False)
            self.render()
        self.task(run, loaded)

    def task(self, work, done):
        def finish(value=None, error=None):
            self.busy = ''
            if self.closing:
                super(VpnPicker, self).reject()
            elif self.pending is not None:
                self.save_pending()
            elif error:
                self.note.setText(error)
            else:
                done(value)
            self.update_buttons()

        if not self.window.run_task(work, finish, lambda msg: finish(error=msg)):
            finish(error='Дождитесь завершения операции в NetScan и откройте выбор заново.')

    def render(self, *_):
        if self.busy == 'test':
            self.stop.set()
        self.rows.clear()
        self.list.clear()
        group = self.tabs.tabData(self.tabs.currentIndex())
        for profile in self.profiles:
            if profile['group'] != group:
                continue
            kind = profile['type']
            usable = kind in XRAY_NODE_TYPES and not (kind == 'http' and profile.get('address') == self.source)
            item = QTreeWidgetItem([profile['name'], kind, 'Не проверен' if usable else 'Недоступен для выбора'])
            item.setData(0, Qt.ItemDataRole.UserRole, profile['id'])
            self.list.addTopLevelItem(item)
            item.setDisabled(not usable)
            if usable:
                self.rows[profile['id']] = item
                if profile['id'] in self.results:
                    self.show_result(profile['id'], *self.results[profile['id']])
        if self.rows:
            saved = self.window.settings.value(self.pref + '/node', -1, type=int)
            self.list.setCurrentItem(self.rows.get(saved) or next(iter(self.rows.values())))
        self.note.setText(f'Источник · {self.source}' if self.rows else 'В группе нет подходящих серверов для Xray.')
        self.update_buttons()

    def update_buttons(self, *_):
        ready = self.busy in ('', 'test') and self.pending is None and not self.closing
        row = self.list.currentItem()
        self.select.setEnabled(ready and row is not None and not row.isDisabled())
        self.check_one.setEnabled(self.busy == '' and self.select.isEnabled())
        self.tabs.setEnabled(ready)
        self.list.setEnabled(ready)
        self.check.setEnabled(ready and bool(self.rows))
        self.check.setText('Остановить проверку' if self.busy == 'test' else 'Проверить группу')

    def source_client(self):
        from netscan.connection_ui import http_profile
        api = self.window.routes.client_options()
        options = self.window.options()
        credentials = self.window.include_credentials.isChecked()
        instance, source = self.instance, self.source

        def resolve():
            client = Throne(*api)
            if client.owned.settings.group() != instance:
                raise ThroneError('Подключение к Throne изменилось. Откройте список заново.')
            hop = http_profile(client, source, options, credentials, verify=False)
            return client, hop
        return resolve

    def show_result(self, ident, detail, success):
        self.results[ident] = detail, success
        row = self.rows.get(ident)
        if row is not None:
            row.setText(2, 'Доступен' if success else 'Ошибка')
            row.setToolTip(2, detail)
            row.setForeground(2, QColor('#65d39b' if success else '#ff8787'))

    def check_group(self, *, single=False):
        if self.busy == 'test':
            self.stop.set()
            return
        from netscan.chain_checks import check_xray_nodes
        self.stop = threading.Event()
        stop = self.stop
        ids = [self.list.currentItem().data(0, Qt.ItemDataRole.UserRole)] if single else list(self.rows)
        resolve = self.source_client()
        self.busy = 'test'
        self.update_buttons()
        self.note.setText('Проверяем выделенный сервер…' if single else 'Проверяем группу. Можно выбрать сервер в любой момент.')

        def run():
            if stop.is_set():
                return
            client, hop = resolve()
            check_xray_nodes(client, hop, ids, stop, self.tested.emit)

        self.task(run, lambda _: self.note.setText('Проверка остановлена.' if stop.is_set() else 'Проверка завершена.'))

    def choose(self):
        row = self.list.currentItem()
        if not self.select.isEnabled() or row is None:
            return
        self.pending = row.data(0, Qt.ItemDataRole.UserRole)
        self.update_buttons()
        self.note.setText('Создаём профиль Xray…')
        if self.busy == 'test':
            self.stop.set()
        else:
            self.save_pending()

    def save_pending(self):
        if self.closing or self.pending is None:
            return
        # run_task delivers its result before Qt releases the previous worker.
        if self.window.task_running():
            QTimer.singleShot(25, self.save_pending)
            return
        from netscan.chain_checks import create_xray_profile
        ident, self.pending = self.pending, None
        resolve = self.source_client()
        self.busy = 'save'
        self.update_buttons()

        def run():
            client, hop = resolve()
            return create_xray_profile(client, hop, ident, threading.Event())

        def saved(value):
            self.window.settings.setValue('connection/vpn_instance', self.instance)
            self.window.settings.setValue(self.pref + '/group', self.tabs.tabData(self.tabs.currentIndex()))
            self.window.settings.setValue(self.pref + '/node', ident)
            self.selection = (*value, 'xray')
            self.accept()
        self.task(run, saved)

    def reject(self):
        if self.busy == 'save':
            self.note.setText('Сохраняем профиль в Throne…')
            return
        self.closing = True
        self.pending = None
        self.stop.set()
        if self.busy:
            self.note.setText('Завершаем операцию…')
            self.update_buttons()
        else:
            super().reject()


def choose_native_chain(window, source, parent):
    dialog = VpnPicker(window, source, parent)
    dialog.exec()
    dialog.deleteLater()
    return dialog.selection
