"""Choose how to build a two-hop VPN profile in Throne."""
import threading

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QTreeWidget, QTreeWidgetItem, QVBoxLayout
from qfluentwidgets import PrimaryPushButton, PushButton

from netscan.appearance import ChoiceBox
from netscan.chain_checks import check_exit
from netscan.throne import Throne, ThroneError


def check_cancelled(stop):
    if stop.is_set():
        raise ThroneError('Операция отменена.')


def configure_chain(client, base, expected, source, node, stop):
    check_cancelled(stop)
    path = f'profiles/{base}/config'
    current = client.request('GET', path)
    if current.get('type') != 'chain' or not current.get('editable') or current['outbound'] != expected:
        raise ThroneError('Базовая цепочка изменилась в Throne. Откройте выбор заново.')
    desired = dict(expected, list=[source, node])
    changed = desired != expected
    restarted = False
    try:
        check_cancelled(stop)
        if changed:
            client.request('PUT', path, {'outbound': desired})
        verified = check_exit(client, base, stop)
        check_cancelled(stop)
        if not verified:
            raise ThroneError('Цепочка не подтвердила доступ в интернет.')
        if client.request('GET', path)['outbound'] != desired:
            raise ThroneError('Цепочка изменилась во время проверки.')
        status = client.request('GET', 'status')
        check_cancelled(stop)
        if changed and (status.get('profile') or {}).get('id') == base:
            restarted = True
            client.request('PUT', 'connection', {'profile': base, 'restart': True})
        check_cancelled(stop)
    except Exception:
        if changed and client.request('GET', path)['outbound'] == desired:
            client.request('PUT', path, {'outbound': expected})
            if restarted:
                client.request('PUT', 'connection', {'profile': base, 'restart': True})
        raise
    return base, desired.get('name') or f'Chain Proxy #{base}'


class NativeChainPicker(QDialog):
    def __init__(self, window, source, parent):
        super().__init__(parent)
        self.window, self.source = window, source
        self.selection = None
        self.busy = False
        self.stop = threading.Event()
        self.base = None
        self.stage = 'mode'
        self.setWindowTitle('Добавить VPN')
        self.resize(800, 525)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        self.title = QLabel('Как подключить VPN?')
        self.title.setObjectName('stepHeading')
        layout.addWidget(self.title)
        self.native = PushButton('Использовать базовую цепочку Throne')
        self.xray = PushButton('Собрать готовый профиль Xray')
        for button, mode in ((self.native, 'chain'), (self.xray, 'xray')):
            button.setMinimumHeight(52)
            button.clicked.connect(lambda _, m=mode: self.load(m))
            layout.addWidget(button)
        self.groups = ChoiceBox()
        self.groups.currentIndexChanged.connect(self.render)
        layout.addWidget(self.groups)
        self.list = QTreeWidget()
        self.list.setRootIsDecorated(False)
        self.list.setHeaderLabels(['Профиль', 'Тип', 'Группа'])
        self.list.setColumnWidth(0, 350)
        self.list.currentItemChanged.connect(self.update_buttons)
        layout.addWidget(self.list, 1)
        self.note = QLabel(f'Первый сервер · {source}')
        self.note.setWordWrap(True)
        layout.addWidget(self.note)
        actions = QHBoxLayout()
        self.back = PushButton('Назад')
        self.back.clicked.connect(self.previous)
        actions.addWidget(self.back)
        actions.addStretch()
        close = PushButton('Закрыть')
        close.clicked.connect(self.reject)
        actions.addWidget(close)
        self.select = PrimaryPushButton('Дальше')
        self.select.clicked.connect(self.advance)
        actions.addWidget(self.select)
        layout.addLayout(actions)
        self.show_stage('mode')

    def show_stage(self, stage):
        self.stage = stage
        self.native.setVisible(stage == 'mode')
        self.xray.setVisible(stage == 'mode')
        self.groups.setVisible(stage == 'node')
        for widget in (self.list, self.back, self.select):
            widget.setVisible(stage != 'mode')
        self.title.setText({'mode': 'Как подключить VPN?', 'base': 'Выберите базовую цепочку',
                            'node': 'Выберите VPN из подписки или группы'}[stage])
        self.select.setText('Дальше' if stage == 'base' else 'Проверить и сохранить')
        self.update_buttons()

    def update_buttons(self, *_):
        self.select.setEnabled(not self.busy and self.list.currentItem() is not None)
        for widget in (self.native, self.xray, self.groups, self.list, self.back):
            widget.setEnabled(not self.busy)

    def task(self, work, done):
        self.stop.clear()
        self.busy = True
        self.update_buttons()

        def received(value):
            self.busy = False
            self.update_buttons()
            if self.stop.is_set():
                super(NativeChainPicker, self).reject()
            else:
                done(value)

        def failed(message):
            self.busy = False
            self.update_buttons()
            if self.stop.is_set():
                super(NativeChainPicker, self).reject()
            else:
                self.note.setText(message)

        if not self.window.run_task(work, received, failed):
            failed('Дождитесь завершения текущей операции.')

    def load(self, mode):
        self.mode = mode
        api = self.window.routes.client_options()
        self.note.setText('Загружаем профили Throne…')

        def work():
            client = Throne(*api)
            groups = {g['id']: g['name'] for g in client.request('GET', 'groups')['groups'] if not g.get('archived')}
            profiles = [p for p in client.profiles() if p['group'] in groups]
            bases = {}
            if mode == 'chain':
                for p in profiles:
                    check_cancelled(self.stop)
                    if p['type'] == 'chain':
                        config = client.request('GET', f'profiles/{p["id"]}/config')
                        if config.get('editable'):
                            bases[p['id']] = config['outbound']
            return client.owned.settings.group(), groups, profiles, bases

        def loaded(reply):
            self.instance, self.group_names, self.profiles, self.bases = reply
            self.pref = f'{self.instance}/vpn_base'
            self.groups.blockSignals(True)
            self.groups.clear()
            self.groups.addItem('Все подписки и группы', -1)
            for ident, name in self.group_names.items():
                self.groups.addItem(name, ident)
            self.groups.blockSignals(False)
            remembered = self.window.settings.value(self.pref, -1, type=int)
            self.base = remembered if remembered in self.bases else None
            self.show_stage('base' if mode == 'chain' and self.base is None else 'node')
            self.render()
        self.task(work, loaded)

    def render(self, *_):
        if self.stage == 'mode':
            return
        from netscan.chain_checks import XRAY_NODE_TYPES
        self.list.clear()
        group = self.groups.currentData()
        saved = self.window.settings.value(self.pref, -1, type=int)
        for p in self.profiles:
            kind = p['type']
            if self.stage == 'base':
                if p['id'] not in self.bases:
                    continue
            elif (group not in (-1, p['group']) or kind in ('chain', 'selector', 'auto_selector')
                  or (kind == 'http' and p.get('address') == self.source)
                  or (self.mode == 'xray' and kind not in XRAY_NODE_TYPES)):
                continue
            row = QTreeWidgetItem([p['name'], 'Chain Proxy' if kind == 'chain' else kind, self.group_names[p['group']]])
            row.setData(0, Qt.ItemDataRole.UserRole, p['id'])
            self.list.addTopLevelItem(row)
            if self.stage == 'base' and p['id'] == saved:
                self.list.setCurrentItem(row)
        count = self.list.topLevelItemCount()
        if self.stage == 'base':
            self.note.setText('Выбранная цепочка станет базовой. При сохранении её звенья заменятся на источник и выбранный VPN.'
                              if count else 'В Throne нет доступной для изменения цепочки. Можно собрать готовый профиль Xray.')
        else:
            base = self.bases[self.base].get('name') if self.mode == 'chain' else None
            hint = f'Базовая цепочка · {base}   |   Источник · {self.source}' if base else f'Источник · {self.source}'
            if self.mode == 'chain':
                hint += '\nЕсли базовая цепочка сейчас подключена, сохранение новых звеньев перезапустит соединение.'
            self.note.setText(hint if count else f'{hint}\nВ этой группе нет подходящих профилей.')

    def previous(self):
        if self.stage == 'node' and self.mode == 'chain':
            self.show_stage('base')
            self.render()
        else:
            self.show_stage('mode')
            self.note.setText(f'Первый сервер · {self.source}')

    def advance(self):
        row = self.list.currentItem()
        if not row or self.busy:
            return
        ident = row.data(0, Qt.ItemDataRole.UserRole)
        if self.stage == 'base':
            self.base = ident
            self.show_stage('node')
            self.render()
            return
        from netscan.chain_checks import create_xray_profile
        from netscan.connection_ui import http_profile
        api = self.window.routes.client_options()
        probe = self.window.options()
        credentials = self.window.include_credentials.isChecked()
        self.note.setText('Проверяем выбранные серверы…')

        def work():
            client = Throne(*api)
            if client.owned.settings.group() != self.instance:
                raise ThroneError('Подключение к Throne изменилось. Откройте выбор заново.')
            check_cancelled(self.stop)
            hop = http_profile(client, self.source, probe, credentials, verify=False,
                               native_id=self.base if self.mode == 'chain' else None)
            if self.mode == 'chain':
                return configure_chain(client, self.base, self.bases[self.base], hop, ident, self.stop)
            return create_xray_profile(client, hop, ident, self.stop)

        def saved(value):
            if self.mode == 'chain':
                self.window.settings.setValue(self.pref, self.base)
            self.window.settings.setValue('connection/vpn_instance', self.instance)
            self.selection = (*value, self.mode)
            self.accept()
        self.task(work, saved)

    def reject(self):
        if self.busy:
            self.stop.set()
            self.note.setText('Завершаем операцию…')
            return
        super().reject()


def choose_native_chain(window, source, parent):
    dialog = NativeChainPicker(window, source, parent)
    dialog.exec()
    dialog.deleteLater()
    return dialog.selection
