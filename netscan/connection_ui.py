"""Home controls for the local Throne instance."""
import json

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout
from qfluentwidgets import PrimaryPushButton, PushButton as QPushButton
from netscan.appearance import ChoiceBox as QComboBox

from netscan.chain_checks import show_chain_dialog
from netscan.core import test_proxy
from netscan.throne import GROUP, Throne, ThroneError


def capture(client):
    status, routes = client.snapshot()
    if status['state'] not in ('running', 'idle'):
        raise ThroneError('Throne переключает подключение. Повторите через несколько секунд.')
    return {
        'profile': (status.get('profile') or {}).get('id') if status['state'] == 'running' else None,
        'route': next(r['id'] for r in routes if r['active']),
        'tun': status['tun'],
        'system_proxy': status['system_proxy'],
    }


def restore(client, original):
    current = capture(client)
    if current == original:
        return
    if current['profile'] is not None:
        client.request('DELETE', 'connection')
    if current['route'] != original['route']:
        client.request('PUT', 'routes/active', {'id': original['route']})
    modes = {key: original[key] for key in ('tun', 'system_proxy') if current[key] != original[key]}
    if modes:
        client.request('PUT', 'modes', modes)
    if original['profile'] is not None:
        client.request('PUT', 'connection', {'profile': original['profile']})
    if capture(client) != original:
        raise ThroneError('Throne ещё не восстановил исходное подключение. Повторите возврат.')


def http_profile(client, address, options, include_credentials):
    host, port = address.rsplit(':', 1)
    options.port = int(port)
    result = test_proxy(host, host + '/32', options)
    if not result or not result.working:
        reason = result.status if result else 'порт недоступен'
        raise ThroneError(f'{address} • {reason}')
    if result.auth == 'Принята' and not include_credentials:
        raise ThroneError('Для подключения включите «С логином и паролем» на странице сканирования.')
    user, password = (options.username, options.password) if include_credentials else ('', '')
    _, failed = client.import_proxies([result], user, password)
    if failed:
        raise ThroneError('Throne не принял HTTP-прокси.')
    groups = {g['id'] for g in client.request('GET', 'groups')['groups']
              if g['name'] == GROUP and not g.get('subscription') and not g.get('archived')}
    for profile in client.profiles():
        if (profile['group'] in groups and profile['name'] == f'NetScan {address}'
                and profile['address'] == address):
            return profile['id']
    raise ThroneError('Импортированный прокси не найден в Throne.')


class ConnectionPanel(QFrame):
    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.setObjectName('connectionPanel')
        box = QVBoxLayout(self)
        self.source = QComboBox()
        self.target = QComboBox()
        self.target.addItem('Без VPN', None)
        self.mode = QComboBox()
        self.mode.addItem('Системный прокси', False)
        self.mode.addItem('TUN', True)
        self.mode.setCurrentIndex(int(window.settings.value('connection/tun', True, type=bool)))
        self.mode.currentIndexChanged.connect(
            lambda: window.settings.setValue('connection/tun', self.mode.currentData()))
        self.choose = QPushButton('Выбрать VPN…')
        self.choose.clicked.connect(self.choose_chain)
        first = QHBoxLayout()
        first_label = QLabel('Первый сервер')
        first_label.setFixedWidth(135)
        first.addWidget(first_label)
        first.addWidget(self.source, 1)
        box.addLayout(first)
        second = QHBoxLayout()
        second_label = QLabel('VPN поверх него')
        second_label.setFixedWidth(135)
        second.addWidget(second_label)
        second.addWidget(self.target, 1)
        second.addWidget(self.choose)
        box.addLayout(second)
        self.status = QLabel('Выберите подключение')
        self.status.setWordWrap(True)
        box.addWidget(self.status)
        actions = QHBoxLayout()
        self.enable = PrimaryPushButton('Включить интернет')
        self.enable.setObjectName('primary')
        self.enable.setMinimumHeight(52)
        self.enable.clicked.connect(self.connect_selected)
        self.reset = QPushButton('Вернуть обычный режим')
        self.reset.setMinimumHeight(38)
        self.reset.clicked.connect(self.restore_original)
        self.reset.setEnabled(window.settings.contains('connection/original'))
        actions.addWidget(self.enable, 2)
        actions.addWidget(self.reset, 1)
        box.addLayout(actions)
        self.source.addItem('Классический · 10.0.0.1:3128', '10.0.0.1:3128')
        self.source.currentIndexChanged.connect(self.hop_changed)
        self.target.currentIndexChanged.connect(self.node_changed)

    def update_targets(self):
        classic = '10.0.0.1:3128'
        saved = self.window.settings.value('connection/hop', classic)
        addresses = dict.fromkeys(r.address for r in self.window.results if r.working)
        self.source.blockSignals(True)
        self.source.clear()
        self.source.addItem('Классический · ' + classic, classic)
        for address in addresses:
            if address != classic:
                self.source.addItem(address, address)
        index = self.source.findData(saved)
        self.source.setCurrentIndex(max(0, index))
        self.source.blockSignals(False)
        if index < 0:
            self.hop_changed()
        elif self.target.count() == 1 and self.window.settings.contains('connection/chain_id'):
            self.set_chain(self.window.settings.value('connection/chain_id', type=int),
                           self.window.settings.value('connection/chain_name', 'VPN'))

    def hop_changed(self):
        self.window.settings.setValue('connection/hop', self.source.currentData())
        self.clear_chain()

    def node_changed(self):
        if self.target.currentData() is None:
            self.clear_chain()

    def clear_chain(self):
        self.window.settings.remove('connection/chain_id')
        self.window.settings.remove('connection/chain_name')
        self.target.blockSignals(True)
        self.target.setCurrentIndex(0)
        if self.target.count() > 1:
            self.target.removeItem(1)
        self.target.blockSignals(False)

    def set_chain(self, profile_id, name):
        self.clear_chain()
        self.target.addItem(name, profile_id)
        self.target.setCurrentIndex(1)
        self.window.settings.setValue('connection/chain_id', profile_id)
        self.window.settings.setValue('connection/chain_name', name)

    def refresh(self):
        self.update_targets()
        if self.window.task_running():
            return
        options = self.window.routes.client_options()

        def run():
            client = Throne(*options)
            groups = client.request('GET', 'groups')['groups']
            return (client.snapshot(), client.profiles()), groups

        def ready(value):
            reply, groups = value
            chain_groups = {g['id'] for g in groups if g['name'] == 'NetScan — цепочки'
                            and not g.get('subscription') and not g.get('archived')}
            selected = self.target.currentData()
            if selected is not None and not any(p['id'] == selected and p['group'] in chain_groups
                                                for p in reply[1]):
                self.clear_chain()
            (status, _), _profiles = reply
            self.window.routes.snapshot_received(reply)
            self.update_targets()
            profile = status.get('profile') or {}
            self.status.setText(profile.get('name', 'Throne готов к подключению'))

        self.window.run_task(run, ready, self.failed)

    def choose_chain(self):
        if self.window.task_running():
            self.status.setText('Дождитесь завершения текущей операции.')
            return None
        selected = show_chain_dialog(self.window, None, self, first_hop=self.source.currentData())
        if selected:
            self.set_chain(*selected)
        return selected

    def failed(self, message):
        self.reset.setEnabled(self.window.settings.contains('connection/original'))
        self.status.setText(message)

    def connect_selected(self):
        address = self.source.currentData()
        target = self.target.currentData()
        options = self.window.routes.client_options()
        probe = self.window.options()
        credentials = self.window.include_credentials.isChecked()
        tun = self.mode.currentData()
        location, fmt = self.window.settings.fileName(), self.window.settings.format()

        def run():
            client = Throne(*options)
            profile = target
            if target is None:
                profile = http_profile(client, address, probe, credentials)
            before = capture(client)
            settings = QSettings(location, fmt)
            key = 'connection/original'
            fresh = not settings.contains(key)
            instance = client.owned.settings.group()
            if fresh:
                original = {'address': client.address, 'state': before, 'instance': instance}
                settings.setValue(key, json.dumps(original))
                settings.sync()
                if settings.status() != QSettings.Status.NoError:
                    raise ThroneError('Не удалось сохранить исходное подключение.')
            else:
                original = json.loads(settings.value(key))
                if original['address'] != client.address or original.get('instance', instance) != instance:
                    raise ThroneError('Сначала верните обычный режим предыдущего экземпляра Throne.')
            try:
                if before['tun'] != tun or before['system_proxy'] == tun:
                    client.request('PUT', 'modes', {'tun': tun, 'system_proxy': not tun})
                client.request('PUT', 'connection', {'profile': profile})
                status = client.request('GET', 'status')
                if status['state'] != 'running' or (status.get('profile') or {}).get('id') != profile:
                    raise ThroneError('Throne не подтвердил запуск профиля.')
                original['instance'] = instance
                original['applied'] = {'profile': profile, 'route': before['route'],
                                       'tun': status['tun'], 'system_proxy': status['system_proxy']}
                settings.setValue(key, json.dumps(original))
                settings.sync()
            except ThroneError as error:
                try:
                    restore(client, before)
                except ThroneError:
                    raise ThroneError('Не удалось подключиться и восстановить состояние. Нажмите «Вернуть обычный режим».') from None
                if fresh:
                    settings.remove(key)
                    settings.sync()
                raise error
            return status['profile']['name']

        def done(name):
            self.reset.setEnabled(True)
            self.status.setText(f'Подключено • {name}')

        if self.window.run_task(run, done, self.failed):
            self.status.setText('Подключаем…')

    def restore_original(self):
        saved = self.window.settings.value('connection/original', '')
        if not saved:
            return
        options = self.window.routes.client_options()

        def run():
            client = Throne(*options)
            original = json.loads(saved)
            if (original['address'] != client.address
                    or original.get('instance', client.owned.settings.group()) != client.owned.settings.group()):
                raise ThroneError('Для возврата укажите исходный адрес локального API Throne.')
            restore(client, original['state'])
            return client.snapshot(), client.profiles()

        def done(value):
            self.window.routes.snapshot_received(value)
            self.window.settings.remove('connection/original')
            self.window.settings.sync()
            self.reset.setEnabled(False)
            self.status.setText('Обычный режим восстановлен')

        if self.window.run_task(run, done, self.failed):
            self.status.setText('Восстанавливаем подключение…')
