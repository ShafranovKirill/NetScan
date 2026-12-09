"""Home controls for the local Throne instance."""
import json

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QComboBox, QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout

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
        self.source.addItem('Академический прокси → VPN', 'chain')
        self.source.addItem('Классический · 10.0.0.1', 'classic')
        self.source.addItem('Найденный HTTP-прокси', 'http')
        self.source.addItem('VPN или цепочка Throne', 'vpn')
        self.source.addItem('Напрямую · без VPN и прокси', 'direct')
        self.target = QComboBox()
        self.target.hide()
        self.mode = QComboBox()
        self.mode.addItem('Системный прокси', False)
        self.mode.addItem('TUN', True)
        self.mode.setCurrentIndex(1)
        self.choose = QPushButton('Выбрать VPN…')
        self.choose.clicked.connect(self.choose_chain)
        row = QHBoxLayout()
        for widget in (self.source, self.target, self.choose, self.mode):
            row.addWidget(widget)
        box.addLayout(row)
        self.status = QLabel('Выберите подключение')
        self.status.setWordWrap(True)
        box.addWidget(self.status)
        actions = QHBoxLayout()
        self.enable = QPushButton('Включить интернет')
        self.enable.setObjectName('primary')
        self.enable.setMinimumHeight(52)
        self.enable.clicked.connect(self.connect_selected)
        self.reset = QPushButton('Вернуть обычный режим')
        self.reset.setMinimumHeight(52)
        self.reset.clicked.connect(self.restore_original)
        self.reset.setEnabled(window.settings.contains('connection/original'))
        actions.addWidget(self.enable, 2)
        actions.addWidget(self.reset, 1)
        box.addLayout(actions)
        self.profiles = []
        self.saved_chain_ids = set()
        self.source.currentIndexChanged.connect(self.update_targets)

    def update_targets(self):
        source = self.source.currentData()
        previous = self.target.currentData()
        self.target.clear()
        if source == 'http':
            addresses = dict.fromkeys(r.address for r in self.window.results if r.working)
            for address in addresses:
                self.target.addItem(address, address)
        elif source == 'chain':
            for p in self.profiles:
                if p['id'] in self.saved_chain_ids:
                    self.target.addItem(p['name'], p['id'])
            if previous is None:
                previous = self.window.settings.value('chain/profile', -1, type=int)
        elif source == 'vpn':
            for p in self.profiles:
                self.target.addItem(p['name'], p['id'])
        index = self.target.findData(previous)
        if index >= 0:
            self.target.setCurrentIndex(index)
        self.target.setVisible(source in ('http', 'vpn') or (source == 'chain' and self.target.count() > 0))
        self.choose.setVisible(source == 'chain')
        self.mode.setVisible(source != 'direct')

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
            self.saved_chain_ids = {p['id'] for p in reply[1] if p['group'] in chain_groups}
            (status, _), self.profiles = reply
            self.window.routes.snapshot_received(reply)
            self.update_targets()
            profile = status.get('profile') or {}
            self.status.setText(profile.get('name', 'Throne готов к подключению'))

        self.window.run_task(run, ready, self.failed)

    def choose_chain(self):
        if self.window.task_running():
            self.status.setText('Дождитесь завершения текущей операции.')
            return None
        selected = show_chain_dialog(self.window, None, self)
        if selected:
            profile_id, name = selected
            self.saved_chain_ids.add(profile_id)
            self.profiles.append({'id': profile_id, 'name': name})
            self.update_targets()
            self.target.setCurrentIndex(self.target.findData(profile_id))
        return selected

    def failed(self, message):
        self.reset.setEnabled(self.window.settings.contains('connection/original'))
        self.status.setText(message)

    def connect_selected(self):
        source = self.source.currentData()
        target = self.target.currentData()
        if source == 'chain' and target is None:
            selected = self.choose_chain()
            if not selected:
                return
            target = selected[0]
        if source in ('vpn', 'http') and target is None:
            self.status.setText('Сначала найдите рабочий HTTP-прокси.' if source == 'http'
                                else 'Подключите Throne в «Параметрах» и выберите профиль.')
            self.refresh()
            return
        options = self.window.routes.client_options()
        probe = self.window.options()
        credentials = self.window.include_credentials.isChecked()
        tun = self.mode.currentData()
        location, fmt = self.window.settings.fileName(), self.window.settings.format()

        def run():
            client = Throne(*options)
            profile = target
            if source in ('classic', 'http'):
                address = '10.0.0.1:3128' if source == 'classic' else target
                profile = http_profile(client, address, probe, credentials)
            before = capture(client)
            settings = QSettings(location, fmt)
            key = 'connection/original'
            fresh = not settings.contains(key)
            if fresh:
                settings.setValue(key, json.dumps({'address': client.address, 'state': before}))
                settings.sync()
                if settings.status() != QSettings.Status.NoError:
                    raise ThroneError('Не удалось сохранить исходное подключение.')
            elif json.loads(settings.value(key))['address'] != client.address:
                raise ThroneError('Сначала верните обычный режим предыдущего экземпляра Throne.')
            try:
                if source == 'direct':
                    restore(client, dict(before, profile=None, tun=False, system_proxy=False))
                    return 'Напрямую'
                if before['tun'] != tun or before['system_proxy'] == tun:
                    client.request('PUT', 'modes', {'tun': tun, 'system_proxy': not tun})
                client.request('PUT', 'connection', {'profile': profile})
                status = client.request('GET', 'status')
                if status['state'] != 'running' or (status.get('profile') or {}).get('id') != profile:
                    raise ThroneError('Throne не подтвердил запуск профиля.')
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
            if original['address'] != client.address:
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
