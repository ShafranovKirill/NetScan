"""Home controls for the local Throne instance."""
import json
import threading
import httpx

from PySide6.QtCore import QSettings, Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout
from qfluentwidgets import FluentIcon, PrimaryPushButton, PushButton as QPushButton, Theme
from netscan.appearance import ChoiceBox as QComboBox

from netscan.chain_checks import check_exit, show_chain_dialog
from netscan.source_ui import CLASSIC, SourceDialog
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
    user = password = ''
    # Probe the proxy's authentication challenge. Its Internet access is tested
    # below via the actual Throne profile, including when a site blocks HTTP.
    try:
        with httpx.Client(proxy=f'http://{address}', trust_env=False, timeout=options.request_timeout) as probe:
            with probe.stream('HEAD', 'http://example.com/') as response:
                if response.status_code == 407:
                    if not include_credentials or not options.username:
                        raise ThroneError('Источник требует логин и пароль. Введите их в параметрах сканирования.')
                    user, password = options.username, options.password
    except httpx.ConnectError:
        raise ThroneError(f'Нет соединения с источником {address}.') from None
    except httpx.HTTPError:
        pass
    _, failed = client.import_addresses([address], user, password)
    if failed:
        raise ThroneError('Throne не принял HTTP-прокси.')
    groups = {g['id'] for g in client.request('GET', 'groups')['groups']
              if g['name'] == GROUP and not g.get('subscription') and not g.get('archived')}
    for profile in client.profiles():
        if (profile['group'] in groups and profile['name'] == f'NetScan {address}'
                and profile['address'] == address):
            if not check_exit(client, profile['id'], threading.Event()):
                raise ThroneError('Источник не подтвердил выход в интернет. Можно сменить источник или проверить VPN через него.')
            return profile['id']
    raise ThroneError('Импортированный прокси не найден в Throne.')


class ConnectionPanel(QFrame):
    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.address = window.settings.value('connection/hop', CLASSIC)
        self.chain_id = None
        self.mode = QComboBox()
        self.mode.addItem('Системный прокси', False)
        self.mode.addItem('TUN', True)
        self.mode.setCurrentIndex(int(window.settings.value('connection/tun', True, type=bool)))
        self.mode.currentIndexChanged.connect(
            lambda: window.settings.setValue('connection/tun', self.mode.currentData()))

        box = QVBoxLayout(self)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(12)
        source_box, first = self.step('Источник интернета', FluentIcon.WIFI)
        box.addWidget(source_box, 1)
        self.source_label = QLabel()
        self.source_label.setObjectName('serverAddress')
        self.source_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        first.addWidget(self.source_label)
        first.addStretch(1)
        source_actions = QHBoxLayout()
        self.source_hint = QLabel()
        self.source_hint.setObjectName('muted')
        source_actions.addWidget(self.source_hint, 1)
        change = QPushButton('Сменить источник')
        change.clicked.connect(self.choose_source)
        source_actions.addWidget(change)
        first.addLayout(source_actions)

        vpn_box, second = self.step('VPN', FluentIcon.VPN)
        box.addWidget(vpn_box, 1)
        self.vpn_label = QLabel()
        self.vpn_label.setWordWrap(True)
        self.vpn_label.setObjectName('vpnName')
        second.addWidget(self.vpn_label)
        second.addStretch(1)
        vpn_actions = QHBoxLayout()
        self.vpn_hint = QLabel()
        self.vpn_hint.setWordWrap(True)
        self.vpn_hint.setObjectName('muted')
        vpn_actions.addWidget(self.vpn_hint, 1)
        self.remove_vpn = QPushButton('Убрать VPN')
        self.remove_vpn.clicked.connect(self.clear_chain)
        vpn_actions.addWidget(self.remove_vpn)
        self.choose = QPushButton('Добавить VPN')
        self.choose.clicked.connect(self.choose_chain)
        vpn_actions.addWidget(self.choose)
        second.addLayout(vpn_actions)
        self.options_row = QHBoxLayout()
        box.addLayout(self.options_row)

        footer = QVBoxLayout()
        footer.setContentsMargins(0, 8, 0, 0)
        self.status = QLabel('Готово к подключению')
        self.status.setObjectName('muted')
        self.status.setWordWrap(True)
        footer.addWidget(self.status)
        actions = QHBoxLayout()
        self.enable = PrimaryPushButton(FluentIcon.POWER_BUTTON, 'Включить интернет')
        self.enable.setMinimumHeight(48)
        self.enable.clicked.connect(self.connect_selected)
        self.reset = QPushButton('Вернуть обычный режим')
        self.reset.setMinimumHeight(48)
        self.reset.clicked.connect(self.restore_original)
        self.reset.setVisible(window.settings.contains('connection/original'))
        actions.addWidget(self.enable, 2)
        actions.addWidget(self.reset, 1)
        footer.addLayout(actions)
        box.addLayout(footer)
        self.update_targets()

    def step(self, title, icon):
        card = QFrame()
        card.setObjectName('connectionStep')
        layout = QVBoxLayout(card)
        layout.setContentsMargins(24, 16, 24, 16)
        layout.setSpacing(5)
        header = QHBoxLayout()
        mark = QLabel()
        mark.setPixmap(icon.icon(Theme.DARK).pixmap(22, 22))
        header.addWidget(mark)
        heading = QLabel(title)
        heading.setObjectName('stepHeading')
        header.addWidget(heading, 1)
        layout.addLayout(header)
        layout.addStretch(1)
        return card, layout

    def choose_source(self):
        dialog = SourceDialog(self.window, self.address)
        accepted = dialog.exec()
        address, add_vpn = dialog.address, dialog.add_vpn
        if not dialog.worker:
            dialog.deleteLater()
        if accepted and address:
            self.set_source(address)
            if add_vpn:
                self.choose_chain()
            else:
                self.clear_chain()

    def set_source(self, address):
        if address != self.address:
            self.address = address
            self.window.settings.setValue('connection/hop', address)
            self.clear_chain()
        self.update_targets()

    def update_targets(self):
        settings = self.window.settings
        self.chain_id = settings.value('connection/chain_id', type=int) if settings.contains('connection/chain_id') else None
        self.source_label.setText(self.address)
        self.source_hint.setText('Классический академический прокси' if self.address == CLASSIC else 'Выбранный HTTP-прокси')
        self.vpn_label.setText(settings.value('connection/chain_name', 'Без VPN') if self.chain_id is not None else 'Без VPN')
        self.vpn_hint.setText('Трафик пойдёт через источник и выбранный VPN.' if self.chain_id is not None
                              else 'По желанию. Можно подключиться только через источник.')
        self.choose.setText('Сменить VPN' if self.chain_id is not None else 'Добавить VPN в цепочку')
        self.remove_vpn.setVisible(self.chain_id is not None)

    def clear_chain(self):
        self.window.settings.remove('connection/chain_id')
        self.window.settings.remove('connection/chain_name')
        self.update_targets()

    def set_chain(self, profile_id, name):
        self.window.settings.setValue('connection/chain_id', profile_id)
        self.window.settings.setValue('connection/chain_name', name)
        self.update_targets()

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
            selected = self.chain_id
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
        selected = show_chain_dialog(self.window, None, self, first_hop=self.address)
        if selected:
            self.set_chain(*selected)
        return selected

    def failed(self, message):
        self.reset.setVisible(self.window.settings.contains('connection/original'))
        self.status.setText(message)

    def connect_selected(self):
        address = self.address
        target = self.chain_id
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
            self.reset.setVisible(True)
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
            self.reset.setVisible(False)
            self.status.setText('Обычный режим восстановлен')

        if self.window.run_task(run, done, self.failed):
            self.status.setText('Восстанавливаем подключение…')
