"""Home controls for the local Throne instance."""
import json
import threading
import httpx

from PySide6.QtCore import QDateTime, QSettings, Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout
from qfluentwidgets import FluentIcon, PrimaryPushButton, PushButton as QPushButton, Theme
from netscan.appearance import ChoiceBox as QComboBox

from netscan.chain_checks import check_exit
from netscan.native_picker import choose_native_chain
from netscan.home_status import HomeStatus
from netscan.source_ui import CLASSIC, SourceDialog
from netscan.throne import GROUP, ROUTE, Throne, ThroneError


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


def http_profile(client, address, options, include_credentials, *, verify=True, native_id=None):
    def find():
        groups = {g['id'] for g in client.request('GET', 'groups')['groups']
                  if g['name'] == GROUP and not g.get('subscription') and not g.get('archived')}
        return next((p['id'] for p in client.profiles() if p['group'] in groups
                     and p['type'] == 'http' and p['name'] == f'NetScan {address}'
                     and p['address'] == address), None)

    chains = client.native_chains(address, native_id) if native_id is not None else []
    profile_id = chains[0][2][0]['id'] if chains else find()
    if profile_id is None:
        # Prefer Throne's saved credentials for an existing local HTTP source.
        local_groups = {g['id'] for g in client.request('GET', 'groups')['groups']
                        if not g.get('subscription') and not g.get('archived')}
        profile_id = next((p['id'] for p in client.profiles()
                           if p['type'] == 'http' and p['address'] == address and p['group'] in local_groups), None)
    if profile_id is None:
        user = password = ''
        try:
            with httpx.Client(proxy=f'http://{address}', trust_env=False, timeout=options.request_timeout) as probe:
                with probe.stream('HEAD', 'http://example.com/') as response:
                    if response.status_code == 407:
                        if not include_credentials or not options.username:
                            raise ThroneError('Источник требует логин и пароль. Введите их в параметрах сканирования.')
                        user, password = options.username, options.password
        except httpx.ConnectError:
            if verify:
                raise ThroneError(f'Нет соединения с источником {address}.') from None
        except httpx.HTTPError:
            pass
        _, failed = client.import_addresses([address], user, password)
        profile_id = None if failed else find()
        if profile_id is None:
            raise ThroneError('Не удалось добавить HTTP-прокси в Throne.')
    if verify and not check_exit(client, profile_id, threading.Event()):
        raise ThroneError('Источник не подтвердил выход в интернет. Можно сменить источник или проверить VPN через него.')
    return profile_id


class ConnectionPanel(QFrame):
    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.address = window.settings.value('connection/hop', CLASSIC)
        self.chain_id = None
        self.active_id = None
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
        find = QPushButton('Найти автоматически')
        find.clicked.connect(lambda: self.choose_source(True))
        source_actions.addWidget(find)
        change = QPushButton('Сменить источник')
        change.clicked.connect(lambda: self.choose_source(False))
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
        self.remove_vpn = QPushButton('Включить VPN')
        self.remove_vpn.clicked.connect(self.toggle_vpn)
        vpn_actions.addWidget(self.remove_vpn)
        self.choose = QPushButton('Добавить VPN')
        self.choose.clicked.connect(self.choose_chain)
        vpn_actions.addWidget(self.choose)
        second.addLayout(vpn_actions)
        self.options_row = QHBoxLayout()
        box.addLayout(self.options_row)

        history = QFrame()
        history.setObjectName('connectionStep')
        card = QVBoxLayout(history)
        card.setContentsMargins(24, 14, 24, 14)
        card.setSpacing(6)
        heading = QLabel('Последнее подключение')
        heading.setObjectName('stepHeading')
        card.addWidget(heading)
        self.last_path = QLabel()
        self.last_path.setWordWrap(True)
        self.last_path.setTextFormat(Qt.TextFormat.PlainText)
        self.last_path.setObjectName('historyPath')
        card.addWidget(self.last_path)
        self.show_last_connection()
        self.live = HomeStatus(self)
        card.addWidget(self.live)
        box.addWidget(history)

        actions = QHBoxLayout()
        self.enable = PrimaryPushButton(FluentIcon.POWER_BUTTON, 'Включить интернет')
        self.enable.setMinimumHeight(46)
        self.enable.clicked.connect(self.connect_selected)
        self.reset = QPushButton('Вернуться к прежнему подключению')
        self.reset.setToolTip('Вернуть профиль, маршрутизацию, TUN и системный прокси, сохранённые перед подключением NetScan')
        self.reset.clicked.connect(self.restore_original)
        self.reset.setVisible(window.settings.contains('connection/original'))
        actions.addWidget(self.enable, 2)
        actions.addWidget(self.reset)
        box.addLayout(actions)
        self.status = QLabel()
        self.status.setWordWrap(True)
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setObjectName('muted')
        box.addWidget(self.status)
        self.update_targets()

    def show_last_connection(self):
        saved = self.window.settings.value('connection/last_summary', '')
        self.last_path.setText(saved or 'Подключение пока не сохранено')

    def recover_last_connection(self, profiles, instance):
        settings = self.window.settings
        if settings.contains('connection/last_summary'):
            return
        try:
            original = json.loads(settings.value('connection/original', '{}'))
            if original.get('instance') != instance:
                return
            applied = original.get('applied') or {}
            profile = next(p for p in profiles if p['id'] == applied.get('profile'))
        except (ValueError, StopIteration, AttributeError):
            return
        mode = 'TUN' if applied.get('tun') else 'Системный прокси' if applied.get('system_proxy') else 'Локальный прокси'
        settings.setValue('connection/last_summary', f'{profile["name"]}  ·  {mode}')
        self.show_last_connection()

    @property
    def native_id(self):
        return self.chain_id if self.kind == 'chain' else None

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

    def choose_source(self, automatic=False):
        dialog = SourceDialog(self.window, self.address, auto_search=automatic)
        accepted = dialog.exec()
        address = dialog.address
        if not dialog.worker:
            dialog.deleteLater()
        if accepted and address:
            self.set_source(address)

    def set_source(self, address):
        if address != self.address:
            self.address = address
            self.window.settings.setValue('connection/hop', address)
            self.clear_chain()
            self.live.refresh()
        self.update_targets()

    def update_targets(self):
        settings = self.window.settings
        self.chain_id = settings.value('connection/native_id', type=int) if settings.contains('connection/native_id') else None
        self.kind = settings.value('connection/vpn_kind', 'chain')
        self.source_label.setText(self.address)
        self.source_hint.setText('Классический академический прокси' if self.address == CLASSIC else 'Выбранный HTTP-прокси')
        self.vpn_label.setText(settings.value('connection/native_name', 'Без VPN') if self.chain_id is not None else 'Без VPN')
        self.vpn_hint.setText(('Готовый профиль Xray' if self.kind == 'xray' else 'Базовая цепочка Throne') if self.chain_id is not None
                              else 'По желанию. Можно подключиться только через источник.')
        self.choose.setText('Сменить VPN' if self.chain_id is not None else 'Добавить VPN в цепочку')
        self.remove_vpn.setVisible(self.chain_id is not None)
        self.remove_vpn.setText('Выключить VPN' if self.active_id == self.chain_id else 'Включить VPN')

    def clear_chain(self):
        self.window.settings.remove('connection/native_id')
        self.window.settings.remove('connection/native_name')
        self.window.settings.remove('connection/vpn_kind')
        self.window.settings.remove('connection/vpn_instance')
        self.update_targets()

    def set_chain(self, profile_id, name, kind='chain'):
        self.window.settings.setValue('connection/vpn_kind', kind)
        self.window.settings.setValue('connection/native_id', profile_id)
        self.window.settings.setValue('connection/native_name', name)
        self.window.settings.setValue('connection/use_vpn', True)
        self.update_targets()

    def refresh(self):
        self.update_targets()
        if self.window.task_running():
            return
        options = self.window.routes.client_options()

        def run():
            client = Throne(*options)
            return (client.snapshot(), client.profiles()), client.owned.settings.group()

        def ready(value):
            reply, instance = value
            (status, _), profiles = reply
            saved_instance = self.window.settings.value('connection/vpn_instance', instance)
            if self.chain_id is not None:
                saved = next((p for p in profiles if p['id'] == self.chain_id), None)
                if saved_instance != instance or not saved or (self.kind == 'chain' and saved['type'] != 'chain'):
                    self.clear_chain()
            self.recover_last_connection(profiles, instance)
            self.active_id = (status.get('profile') or {}).get('id')
            self.window.routes.snapshot_received(reply)
            self.update_targets()
            self.live.refresh()

        self.window.run_task(run, ready, self.failed)

    def choose_chain(self):
        if self.window.task_running():
            self.status.setText('Дождитесь завершения текущей операции.')
            return None
        selected = choose_native_chain(self.window, self.address, self)
        if selected:
            self.set_chain(*selected)
        return selected

    def failed(self, message):
        self.reset.setVisible(self.window.settings.contains('connection/original'))
        self.status.setText(message)

    def toggle_vpn(self):
        if self.chain_id is not None:
            self.connect_selected(use_vpn=self.active_id != self.chain_id)

    def connect_selected(self, *, use_vpn=None):
        address = self.address
        if self.window.task_running():
            self.status.setText('Дождитесь завершения текущей операции.')
            return
        if use_vpn is None:
            use_vpn = self.window.settings.value('connection/use_vpn', True, type=bool)
        native_id = self.native_id
        target = self.chain_id if use_vpn else None
        options = self.window.routes.client_options()
        probe = self.window.options()
        credentials = self.window.include_credentials.isChecked()
        tun = self.mode.currentData()
        location, fmt = self.window.settings.fileName(), self.window.settings.format()
        previous = self.window.settings.value('throne/previous', -1, type=int)
        migrate = None
        selected_instance = self.window.settings.value('connection/vpn_instance', '')
        if self.window.routes.enabled:
            try:
                policy = self.window.routes.policy()
                if policy:
                    migrate = self.window.routes.policy_applier(policy)
            except ValueError:
                pass
        def run():
            client = Throne(*options)
            if selected_instance and selected_instance != client.owned.settings.group():
                raise ThroneError('Выберите VPN для подключённого экземпляра Throne.')
            profile = target
            path = address
            if target is None:
                profile = http_profile(client, address, probe, credentials, native_id=native_id)
            elif native_id is None:
                saved = next((p for p in client.profiles() if p['id'] == target), None)
                if not saved or not client.owned.matches('profiles', saved):
                    raise ThroneError('Готовый профиль Xray изменён или удалён. Выберите VPN заново.')
                path = saved['name']
            else:
                chains = client.native_chains(address, target)
                if not chains:
                    raise ThroneError('В выбранной цепочке изменился источник. Выберите VPN заново.')
                hops = chains[0][2]
                path = ' → '.join([address] + [hop['name'] or hop['address'] for hop in hops[1:]])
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
                start = {'profile': profile}
                if before['profile'] == profile and client.request('GET', 'status').get('restart_needed'):
                    start['restart'] = True
                client.request('PUT', 'connection', start)
                status = client.request('GET', 'status')
                if status['state'] != 'running' or (status.get('profile') or {}).get('id') != profile:
                    raise ThroneError('Throne не подтвердил запуск профиля.')
                current_route = status.get('route') or {}
                active_route = next((r for r in client.request('GET', 'routes')['routes'] if r['active']), {})
                if active_route.get('name') == ROUTE:
                    if current_route.get('id') != active_route['id']:
                        raise ThroneError('У группы выбранного профиля свой маршрут. В Throne выберите для неё общий маршрут.')
                    bound_address = client.owned.settings.value('route_source')
                    binding = f'{address}/{native_id}'
                    if not bound_address:
                        if not migrate:
                            raise ThroneError('Обновите прежний маршрут в разделе «Маршруты».')
                        migrate(client, previous, self.window.throne_previous.emit)
                    elif bound_address != binding:
                        client.rebind_route(active_route, binding, lambda: http_profile(
                            client, address, probe, credentials, verify=False, native_id=native_id), profile)
                original['instance'] = instance
                original['applied'] = {'profile': profile, 'route': before['route'],
                                       'tun': status['tun'], 'system_proxy': status['system_proxy']}
                settings.setValue(key, json.dumps(original))
                settings.sync()
            except ThroneError as error:
                try:
                    restore(client, before)
                    if before['profile'] is not None and client.request('GET', 'status').get('restart_needed'):
                        client.request('PUT', 'connection', {'profile': before['profile'], 'restart': True})
                except ThroneError:
                    raise ThroneError('Не удалось подключиться и восстановить состояние. Нажмите «Вернуться к прежнему подключению».') from None
                if fresh:
                    settings.remove(key)
                    settings.sync()
                raise error
            return status['profile'], path

        def done(value):
            profile, path = value
            self.active_id = profile['id']
            self.window.settings.setValue('connection/use_vpn', use_vpn)
            self.update_targets()
            self.live.refresh()
            name = profile['name']
            mode = 'TUN' if tun else 'Системный прокси'
            stamp = QDateTime.currentDateTime().toString('dd.MM.yyyy HH:mm')
            self.window.settings.setValue('connection/last_summary', f'{path}  ·  {mode}  ·  {stamp}')
            self.show_last_connection()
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
            self.active_id = (value[0][0].get('profile') or {}).get('id')
            self.update_targets()
            self.live.refresh()
            self.status.setText('Предыдущие настройки Throne восстановлены')

        if self.window.run_task(run, done, self.failed):
            self.status.setText('Восстанавливаем подключение…')
