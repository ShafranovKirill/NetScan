"""Check subscription nodes through a selected HTTP CONNECT first hop."""
import copy
import http.client
import socket
import ipaddress
import json
import threading
import time
from uuid import uuid4

from PySide6.QtCore import Signal, QTimer
from netscan.appearance import ChoiceBox as QComboBox
from qfluentwidgets import LineEdit, PushButton as QPushButton
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QListWidget, QVBoxLayout

from netscan.throne import Throne, ThroneError


class Unsupported(ValueError):
    pass


def only_keys(obj, keys):
    if not isinstance(obj, dict) or set(obj) - set(keys.split()):
        raise Unsupported('Дополнительные параметры узла не поддерживаются')


def build_payload(node, first_hop, label):
    """Emit the Xray full-config array that Throne imports as a single profile."""
    if node.get('protocol') == 'vless':
        only_keys(node, 'tag protocol settings streamSettings mux')
        vpn = copy.deepcopy(node)
        stream = vpn.setdefault('streamSettings', {})
        transport = stream.get('network', 'tcp')
        if transport not in ('raw', 'tcp', 'ws', 'grpc', 'httpupgrade', 'xhttp'):
            raise Unsupported('Транспорт требует другой схемы подключения')
        xhttp = stream.get('xhttpSettings', {})
        mask = stream.get('finalmask', {})
        only_keys(mask, 'tcp')
        if not isinstance(mask.get('tcp', []), list):
            raise Unsupported('Некорректный транспорт TCP')
        if (xhttp.get('downloadSettings') or xhttp.get('extra', {}).get('downloadSettings')
                or 'h3' in stream.get('tlsSettings', {}).get('alpn', [])):
            raise Unsupported('Дополнительный транспорт требует отдельной проверки пути')
        stream.setdefault('sockopt', {})['dialerProxy'] = 'academic'
        vpn['tag'] = 'vpn'
        return chain_document(vpn, first_hop, label)
    kind = node.get('type')
    if kind in ('http', 'socks'):
        only_keys(node, 'type tag server server_port username password version network')
        if node.get('version', '5') not in ('5', 5) or node.get('network', 'tcp') not in ('tcp', ''):
            raise Unsupported('Поддерживается TCP-профиль HTTP или SOCKS5')
        server = {'address': node['server'], 'port': node['server_port']}
        if node.get('username'):
            server['users'] = [{'user': node['username'], 'pass': node.get('password', '')}]
        return chain_document({'tag': 'vpn', 'protocol': kind, 'settings': {'servers': [server]},
                               'streamSettings': {'network': 'tcp', 'sockopt': {'dialerProxy': 'academic'}}},
                              first_hop, label)
    if kind not in ('vless', 'trojan'):
        raise Unsupported('Поддерживаются VLESS и Trojan поверх TCP')
    only_keys(node, 'type tag server server_port uuid flow packet_encoding password tls transport multiplex')
    if node.get('transport') or node.get('multiplex', {}).get('enabled'):
        raise Unsupported('Поддерживается TCP без мультиплексирования')
    stream = {'network': 'tcp', 'sockopt': {'dialerProxy': 'academic'}}
    tls = node.get('tls', {})
    only_keys(tls, 'enabled server_name alpn reality utls')
    if tls.get('enabled'):
        reality = tls.get('reality', {})
        only_keys(reality, 'enabled public_key short_id')
        utls = tls.get('utls', {})
        only_keys(utls, 'enabled fingerprint')
        security = 'reality' if reality.get('enabled') else 'tls'
        stream['security'] = security
        settings = {'serverName': tls.get('server_name') or node['server']}
        if tls.get('alpn'):
            if security == 'reality':
                raise Unsupported('ALPN в профиле REALITY не поддерживается')
            settings['alpn'] = tls['alpn']
        if utls.get('enabled') and utls.get('fingerprint'):
            settings['fingerprint'] = utls['fingerprint']
        if security == 'reality':
            settings.update(publicKey=reality['public_key'], shortId=reality.get('short_id', ''))
        stream[security + 'Settings'] = settings
    peer = {'address': node['server'], 'port': node['server_port']}
    if kind == 'vless':
        peer.update(id=node['uuid'], encryption='none')
        if node.get('flow'):
            peer['flow'] = node['flow']
    else:
        peer['password'] = node['password']
    vpn = {'protocol': kind, 'tag': 'vpn', 'settings': peer, 'streamSettings': stream}
    return chain_document(vpn, first_hop, label)


def chain_document(vpn, first_hop, label):
    academic = {'protocol': 'http', 'tag': 'academic', 'settings': {'servers': [first_hop]}}
    return json.dumps([{'remarks': label, 'outbounds': [vpn, academic]}], ensure_ascii=False)


def import_payload(client, group, payload):
    reply = client.run('import', '--group', str(group), '-', data=payload)
    ids = reply.get('profile_ids', [])
    if reply.get('imported') != 1 or len(ids) != 1:
        raise ThroneError('Throne не принял конфигурацию цепочки.')
    return ids[0]


def profile_test(client, profile_id, stop, kind):
    job = client.request('POST', 'tests', {'profiles': [profile_id], 'kind': kind})
    path = f'tests/{job["id"]}'
    deadline = time.monotonic() + 60
    while job['state'] == 'running':
        if stop.is_set() or time.monotonic() > deadline:
            client.request('DELETE', path)
            raise ThroneError('Проверка остановлена.' if stop.is_set() else 'Истекло время проверки профиля.')
        stop.wait(.35)
        job = client.request('GET', path)
    if job['state'] == 'done':
        return next((r for r in job.get('results', []) if r['id'] == profile_id), {})
    return {}


def check_exit(client, profile_id, stop):
    stop = stop or threading.Event()
    result = profile_test(client, profile_id, stop, 'ip')
    try:
        return str(ipaddress.ip_address(result.get('ip_out', '')))
    except ValueError:
        pass
    if not result or stop.is_set():
        return ''
    # The IP service may be unavailable while Throne's configured URL is reachable.
    result = profile_test(client, profile_id, stop, 'latency')
    latency = result.get('latency_ms')
    return f'Доступен · {latency} мс' if isinstance(latency, int) and latency > 0 else ''


def group_catalog(client, group_id):
    groups = {g['id']: (g['name'] if g.get('subscription') else f"Локальные профили · {g['name']}") for g in client.request('GET', 'groups')['groups']
              if not g.get('archived')
              and (group_id is None or group_id == g['id'])}
    return groups, [(p, groups[p['group']]) for p in client.profiles() if p['group'] in groups]


def subscription_nodes(client, group_id):
    return group_catalog(client, group_id)[1]


def verify_group(client, group_id, address, options, include_credentials, stop, progress, node_ids=None):
    host, port = address.rsplit(':', 1)
    options.port = int(port)
    try:
        with socket.create_connection((host, int(port)), timeout=options.request_timeout):
            pass
    except OSError:
        raise ThroneError(f'Нет соединения с первым сервером {address}.') from None
    hop = {'address': host, 'port': int(port)}
    nodes = subscription_nodes(client, group_id)
    if node_ids is not None:
        nodes = [(p, group) for p, group in nodes if p["id"] in node_ids]
    if not nodes:
        raise ThroneError('В подписке нет узлов.')
    if stop.is_set():
        return
    temporary = client.request('POST', 'groups', {'name': f'NetScan — проверка {uuid4().hex[:8]}'})['group']['id']
    try:
        for node, group_name in nodes:
            if stop.is_set():
                break
            name = node['name']
            prefix = f'{group_name} · {name} (#{node["id"]})'
            if node['type'] not in ('vless', 'trojan', 'xrayvless', 'http', 'socks', 'socks5'):
                udp_node = node['type'] in ('hysteria', 'hysteria2', 'tuic', 'wireguard')
                progress(prefix, 'Нужен UDP, HTTP CONNECT поддерживает TCP' if udp_node else 'Протокол не поддерживается', '')
                continue
            try:
                config = client.request('GET', f'profiles/{node["id"]}/config')['outbound']
                node_hop = hop
                # Ask the first hop about this VPN endpoint before supplying credentials.
                endpoint = node.get('address', '')
                if endpoint and ':' in endpoint:
                    conn = http.client.HTTPConnection(host, int(port), timeout=options.request_timeout)
                    try:
                        conn.request('CONNECT', endpoint, headers={'Host': endpoint})
                        response = conn.getresponse()
                        if response.status == 407:
                            if not include_credentials or not options.username:
                                progress(prefix, 'Первый сервер требует логин и пароль', '')
                                continue
                            node_hop = dict(hop, users=[{'user': options.username, 'pass': options.password}])
                    except (OSError, ValueError, http.client.HTTPException):
                        pass
                    finally:
                        conn.close()
                payload = build_payload(config, node_hop, f'{name} через {address}')
            except ThroneError as exc:
                progress(prefix, str(exc), '')
                continue
            except (KeyError, Unsupported):
                progress(prefix, 'Параметры узла не поддерживаются', '')
                continue
            try:
                profile_id = import_payload(client, temporary, payload)
                exit_ip = check_exit(client, profile_id, stop)
            except ThroneError as exc:
                if stop.is_set():
                    break
                progress(prefix, str(exc), '')
                continue
            progress(prefix, exit_ip or 'Профиль не подтвердил выход в интернет', payload if exit_ip else '')
    finally:
        active = client.request('GET', 'status').get('profile') or {}
        if active.get('group') == temporary:
            raise ThroneError('Временная группа стала активной в Throne. После отключения удалите её вручную.')
        client.request('DELETE', f'groups/{temporary}')


class ChainDialog(QDialog):
    row_ready = Signal(str, str, str)

    def __init__(self, window, group_id, parent, first_hop=None, direct=False):
        super().__init__(parent)
        self.window, self.group_id = window, group_id
        self.direct = direct
        self.closing = False
        self.checking = False
        self.restart = False
        self.fixed_hop = first_hop
        self.selection = None
        self.pending_save = None
        self.rows = {}
        self.node_ids = {}
        self.setWindowTitle('Профили Throne' if direct else 'Добавить VPN в цепочку')
        self.resize(650, 485)
        layout = QVBoxLayout(self)
        self.hop = QComboBox()
        for address in dict.fromkeys(['10.0.0.1:3128', *(r.address for r in window.results if r.working)]):
            self.hop.addItem(address)
        if first_hop and self.hop.findText(first_hop) < 0:
            self.hop.addItem(first_hop)
        self.hop.setCurrentText(first_hop or window.settings.value('chain/first_hop', '10.0.0.1:3128'))
        self.hop.setEnabled(first_hop is None)
        self.hop.setVisible(not direct)
        layout.addWidget(self.hop)
        filters = QHBoxLayout()
        self.search = LineEdit()
        self.search.setPlaceholderText('Найти узел по названию')
        filters.addWidget(self.search, 1)
        self.groups = QComboBox()
        self.groups.addItem('Все группы')
        self.groups.setVisible(group_id is None)
        filters.insertWidget(0, self.groups)
        layout.addLayout(filters)
        self.list = QListWidget()
        layout.addWidget(self.list)
        self.note = QLabel('Загружаем профили из Throne…')
        self.note.setWordWrap(True)
        layout.addWidget(self.note)
        buttons = QHBoxLayout()
        self.start = QPushButton('Проверить по очереди')
        self.add = QPushButton('Добавить выбранную цепочку')
        self.add.setVisible(not direct)
        self.single = QPushButton('Проверить выбранный')
        self.single.setVisible(direct)
        self.add.setEnabled(False)
        self.cancel = QPushButton('Остановить')
        self.cancel.setEnabled(False)
        for button in (self.start, self.single, self.add, self.cancel):
            buttons.addWidget(button)
        layout.addLayout(buttons)
        self.payloads = []
        self.stop = threading.Event()
        self.busy = False
        self.auto = QTimer(self)
        self.auto.setSingleShot(True)
        self.auto.timeout.connect(self.auto_check)
        self.start.clicked.connect(lambda: self.check())
        self.single.clicked.connect(lambda: self.check(single=True))
        self.cancel.clicked.connect(self.pause_checks)
        self.add.clicked.connect(self.save)
        self.row_ready.connect(self.show_row)
        self.list.currentRowChanged.connect(self.update_buttons)
        self.hop.currentTextChanged.connect(self.change_hop)
        self.search.textChanged.connect(self.filter_nodes)
        self.groups.currentIndexChanged.connect(self.filter_nodes)
        opts = window.routes.client_options()
        def loaded(catalog):
            groups, nodes = catalog
            for group, label in groups.items():
                self.groups.addItem(label, group)
            self.finish('Выберите профиль или проверьте всю группу.' if self.direct else 'Подготавливаем проверку…')
            for node, group_name in nodes:
                name = f'{group_name} · {node["name"]} (#{node["id"]})'
                self.node_ids[name] = (node['group'], node['id'])
                self.show_row(name, 'Не проверен', '')
            if self.group_id is None and self.groups.count() > 1:
                self.groups.setCurrentIndex(1)
            self.filter_nodes()
            if not self.direct and not self.closing:
                self.auto.start(100)
        self.groups.currentIndexChanged.connect(self.choose_group)
        if window.run_task(lambda: group_catalog(Throne(*opts), group_id), loaded, self.finish):
            self.busy = True
            self.update_buttons()

    def filter_nodes(self, *_):
        group = self.groups.currentData()
        search = self.search.text().strip().casefold()
        for name, row in self.rows.items():
            hidden = (group is not None and self.node_ids[name][0] != group) or search not in name.casefold()
            self.list.item(row).setHidden(hidden)
        self.update_buttons()

    def visible_ids(self):
        return {self.node_ids[name][1] for name, row in self.rows.items() if not self.list.item(row).isHidden()}

    def change_hop(self, address):
        if self.fixed_hop is None:
            self.window.settings.setValue('chain/first_hop', address)
        for name, row in self.rows.items():
            self.payloads[row] = ''
            self.list.item(row).setText(name + ' · Не проверен')
        self.update_buttons()

    def update_buttons(self, *_):
        row = self.list.currentRow()
        self.add.setEnabled((not self.busy or self.checking) and self.pending_save is None and row >= 0 and not self.list.item(row).isHidden() and bool(self.payloads[row]))
        self.single.setEnabled(not self.busy and row >= 0 and not self.list.item(row).isHidden())
        self.start.setEnabled(not self.busy and bool(self.visible_ids()))
        self.groups.setEnabled(not self.busy or self.checking)
        self.search.setEnabled(not self.busy)
        self.cancel.setEnabled(self.busy)
        self.hop.setEnabled(not self.busy and self.fixed_hop is None)

    def show_row(self, name, status, payload):
        if name not in self.node_ids:
            return  # The subscription changed after the list was loaded.
        if name in self.rows:
            row = self.rows[name]
            self.payloads[row] = payload
            self.list.item(row).setText(f'{name}  ·  {status}')
            self.update_buttons()
            return
        self.rows[name] = len(self.payloads)
        self.payloads.append(payload)
        self.list.addItem(f'{name}  ·  {status}')

    def finish(self, message):
        self.busy = False
        self.checking = False
        self.update_buttons()
        self.note.setText(message)
        if self.pending_save and not self.closing:
            self.auto.start(50)
        elif self.restart and not self.closing:
            self.restart = False
            self.auto.start(100)
        if self.closing:
            super().reject()

    def pause_checks(self):
        self.restart = False
        self.auto.stop()
        self.stop.set()

    def choose_group(self):
        if self.direct:
            return
        if self.checking:
            self.restart = True
            self.stop.set()
        else:
            self.auto.start(100)

    def auto_check(self):
        if self.closing or self.busy or not self.isVisible():
            return
        if self.pending_save:
            if self.window.task_running():
                self.auto.start(50)
            else:
                payload, row = self.pending_save
                self.pending_save = None
                self.save_payload(payload, row)
            return
        if not self.visible_ids():
            self.note.setText('В этой группе нет подходящих профилей.')
            return
        if self.window.task_running():
            self.auto.start(100)
            return
        self.check()

    def check(self, single=False):
        opts = self.window.routes.client_options()
        probe = self.window.options()
        credentials = self.window.include_credentials.isChecked()
        address = self.hop.currentText()
        self.stop.clear()
        selected_ids = self.visible_ids()
        if single:
            row = self.list.currentRow()
            selected_ids = {self.node_ids[name][1] for name, index in self.rows.items() if index == row}
        rows = [(name, ident) for name, (_, ident) in self.node_ids.items() if ident in selected_ids]

        def run():
            if self.direct:
                client = Throne(*opts)
                for name, ident in rows:
                    if self.stop.is_set():
                        break
                    try:
                        status = check_exit(client, ident, self.stop) or 'Выход в интернет не подтверждён'
                    except ThroneError as exc:
                        status = str(exc)
                    self.row_ready.emit(name, status, '')
                return
            verify_group(Throne(*opts), self.group_id, address, probe, credentials, self.stop, self.row_ready.emit, selected_ids)

        if self.window.run_task(run, lambda _: self.finish('Проверка остановлена.' if self.stop.is_set() else 'Проверка завершена.'), self.finish):
            self.busy = True
            self.checking = True
            for name, _ in rows:
                self.show_row(name, 'В очереди', '')
            self.update_buttons()
            self.note.setText('Проверяем профили…' if self.direct else 'Проверяем через выбранный источник…')

    def save(self):
        row = self.list.currentRow()
        if row < 0 or not self.payloads[row]:
            return
        payload = self.payloads[row]
        if self.checking:
            self.pending_save = (payload, row)
            self.pause_checks()
            self.note.setText('Завершаем проверку и добавляем выбранный профиль…')
            self.update_buttons()
            return
        self.save_payload(payload, row)

    def save_payload(self, payload, row):
        opts = self.window.routes.client_options()

        def run():
            client = Throne(*opts)
            groups = client.request('GET', 'groups')['groups']
            group = next((g for g in groups if g['name'] == 'NetScan — цепочки'
                          and not g['subscription'] and not g['archived']), None)
            if group is None:
                group = client.request('POST', 'groups', {'name': 'NetScan — цепочки'})['group']
            return import_payload(client, group['id'], payload)

        def saved(profile_id):
            self.selection = (profile_id, json.loads(payload)[0]['remarks'])
            self.payloads[row] = ''
            self.finish('Добавлено в группу «NetScan — цепочки».')
            if self.group_id is None:
                self.accept()

        if self.window.run_task(run, saved, self.finish):
            self.busy = True
            self.update_buttons()
            self.cancel.setEnabled(False)

    def reject(self):
        self.closing = True
        self.auto.stop()
        if self.busy:
            self.stop.set()
            self.note.setText('Завершаем текущую операцию…')
        else:
            super().reject()


def show_chain_dialog(window, group_id, parent, first_hop=None, direct=False):
    dialog = ChainDialog(window, group_id, parent, first_hop, direct)
    dialog.exec()
    result = dialog.selection
    dialog.deleteLater()
    return result
