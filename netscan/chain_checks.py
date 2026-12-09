"""Check subscription nodes through a selected HTTP CONNECT first hop."""
import copy
import ipaddress
import json
import threading
import time
from uuid import uuid4

from PySide6.QtCore import Signal
from netscan.appearance import ChoiceBox as QComboBox
from qfluentwidgets import LineEdit, PushButton as QPushButton
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QListWidget, QVBoxLayout

from netscan.core import test_proxy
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


def check_exit(client, profile_id, stop):
    job = client.request('POST', 'tests', {'profiles': [profile_id], 'kind': 'ip'})
    path = f'tests/{job["id"]}'
    deadline = time.monotonic() + 60
    while job['state'] == 'running':
        if stop.is_set() or time.monotonic() > deadline:
            client.request('DELETE', path)
            raise ThroneError('Проверка остановлена или превышено время ожидания.')
        stop.wait(.35)
        job = client.request('GET', path)
    for result in job.get('results', []):
        if job['state'] == 'done' and result['id'] == profile_id:
            try:
                return str(ipaddress.ip_address(result.get('ip_out', '')))
            except ValueError:
                pass
    return ''


def subscription_nodes(client, group_id):
    groups = {g['id']: g['name'] for g in client.request('GET', 'groups')['groups']
              if g.get('subscription') and not g.get('archived')
              and (group_id is None or group_id == g['id'])}
    return [(p, groups[p['group']]) for p in client.profiles() if p['group'] in groups]


def verify_group(client, group_id, address, options, include_credentials, stop, progress, node_ids=None):
    host, port = address.rsplit(':', 1)
    options.port = int(port)
    result = test_proxy(host, host + '/32', options)
    if not result or not result.working:
        raise ThroneError('Академический прокси не подтвердил доступ по HTTPS.')
    hop = {'address': host, 'port': int(port)}
    if result.auth == 'Принята':
        if not include_credentials:
            raise ThroneError('Для авторизации включите передачу логина и пароля в настройках экспорта.')
        hop['users'] = [{'user': options.username, 'pass': options.password}]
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
            if node['type'] not in ('vless', 'trojan', 'xrayvless'):
                udp_node = node['type'] in ('hysteria', 'hysteria2', 'tuic', 'wireguard')
                progress(prefix, 'Нужен UDP, HTTP CONNECT поддерживает TCP' if udp_node else 'Протокол не поддерживается', '')
                continue
            try:
                config = client.request('GET', f'profiles/{node["id"]}/config')['outbound']
                payload = build_payload(config, hop, f'{name} через {address}')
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
            progress(prefix, exit_ip or 'Нет ответа', payload if exit_ip else '')
    finally:
        active = client.request('GET', 'status').get('profile') or {}
        if active.get('group') == temporary:
            raise ThroneError('Временная группа стала активной в Throne. После отключения удалите её вручную.')
        client.request('DELETE', f'groups/{temporary}')


class ChainDialog(QDialog):
    row_ready = Signal(str, str, str)

    def __init__(self, window, group_id, parent, first_hop=None):
        super().__init__(parent)
        self.window, self.group_id = window, group_id
        self.fixed_hop = first_hop
        self.selection = None
        self.rows = {}
        self.node_ids = {}
        self.setWindowTitle('Проверить VPN через академический прокси')
        self.resize(650, 485)
        layout = QVBoxLayout(self)
        self.hop = QComboBox()
        for address in dict.fromkeys(['10.0.0.1:3128', *(r.address for r in window.results if r.working)]):
            self.hop.addItem(address)
        if first_hop and self.hop.findText(first_hop) < 0:
            self.hop.addItem(first_hop)
        self.hop.setCurrentText(first_hop or window.settings.value('chain/first_hop', '10.0.0.1:3128'))
        self.hop.setEnabled(first_hop is None)
        layout.addWidget(self.hop)
        filters = QHBoxLayout()
        self.search = LineEdit()
        self.search.setPlaceholderText('Найти узел по названию')
        filters.addWidget(self.search, 1)
        self.groups = QComboBox()
        self.groups.addItem('Все подписки')
        self.groups.setVisible(group_id is None)
        filters.addWidget(self.groups)
        layout.addLayout(filters)
        self.list = QListWidget()
        layout.addWidget(self.list)
        self.note = QLabel('Рабочая цепочка должна вернуть внешний IP через выбранный прокси.')
        self.note.setWordWrap(True)
        layout.addWidget(self.note)
        buttons = QHBoxLayout()
        self.start = QPushButton('Проверить по очереди')
        self.add = QPushButton('Добавить выбранную цепочку')
        self.add.setEnabled(False)
        self.cancel = QPushButton('Остановить')
        self.cancel.setEnabled(False)
        for button in (self.start, self.add, self.cancel):
            buttons.addWidget(button)
        layout.addLayout(buttons)
        self.payloads = []
        self.stop = threading.Event()
        self.busy = False
        self.start.clicked.connect(self.check)
        self.cancel.clicked.connect(self.stop.set)
        self.add.clicked.connect(self.save)
        self.row_ready.connect(self.show_row)
        self.list.currentRowChanged.connect(self.update_buttons)
        self.hop.currentTextChanged.connect(self.change_hop)
        self.search.textChanged.connect(self.filter_nodes)
        self.groups.currentIndexChanged.connect(self.filter_nodes)
        opts = window.routes.client_options()
        def loaded(nodes):
            self.finish('Запустите проверку через выбранный прокси.')
            for node, group_name in nodes:
                name = f'{group_name} · {node["name"]} (#{node["id"]})'
                self.node_ids[name] = (node['group'], node['id'])
                self.show_row(name, 'Не проверен', '')
                if self.groups.findData(node['group']) < 0:
                    self.groups.addItem(group_name, node['group'])
            self.filter_nodes()
        if window.run_task(lambda: subscription_nodes(Throne(*opts), group_id), loaded, self.finish):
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
        self.add.setEnabled(not self.busy and row >= 0 and not self.list.item(row).isHidden() and bool(self.payloads[row]))
        self.start.setEnabled(not self.busy and bool(self.visible_ids()))
        self.groups.setEnabled(not self.busy)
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
        self.update_buttons()
        self.note.setText(message)

    def check(self):
        opts = self.window.routes.client_options()
        probe = self.window.options()
        credentials = self.window.include_credentials.isChecked()
        address = self.hop.currentText()
        self.stop.clear()
        selected_ids = self.visible_ids()

        def run():
            verify_group(Throne(*opts), self.group_id, address, probe, credentials, self.stop, self.row_ready.emit, selected_ids)

        if self.window.run_task(run, lambda _: self.finish('Проверка завершена.'), self.finish):
            self.busy = True
            self.change_hop(address)
            self.update_buttons()
            self.note.setText('Проверяем доступ через выбранный прокси…')

    def save(self):
        row = self.list.currentRow()
        if row < 0 or not self.payloads[row]:
            return
        payload = self.payloads[row]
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
        if self.busy:
            self.stop.set()
            self.note.setText('Завершаем текущую операцию…')
        else:
            super().reject()


def show_chain_dialog(window, group_id, parent, first_hop=None):
    dialog = ChainDialog(window, group_id, parent, first_hop)
    dialog.exec()
    result = dialog.selection
    dialog.deleteLater()
    return result
