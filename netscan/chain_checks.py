"""Check subscription nodes through a selected HTTP CONNECT first hop."""
import copy
import http.client
import socket
import ipaddress
import json
import threading
import time
from uuid import uuid4

from PySide6.QtCore import Qt, Signal, QTimer
from PySide6.QtGui import QColor
from netscan.appearance import ChoiceBox as QComboBox
from qfluentwidgets import LineEdit, PushButton as QPushButton
from PySide6.QtWidgets import (QAbstractItemView, QDialog, QHeaderView, QHBoxLayout, QLabel,
                               QTableWidget, QTableWidgetItem, QVBoxLayout)

from netscan.throne import Throne, ThroneError


XRAY_NODE_TYPES = frozenset(('vless', 'trojan', 'xrayvless', 'http', 'socks', 'socks5'))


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


def source_hop(client, profiles, source_id):
    source = profiles.get(source_id)
    if not source or source['type'] != 'http':
        raise ThroneError('Выберите HTTP-профиль для источника интернета.')
    config = client.request('GET', f'profiles/{source_id}/config')['outbound']
    try:
        only_keys(config, 'type tag server server_port username password')
        hop = {'address': config['server'], 'port': config['server_port']}
        if config.get('username'):
            hop['users'] = [{'user': config['username'], 'pass': config.get('password', '')}]
        return hop
    except (ValueError, KeyError, TypeError):
        raise ThroneError('Параметры HTTP-источника не поддерживаются в Xray.') from None


def xray_node_payload(client, source, node, hop):
    if not node or node['type'] not in XRAY_NODE_TYPES or node['id'] == source['id']:
        raise ThroneError('Этот профиль VPN нельзя собрать в Xray.')
    config = client.request('GET', f'profiles/{node["id"]}/config')['outbound']
    name = f'{node["name"]} через {source["address"]}'
    try:
        return build_payload(config, hop, name), name
    except Unsupported as exc:
        raise ThroneError(str(exc)) from None
    except (ValueError, KeyError, TypeError):
        raise ThroneError('Параметры профиля не поддерживаются в Xray.') from None


def create_xray_profile(client, source_id, node_id, stop):
    """Save a two-hop profile without running a connectivity probe."""
    if stop.is_set():
        raise ThroneError('Создание отменено.')
    profiles = {p['id']: p for p in client.profiles()}
    hop = source_hop(client, profiles, source_id)
    payload, name = xray_node_payload(client, profiles[source_id], profiles.get(node_id), hop)

    groups = client.request('GET', 'groups')['groups']
    group_name = 'NetScan — цепочки'
    group = next((g for g in groups if g['name'] == group_name
                  and not g.get('subscription') and not g.get('archived')), None)
    if group is None:
        group = client.request('POST', 'groups', {'name': group_name})['group']
    if stop.is_set():
        raise ThroneError('Создание отменено.')
    profile_id = import_payload(client, group['id'], payload)
    if stop.is_set():
        remove_test_profile(client, profile_id)
        raise ThroneError('Создание отменено.')
    return profile_id, name


def remove_test_profile(client, profile_id):
    active = client.request('GET', 'status').get('profile') or {}
    if active.get('id') == profile_id:
        raise ThroneError('Профиль выбран в Throne во время проверки. Отключите его перед удалением.')
    client.request('DELETE', 'profiles', {'profiles': [profile_id]})


def latency_results(client, ids, stop):
    job = client.request('POST', 'tests', {'profiles': ids, 'kind': 'latency', 'wait': False})
    path = f'tests/{job["id"]}'
    deadline = time.monotonic() + 60
    while job['state'] == 'running':
        if stop.wait(.2) or time.monotonic() >= deadline:
            client.request('DELETE', path)
            if stop.is_set():
                return {}
            raise ThroneError('Истекло время проверки серверов.')
        job = client.request('GET', path)
    if job['state'] != 'done' and not stop.is_set():
        raise ThroneError('Throne остановил проверку серверов.')
    return {row['id']: row.get('latency_ms') for row in job.get('results', [])}


def check_xray_nodes(client, source_id, ids, stop, on_result):
    """Run bounded URL-latency batches through both hops using Throne's test runner."""
    ids = list(dict.fromkeys(ids))
    if not ids or stop.is_set():
        return
    profiles = {p['id']: p for p in client.profiles()}
    hop = source_hop(client, profiles, source_id)
    batch_size = 6
    for start in range(0, len(ids), batch_size):
        if stop.is_set():
            return
        group = client.request('POST', 'groups', {'name': f'NetScan — проверка {uuid4().hex[:8]}'})['group']['id']
        imported = []
        try:
            configs, labels = [], {}
            for node_id in ids[start:start + batch_size]:
                if stop.is_set():
                    return
                try:
                    payload, _ = xray_node_payload(client, profiles[source_id], profiles.get(node_id), hop)
                except ThroneError as exc:
                    on_result(node_id, str(exc), False)
                    continue
                config, = json.loads(payload)
                label = f'NetScan #{node_id}'
                config['remarks'] = label
                configs.append(config)
                labels[label] = node_id
            if not configs or stop.is_set():
                continue
            reply = client.run('import', '--group', str(group), '-', data=json.dumps(configs))
            imported = reply.get('profile_ids', [])
            temporary = {p['id']: labels[p['name']] for p in client.profiles()
                         if p['group'] == group and p['id'] in imported and p['name'] in labels}
            for missing in set(labels.values()) - set(temporary.values()):
                on_result(missing, 'Throne не принял конфигурацию цепочки.', False)
            if not temporary or stop.is_set():
                continue
            results = latency_results(client, list(temporary), stop)
            for profile_id, node_id in temporary.items():
                if stop.is_set():
                    return
                latency = results.get(profile_id)
                success = isinstance(latency, int) and latency > 0
                on_result(node_id, f'{latency} мс' if success else 'Выход в интернет не подтверждён', success)
        finally:
            active = client.request('GET', 'status').get('profile') or {}
            if active.get('group') == group:
                raise ThroneError('Временная группа стала активной в Throne. После отключения удалите её вручную.')
            client.request('DELETE', f'groups/{group}')
            ledger = client.owned.settings
            ledger.remove(f'groups/{group}')
            for profile_id in imported:
                ledger.remove(f'profiles/{profile_id}')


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
            if node['type'] not in XRAY_NODE_TYPES:
                udp_node = node['type'] in ('hysteria', 'hysteria2', 'tuic', 'wireguard')
                progress(prefix, 'Нужен UDP, HTTP CONNECT поддерживает TCP' if udp_node else 'Протокол не поддерживается', False)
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
                                progress(prefix, 'Первый сервер требует логин и пароль', False)
                                continue
                            node_hop = dict(hop, users=[{'user': options.username, 'pass': options.password}])
                    except (OSError, ValueError, http.client.HTTPException):
                        pass
                    finally:
                        conn.close()
                payload = build_payload(config, node_hop, f'{name} через {address}')
            except ThroneError as exc:
                progress(prefix, str(exc), False)
                continue
            except (KeyError, Unsupported):
                progress(prefix, 'Параметры узла не поддерживаются', False)
                continue
            try:
                profile_id = import_payload(client, temporary, payload)
                exit_ip = check_exit(client, profile_id, stop)
            except ThroneError as exc:
                if stop.is_set():
                    break
                progress(prefix, str(exc), False)
                continue
            progress(prefix, exit_ip or 'Профиль не подтвердил выход в интернет', bool(exit_ip))
    finally:
        active = client.request('GET', 'status').get('profile') or {}
        if active.get('group') == temporary:
            raise ThroneError('Временная группа стала активной в Throne. После отключения удалите её вручную.')
        client.request('DELETE', f'groups/{temporary}')


class ChainDialog(QDialog):
    row_ready = Signal(str, str, bool)

    def __init__(self, window, group_id, parent, first_hop=None, direct=False):
        super().__init__(parent)
        self.window, self.group_id = window, group_id
        self.direct = direct
        self.closing = False
        self.checking = False
        self.restart = False
        self.fixed_hop = first_hop
        self.rows = {}
        self.node_ids = {}
        self.setWindowTitle('Профили Throne' if direct else 'Проверка через источник')
        self.resize(860, 565)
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
        self.list = QTableWidget(0, 3)
        self.list.setHorizontalHeaderLabels(['Профиль', 'Подробности проверки', 'Результат'])
        self.list.verticalHeader().hide()
        self.list.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.list.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.list.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        header = self.list.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        layout.addWidget(self.list)
        self.note = QLabel('Загружаем профили из Throne…')
        self.note.setWordWrap(True)
        layout.addWidget(self.note)
        buttons = QHBoxLayout()
        self.start = QPushButton('Проверить по очереди')
        self.single = QPushButton('Проверить выбранный')
        self.single.setVisible(direct)
        self.cancel = QPushButton('Остановить')
        self.cancel.setEnabled(False)
        for button in (self.start, self.single, self.cancel):
            buttons.addWidget(button)
        layout.addLayout(buttons)
        self.pending_rows = set()
        self.stop = threading.Event()
        self.busy = False
        self.auto = QTimer(self)
        self.auto.setSingleShot(True)
        self.auto.timeout.connect(self.auto_check)
        self.start.clicked.connect(lambda: self.check())
        self.single.clicked.connect(lambda: self.check(single=True))
        self.cancel.clicked.connect(self.pause_checks)
        self.row_ready.connect(self.show_row)
        self.list.itemSelectionChanged.connect(self.update_buttons)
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
                self.set_result(name, 'Не проверен')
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
            self.list.setRowHidden(row, hidden)
        self.update_buttons()

    def visible_ids(self):
        return {self.node_ids[name][1] for name, row in self.rows.items() if not self.list.isRowHidden(row)}

    def change_hop(self, address):
        if self.fixed_hop is None:
            self.window.settings.setValue('chain/first_hop', address)
        for name, row in self.rows.items():
            self.set_result(name, 'Не проверен')
        self.update_buttons()

    def update_buttons(self, *_):
        row = self.list.currentRow()
        self.single.setEnabled(not self.busy and row >= 0 and not self.list.isRowHidden(row))
        self.start.setEnabled(not self.busy and bool(self.visible_ids()))
        self.groups.setEnabled(not self.busy or self.checking)
        self.search.setEnabled(not self.busy)
        self.cancel.setEnabled(self.busy)
        self.hop.setEnabled(not self.busy and self.fixed_hop is None)

    def set_result(self, name, status, detail=''):
        if name not in self.rows:
            row = self.list.rowCount()
            self.list.insertRow(row)
            self.rows[name] = row
            self.list.setItem(row, 0, QTableWidgetItem(name))
        row = self.rows[name]
        details = QTableWidgetItem(detail)
        details.setToolTip(detail)
        self.list.setItem(row, 1, details)
        outcome = QTableWidgetItem(status)
        outcome.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        colors = {'Доступен': '#77d79e', 'Ошибка': '#ff9898'}
        if status in colors:
            outcome.setForeground(QColor(colors[status]))
        self.list.setItem(row, 2, outcome)

    def show_row(self, name, detail, success):
        if name in self.node_ids:
            self.pending_rows.discard(name)
            self.set_result(name, 'Доступен' if success else 'Ошибка', detail)

    def finish(self, message):
        self.busy = False
        self.checking = False
        self.update_buttons()
        self.note.setText(message)
        for name in self.pending_rows:
            if self.stop.is_set():
                self.set_result(name, 'Не проверен')
            else:
                self.set_result(name, 'Ошибка', message)
        self.pending_rows.clear()
        if self.restart and not self.closing:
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
                        result = check_exit(client, ident, self.stop)
                        status = result or 'Выход в интернет не подтверждён'
                    except ThroneError as exc:
                        result = ''
                        status = str(exc)
                    if not self.stop.is_set():
                        self.row_ready.emit(name, status, bool(result))
                return
            verify_group(Throne(*opts), self.group_id, address, probe, credentials, self.stop, self.row_ready.emit, selected_ids)

        if self.window.run_task(run, lambda _: self.finish('Проверка остановлена.' if self.stop.is_set() else 'Проверка завершена.'), self.finish):
            self.busy = True
            self.checking = True
            for name, _ in rows:
                self.pending_rows.add(name)
                self.set_result(name, 'В очереди')
            self.update_buttons()
            self.note.setText('Проверяем профили…' if self.direct else 'Проверяем через выбранный источник…')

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
    dialog.deleteLater()
