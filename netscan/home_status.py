"""Reachability and throughput measured through the currently running Throne listener."""
import ipaddress
import threading

import httpx
from PySide6.QtCore import Qt, QThreadPool, QTimer, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QWidget
from qfluentwidgets import PushButton

from netscan.chain_checks import profile_test
from netscan.core import download_speed, test_proxy
from netscan.throne import Throne


def live_proxy(status):
    inbound = status.get('inbound') or {}
    if status.get('state') != 'running' or not inbound.get('enabled'):
        return None
    address = inbound.get('address') or '127.0.0.1'
    if address == 'localhost':
        address = '127.0.0.1'
    host = ipaddress.ip_address(address)
    if host.is_unspecified:
        host = ipaddress.ip_address('127.0.0.1' if host.version == 4 else '::1')
    port = int(inbound['port'])
    if not 1 <= port <= 65535:
        return None
    return f'http://{host if host.version == 4 else "[" + str(host) + "]"}:{port}'


def session_identity(status):
    return (status.get('state'), (status.get('profile') or {}).get('id'),
            (status.get('route') or {}).get('id'), status.get('tun'),
            status.get('system_proxy'), live_proxy(status))


def current_path(status, hops=()):
    if status.get('state') != 'running':
        return 'Throne · подключение выключено' if status.get('state') == 'idle' else 'Throne переключает подключение…'
    profile = (status.get('profile') or {}).get('name') or 'Активный профиль'
    if hops:
        profile = ' → '.join(hops)
    mode = 'TUN' if status.get('tun') else 'Системный прокси' if status.get('system_proxy') else 'Локальный прокси'
    route = (status.get('route') or {}).get('name')
    return ' · '.join(filter(None, (mode, profile, route)))


def internet_available(client):
    for url, code in [('https://www.google.com/generate_204', 204), ('https://example.com/', 200)]:
        try:
            with client.stream('GET', url) as reply:
                if reply.status_code == code:
                    return True
        except httpx.HTTPError:
            continue
    return False


class HomeStatus(QWidget):
    completed = Signal(int, object)
    status_received = Signal(int, object)

    def __init__(self, panel):
        super().__init__(panel)
        self.panel = panel
        self.serial = 0
        self.busy = False
        self.again = False
        self.stop = threading.Event()
        self.label = QLabel()
        self.label.hide()
        self.label.setWordWrap(True)
        self.label.setTextFormat(Qt.TextFormat.PlainText)
        self.speed = PushButton('Проверить скорость')
        self.speed.setToolTip('Измерить скорость действующего подключения')
        self.speed.setEnabled(False)
        self.speed.clicked.connect(lambda: self.refresh(speed=True))
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.addWidget(self.label, 1)
        row.addWidget(self.speed)
        self.completed.connect(self.display)
        self.timer = QTimer(self)
        self.timer.setInterval(60000)
        self.timer.timeout.connect(lambda: None if self.busy else self.refresh())
        self.timer.start()
        self.status_epoch = 0
        self.monitor_options = None
        self.status_pending = False
        self.status_received.connect(self.display_status)
        self.status_timer = QTimer(self)
        self.status_timer.setInterval(2000)
        self.status_timer.timeout.connect(self.poll_status)
        self.status_timer.start()

    def poll_status(self):
        if (not self.isVisible() or self.status_pending or not self.monitor_options
                or self.panel.window.task_running()):
            return
        epoch, options = self.status_epoch, self.monitor_options
        self.status_pending = True

        def work():
            try:
                status = Throne(*options).request('GET', 'status')
            except Exception:
                status = {}
            self.status_received.emit(epoch, status)

        QThreadPool.globalInstance().start(work)

    def display_status(self, epoch, status):
        self.status_pending = False
        if epoch == self.status_epoch and not self.panel.window.task_running():
            self.panel.receive_status(status)

    def refresh(self, speed=False):
        if not self.isVisible():
            return
        self.serial += 1
        if self.busy:
            self.again = True
            return
        serial = self.serial
        window = self.panel.window
        address = self.panel.address
        api = window.routes.client_options()
        native_id = self.panel.native_id
        options = window.options()
        options.request_timeout = 3
        self.busy = True
        self.speed.setEnabled(False)
        if speed:
            self.speed.setText('Измеряем…')
        else:
            self.panel.source_hint.setText('Проверяем доступность источника…')

        def work():
            source = ''
            message = 'Нет связи с Throne'
            measurable = False
            try:
                if not speed:
                    host, port = address.rsplit(':', 1)
                    options.port = int(port)
                    result = test_proxy(host, host, options, self.stop)
                    if self.stop.is_set():
                        return
                    source = 'Доступен' if result and 'OK' in (result.google, result.example) else 'Доступ не подтверждён'
                    if result and result.auth in ('Требуется', 'Не принята'):
                        source = 'Требуется авторизация'
                client = Throne(*api)
                if source == 'Требуется авторизация':
                    chains = client.native_chains(address, native_id) if native_id is not None else []
                    saved = (chains[0][2][0] if chains else next(
                        (p for p in client.profiles() if p['type'] == 'http' and p['address'] == address), None))
                    if saved:
                        try:
                            result = profile_test(client, saved['id'], self.stop, 'latency')
                            if (result.get('latency_ms') or 0) > 0:
                                source = 'Доступен через Throne'
                        except RuntimeError:
                            pass
                if self.stop.is_set():
                    return
                status = client.request('GET', 'status')
                active = status.get('profile') or {}
                hops = []
                if active.get('type') == 'chain':
                    config = client.request('GET', f'profiles/{active["id"]}/config')
                    catalog = {p['id']: p for p in client.profiles()}
                    for hop in config.get('outbound', {}).get('list', []):
                        item = catalog.get(hop) or {}
                        if not hops and item.get('type') == 'http' and item.get('address'):
                            hops.append(item['address'])
                        else:
                            hops.append(item.get('name') or item.get('address') or f'Профиль {hop}')
                message = current_path(status, hops)
                proxy = live_proxy(status)
                if proxy or status.get('state') == 'idle':
                    measurable = True
                    if proxy is None:
                        message += ' · проверка сети без Throne'
                    with httpx.Client(proxy=proxy, trust_env=False, timeout=4) as http:
                        if speed:
                            rate = download_speed(http)
                            message += f'\nИнтернет доступен · {rate:.1f} Мбит/с'
                        else:
                            online = internet_available(http)
                            message += '\n' + ('Интернет доступен' if online else 'Доступ в интернет не подтверждён')
                    latest = client.request('GET', 'status')
                    if session_identity(latest) != session_identity(status):
                        message = current_path(latest) + '\nПодключение изменилось во время проверки'
                elif status.get('state') == 'running':
                    message += '\nДля проверки интернета включите локальный вход Throne'
            except Exception:
                if measurable:
                    message += '\n' + ('Замер скорости не удался' if speed else 'Доступ в интернет не подтверждён')
            finally:
                self.completed.emit(serial, (source, message, measurable, speed))

        QThreadPool.globalInstance().start(work)

    def display(self, serial, value):
        self.busy = False
        if self.again:
            self.again = False
            self.refresh()
        elif serial == self.serial:
            source, message, measurable, measured = value
            if not measured:
                self.panel.source_hint.setText(source or 'Доступность неизвестна')
            self.speed.setText('Проверить скорость')
            self.speed.setToolTip(message)
            if measured:
                self.label.setText(message.split('\n')[-1])
                self.label.show()
            self.speed.setEnabled(measurable)
