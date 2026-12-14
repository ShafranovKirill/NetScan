"""Reachability and throughput measured through the currently running Throne listener."""
import ipaddress
import threading
import time

import httpx
from PySide6.QtCore import Qt, QThreadPool, QTimer, Signal
from PySide6.QtWidgets import QDialog, QFormLayout, QHBoxLayout, QLabel, QVBoxLayout, QWidget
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


SERVICES = [('example.com', 'https://example.com/', 200),
            ('Google', 'https://www.google.com/generate_204', 204)]


def probe_https(client, services=SERVICES):
    failure = 'нет связи'
    for _, url, code in services:
        try:
            with client.stream('GET', url) as reply:
                if reply.status_code != code:
                    failure = f'HTTP {reply.status_code}'
                elif code == 204 or next(reply.iter_bytes(), b''):
                    return 'доступен'
                else:
                    failure = 'пустой ответ'
        except httpx.ReadTimeout:
            if failure == 'нет связи':
                failure = 'нет ответа в срок'
        except httpx.HTTPError:
            continue
    return failure


def check_path(proxy):
    with httpx.Client(proxy=proxy, trust_env=False, timeout=4) as http:
        return probe_https(http)


def diagnose(proxy, compare=False):
    result = check_path(proxy)
    if proxy is None:
        return f'Системный маршрут · {result}'
    message = f'Через Throne · {result}'
    if compare:
        system = check_path(None)
        message += f'\nСистемный маршрут · {system}'
        if system == 'доступен' and result == 'нет ответа в срок':
            message += '\nВозможно, подключение Throne зависло'
        elif result == 'доступен' and system == 'нет ответа в срок':
            message += '\nПроверьте системный маршрут и TUN'
        message += '\nСистемный маршрут может проходить через TUN'
    return message


def connection_details(client, status, proxy, stop):
    """Only inspect the running profile. Never start a different connection."""
    rows = {}
    if proxy or status.get('state') == 'idle':
        with httpx.Client(proxy=proxy, trust_env=False, timeout=4) as http:
            for service in SERVICES:
                if stop.is_set():
                    return {}
                start = time.monotonic()
                result = probe_https(http, [service])
                elapsed = round((time.monotonic() - start) * 1000)
                rows[service[0]] = f'Доступен · {elapsed} мс' if result == 'доступен' else result
    active = status.get('profile') or {}
    ident = active.get('id')
    if status.get('state') != 'running' or ident is None or stop.is_set():
        return rows
    if active.get('type') == 'chain':
        rows['Первый узел'] = 'Нет данных'
        try:
            config = client.request('GET', f'profiles/{ident}/config')
            hops = config.get('outbound', {}).get('list') or []
            if len(hops) >= 2 and not stop.is_set():
                result = profile_test(client, hops[0], stop, 'latency')
                ms = result.get('latency_ms')
                rows['Первый узел'] = f'{ms} мс' if isinstance(ms, int) and ms > 0 else 'Нет ответа'
        except (RuntimeError, ValueError, KeyError, httpx.HTTPError):
            pass
    if not stop.is_set():
        try:
            result = profile_test(client, ident, stop, 'ip')
            rows['IP выхода профиля'] = str(ipaddress.ip_address(result.get('ip_out', '')))
        except (RuntimeError, ValueError, KeyError, httpx.HTTPError):
            rows['IP выхода профиля'] = 'Не определён'
    return rows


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
        self.details = PushButton('Диагностика')
        self.details.setMinimumHeight(46)
        self.details.clicked.connect(self.open_details)
        self.detail_session = None
        self.detail_stop = threading.Event()
        self.dialog = QDialog(self)
        self.dialog.setWindowModality(Qt.WindowModality.WindowModal)
        self.dialog.finished.connect(lambda: self.detail_stop.set())
        self.dialog.setWindowTitle('Диагностика подключения')
        self.dialog.setMinimumWidth(440)
        content = QVBoxLayout(self.dialog)
        content.setContentsMargins(22, 18, 22, 18)
        content.setSpacing(14)
        self.path = QLabel()
        self.path.setTextFormat(Qt.TextFormat.PlainText)
        self.path.setWordWrap(True)
        self.path.setObjectName('profileTitle')
        content.addWidget(self.path)
        form = QFormLayout()
        form.setVerticalSpacing(10)
        form.setHorizontalSpacing(24)
        content.addLayout(form)
        self.fields = {}
        for name in ('Первый узел', 'IP выхода профиля', *(item[0] for item in SERVICES)):
            field = QLabel()
            field.setTextFormat(Qt.TextFormat.PlainText)
            field.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            field.setWordWrap(True)
            caption = QLabel(name)
            caption.setObjectName('muted')
            form.addRow(caption, field)
            self.fields[name] = field
        self.feedback = QLabel()
        self.feedback.setObjectName('counter')
        self.feedback.setWordWrap(True)
        self.feedback.setTextFormat(Qt.TextFormat.PlainText)
        content.addWidget(self.feedback)
        self.repeat = PushButton('Повторить')
        self.repeat.clicked.connect(lambda: self.refresh(details=True))
        self.speed = PushButton('Проверить скорость')
        self.speed.setToolTip('Измерить скорость действующего подключения')
        self.speed.setEnabled(False)
        self.speed.clicked.connect(lambda: self.refresh(speed=True))
        self.compare = PushButton('Сравнить маршруты')
        self.compare.setToolTip('Проверить HTTPS через Throne и без явного прокси. Системный путь может идти через TUN.')
        self.compare.clicked.connect(lambda: self.refresh(compare=True))
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        row = QHBoxLayout()
        layout.addWidget(self.details)
        content.addLayout(row)
        row.addWidget(self.repeat)
        row.setContentsMargins(0, 0, 0, 0)
        row.addWidget(self.compare)
        row.addWidget(self.speed)
        self.completed.connect(self.display)
        self.timer = QTimer(self)
        self.timer.setInterval(60000)
        self.timer.timeout.connect(lambda: None if self.busy or self.dialog.isVisible() else self.refresh())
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
            if self.dialog.isVisible() and not self.busy and self.detail_session is not None:
                try:
                    changed = self.detail_session != session_identity(status)
                except (KeyError, TypeError, ValueError):
                    changed = True
                if changed:
                    self.detail_session = None
                    self.path.setText(current_path(status) if status else 'Нет связи с Throne')
                    for field in self.fields.values():
                        field.setText('—')
                    self.speed.setEnabled(False)
                    self.feedback.setText('Подключение изменилось. Повторите проверку.')
                    self.label.setText(self.feedback.text())

    def open_details(self):
        self.dialog.show()
        self.dialog.raise_()
        self.refresh(details=True)

    def refresh(self, speed=False, compare=False, details=False):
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
        self.compare.setEnabled(False)
        self.repeat.setEnabled(False)
        self.details.setEnabled(False)
        if details:
            self.detail_stop.clear()
            self.path.setText('Проверяем подключение…')
            for field in self.fields.values():
                field.setText('…')
            self.feedback.setText('Проверяем HTTPS и активный профиль Throne')
        elif compare:
            self.label.setText('Сравниваем маршруты…')
            self.label.show()
        elif speed:
            self.speed.setText('Измеряем…')
        else:
            self.panel.source_hint.setText('Проверяем доступность источника…')

        if speed or compare:
            self.feedback.setText('Измеряем скорость…' if speed else 'Сравниваем маршруты…')

        def work():
            identity = None
            rows = {} if details else None
            source = ''
            message = 'Нет связи с Throne'
            measurable = False
            try:
                if not speed and not compare and not details:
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
                identity = session_identity(status)
                active = status.get('profile') or {}
                hops = []
                if not (compare or details or speed) and active.get('type') == 'chain':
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
                idle = status.get('state') == 'idle'
                if details:
                    measurable = bool(proxy or idle)
                    rows = connection_details(client, status, proxy, self.detail_stop)
                    if proxy or idle:
                        route = 'Через Throne' if proxy else 'Системный маршрут'
                        ok = any(rows.get(name, '').startswith('Доступен') for name, *_ in SERVICES)
                        message += f'\n{route} · ' + ('HTTPS доступен' if ok else 'HTTPS не подтверждён')
                    else:
                        message += '\nЛокальный вход Throne выключен' if status.get('state') == 'running' else '\nПовторите после подключения'
                elif proxy or idle or (compare and status.get('state') == 'running'):
                    measurable = bool(proxy or idle)
                    if speed:
                        with httpx.Client(proxy=proxy, trust_env=False, timeout=4) as http:
                            rate = download_speed(http)
                        message += f'\nИнтернет доступен · {rate:.1f} Мбит/с'
                    else:
                        if compare and not proxy:
                            message += '\nThrone выключен' if idle else '\nЛокальный вход Throne выключен'
                        message += '\n' + diagnose(proxy, compare)
                        if compare and not proxy and status.get('tun'):
                            message += '\nСистемный маршрут может проходить через TUN'
                elif status.get('state') == 'running':
                    message += '\nДля проверки интернета включите локальный вход Throne'
                if measurable or details or compare:
                    latest = client.request('GET', 'status')
                    if session_identity(latest) != identity:
                        identity, rows, measurable = None, {}, False
                        message = current_path(latest) + '\nПодключение изменилось. Повторите проверку.'
            except Exception:
                identity = None
                if details:
                    rows = {}
                    message = 'Диагностика\nНе удалось проверить подключение к Throne'
                elif measurable:
                    message += '\n' + ('Замер скорости не удался' if speed else 'Доступ в интернет не подтверждён')
            finally:
                self.completed.emit(serial, (source, message, measurable, speed or compare or details, rows, identity))

        QThreadPool.globalInstance().start(work)

    def display(self, serial, value):
        self.busy = False
        if self.again:
            self.again = False
            self.refresh()
        elif serial == self.serial:
            source, message, measurable, measured, *extra = value
            rows, identity = extra or (None, None)
            self.details.setEnabled(True)
            self.repeat.setEnabled(True)
            changed = identity is None or self.detail_session != identity
            if rows is not None or changed:
                self.detail_session = identity
                self.path.setText(message.partition('\n')[0])
                for name, field in self.fields.items():
                    field.setText((rows or {}).get(name, '—'))
            if measured or changed:
                self.feedback.setText(message.partition('\n')[2] or message)
            if not measured:
                self.panel.source_hint.setText(source or 'Доступность неизвестна')
            self.speed.setText('Проверить скорость')
            self.speed.setToolTip(message)
            self.compare.setEnabled(True)
            summary = message.partition('\n')[2] or message
            self.label.setText(summary.splitlines()[0] if self.dialog.isVisible() else summary)
            self.label.show()
            self.speed.setEnabled(measurable)
