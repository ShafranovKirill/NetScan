"""Session-only checks of individual, explicitly supplied proxy endpoints."""
import ipaddress
import re
from threading import Event

from PySide6.QtCore import QThread, Signal

from netscan.core import Options, check_socks5_proxy, test_proxy


def approved_sources(text):
    sources = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        match = re.fullmatch(r'(?:(http|socks5)://)?([0-9.]+):([0-9]{1,5})', line.strip().lower())
        try:
            if not match:
                raise ValueError
            scheme, host, port = match.groups()
            ip = ipaddress.IPv4Address(host)
            if not 1 <= int(port) <= 65535 or ip.is_unspecified or ip.is_multicast or int(ip) == 0xffffffff:
                raise ValueError
        except ValueError:
            raise ValueError(f'Строка {number} — укажите IPv4 и порт без логина, пароля и маски.') from None
        entry = (scheme or 'http', str(ip), int(port))
        if entry not in sources:
            sources.append(entry)
    if not sources:
        raise ValueError('Добавьте разрешённые прокси для проверки.')
    return sources


class SourceWorker(QThread):
    progress = Signal(str)
    found = Signal(str, str)
    summary = Signal(str)

    def __init__(self, sources, primary, timeout):
        super().__init__()
        self.stop = Event()
        self.timeout = timeout
        network = ipaddress.IPv4Network(primary, strict=False)
        local, other, socks = [], [], []
        for entry in sources:
            scheme, host, _ = entry
            if scheme == 'socks5':
                socks.append(entry)
            elif ipaddress.IPv4Address(host) in network:
                local.append(entry)
            else:
                other.append(entry)
        self.stages = [('HTTP в основной сети', local), ('Остальные HTTP', other),
                       ('SOCKS5', socks), ('Повтор списка', local + other + socks)]

    def run(self):
        try:
            for stage, (label, entries) in enumerate(self.stages, 1):
                for index, (scheme, host, port) in enumerate(entries, 1):
                    if self.stop.is_set():
                        return
                    self.progress.emit(f'{stage}/4 · {label} · {index} из {len(entries)}')
                    if scheme == 'http':
                        options = Options(port=port, connect_timeout=self.timeout)
                        result = test_proxy(host, f'{host}/32', options, self.stop)
                    else:
                        result = check_socks5_proxy(host, port, connect_timeout=self.timeout, stop=self.stop)
                    if result and result.working and not self.stop.is_set():
                        self.found.emit(scheme, result.address)
                        return
            self.summary.emit('Ни один прокси из списка не подтвердил доступ в интернет.')
        except Exception:
            self.summary.emit('Ошибка проверки. Проверьте параметры и повторите запуск.')
