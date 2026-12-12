"""TCP reachability of explicit ports in selected IPv4 networks."""
import asyncio
import errno
import ipaddress
import math
import re
import socket
import threading
from dataclasses import dataclass
from itertools import product

from netscan.core import MAX_HOSTS

DEFAULT_CONCURRENCY = 500
MAX_CONCURRENCY = 2000
MAX_RESULTS = 1_000_000  # The results table retains one row per endpoint in memory.
DEFAULT_PORTS = (1111, 2121, 7777, 3128, 1080, 8080)


def parse_ports(text: str) -> tuple[int, ...]:
    fields = re.split(r'[\s,;]+', text.strip())
    if not all(re.fullmatch(r'[0-9]{1,5}', field) for field in fields):
        raise ValueError('Укажите номера портов через пробел или запятую.')
    return _ports(map(int, fields))


def _ports(values):
    ports = tuple(dict.fromkeys(values))
    if not ports or any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
        raise ValueError('Укажите порты от 1 до 65535.')
    return ports


def _hosts(networks):
    hosts = {}
    for value in dict.fromkeys(networks):
        subnet = ipaddress.IPv4Network(value, strict=False)
        size = subnet.num_addresses if subnet.prefixlen >= 31 else subnet.num_addresses - 2
        if size <= MAX_HOSTS:
            hosts.update(dict.fromkeys(map(str, subnet.hosts())))
        if size > MAX_HOSTS or len(hosts) > MAX_HOSTS:
            raise ValueError(f'За один запуск разрешено до {MAX_HOSTS} адресов.')
    return hosts


@dataclass(frozen=True, slots=True)
class PortResult:
    ip: str
    port: int
    status: str


async def _connect(ip, port, timeout):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setblocking(False)
            connect = asyncio.get_running_loop().sock_connect(sock, (ip, port))
            await asyncio.wait_for(connect, timeout)
        return 'open'
    except TimeoutError:
        return 'timeout'
    except ConnectionRefusedError:
        return 'closed'
    except OSError as exc:
        if exc.errno in (errno.EMFILE, errno.ENFILE, errno.ENOBUFS):
            raise ValueError('Исчерпаны ресурсы для соединений. Уменьшите параллельность в параметрах.') from exc
        if exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN):
            return 'unreachable'
        return 'error'


class PortInventory:
    def __init__(self, ports=DEFAULT_PORTS, concurrency=DEFAULT_CONCURRENCY, timeout=1.0):
        self.ports = _ports(ports)
        if type(concurrency) is not int or not 1 <= concurrency <= MAX_CONCURRENCY:
            raise ValueError(f'Допустимо от 1 до {MAX_CONCURRENCY} одновременных проверок.')
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError('Таймаут должен быть положительным.')
        self.concurrency = concurrency
        self.timeout = timeout
        self.stop = threading.Event()

    def run(self, networks, on_batch, on_progress):
        return asyncio.run(self._run(_hosts(networks), on_batch, on_progress))

    async def _run(self, hosts, on_batch, on_progress):
        total = len(hosts) * len(self.ports)
        if total > MAX_RESULTS:
            raise ValueError(f'В таблице поместится до {MAX_RESULTS:,} проверок. Сократите список портов или подсетей.')
        targets = product(hosts, self.ports)
        batch = []
        completed = 0

        def flush():
            nonlocal completed
            if batch:
                completed += len(batch)
                on_batch(batch.copy())
                batch.clear()
                on_progress(completed, total)

        async def worker():
            for ip, port in targets:
                if self.stop.is_set():
                    break
                status = await _connect(ip, port, self.timeout)
                batch.append(PortResult(ip, port, status))
                if len(batch) >= 500:
                    flush()

        on_progress(0, total)
        tasks = [asyncio.create_task(worker()) for _ in range(min(self.concurrency, total))]
        try:
            pending = set(tasks)
            while pending and not self.stop.is_set():
                done, pending = await asyncio.wait(pending, timeout=0.1, return_when=asyncio.FIRST_EXCEPTION)
                for task in done:
                    task.result()
                flush()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            flush()
        return 'Остановлено' if self.stop.is_set() else 'Завершено'
