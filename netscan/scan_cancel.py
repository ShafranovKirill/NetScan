"""Interrupt synchronous scan sockets, including sockets inside TLS handshakes."""
from contextlib import contextmanager, ExitStack, suppress
import errno
import os
import selectors
import socket
import threading
import time

import httpcore
import httpx
from httpcore._backends.sync import SyncStream


class ScanStop(threading.Event):
    def __init__(self):
        super().__init__()
        self._lock = threading.Lock()
        self._sockets = set()

    def set(self):
        with self._lock:
            super().set()
            for sock in self._sockets:
                with suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)

    @contextmanager
    def watch(self, sock):
        # TLS wrapping can take ownership of the original descriptor. A duplicate
        # continues to refer to the same TCP connection throughout the handshake.
        with sock.dup() as handle:
            with self._lock:
                if self.is_set():
                    raise InterruptedError('Scan stopped')
                self._sockets.add(handle)
            try:
                yield
            finally:
                with self._lock:
                    self._sockets.remove(handle)


def connect(address, *, timeout, stop):
    if not isinstance(stop, ScanStop):
        return socket.create_connection(address, timeout=timeout)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if stop.is_set():
            raise InterruptedError('Scan stopped')
        sock.setblocking(False)
        status = sock.connect_ex(address)
        if status in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, errno.EINTR,
                      getattr(errno, 'WSAEWOULDBLOCK', errno.EWOULDBLOCK)):
            deadline = time.monotonic() + timeout
            with selectors.DefaultSelector() as selector:
                selector.register(sock, selectors.EVENT_WRITE)
                while not stop.is_set():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError('Connection timed out')
                    if selector.select(min(0.1, remaining)):
                        status = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                        break
                else:
                    raise InterruptedError('Scan stopped')
        if status:
            raise OSError(status, os.strerror(status))
        sock.settimeout(timeout)
        return sock
    except BaseException:
        sock.close()
        raise


class _Backend(httpcore.SyncBackend):
    def __init__(self, stop, handles):
        self.stop = stop
        self.handles = handles

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        try:
            sock = connect((host, port), timeout=timeout, stop=self.stop)
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                self.handles.enter_context(self.stop.watch(sock))
                return SyncStream(sock)
            except BaseException:
                sock.close()
                raise
        except TimeoutError as exc:
            raise httpcore.ConnectTimeout() from exc
        except OSError as exc:
            raise httpcore.ConnectError() from exc


class _ProxyTransport(httpx.HTTPTransport):
    def __init__(self, proxy, backend):
        # HTTPTransport provides HTTPX response streaming and exception mapping;
        # httpcore supplies a per-pool network backend for these proxied sockets.
        proxy = proxy if isinstance(proxy, httpx.Proxy) else httpx.Proxy(proxy)
        pool = httpcore.SOCKSProxy if proxy.url.scheme == 'socks5' else httpcore.HTTPProxy
        self._pool = pool(proxy_url=str(proxy.url), proxy_auth=proxy.raw_auth,
                          ssl_context=httpx.create_ssl_context(trust_env=False), network_backend=backend)


@contextmanager
def proxy_client(proxy, timeout, stop):
    with ExitStack() as handles:
        if isinstance(stop, ScanStop):
            options = {'transport': _ProxyTransport(proxy, _Backend(stop, handles))}
        else:
            options = {'proxy': proxy}
        with httpx.Client(**options, trust_env=False, timeout=timeout, follow_redirects=False) as client:
            yield client
