from contextlib import nullcontext
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import httpx
import pytest
from netscan import core


def test_network_import_normalizes_and_deduplicates():
    assert core.normalize_networks('10.0.4.1/24\r\n10.0.4.0/24;10.0.0.1') == ['10.0.4.0/24', '10.0.0.1/32']
    assert core.host_count(['10.0.0.0/24', '10.0.1.0/31', '10.0.2.0/32']) == 257
    with pytest.raises(ValueError): core.normalize_networks('::1')
    with pytest.raises(ValueError): core.normalize_networks('invalid')


def test_auth_required_real_socket():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(407)
            self.send_header('Proxy-Authenticate', 'Basic realm="lab"')
            self.send_header('Content-Length', '0')
            self.end_headers()
        def log_message(self, *args): pass
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try:
        result = core.test_proxy('127.0.0.1', '127.0.0.1/32', core.Options(port=server.server_port))
        assert result.status == 'Нужна авторизация'
        assert not result.working
    finally:
        server.shutdown(); server.server_close(); thread.join()


def mock_clients(monkeypatch, handler):
    real_client = httpx.Client
    class Socket:
        def __enter__(self): return self
        def __exit__(self, *args): pass
    monkeypatch.setattr(core.socket, 'create_connection', lambda *a, **k: Socket())
    def factory(**kwargs):
        return real_client(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(core.httpx, 'Client', factory)


def test_captive_portal_is_not_internet(monkeypatch):
    mock_clients(monkeypatch, lambda request: httpx.Response(200, text='Sign in'))
    result = core.test_proxy('127.0.0.1', '127.0.0.1/32', core.Options())
    assert not result.working
    assert result.google == 'Ответ 200'
    assert result.example == 'Ответ 200'


def test_verified_targets_required(monkeypatch):
    def handler(request):
        return httpx.Response(204) if request.url.host == 'www.google.com' else httpx.Response(200, text='Example Domain')
    mock_clients(monkeypatch, handler)
    assert core.test_proxy('127.0.0.1', '127.0.0.1/32', core.Options()).working


@pytest.mark.parametrize('auth', [None, ('test-user', 'test-password')])
def test_socks5_uses_explicit_proxy_for_both_https_targets(monkeypatch, auth):
    real_client = httpx.Client
    requested = []

    def reply(request):
        requested.append(str(request.url))
        if request.url.host == 'www.google.com':
            return httpx.Response(204)
        return httpx.Response(200, text='Example Domain')

    def client(**kwargs):
        assert kwargs['proxy'].url == httpx.URL('socks5://127.0.0.1:1080')
        assert kwargs['proxy'].auth == auth
        assert kwargs['trust_env'] is False
        assert kwargs.get('verify', True) is True
        return real_client(transport=httpx.MockTransport(reply))

    def connect(address, *, timeout):
        assert address == ('127.0.0.1', 1080)
        return nullcontext()

    monkeypatch.setattr(core.socket, 'create_connection', connect)
    monkeypatch.setattr(core.httpx, 'Client', client)
    username, password = auth or ('', '')
    result = core.check_socks5_proxy('127.0.0.1', username=username, password=password)
    assert result.working
    assert requested == ['https://www.google.com/generate_204', 'https://example.com/']


def test_socks5_rejects_subnet_before_connecting(monkeypatch):
    def connect(*args, **kwargs):
        pytest.fail('Unexpected connection')

    monkeypatch.setattr(core.socket, 'create_connection', connect)
    with pytest.raises(ValueError):
        core.check_socks5_proxy('192.0.2.0/24')


def test_auth_only_after_challenge(monkeypatch):
    real_client = httpx.Client
    proxies = []
    class Socket:
        def __enter__(self): return self
        def __exit__(self, *args): pass
    monkeypatch.setattr(core.socket, 'create_connection', lambda *a, **k: Socket())
    count = 0
    def handler(request):
        nonlocal count
        count += 1
        if count <= 2:
            return httpx.Response(407, headers={'Proxy-Authenticate': 'Basic realm="lab"'})
        raise AssertionError('Must stop after rejected auth')
    def factory(**kwargs):
        proxies.append(kwargs['proxy'])
        assert kwargs['trust_env'] is False
        assert kwargs['follow_redirects'] is False
        return real_client(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(core.httpx, 'Client', factory)
    options = core.Options(username='test-user', password='test-password')
    result = core.test_proxy('127.0.0.1', '127.0.0.1/32', options)
    assert isinstance(proxies[0], str)
    assert proxies[1].auth == ('test-user', 'test-password')
    assert result.auth == 'Не принята'
    assert 'test-password' not in repr(result)
    assert 'test-password' not in repr(options)


def test_priority_dedup_and_limit(monkeypatch):
    checked = []
    def probe(ip, subnet, options, stop):
        checked.append(ip)
        return core.Result(ip, subnet, 'OK', google='OK', example='OK')
    monkeypatch.setattr(core, 'test_proxy', probe)
    results = []
    scanner = core.Scanner(core.Options(concurrency=1, limit=2))
    reason = scanner.run(['10.0.2.1/32', '10.0.2.1/32', '10.0.1.0/30'], results.append, lambda *a: None)
    assert reason == 'Достигнут лимит'
    assert checked == ['10.0.2.1', '10.0.1.1']
    assert len(results) == 2


def test_stop_before_scan(monkeypatch):
    scanner = core.Scanner(core.Options())
    scanner.stop.set()
    assert scanner.run(['10.0.0.0/24'], lambda r: pytest.fail('unexpected probe'), lambda *a: None) == 'Остановлено'


def test_scope_guard():
    scanner = core.Scanner(core.Options())
    with pytest.raises(ValueError): scanner.run(['10.0.0.0/8'], lambda *a: None, lambda *a: None)


def test_speed_uses_the_selected_proxy_and_limits_download(monkeypatch):
    make_client = httpx.Client
    proxies = []

    def respond(request):
        if request.url.host == 'example.com':
            return httpx.Response(407, headers={'Proxy-Authenticate': 'Basic realm="test"'})
        assert request.url.scheme == 'https'
        assert request.url.params['bytes'] == str(core.DOWNLOAD_BYTES)
        return httpx.Response(200, headers={'Content-Type': 'application/octet-stream'},
                              stream=httpx.ByteStream(b'x' * core.DOWNLOAD_BYTES))

    def client(**kwargs):
        assert kwargs['trust_env'] is False
        assert 'verify' not in kwargs
        proxies.append(kwargs['proxy'])
        return make_client(transport=httpx.MockTransport(respond))

    monkeypatch.setattr(core.httpx, 'Client', client)
    readings = iter([100.0, 102.0, 102.0])
    monkeypatch.setattr(core, 'time', type('Clock', (), {'monotonic': lambda: next(readings)}))
    rate = core.proxy_download_speed('192.0.2.10:8111', core.Options(username='demo', password='test'))
    assert proxies[0] == 'http://192.0.2.10:8111'
    assert proxies[1].auth == ('demo', 'test')
    assert rate == 20


@pytest.mark.parametrize('port, scheme', [(1080, 'socks5'), (3128, 'http'), (7777, 'http'), (1081, 'http')])
def test_selected_endpoint_uses_one_protocol(monkeypatch, port, scheme):
    make_client = httpx.Client
    seen = []

    def respond(request):
        seen.append(request.url.host)
        assert request.url.scheme == 'https'
        if request.url.host == 'www.google.com':
            return httpx.Response(204)
        return httpx.Response(200, text='Example Domain')

    def client(**kwargs):
        assert kwargs['proxy'] == f'{scheme}://192.0.2.1:{port}'
        assert kwargs['trust_env'] is False
        assert kwargs.get('verify', True) is True
        return make_client(transport=httpx.MockTransport(respond))

    monkeypatch.setattr(core.httpx, 'Client', client)
    assert core.check_selected_proxy('192.0.2.1', port).working
    assert seen == ['www.google.com', 'example.com']


def test_selected_proxy_requires_authentication(monkeypatch):
    def rejected(request):
        raise httpx.ProxyError('407 Proxy Authentication Required')

    mock_clients(monkeypatch, rejected)
    result = core.check_selected_proxy('192.0.2.1', 8080)
    assert not result.working
    assert result.auth == 'Требуется'


@pytest.mark.parametrize('socks5', [False, True])
def test_stop_and_restart_while_proxy_is_silent(monkeypatch, socks5):
    import socketserver

    received = threading.Event()
    disconnected = threading.Event()

    class Silent(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(3)
            if self.request.recv(4096):
                received.set()
                if not self.request.recv(4096):
                    disconnected.set()

    with socketserver.ThreadingTCPServer(('127.0.0.1', 0), Silent) as server:
        port = server.server_address[1]
        monkeypatch.setattr(core, 'SOCKS5_PORT', port)
        serving = threading.Thread(target=server.serve_forever)
        serving.start()
        try:
            for _ in range(2):
                received.clear()
                disconnected.clear()
                scan = core.Scanner(core.Options(port=port, request_timeout=15), socks5=socks5)
                summary, results = [], []
                thread = threading.Thread(target=lambda: summary.append(scan.run(
                    ['127.0.0.1/32'], results.append, lambda *args: None)))
                thread.start()
                try:
                    assert received.wait(2)
                finally:
                    scan.stop.set()
                    thread.join(1)
                assert not thread.is_alive()
                assert disconnected.wait(1)
                assert summary == ['Остановлено']
                assert not results
        finally:
            server.shutdown()
            serving.join()


def test_stop_interrupts_proxy_tls_handshake():
    import socketserver

    tls_started = threading.Event()
    cancelled = threading.Event()

    class Tunnel(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(3)
            request_line = self.rfile.readline()
            if not request_line:
                return
            while self.rfile.readline() not in (b'\r\n', b''):
                pass
            if request_line.startswith(b'GET '):
                self.wfile.write(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            elif request_line.startswith(b'CONNECT '):
                self.wfile.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
                if self.rfile.read(1) == b'\x16':
                    tls_started.set()
                    self.rfile.read()
                    cancelled.set()

    with socketserver.ThreadingTCPServer(('127.0.0.1', 0), Tunnel) as server:
        serving = threading.Thread(target=server.serve_forever)
        serving.start()
        scan = core.Scanner(core.Options(port=server.server_address[1], request_timeout=15))
        summary = []
        worker = threading.Thread(target=lambda: summary.append(scan.run(
            ['127.0.0.1/32'], lambda result: None, lambda *args: None)))
        try:
            worker.start()
            assert tls_started.wait(2)
        finally:
            scan.stop.set()
            worker.join(1)
            server.shutdown()
            serving.join()
        assert cancelled.is_set()
        assert summary == ['Остановлено']
