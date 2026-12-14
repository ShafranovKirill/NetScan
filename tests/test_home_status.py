from netscan.home_status import current_path, probe_https, live_proxy
import httpx


def test_active_path_uses_advertised_listener_and_current_profile():
    status = dict(state='running', inbound=dict(enabled=True, address='::', port=2092),
                  profile=dict(name='Моя цепочка'), tun=True, route=dict(name='Академическая сеть'))
    assert live_proxy(status) == 'http://[::1]:2092'
    assert current_path(status) == 'TUN · Моя цепочка · Академическая сеть'
    assert live_proxy(dict(status, state='idle')) is None
    status['inbound']['enabled'] = False
    assert live_proxy(status) is None


def test_probe_uses_second_verified_endpoint_when_first_is_blocked():
    with httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(
            204 if req.url.host == 'www.google.com' else 403))) as client:
        assert probe_https(client) == 'доступен'


def test_traffic_counters_do_not_change_session_identity():
    from netscan.home_status import session_identity
    state = dict(state='running', profile=dict(id=4, traffic_down=0), route=dict(id=7),
                 inbound=dict(enabled=True, address='127.0.0.1', port=2080))
    assert session_identity(state) == session_identity(dict(state, profile=dict(id=4, traffic_down=123456)))
    assert session_identity(state) != session_identity(dict(state, profile=dict(id=5)))


def test_headers_without_data_do_not_confirm_connectivity():
    class Stalled(httpx.SyncByteStream):
        def __iter__(self):
            raise httpx.ReadTimeout('no response body')

    def request(req):
        if req.url.host == 'example.com':
            return httpx.Response(200, stream=Stalled())
        raise httpx.ReadTimeout('no headers')

    with httpx.Client(transport=httpx.MockTransport(request)) as client:
        assert probe_https(client) == 'нет ответа в срок'


def test_empty_body_and_denial_are_not_success():
    with httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(
            200 if req.url.host == 'example.com' else 403))) as client:
        assert probe_https(client) == 'HTTP 403'


def test_manual_comparison_only_and_stalled_path(monkeypatch):
    from netscan import home_status
    calls = []

    def probe(proxy):
        calls.append(proxy)
        return 'нет ответа в срок' if proxy else 'доступен'

    monkeypatch.setattr(home_status, 'check_path', probe)
    assert 'нет ответа' in home_status.diagnose('listener')
    assert calls == ['listener']
    result = home_status.diagnose('listener', compare=True)
    assert calls == ['listener', 'listener', None]
    assert 'зависло' in result and 'через TUN' in result


def test_system_timeout_and_dual_failure(monkeypatch):
    from netscan import home_status
    monkeypatch.setattr(home_status, 'check_path', lambda proxy: 'доступен' if proxy else 'нет ответа в срок')
    assert 'Проверьте системный маршрут' in home_status.diagnose('listener', True)
    monkeypatch.setattr(home_status, 'check_path', lambda proxy: 'нет ответа в срок')
    assert 'зависло' not in home_status.diagnose('listener', True)


def test_details_measure_each_service_and_only_the_active_chain(monkeypatch):
    import threading
    from netscan import home_status

    calls = []
    real_client = httpx.Client

    def request(req):
        return httpx.Response(403 if req.url.host == 'example.com' else 204)

    def open_client(**kwargs):
        assert kwargs['proxy'] == 'http://localhost:9000' and not kwargs['trust_env']
        return real_client(transport=httpx.MockTransport(request))

    class Local:
        def request(self, method, path):
            assert (method, path) == ('GET', 'profiles/7/config')
            return {'outbound': {'list': [1, 2]}}

    def profile(client, ident, stop, kind):
        calls.append((ident, kind))
        return {'latency_ms': 32, 'ip_out': '192.0.2.7'}

    monkeypatch.setattr(httpx, 'Client', open_client)
    monkeypatch.setattr(home_status, 'profile_test', profile)
    status = dict(state='running', profile=dict(id=7, type='chain'))
    rows = home_status.connection_details(Local(), status, 'http://localhost:9000', threading.Event())
    assert calls == [(1, 'latency'), (7, 'ip')]
    assert rows['example.com'] == 'HTTP 403' and rows['Google'].endswith(' мс')
    assert rows['Первый узел'] == '32 мс' and rows['IP выхода профиля'] == '192.0.2.7'


def test_disabled_listener_never_falls_back_to_system_for_details(monkeypatch):
    import threading
    from netscan import home_status
    monkeypatch.setattr(httpx, 'Client', lambda **kw: 1 / 0)
    monkeypatch.setattr(home_status, 'profile_test', lambda *args: {'ip_out': 'invalid'})
    status = dict(state='running', profile=dict(id=7))
    assert home_status.connection_details(None, status, None, threading.Event()) == {
        'IP выхода профиля': 'Не определён'}
