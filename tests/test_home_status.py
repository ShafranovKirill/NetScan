from netscan.home_status import current_path, internet_available, live_proxy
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
            200 if req.url.host == 'example.com' else 403))) as client:
        assert internet_available(client)


def test_traffic_counters_do_not_change_session_identity():
    from netscan.home_status import session_identity
    state = dict(state='running', profile=dict(id=4, traffic_down=0), route=dict(id=7),
                 inbound=dict(enabled=True, address='127.0.0.1', port=2080))
    assert session_identity(state) == session_identity(dict(state, profile=dict(id=4, traffic_down=123456)))
    assert session_identity(state) != session_identity(dict(state, profile=dict(id=5)))
