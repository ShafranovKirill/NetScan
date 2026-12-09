import json

import pytest

from netscan.chain_checks import Unsupported, build_payload, check_exit


def test_native_xray_config_keeps_hop_order_and_input_intact():
    node = {'protocol': 'vless', 'settings': {'address': 'vpn.example', 'port': 443},
            'streamSettings': {'network': 'xhttp', 'security': 'reality', 'finalmask': {'tcp': [{'type': 'fragment'}]}}}
    cfg, = json.loads(build_payload(node, {'address': '127.0.0.1', 'port': 1234}, 'VPN'))
    exit_node, first = cfg['outbounds']
    assert exit_node['streamSettings']['sockopt']['dialerProxy'] == first['tag']
    assert first['protocol'] == 'http'
    assert exit_node['streamSettings']['finalmask'] == node['streamSettings']['finalmask']
    assert 'sockopt' not in node['streamSettings']


def test_unknown_singbox_tls_or_separate_xray_download_leg_rejected():
    with pytest.raises(Unsupported):
        build_payload({'type': 'vless', 'tls': {'enabled': True, 'certificate_path': '/example'}}, {}, '')
    with pytest.raises(Unsupported):
        build_payload({'protocol': 'vless', 'streamSettings': {
            'network': 'xhttp', 'xhttpSettings': {'downloadSettings': {'network': 'raw'}}}}, {}, '')


def test_matching_profile_exit_ip_is_required():
    class Client:
        def request(self, *args):
            return {'state': 'done', 'id': 44, 'results': [{'id': 1, 'ip_out': '192.0.2.3'}]}
    assert check_exit(Client(), 1, None) == '192.0.2.3'
    assert check_exit(Client(), 2, None) == ''


def test_local_and_subscribed_profiles_are_listed_but_archived_groups_are_not():
    from netscan.chain_checks import subscription_nodes

    class Client:
        def request(self, *args):
            return {'groups': [{'id': 1, 'name': 'Default'}, {'id': 2, 'name': 'Feed', 'subscription': True},
                               {'id': 3, 'name': 'Old', 'archived': True}]}

        def profiles(self):
            return [{'id': i + 10, 'group': i} for i in [1, 2, 3]]

    assert [p['id'] for p, _ in subscription_nodes(Client(), None)] == [11, 12]
    assert subscription_nodes(Client(), 1)[0][1] == 'Локальные профили · Default'


def test_unavailable_ip_service_falls_back_to_test_url_on_same_profile():
    class Client:
        def __init__(self):
            self.kinds = []

        def request(self, method, path, body):
            self.kinds.append(body['kind'])
            assert body['profiles'] == [9]
            return {'state': 'done', 'id': 42, 'results': [{'id': 9, 'ip_out': '', 'latency_ms': 41}]}

    client = Client()
    assert check_exit(client, 9, None) == 'Доступен · 41 мс'
    assert client.kinds == ['ip', 'latency']


@pytest.mark.parametrize('failed', [False, True])
def test_ready_xray_saves_without_testing_and_check_cleans_up(monkeypatch, failed):
    import threading
    from netscan import chain_checks as checks

    class API:
        deleted = []

        def profiles(self):
            return [{'id': 8, 'type': 'http', 'address': '192.0.2.1:3128'},
                    {'id': 9, 'type': 'xrayvless', 'name': 'VPN'}]

        def request(self, method, path, body=None):
            if path == 'profiles/8/config':
                return {'outbound': {'type': 'http', 'server': '192.0.2.1', 'server_port': 3128,
                                     'username': 'demo', 'password': 'fixture'}}
            if path == 'profiles/9/config':
                return {'outbound': {'protocol': 'vless', 'settings': {'address': 'vpn.example'}}}
            if path == 'groups':
                return {'groups': [{'id': 3, 'name': 'NetScan — цепочки'}]}
            if path == 'status':
                return {}
            assert method == 'DELETE' and path == 'profiles'
            self.deleted.extend(body['profiles'])

        def run(self, *args, data):
            config = json.loads(data)[0]
            assert 'routing' not in config
            outbound, hop = config['outbounds']
            assert outbound['streamSettings']['sockopt']['dialerProxy'] == hop['tag']
            assert hop['settings']['servers'][0]['users'][0]['user'] == 'demo'
            return {'imported': 1, 'profile_ids': [11]}

    api = API()
    assert checks.create_xray_profile(api, 8, 9, threading.Event()) == (11, 'VPN через 192.0.2.1:3128')
    assert not api.deleted
    def probe(*args):
        if failed:
            raise checks.ThroneError('Ошибка проверки')
        return '192.0.2.2'
    monkeypatch.setattr(checks, 'check_exit', probe)
    if failed:
        with pytest.raises(checks.ThroneError, match='Ошибка проверки'):
            checks.check_xray_node(api, 8, 9, threading.Event())
    else:
        assert checks.check_xray_node(api, 8, 9, threading.Event()) == '192.0.2.2'
    assert api.deleted == [11]
