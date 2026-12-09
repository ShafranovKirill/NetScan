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
