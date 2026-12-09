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
