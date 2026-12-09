from netscan.connection_ui import restore


class LocalThrone:
    def __init__(self):
        self.profile = 37
        self.route = 9
        self.modes = {'tun': True, 'system_proxy': False}
        self.calls = []

    def snapshot(self):
        status = {'state': 'running' if self.profile else 'idle', **self.modes,
                  'profile': {'id': self.profile} if self.profile else None}
        return status, [{'id': self.route, 'active': True}]

    def request(self, method, path, body=None):
        self.calls.append((method, path))
        if path == 'connection':
            self.profile = None if method == 'DELETE' else body['profile']
        elif path == 'routes/active':
            self.route = body['id']
        elif path == 'modes':
            self.modes.update(body)


def test_restores_running_profile_modes_and_route_and_is_repeatable():
    api = LocalThrone()
    original = dict(profile=6, route=5, tun=False, system_proxy=True)
    restore(api, original)
    assert api.profile == 6 and api.route == 5
    assert api.modes == {'tun': False, 'system_proxy': True}
    assert api.calls == [('DELETE', 'connection'), ('PUT', 'routes/active'),
                         ('PUT', 'modes'), ('PUT', 'connection')]
    api.calls.clear()
    restore(api, original)
    assert not api.calls


def test_restores_idle_without_restarting_any_profile():
    api = LocalThrone()
    restore(api, dict(profile=None, route=9, tun=False, system_proxy=False))
    assert api.profile is None and not any(api.modes.values())
    assert api.calls == [('DELETE', 'connection'), ('PUT', 'modes')]


def test_home_preferences_roundtrip_and_first_hop_invalidation(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QApplication, QWidget
    from netscan.connection_ui import ConnectionPanel

    app = QApplication.instance() or QApplication([])
    window = QWidget()
    window.settings = QSettings(str(tmp_path / 'preferences.ini'), QSettings.Format.IniFormat)
    address = '10.133.51.12:3128'
    window.results = [SimpleNamespace(address=address, working=True)]
    window.task_running = lambda: False
    panel = ConnectionPanel(window)
    panel.update_targets()
    assert panel.address == '10.0.0.1:3128'
    assert panel.chain_id is None and panel.mode.currentData() is True
    panel.set_source(address)
    panel.mode.setCurrentIndex(0)
    hops = []

    def choose(_window, first_hop, _parent):
        hops.append(first_hop)
        return 42, 'VPN'

    monkeypatch.setattr('netscan.connection_ui.choose_native_chain', choose)
    panel.choose_chain()
    assert hops == [address]
    window.settings.sync()
    window.settings = QSettings(window.settings.fileName(), QSettings.Format.IniFormat)
    reopened = ConnectionPanel(window)
    reopened.update_targets()
    assert reopened.address == address
    assert reopened.chain_id == 42 and reopened.mode.currentData() is False
    reopened.set_source('10.0.0.1:3128')
    assert reopened.chain_id is None
    reopened.set_source(address)
    assert reopened.chain_id is None
    reopened.choose_chain()
    window.results.clear()
    reopened.update_targets()
    assert reopened.address == address
    assert reopened.chain_id == 42
    window.close()


def test_native_chain_keeps_real_first_hop_and_its_credentials():
    from types import SimpleNamespace
    from netscan.connection_ui import http_profile
    from netscan.throne import Throne

    address = '10.0.0.1:3128'
    profiles = [
        {'id': 8, 'group': 1, 'type': 'http', 'address': address, 'name': 'Мой HTTP'},
        {'id': 9, 'group': 2, 'type': 'vless', 'address': 'vpn.example:443', 'name': 'VPN'},
        {'id': 20, 'group': 1, 'type': 'chain', 'address': '', 'name': 'Правильный порядок'},
        {'id': 21, 'group': 1, 'type': 'chain', 'address': '', 'name': 'Обратный порядок'},
    ]
    class API:
        native_chains = Throne.native_chains

        def profiles(self):
            return profiles

        def request(self, method, path):
            assert method == 'GET'
            if path == 'groups':
                return {'groups': [{'id': 1, 'name': 'Мои'}, {'id': 2, 'name': 'Подписка'}]}
            return {'outbound': {'list': [8, 9] if path == 'profiles/20/config' else [9, 8]}}

    api = API()
    assert [chain['id'] for chain, _, _ in api.native_chains(address)] == [20]
    assert http_profile(api, address, SimpleNamespace(), False, verify=False, native_id=20) == 8


def test_global_split_route_keeps_dns_and_user_overrides():
    from netscan.throne import route_rules
    dns = {'attributes': {'action': 'hijack-dns'}}
    old = {'attributes': {'action': 'route', 'outbound': -2}}
    rules = route_rules({'rules': [dns, old]}, {'example.ru': None, 'cdn.example.ru': -2,
                                               '192.0.2.0/24': None}, source_id=8)
    assert rules[0] == dns and old not in rules
    assert [rule['attributes']['outbound'] for rule in rules[1:]] == [-2, 8, 8]
    assert len({rule['name'] for rule in rules[1:]}) == 3


def test_editing_global_route_restores_previous_rules_if_restart_fails():
    import pytest
    from types import SimpleNamespace
    from netscan.throne import ROUTE, Throne, ThroneError

    original = {'name': ROUTE, 'default_outbound': -1, 'rules': [
        {'name': 'NetScan: источник 1', 'attributes': {'outbound': 6}}]}
    active = {'id': 42, 'name': ROUTE, 'active': True, 'kind': 'rules'}
    writes, starts = [], []

    class API:
        owned = SimpleNamespace(matches=lambda *_: True, remember=lambda *_: None)

        def snapshot(self):
            return {'state': 'running', 'profile': {'id': 8}, 'route': active}, [
                active, dict(id=3, name='Default', kind='rules', active=False)]

        def request(self, method, path, body=None):
            if path == 'connection':
                starts.append(body)
                if len(starts) == 1:
                    raise ThroneError('restart failed')
                return {}
            if method == 'GET':
                return original if path == 'routes/42' else {'rules': []}
            writes.append(body)
            return {'route': active}

    with pytest.raises(ThroneError, match='restart failed'):
        Throne.activate(API(), {'example.ru': None}, 3, lambda _: None, source_id=10)
    assert writes[0]['rules'][0]['attributes']['outbound'] == 10
    assert writes[-1] == original
    assert starts == [{'profile': 8, 'restart': True}] * 2


def test_history_recovers_previous_version_and_preserves_last_connection(tmp_path):
    import json
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QApplication, QWidget
    from netscan.connection_ui import ConnectionPanel

    app = QApplication.instance() or QApplication([])
    parent = QWidget()
    parent.settings = QSettings(str(tmp_path / 'history.ini'), QSettings.Format.IniFormat)
    parent.settings.setValue('connection/original', json.dumps({'instance': 'api-A', 'applied': {'profile': 3, 'tun': True}}))
    panel = ConnectionPanel(parent)
    panel.recover_last_connection([{'id': 3, 'name': 'Чужой профиль'}], 'api-B')
    assert 'Чужой профиль' not in panel.last_path.text()
    panel.recover_last_connection([{'id': 3, 'name': 'Моя цепочка'}], 'api-A')
    assert 'Моя цепочка' in panel.last_path.text()
    assert 'TUN' in panel.last_path.text()
    parent.settings.remove('connection/original')
    reopened = ConnectionPanel(parent)
    assert reopened.last_path.text() == panel.last_path.text()
    reopened.set_chain(7, 'Готовый профиль', 'xray')
    assert reopened.chain_id == 7 and reopened.native_id is None
    parent.close()


def test_primary_action_reflects_selected_vpn_or_http_source():
    from netscan.connection_ui import power_action

    source = '192.0.2.1:3128'
    active = dict(state='running', profile=dict(id=9, type='http', address=source))
    assert power_action(active, None, source) == 'stop'
    assert power_action(active, None, '192.0.2.2:3128') == 'switch'
    assert power_action(active, 5, source) == 'switch'
    assert power_action(dict(active, profile=dict(id=5, type='custom')), 5, source) == 'stop'
    for state, expected in [('idle', 'start'), ('connecting', 'connecting'), ('stopping', 'stopping')]:
        assert power_action(dict(state=state), None, source) == expected
    assert power_action({}, None, source) is None


def test_stop_rechecks_active_profile_before_changing_connection():
    import pytest
    from netscan.connection_ui import stop_selected
    from netscan.throne import ThroneError

    class API:
        active = 11
        deletions = 0

        def request(self, method, path):
            if method == 'GET':
                return dict(state='running', profile=dict(id=self.active)) if self.active else dict(state='idle')
            assert (method, path) == ('DELETE', 'connection')
            self.deletions += 1
            self.active = None

    client = API()
    with pytest.raises(ThroneError, match='изменился'):
        stop_selected(client, 9)
    assert client.deletions == 0
    assert stop_selected(client, 11)['state'] == 'idle'
    assert client.deletions == 1
