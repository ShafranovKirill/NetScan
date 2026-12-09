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
    assert panel.source.currentData() == '10.0.0.1:3128'
    assert panel.target.currentData() is None and panel.mode.currentData() is True
    panel.source.setCurrentIndex(1)
    panel.mode.setCurrentIndex(0)
    hops = []

    def choose(_window, _group, _parent, first_hop):
        hops.append(first_hop)
        return 42, 'VPN'

    monkeypatch.setattr('netscan.connection_ui.show_chain_dialog', choose)
    panel.choose_chain()
    assert hops == [address]
    window.settings.sync()
    window.settings = QSettings(window.settings.fileName(), QSettings.Format.IniFormat)
    reopened = ConnectionPanel(window)
    reopened.update_targets()
    assert reopened.source.currentData() == address
    assert reopened.target.currentData() == 42 and reopened.mode.currentData() is False
    reopened.source.setCurrentIndex(0)
    assert reopened.target.currentData() is None
    reopened.source.setCurrentIndex(1)
    assert reopened.target.count() == 1
    reopened.choose_chain()
    window.results.clear()
    reopened.update_targets()
    assert reopened.source.currentData() == '10.0.0.1:3128'
    assert reopened.target.currentData() is None
    assert not window.settings.contains('connection/chain_id')
    window.close()
