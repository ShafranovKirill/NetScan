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
