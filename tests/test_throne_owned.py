from netscan.throne_owned import OwnedObjects


class TestServer:
    __test__ = False
    address = '127.0.0.1:19000'
    environment = {'THRONE_KEY': 'fixture'}
    def __init__(self):
        self.rows = [{'id': 5, 'group': 2, 'name': 'Node', 'type': 'http'}]
        self.group = {'id': 2, 'subscription': False, 'name': 'NetScan'}
        self.value = 'original'
        self.active_id = None

    def snapshot(self):
        return {'profile': {'id': self.active_id}}, []

    def profiles(self):
        return self.rows

    def request(self, method, path, body=None):
        assert method == 'GET'
        if path == 'groups':
            return {'groups': [{'id': 1, 'name': 'Default'}, self.group]}
        assert path.startswith('profiles/')
        return {'outbound': {'server': self.value}}


def test_reset_verifies_current_configuration_and_members(monkeypatch, tmp_path):
    from PySide6.QtCore import QSettings
    monkeypatch.setattr('netscan.throne_owned.QSettings',
                        lambda *_: QSettings(str(tmp_path / 'receipts.ini'), QSettings.Format.IniFormat))
    server = TestServer()
    ledger = OwnedObjects(server)
    assert ledger.plan() == []
    ledger.remember('groups', server.group)
    ledger.remember_members([5])
    assert ledger.plan() == [('groups', 2, 'NetScan')]
    server.active_id = 5
    assert ledger.plan() == []
    server.active_id = None
    server.value = 'externally modified'
    assert ledger.plan() == []
    server.value = 'original'
    server.rows.append({'id': 6, 'group': 2, 'name': 'external', 'type': 'http'})
    assert ledger.plan() == [('profiles', 5, 'Node')]
