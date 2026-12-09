import threading

import pytest

from netscan import native_picker as picker
from netscan.throne import ThroneError


class LocalAPI:
    def __init__(self):
        self.body = {'type': 'chain', 'name': 'Моя цепочка', 'list': [1, 2]}
        self.restarts = 0

    def request(self, method, path, body=None):
        if path == 'status':
            return {'state': 'running', 'profile': {'id': 42}}
        if path == 'connection':
            self.restarts += 1
            return {}
        assert path == 'profiles/42/config'
        if method == 'PUT':
            self.body = body['outbound']
        return {'type': 'chain', 'editable': True, 'outbound': self.body}


def test_replaces_existing_hops_and_preserves_profile_name(monkeypatch):
    client = LocalAPI()
    monkeypatch.setattr(picker, 'check_exit', lambda *_: '127.0.0.1')
    assert picker.configure_chain(client, 42, client.body, 3, 4, threading.Event()) == (42, 'Моя цепочка')
    assert client.body['list'] == [3, 4] and client.restarts == 1


def test_failed_check_restores_base(monkeypatch):
    client = LocalAPI()
    monkeypatch.setattr(picker, 'check_exit', lambda *_: '')
    with pytest.raises(ThroneError):
        picker.configure_chain(client, 42, client.body, 3, 4, threading.Event())
    assert client.body['list'] == [1, 2] and not client.restarts


def test_detects_external_edit():
    client = LocalAPI()
    with pytest.raises(ThroneError):
        picker.configure_chain(client, 42, {}, 3, 4, threading.Event())
    assert client.body['list'] == [1, 2]


def test_cancel_after_successful_check_restores_base_without_restart(monkeypatch):
    client = LocalAPI()
    stop = threading.Event()
    monkeypatch.setattr(picker, 'check_exit', lambda *_: stop.set() or '127.0.0.1')
    with pytest.raises(ThroneError, match='отменена'):
        picker.configure_chain(client, 42, client.body, 3, 4, stop)
    assert client.body['list'] == [1, 2] and not client.restarts
