from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
from urllib.request import build_opener, ProxyHandler

from netscan import subscriptions as sub


def test_download_uses_only_explicit_http_proxy():
    calls = []

    class Proxy(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append(self.path)
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(b'subscription')

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(('127.0.0.1', 0), Proxy) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = 'http://example.invalid/test-feed'
            data, headers = sub._download(url, '', '', f'http://127.0.0.1:{server.server_port}')
            assert calls == [url]
            assert data == b'subscription' and headers['content-type'] == 'text/plain'
        finally:
            server.shutdown()
            thread.join()


def test_academic_refresh_preserves_group_and_skips_duplicate(monkeypatch):
    from urllib.parse import urlsplit
    store = {}

    class Vault:
        def get_password(self, service, account):
            return store.get(account)

        def set_password(self, service, account, value):
            store[account] = value

    class Client:
        address = '127.0.0.1:9095'
        environment = {'THRONE_KEY': 'test-only'}
        groups = []
        relay = ''

        def request(self, method, path, body=None):
            if (method, path) == ('GET', 'groups'):
                return {'groups': self.groups}
            assert (method, path) == ('POST', 'groups/15/update')
            assert opener.open(self.relay).read() == b'updated'
            return {'update': {'ok': True}}

    opener = build_opener(ProxyHandler({}))
    client = Client()
    def create(client, name, url, *, managed):
        assert managed and urlsplit(url).hostname == '127.0.0.1'
        assert opener.open(url).read() == b'initial'
        client.relay = url
        group = {'id': 15, 'name': name, 'subscription': True}
        client.groups.append(group)
        return {'group': group, 'update': {'ok': True}}

    contents = iter([b'initial', b'updated', b'updated'])
    monkeypatch.setattr(sub, '_create_group', create)
    monkeypatch.setattr(sub, '_vault', Vault)
    monkeypatch.setattr(sub, '_download', lambda *args: (next(contents), {}))
    for group_id, url in [(None, 'https://provider.invalid/private'), (15, None),
                          (None, 'https://provider.invalid/private')]:
        assert 'обновлена' in sub.AcademicFeeds(client).refresh('Demo', group_id, url, ('', ''))
    assert len(client.groups) == 1
