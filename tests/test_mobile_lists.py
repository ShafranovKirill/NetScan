
import httpx
import pytest

from netscan import mobile_lists
from netscan.throne import route_rules


def test_atomic_update_and_rules(monkeypatch, tmp_path):
    sha = 'a' * 40
    documents = {'whitelist': '*.example.org', 'ipwhitelist': '192.0.2.1', 'cidrwhitelist': '192.0.2.0/24'}
    def respond(request):
        if request.url.path.endswith('commits/main.atom'):
            return httpx.Response(200, text=f'<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>commit/{sha}</id><updated>2026-03-19T12:00:00Z</updated></entry></feed>')
        assert sha in request.url.path
        return httpx.Response(200, text=documents[request.url.path.split('/')[-1][:-4]])
    client = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setattr(mobile_lists.httpx, 'Client', lambda **_: client)
    path = tmp_path / 'routes.json'
    monkeypatch.setattr(mobile_lists, 'cache_path', lambda: path)
    data = mobile_lists.update()
    assert data == mobile_lists.snapshot()
    policy = dict.fromkeys(data['domains'] + data['networks'], -2)
    rules = route_rules({}, policy)
    assert rules[0]['attributes']['domain_suffix'] == ['example.org']
    assert rules[1]['attributes']['ip_cidr'] == ['192.0.2.0/24']
    with pytest.raises(ValueError):
        mobile_lists.parse(['example.org', 'bad', '192.0.2.0/24'], sha, data['date'])
    assert mobile_lists.snapshot() == data
