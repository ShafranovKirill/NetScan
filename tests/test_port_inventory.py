import asyncio
import errno

import pytest

from netscan import port_inventory as inventory


def test_parse_ports():
    assert inventory.parse_ports('1111, 1080\n8080;1111') == (1111, 1080, 8080)
    for value in ('', '0', '65536', '-1', '1080,no'):
        with pytest.raises(ValueError):
            inventory.parse_ports(value)


def test_inventory_deduplicates_and_bounds_workers(monkeypatch):
    live = peak = 0

    async def probe(ip, port, timeout):
        nonlocal live, peak
        assert timeout == 1
        live += 1
        peak = max(peak, live)
        await asyncio.sleep(0)
        live -= 1
        return 'open' if port == 1080 else 'closed'

    monkeypatch.setattr(inventory, '_connect', probe)
    scan = inventory.PortInventory((1080, 8080), concurrency=2)
    batches, progress = [], []
    assert scan.run(['192.0.2.0/30', '192.0.2.1/32'], batches.append,
                    lambda done, total: progress.append((done, total))) == 'Завершено'
    assert peak == 2
    rows = [row for batch in batches for row in batch]
    assert len(rows) == len(set(rows)) == 4
    assert {row.ip for row in rows} == {'192.0.2.1', '192.0.2.2'}
    assert {(row.port, row.status) for row in rows} == {(1080, 'open'), (8080, 'closed')}
    assert progress == [(0, 4), (4, 4)]


def test_cancel_closes_in_flight_workers(monkeypatch):
    scan = inventory.PortInventory(concurrency=2, timeout=30)
    closed = []

    async def probe(ip, port, timeout):
        asyncio.get_running_loop().call_soon(scan.stop.set)
        try:
            await asyncio.sleep(10)
        finally:
            closed.append(port)

    monkeypatch.setattr(inventory, '_connect', probe)
    assert scan.run(['192.0.2.1'], lambda batch: pytest.fail(), lambda *args: None) == 'Остановлено'
    assert closed == list(inventory.DEFAULT_PORTS[:2])


def test_scope_limit_precedes_socket_operations():
    with pytest.raises(ValueError, match=str(inventory.MAX_HOSTS)):
        inventory.PortInventory().run(['10.0.0.0/8'], lambda batch: pytest.fail(), lambda *args: None)


@pytest.mark.parametrize(('error', 'status'), [
    (None, 'open'), (TimeoutError(), 'timeout'), (ConnectionRefusedError(), 'closed'),
    (OSError(errno.EHOSTUNREACH, 'test'), 'unreachable'), (OSError(errno.EACCES, 'test'), 'error'),
])
def test_tcp_status_without_network(error, status, monkeypatch):
    async def check():
        loop = asyncio.get_running_loop()

        async def mock_connect(sock, address):
            assert address == ('192.0.2.1', 1080)
            if error is not None:
                raise error

        monkeypatch.setattr(loop, 'sock_connect', mock_connect)
        assert await inventory._connect('192.0.2.1', 1080, 1) == status

    asyncio.run(check())


def test_result_limit_precedes_tcp_connections(monkeypatch):
    monkeypatch.setattr(inventory, 'MAX_RESULTS', 5)
    with pytest.raises(ValueError, match='таблице'):
        inventory.PortInventory().run(['192.0.2.1/32'], lambda batch: pytest.fail(), lambda *args: pytest.fail())


def test_inventory_concurrency_settings():
    assert inventory.PortInventory().concurrency == 500
    assert inventory.PortInventory(concurrency=2000).concurrency == 2000
    with pytest.raises(ValueError):
        inventory.PortInventory(concurrency=2001)
