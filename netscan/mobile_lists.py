"""A bundled snapshot and atomic updates from a single upstream revision."""
from datetime import date
import ipaddress
import json
import os
from pathlib import Path
import re
from xml.etree import ElementTree
from tempfile import NamedTemporaryFile

import httpx
from PySide6.QtCore import QStandardPaths
from netscan.throne import normalize_domain

BUNDLE = Path(__file__).with_name('data') / 'mobile-routes.json'
REPO = 'hxehex/russia-mobile-internet-whitelist'
FILES = ('whitelist', 'ipwhitelist', 'cidrwhitelist')


def cache_path():
    root = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.GenericDataLocation)
    return Path(root) / 'NetScan' / 'mobile-routes.json'


def snapshot():
    for path in (cache_path(), BUNDLE):
        try:
            data = json.loads(path.read_bytes())
            if (data['domains'] and data['networks'] and len(data['counts']) == 3
                    and date.fromisoformat(data['date'])):
                return data
        except (OSError, KeyError, TypeError, ValueError):
            continue
    raise RuntimeError('Не удалось прочитать белый список.')


def parse(texts, revision, published):
    rows = [[s.strip() for s in text.splitlines() if s.strip() and not s.lstrip().startswith('#')]
            for text in texts]
    if len(rows) != 3 or not all(rows):
        raise ValueError('Один из файлов белого списка пуст.')
    domains = sorted({normalize_domain(s.removeprefix('*.')) for s in rows[0]})
    addresses = {ipaddress.ip_address(s) for s in rows[1]}
    ranges = {ipaddress.ip_network(s) for s in rows[2]}
    networks = ranges | {ipaddress.ip_network(ip) for ip in addresses}
    compact = [str(n) for v in (4, 6)
               for n in ipaddress.collapse_addresses(n for n in networks if n.version == v)]
    return dict(revision=revision, date=date.fromisoformat(published).isoformat(),
                counts=[len(domains), len(addresses), len(ranges)], domains=domains, networks=compact)


def update():
    with httpx.Client(timeout=20, follow_redirects=True) as client:
        response = client.get(f'https://github.com/{REPO}/commits/main.atom')
        response.raise_for_status()
        entry = ElementTree.fromstring(response.content).find('{http://www.w3.org/2005/Atom}entry')
        if entry is None:
            raise ValueError('Не найдена версия белого списка.')
        revision = entry.findtext('{http://www.w3.org/2005/Atom}id', '').rsplit('/', 1)[-1]
        published = entry.findtext('{http://www.w3.org/2005/Atom}updated', '')[:10]
        if not re.fullmatch('[a-f0-9]{40}', revision):
            raise ValueError('GitHub вернул некорректную версию списка.')
        texts = []
        for name in FILES:
            response = client.get(f'https://raw.githubusercontent.com/{REPO}/{revision}/{name}.txt')
            response.raise_for_status()
            texts.append(response.content.decode('utf-8-sig'))
    data = parse(texts, revision, published)
    path = cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        temp = Path(tmp.name)
    try:
        temp.write_text(json.dumps(data, separators=(',', ':')), encoding='utf-8')
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)
    return data
