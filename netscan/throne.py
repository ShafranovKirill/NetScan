"""Manage a separate NetScan route through the local Throne API."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess

from netscan.sharing import throne_address_links

GROUP = 'NetScan'
ROUTE = 'NetScan — маршруты'
SERVICE_DOMAINS = {
    'Яндекс': ('yandex.ru', 'ya.ru', 'yastatic.net'),
    'VK и VK Видео': ('vk.com', 'vk.ru', 'vkvideo.ru', 'vkuser.net', 'userapi.com'),
    'Одноклассники': ('ok.ru',),
    'Почта Mail': ('mail.ru',),
    'Ozon': ('ozon.ru', 'ozone.ru'),
    'Wildberries': ('wildberries.ru', 'wb.ru', 'wbbasket.ru'),
    'Авито': ('avito.ru', 'avito.st'),
    'Госуслуги и ФНС': ('gosuslugi.ru', 'nalog.gov.ru'),
    'Сбер': ('sberbank.ru', 'sber.ru'),
    'Т-Банк': ('tbank.ru',),
}
WHITELIST = Path(__file__).with_name('data') / 'mobile-whitelist.txt'
BASE_FIELDS = ('default_outbound', 'custom_dns', 'dns', 'endpoints', 'inner_hop_endpoints')
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


class ThroneError(RuntimeError):
    pass


def find_cli():
    name = 'thronectl.exe' if os.name == 'nt' else 'thronectl'
    if path := shutil.which(name):
        return path
    candidates = [Path('/opt/Throne'), Path('/usr/lib/throne'), Path.home() / '.local/bin']
    for env in ('ProgramFiles', 'ProgramFiles(x86)', 'LOCALAPPDATA'):
        if directory := os.environ.get(env):
            candidates.append(Path(directory) / 'Throne')
    if local := os.environ.get('LOCALAPPDATA'):
        candidates.append(Path(local) / 'Programs' / 'Throne')
    for directory in candidates:
        if (directory / name).is_file():
            return str(directory / name)
    raise ThroneError('Не найден thronectl. Установите его вместе с Throne или добавьте в PATH.')


def normalize_domain(value):
    domain = value.strip().rstrip('.').lower().encode('idna').decode('ascii')
    if (len(domain) > 253 or '.' not in domain or domain.split('.')[-1].isdigit()
            or any(not LABEL.fullmatch(label) for label in domain.split('.'))):
        raise ValueError('Укажите домен без протокола, пути и порта.')
    return domain


def load_mobile_domains():
    try:
        lines = WHITELIST.read_text(encoding='utf-8-sig').splitlines()
    except (OSError, UnicodeError):
        raise ThroneError('Не удалось открыть встроенный мобильный белый список.') from None
    return list(dict.fromkeys(normalize_domain(line.strip().removeprefix('*.'))
                              for line in lines if line.strip() and not line.startswith('#')))


def route_rules(base, domains):
    """Apply specific domains before broader bypasses and preserve core preprocessing."""
    original = base.get('rules', [])
    before, after = [], []
    for rule in original:
        action = rule.get('attributes', {}).get('action')
        target = before if not after and action in {'sniff', 'hijack-dns', 'resolve'} else after
        target.append(rule)
    managed = []
    networks = [key for key in domains if '/' in key]
    for domain, outbound in sorted(domains.items(), key=lambda item: -item[0].count('.')):
        if '/' in domain:
            continue
        if managed and managed[-1]['attributes']['outbound'] == outbound:
            managed[-1]['attributes']['domain_suffix'].append(domain)
            continue
        managed.append({
            'type': 'custom', 'name': f'NetScan: {len(managed) + 1}', 'disabled': False,
            'attributes': {'action': 'route', 'domain_suffix': [domain], 'outbound': outbound},
        })
    if networks:
        managed.append({'type': 'custom', 'name': 'NetScan: IP', 'disabled': False,
                        'attributes': {'action': 'route', 'ip_cidr': networks, 'outbound': -2}})
    return before + managed + after


class Throne:
    def __init__(self, address='', key=''):
        self.cli = find_cli()
        self.address = address or os.environ.get('THRONE_ADDR') or '127.0.0.1:9095'
        host, separator, port = self.address.rpartition(':')
        if (not separator or host not in {'localhost', '127.0.0.1', '[::1]'}
                or not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535):
            raise ThroneError('Укажите локальный адрес API, например 127.0.0.1:9095.')
        self.environment = os.environ.copy()
        file = Path.home() / '.config/Throne/config/api.key'
        if key:
            self.environment['THRONE_KEY'] = key
            self.environment.pop('THRONE_KEY_FILE', None)
        elif not (self.environment.get('THRONE_KEY') or self.environment.get('THRONE_KEY_FILE')):
            if not file.is_file():
                raise ThroneError('Throne найден. Включите Throne API в настройках интеграции и вставьте ключ.')
            self.environment['THRONE_KEY_FILE'] = str(file)

    @property
    def owned(self):
        from netscan.throne_owned import OwnedObjects
        return OwnedObjects(self)

    def run(self, *args, data=None):
        command = [self.cli, '--addr', self.address, '--json', '--timeout', '8s', *args]
        try:
            result = subprocess.run(command, input=data, capture_output=True, encoding='utf-8',
                                    errors='replace', timeout=12, env=self.environment,
                                    creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        except (OSError, subprocess.TimeoutExpired):
            raise ThroneError('Throne API не ответил. Проверьте запуск Throne и настройки API.') from None
        if result.returncode:
            if any(word in result.stderr.lower() for word in ('refused', 'dial tcp', 'connectex')):
                raise ThroneError('Локальный API недоступен. Проверьте адрес и включение API в Throne.')
            raise ThroneError('Throne отклонил запрос. Проверьте ключ, закрытие редактора маршрутов и доступность профилей.')
        try:
            response = json.loads(result.stdout)
        except ValueError:
            raise ThroneError('Throne вернул неожиданный ответ.') from None
        if not isinstance(response, dict):
            raise ThroneError('Throne вернул неожиданный ответ.')
        if args and args[0] == 'import' and response.get('profile_ids'):
            self.owned.remember_members(response['profile_ids'])
        return response

    def request(self, method, path, body=None):
        args = ['call', method, '/v1/' + path]
        if body is not None:
            encoded = json.dumps(body, ensure_ascii=True, separators=(',', ':'))
            if len(encoded) > 24_000:
                from netscan.throne_transport import request_body
                reply = request_body(self, method, path, body)
            else:
                reply = self.run(*args, '--body', encoded)
        else:
            reply = self.run(*args)
        if method == 'POST' and path in ('groups', 'routes'):
            self.owned.remember(path, reply['group' if path == 'groups' else 'route'])
        return reply

    def snapshot(self):
        return self.request('GET', 'status'), self.request('GET', 'routes')['routes']

    def profiles(self):
        return self.request('GET', 'profiles')['profiles']

    def import_proxies(self, results, username, password):
        return self.import_addresses([r.address for r in results if r.working], username, password)

    def import_addresses(self, addresses, username, password):
        groups = self.request('GET', 'groups')['groups']
        group = next((g for g in groups if g['name'] == GROUP
                      and not g.get('subscription') and not g.get('archived')), None)
        if group is None:
            group = self.request('POST', 'groups', {'name': GROUP})['group']
        group_id = group['id']
        known = {(p['name'], p['address']) for p in self.profiles() if p['group'] == group_id}
        pending = [addr for addr in addresses if (f'NetScan {addr}', addr) not in known]
        if not pending:
            return 0, 0
        links = throne_address_links(pending, username, password)
        if len(links.encode()) > 900_000:
            raise ThroneError('Выберите меньше прокси для импорта за один раз.')
        reply = self.run('import', '--group', str(group_id), '-', data=links)
        if 'imported' not in reply:
            raise ThroneError('Импорт выполняется в Throne. Обновите список перед повтором.')
        return reply['imported'], reply.get('failed', 0)

    def activate(self, domains, previous_id, remember):
        status, routes = self.snapshot()
        active = next((route for route in routes if route['active']), None)
        if not active:
            raise ThroneError('В Throne нет активного профиля маршрутизации.')
        if (status.get('route') or {}).get('id') != active['id']:
            raise ThroneError('У текущей группы Throne свой маршрут. Выберите для группы общий маршрут.')
        managed = next((route for route in routes if route['name'] == ROUTE
                        and route['kind'] == 'rules' and route.get('source_group_id', -1) == -1), None)
        base_id = previous_id if managed and active['id'] == managed['id'] else active['id']
        base = next((route for route in routes if route['id'] == base_id), None)
        if not base or base['kind'] == 'raw':
            raise ThroneError('Выберите исходный профиль Throne с обычными правилами.')
        detail = self.request('GET', f'routes/{base_id}')
        body = {key: detail[key] for key in BASE_FIELDS if key in detail}
        body.update(name=ROUTE, rules=route_rules(detail, domains))
        if managed:
            if not self.owned.matches('routes', managed):
                raise ThroneError('Маршрут NetScan изменён или создан ранее. Переименуйте его в Throne, чтобы сохранить и создать новый.')
            route = self.request('PUT', f'routes/{managed["id"]}', body)['route']
            self.owned.remember('routes', route)
        else:
            route = self.request('POST', 'routes', body)['route']
        remember(base_id)
        if active['id'] != route['id']:
            self.request('PUT', 'routes/active', {'id': route['id']})
        elif status['state'] == 'running':
            self.request('PUT', 'connection', {'profile': status['profile']['id'], 'restart': True})
        return self.snapshot()

    def deactivate(self, previous_id):
        _, routes = self.snapshot()
        if any(route['active'] and route['name'] == ROUTE for route in routes):
            if not any(route['id'] == previous_id and route['name'] != ROUTE for route in routes):
                raise ThroneError('Исходный профиль не найден. Выберите нужный профиль в Throne.')
            self.request('PUT', 'routes/active', {'id': previous_id})
        return self.snapshot()
