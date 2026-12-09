"""Receipts for objects created through this authenticated Throne instance."""
import hashlib
import hmac
import json
from pathlib import Path

from PySide6.QtCore import QSettings


class OwnedObjects:
    def __init__(self, client):
        self.client = client
        token = client.environment.get('THRONE_KEY') or Path(client.environment['THRONE_KEY_FILE']).read_text()
        self.key = token.strip().encode()
        instance = hmac.digest(self.key, client.address.encode(), 'sha256').hex()
        self.settings = QSettings('NetScan', 'NetScan')
        self.settings.beginGroup(f'throne/owned/{instance}')

    def fingerprint(self, value):
        raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()
        return hmac.digest(self.key, raw, hashlib.sha256).hex()

    def details(self, kind, row):
        if kind == 'routes':
            full = self.client.request('GET', f'routes/{row["id"]}')
            return {k: v for k, v in full.items() if k not in ('active', 'in_use')}
        if kind == 'profiles':
            full = self.client.request('GET', f'profiles/{row["id"]}/config')
            return [row['group'], row['name'], row['type'], full.get('outbound'), full.get('link')]
        return {k: v for k, v in row.items() if k not in ('profile_count', 'updated_at')}

    def remember(self, kind, row):
        digest = self.fingerprint(self.details(kind, row))
        self.settings.setValue(f'{kind}/{row["id"]}', digest)
        self.settings.sync()

    def matches(self, kind, row):
        expected = self.settings.value(f'{kind}/{row["id"]}')
        return bool(expected and expected == self.fingerprint(self.details(kind, row)))

    def remember_members(self, ids):
        wanted = set(ids)
        for profile in self.client.profiles():
            if profile['id'] in wanted:
                self.remember('profiles', profile)

    def restoration(self, original, previous_route):
        from netscan.connection_ui import capture
        before = capture(self.client)
        target = before.copy()
        trusted = (original.get('address') == self.client.address
                   and original.get('instance', self.settings.group()) == self.settings.group())
        saved = original.get('state', {}) if trusted else {}
        profiles = self.client.profiles()
        active = next((p for p in profiles if p['id'] == before['profile']), None)
        if active and self.matches('profiles', active) and 'profile' in saved:
            if saved['profile'] is None or any(p['id'] == saved['profile'] for p in profiles):
                target['profile'] = saved['profile']
        applied = original.get('applied') or {}
        same_instance = original.get('instance') == self.settings.group()
        if same_instance and saved and active and before['profile'] == applied.get('profile') and self.matches('profiles', active):
            for mode in ('tun', 'system_proxy'):
                if mode in saved and before[mode] == applied.get(mode):
                    target[mode] = saved[mode]
        _, routes = self.client.snapshot()
        current = next((r for r in routes if r['id'] == before['route']), None)
        prior = previous_route if previous_route >= 0 else saved.get('route')
        if current and self.matches('routes', current) and any(r['id'] == prior for r in routes):
            target['route'] = prior
        return before, target

    def plan(self, before=None, target=None):
        client = self.client
        status, routes = client.snapshot()
        profiles = client.profiles()
        groups = client.request('GET', 'groups')['groups']
        active = (status.get('profile') or {}).get('id')
        switching_route = before and before['route'] != target['route']
        if before and before['profile'] != target['profile']:
            active = target['profile']
        protected = {active}
        bound_routes = {group.get('route_id') for group in groups}
        owned_routes = {row['id'] for row in routes
                        if not (row['id'] in bound_routes or (row.get('active') or row.get('in_use'))
                                and not (switching_route and row['id'] == before['route']))
                        and self.matches('routes', row)}
        for route in routes:
            if route['id'] in owned_routes:
                continue
            detail = client.request('GET', f'routes/{route["id"]}')
            protected.update(detail.get('endpoints', []))
            protected.update(detail.get('inner_hop_endpoints', []))
            for rule in detail.get('rules', []):
                protected.add(rule.get('attributes', {}).get('outbound'))
        for row in profiles:
            if row['type'] == 'chain':
                config = client.request('GET', f'profiles/{row["id"]}/config').get('outbound') or {}
                protected.update(config.get('list', []))
        plan = []
        owned_profiles = {row['id'] for row in profiles if row['id'] not in protected and self.matches('profiles', row)}
        for row in routes:
            if row['id'] in owned_routes:
                plan.append(('routes', row['id'], row['name']))
        for row in groups:
            members = {p['id'] for p in profiles if p['group'] == row['id']}
            if len(groups) > 1 and self.matches('groups', row) and members <= owned_profiles:
                plan.append(('groups', row['id'], row['name']))
                owned_profiles -= members
            elif row.get('subscription'):
                # Never alter a subscription whose membership or identity changed.
                owned_profiles -= members
        plan.extend(('profiles', p['id'], p['name']) for p in profiles if p['id'] in owned_profiles)
        return plan

    def remove(self, approved):
        removed = 0
        for kind, identifier, label in approved:
            if (kind, identifier, label) not in self.plan():
                continue
            if kind == 'profiles':
                self.client.request('DELETE', 'profiles', {'profiles': [identifier]})
            else:
                children = [p['id'] for p in self.client.profiles() if p['group'] == identifier] if kind == 'groups' else []
                self.client.request('DELETE', f'{kind}/{identifier}')
                for child in children:
                    self.settings.remove(f'profiles/{child}')
            self.settings.remove(f'{kind}/{identifier}')
            self.settings.sync()
            removed += 1
        return removed
