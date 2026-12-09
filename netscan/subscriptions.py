"""Manage subscription-backed groups on the local Throne instance."""
import base64
from contextlib import contextmanager
from datetime import datetime
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import socket
import threading
import time
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QAbstractItemView, QDialog, QDialogButtonBox, QFormLayout,
                               QHBoxLayout, QLabel, QMenu, QMessageBox, QTableWidget, QToolButton,
                               QTableWidgetItem, QVBoxLayout, QWidget)

from qfluentwidgets import CheckBox as QCheckBox, LineEdit as QLineEdit, PushButton
from netscan.chain_checks import show_chain_dialog
from netscan.throne import Throne, ThroneError
from netscan.preferences import SERVICE, _vault


def _read(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise ThroneError('Throne закрыл соединение. Обновите список подписок.')
    return data


def _create_group(client, name, url, *, managed=False):
    # thronectl call takes JSON on argv. Send the private URL over Throne API v1
    # directly: https://github.com/throneproj/Throne-api/blob/main/spec/protocol.md
    token = client.environment.get('THRONE_KEY')
    if not token:
        token = Path(client.environment['THRONE_KEY_FILE']).read_text().strip()
    key = base64.urlsafe_b64decode(token.strip() + '==')
    if len(key) != 32:
        raise ThroneError('Проверьте ключ API в настройках подключения к Throne.')
    host, port = client.address.rsplit(':', 1)
    body = {'name': name, 'url': url, 'auto_update': not managed, 'update': True, 'wait': True, 'timeout': 12}
    request = json.dumps({'method': 'POST', 'path': '/v1/groups', 'body': body}).encode()
    client_hello = os.urandom(16)
    with socket.create_connection((host.strip('[]'), int(port)), timeout=17) as sock:
        with sock.makefile('rb') as stream:
            sock.sendall(b'\x01' + client_hello)
            transcript = _read(stream, 16) + client_hello
            outgoing = hmac.digest(key, b'throne-api/1 c2s' + transcript, 'sha256')
            incoming = hmac.digest(key, b'throne-api/1 s2c' + transcript, 'sha256')
            length = (len(request) + 16).to_bytes(4, 'big')
            nonce = bytes(12)  # First and only request on this fresh connection
            sock.sendall(length + ChaCha20Poly1305(outgoing).encrypt(nonce, request, length))
            length = _read(stream, 4)
            size = int.from_bytes(length, 'big')
            if not 16 <= size <= 64 * 1024 * 1024:
                raise ThroneError('Некорректный ответ Throne.')
            reply = json.loads(ChaCha20Poly1305(incoming).decrypt(nonce, _read(stream, size), length))
    if not 200 <= reply['status'] < 300:
        raise ThroneError('Throne отклонил подписку. Проверьте адрес и обновите список.')
    group = reply['body'].get('group')
    if group:
        client.owned.remember('groups', group)
        client.owned.remember_members(p['id'] for p in client.profiles() if p['group'] == group['id'])
    if managed:
        return reply['body']
    update = reply['body'].get('update')
    if isinstance(update, dict) and update.get('ok') is False:
        return 'Группа создана. Загрузка узлов не удалась.'
    if update is None:
        return 'Запрос принят. Обновите список для проверки результата.'
    return 'Подписка добавлена.'


CLASSIC_PROXY = 'http://10.0.0.1:3128'


def _download(url, username, password, proxy=CLASSIC_PROXY):
    # Check proxy authentication before supplying credentials, as the scanner does.
    limits = httpx.Timeout(8, connect=5)
    try:
        auth = None
        if username:
            with httpx.Client(proxy=proxy, trust_env=False, timeout=limits) as client:
                with client.stream('GET', 'http://example.com/') as challenge:
                    if challenge.status_code == 407:
                        if not challenge.headers.get('proxy-authenticate', '').lower().startswith('basic'):
                            raise ThroneError('Академический прокси запросил неподдерживаемую авторизацию.')
                        auth = (username, password)
        with httpx.Client(proxy=httpx.Proxy(proxy, auth=auth), trust_env=False, timeout=limits,
                          follow_redirects=True, max_redirects=5, headers={'User-Agent': 'Throne'}) as client:
            start = time.monotonic()
            with client.stream('GET', url) as response:
                response.raise_for_status()
                headers = {key: value for key, value in response.headers.items()
                           if key in ('content-type', 'subscription-userinfo', 'profile-update-interval')}
                data = bytearray()
                for chunk in response.iter_bytes():
                    if len(data) + len(chunk) > 16 * 1024 * 1024 or time.monotonic() - start > 45:
                        raise ThroneError('Превышен лимит загрузки подписки (16 МБ или 45 секунд).')
                    data.extend(chunk)
                if not data:
                    raise ThroneError('Провайдер вернул пустую подписку.')
                return bytes(data), headers
    except httpx.HTTPError:
        raise ThroneError('Загрузка через 10.0.0.1:3128 не удалась. Проверьте прокси, авторизацию и ссылку.') from None


@contextmanager
def _local_feed(port, path, data, headers):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if not secrets.compare_digest(self.path, path):
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Content-Length', str(len(data)))
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            pass

    try:
        server = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    except OSError:
        raise ThroneError('Локальный порт этой подписки занят. Повторите после освобождения порта.') from None
    with server:
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.1}, daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


class AcademicFeeds:
    def __init__(self, client):
        self.client = client
        # The same address can be reused by an isolated Throne. Tie records to its API identity.
        token = client.environment.get('THRONE_KEY') or Path(client.environment['THRONE_KEY_FILE']).read_text()
        self.account = 'academic-feeds-' + hmac.digest(token.strip().encode(), client.address.encode(), 'sha256').hex()
        try:
            self.vault = _vault()
            self.records = json.loads(self.vault.get_password(SERVICE, self.account) or '{}')
        except Exception:
            raise ThroneError('Для академической подписки разблокируйте системное хранилище паролей.') from None

    def save(self):
        try:
            self.vault.set_password(SERVICE, self.account, json.dumps(self.records))
        except Exception:
            raise ThroneError('Не удалось сохранить параметры подписки в системном хранилище.') from None

    def refresh(self, title, group_id, url, credentials):
        entry = self.records.get(title)
        if entry and group_id is not None and entry.get('group') not in (None, group_id):
            return None
        if entry is None and not url:
            return None
        if entry and url and entry['url'] != url:
            raise ThroneError('Это название занято другой подпиской. Выберите новое название.')
        groups = self.client.request('GET', 'groups')['groups']
        existing = [g for g in groups if g['name'] == title]
        if len(existing) > 1 or (existing and (not entry or not existing[0]['subscription'])):
            raise ThroneError('В Throne уже есть группа с таким названием. Выберите уникальное название.')
        if entry and existing and entry.get('group') not in (None, existing[0]['id']):
            raise ThroneError('Группа в Throne была заменена. Добавьте подписку с новым названием.')
        if group_id is not None and not existing:
            raise ThroneError('Группа удалена. Обновите список.')
        data, headers = _download(url or entry['url'], *credentials)
        record = entry or {'url': url, 'port': 0, 'path': '/' + secrets.token_urlsafe(32), 'group': None}
        with _local_feed(record['port'], record['path'], data, headers) as port:
            if not entry:
                record['port'] = port
                self.records[title] = record
                self.save()
            if existing:
                gid = existing[0]['id']
                reply = self.client.request('POST', f'groups/{gid}/update', {'wait': True, 'timeout': 6})
            else:
                reply = _create_group(self.client, title, f"http://127.0.0.1:{port}{record['path']}", managed=True)
                gid = reply['group']['id']
            if record.get('group') != gid:
                record['group'] = gid
                self.save()
            if not (reply.get('update') or {}).get('ok'):
                raise ThroneError('Группа сохранена. Throne не подтвердил обновление узлов. Повторите обновление.')
        return 'Подписка обновлена через 10.0.0.1:3128.'

    def forget(self, title, gid):
        if self.records.get(title, {}).get('group') == gid:
            del self.records[title]
            self.save()


class SubscriptionsPage(QWidget):
    def __init__(self, window):
        super().__init__(window)
        self.window = window
        layout = QVBoxLayout(self)
        header = QHBoxLayout()
        header.addWidget(window.heading('Подписки'), 1)
        add = window.button('Добавить подписку', self.add)
        add.setObjectName('primary')
        header.addWidget(add)
        layout.addLayout(header)
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(['Подписка', 'Узлов', 'Обновлена'])
        self.table.verticalHeader().hide()
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setColumnWidth(0, 300)
        layout.addWidget(self.table, 1)
        buttons = QHBoxLayout()
        buttons.addWidget(window.button('Обновить список', self.refresh))
        self.nodes_button = window.button('Узлы', self.show_nodes)
        buttons.addWidget(self.nodes_button)
        self.chain_button = window.button('Проверить для цепочки', self.choose_chain)
        buttons.addWidget(self.chain_button)
        self.update_button = window.button('Обновить подписку', self.update_selected)
        self.update_button.setToolTip('Скачать через академический прокси')
        buttons.addWidget(self.update_button)
        buttons.addStretch()
        more = PushButton('Ещё')
        menu = QMenu(more)
        self.native_action = menu.addAction('Обновить средствами Throne', self.update_native)
        self.delete_button = menu.addAction('Удалить подписку', self.delete_selected)
        more.setMenu(menu)
        buttons.addWidget(more)
        layout.addLayout(buttons)
        self.status = QLabel()
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.table.itemSelectionChanged.connect(self.selection_changed)
        self.selection_changed()

    def selection_changed(self):
        selected = self.table.currentRow() >= 0 and bool(self.table.selectedItems())
        self.chain_button.setEnabled(selected)
        self.nodes_button.setEnabled(selected)
        self.update_button.setEnabled(selected)
        self.delete_button.setEnabled(selected)
        self.native_action.setEnabled(selected)

    def perform(self, operation=None):
        options = self.window.routes.client_options()

        def run():
            client = Throne(*options)
            message = operation(client) if operation else ''
            rows = client.request('GET', 'groups')['groups']
            return message, [group for group in rows if group.get('subscription')]

        if self.window.run_task(run, self.display, self.status.setText):
            self.status.setText('Связь с Throne…')
        else:
            self.status.setText('Дождитесь завершения операции и обновите список.')

    def display(self, result):
        message, groups = result
        selected = self.table.item(self.table.currentRow(), 0)
        selected_id = selected.data(Qt.ItemDataRole.UserRole) if selected else None
        self.table.setRowCount(0)
        for group in groups:
            row = self.table.rowCount()
            self.table.insertRow(row)
            title = group['name']
            if '://' in title:
                title = 'Подписка ' + str(group['id'])
            item = QTableWidgetItem(title)
            item.setData(Qt.ItemDataRole.UserRole, group['id'])
            self.table.setItem(row, 0, item)
            self.table.setItem(row, 1, QTableWidgetItem(str(group['profile_count'])))
            updated = group.get('updated_at', 0)
            date = datetime.fromtimestamp(updated).strftime('%d.%m.%Y %H:%M') if updated else '—'
            self.table.setItem(row, 2, QTableWidgetItem(date))
            if selected_id == group['id']:
                self.table.selectRow(row)
        self.selection_changed()
        self.status.setText(message or ('' if groups else 'В Throne пока нет подписок.'))

    def refresh(self):
        self.perform()

    def add(self):
        dialog = QDialog(self)
        dialog.setWindowTitle('Новая подписка')
        form = QFormLayout(dialog)
        name = QLineEdit()
        url = QLineEdit()
        url.setEchoMode(QLineEdit.EchoMode.Password)
        url.setPlaceholderText('https://…')
        form.addRow('Название группы', name)
        form.addRow('Ссылка подписки', url)
        academic = QCheckBox('Загружать через 10.0.0.1:3128')
        academic.setChecked(True)
        form.addRow('', academic)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        form.addRow(buttons)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        link = url.text().strip()
        try:
            parsed = urlsplit(link)
            if parsed.scheme not in ('http', 'https') or not parsed.hostname:
                raise ValueError
        except ValueError:
            self.status.setText('Введите полный HTTP(S)-адрес подписки.')
            return
        title = name.text().strip() or parsed.hostname
        if academic.isChecked():
            credentials = self.window.username.text(), self.window.password.text()
            self.perform(lambda client: AcademicFeeds(client).refresh(title, None, link, credentials))
        else:
            self.perform(lambda client: _create_group(client, title, link))

    def choose_chain(self):
        item = self.table.item(self.table.currentRow(), 0)
        if item and not self.window.task_running():
            show_chain_dialog(self.window, item.data(Qt.ItemDataRole.UserRole), self)

    def show_nodes(self):
        item = self.table.item(self.table.currentRow(), 0)
        if not item:
            return
        group_id = item.data(Qt.ItemDataRole.UserRole)
        options = self.window.routes.client_options()
        dialog = QDialog(self)
        dialog.setWindowTitle(item.text())
        dialog.resize(640, 380)
        layout = QVBoxLayout(dialog)
        nodes = QTableWidget(0, 2)
        nodes.setHorizontalHeaderLabels(['Узел', 'Задержка'])
        nodes.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        nodes.setColumnWidth(0, 370)
        layout.addWidget(nodes)
        note = QLabel()
        layout.addWidget(note)

        def display(rows):
            nodes.setRowCount(len(rows))
            for row, profile in enumerate(rows):
                nodes.setItem(row, 0, QTableWidgetItem(profile['name']))
                latency = profile.get('latency_ms', 0)
                value = f'{latency} мс' if latency > 0 else ('—' if latency == 0 else 'Нет ответа')
                nodes.setItem(row, 1, QTableWidgetItem(value))

        def fetch():
            def run():
                client = Throne(*options)
                return [p for p in client.profiles() if p['group'] == group_id]

            self.window.run_task(run, display, note.setText)

        layout.addWidget(self.window.button('Обновить список узлов', fetch))
        fetch()
        dialog.exec()

    def update_selected(self):
        item = self.table.item(self.table.currentRow(), 0)
        if item:
            group_id = item.data(Qt.ItemDataRole.UserRole)

            title = item.text()
            credentials = self.window.username.text(), self.window.password.text()

            def update(client):
                message = AcademicFeeds(client).refresh(title, group_id, None, credentials)
                if message is not None:
                    return message
                raise ThroneError('Группа добавлена в Throne напрямую. Для обновлений через академический прокси добавьте её ссылку в NetScan с новым названием.')

            self.perform(update)

    def update_native(self):
        item = self.table.item(self.table.currentRow(), 0)
        if item:
            group_id = item.data(Qt.ItemDataRole.UserRole)

            def update(client):
                result = client.request('POST', f'groups/{group_id}/update', {'wait': True, 'timeout': 5})
                if (result.get('update') or {}).get('ok'):
                    return 'Подписка обновлена.'
                return 'Проверьте результат обновления в Throne.'

            self.perform(update)

    def delete_selected(self):
        item = self.table.item(self.table.currentRow(), 0)
        if not item:
            return
        title = item.text()
        if QMessageBox.question(self, 'Удалить подписку',
                                f'Удалить группу «{title}» и её узлы из Throne?',
                                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes:
            group_id = item.data(Qt.ItemDataRole.UserRole)

            def remove(client):
                client.request('DELETE', f'groups/{group_id}')
                try:
                    AcademicFeeds(client).forget(title, group_id)
                except ThroneError:
                    return 'Группа удалена. Запись в системном хранилище пока сохранена.'
                return 'Подписка удалена.'

            self.perform(remove)
