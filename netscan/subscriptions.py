"""Manage subscription-backed groups on the local Throne instance."""
from datetime import datetime
import base64
import hmac
import json
import os
from pathlib import Path
import socket
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QAbstractItemView, QDialog, QDialogButtonBox, QFormLayout,
                               QHBoxLayout, QLabel, QLineEdit, QMessageBox, QTableWidget,
                               QTableWidgetItem, QVBoxLayout, QWidget)

from netscan.throne import Throne, ThroneError


def _read(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise ThroneError('Throne закрыл соединение. Обновите список подписок.')
    return data


def _create_group(client, name, url):
    # thronectl call takes JSON on argv. Send the private URL over Throne API v1
    # directly: https://github.com/throneproj/Throne-api/blob/main/spec/protocol.md
    token = client.environment.get('THRONE_KEY')
    if not token:
        token = Path(client.environment['THRONE_KEY_FILE']).read_text().strip()
    key = base64.urlsafe_b64decode(token.strip() + '==')
    if len(key) != 32:
        raise ThroneError('Проверьте ключ API в настройках подключения к Throne.')
    host, port = client.address.rsplit(':', 1)
    body = {'name': name, 'url': url, 'auto_update': True, 'update': True, 'wait': True, 'timeout': 12}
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
    update = reply['body'].get('update')
    if isinstance(update, dict) and update.get('ok') is False:
        return 'Группа создана. Загрузка узлов не удалась.'
    if update is None:
        return 'Запрос принят. Обновите список для проверки результата.'
    return 'Подписка добавлена.'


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
        self.update_button = window.button('Обновить подписку', self.update_selected)
        self.delete_button = window.button('Удалить', self.delete_selected)
        buttons.addWidget(self.update_button)
        buttons.addStretch()
        buttons.addWidget(self.delete_button)
        layout.addLayout(buttons)
        self.status = QLabel()
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.table.itemSelectionChanged.connect(self.selection_changed)
        self.selection_changed()

    def selection_changed(self):
        selected = self.table.currentRow() >= 0 and bool(self.table.selectedItems())
        self.nodes_button.setEnabled(selected)
        self.update_button.setEnabled(selected)
        self.delete_button.setEnabled(selected)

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
        self.perform(lambda client: _create_group(client, title, link))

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

        def fetch(test=False):
            def run():
                client = Throne(*options)
                if test:
                    client.run('test', 'latency', '--group', str(group_id), '--no-wait')
                return [p for p in client.profiles() if p['group'] == group_id]

            if self.window.run_task(run, display, note.setText) and test:
                note.setText('Проверка запущена в Throne. Обновите результаты через несколько секунд.')

        controls = QHBoxLayout()
        controls.addWidget(self.window.button('Проверить узлы', lambda: fetch(True)))
        controls.addWidget(self.window.button('Обновить результаты', lambda: fetch(False)))
        layout.addLayout(controls)
        fetch()
        dialog.exec()

    def update_selected(self):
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
                return 'Подписка удалена.'

            self.perform(remove)
