"""Authenticated local API transport for private or large JSON requests."""
import base64
import hmac
import json
import os
from pathlib import Path
import socket

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from netscan.throne import ThroneError


def _read(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise ThroneError('Throne закрыл соединение. Повторите запрос.')
    return data


def request_body(client, method, path, body):
    token = client.environment.get('THRONE_KEY')
    if not token:
        token = Path(client.environment['THRONE_KEY_FILE']).read_text().strip()
    key = base64.urlsafe_b64decode(token.strip() + '==')
    if len(key) != 32:
        raise ThroneError('Проверьте ключ API в настройках подключения к Throne.')
    host, port = client.address.rsplit(':', 1)
    request = json.dumps({'method': method, 'path': '/v1/' + path, 'body': body},
                         separators=(',', ':')).encode()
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
        raise ThroneError('Throne отклонил запрос. Проверьте параметры.')
    return reply['body']
