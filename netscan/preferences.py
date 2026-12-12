"""Local default credentials in the operating system's password vault only."""
import json
import sys
from contextlib import closing

SERVICE = 'NetScan'
ACCOUNT = 'default-proxy'
THRONE_ACCOUNT = 'throne-api'
THRONE_VAULT_WAIT = 'Ожидаем доступ к системному хранилищу ключа Throne.'


def _vault():
    if sys.platform == 'win32':
        from keyring.backends.Windows import WinVaultKeyring
        return WinVaultKeyring()
    if sys.platform.startswith('linux'):
        from keyring.backends.SecretService import Keyring
        return Keyring()
    raise RuntimeError('Хранилище паролей этой ОС пока не поддерживается.')


def load_credentials() -> tuple[str, str]:
    try:
        value = _vault().get_password(SERVICE, ACCOUNT)
        if not value:
            return '', ''
        data = json.loads(value)
        username, password = data['username'], data['password']
        if not isinstance(username, str) or not isinstance(password, str):
            return '', ''
        return username, password
    except Exception:
        return '', ''


def save_credentials(username: str, password: str) -> None:
    try:
        _vault().set_password(SERVICE, ACCOUNT, json.dumps({'username': username, 'password': password}))
    except Exception:
        raise RuntimeError('Хранилище паролей недоступно. Разблокируйте его и повторите попытку. Данные не сохранены.') from None


def load_throne_key() -> str:
    try:
        if sys.platform.startswith('linux'):
            import secretstorage

            with closing(secretstorage.dbus_init()) as bus:
                collection = secretstorage.get_default_collection(bus)
                if collection.is_locked():
                    raise RuntimeError
                for item in collection.search_items({'service': SERVICE, 'username': THRONE_ACCOUNT}):
                    if item.is_locked():
                        raise RuntimeError
                    return item.get_secret().decode('utf-8')
                return ''
        return _vault().get_password(SERVICE, THRONE_ACCOUNT) or ''
    except Exception:
        raise RuntimeError(THRONE_VAULT_WAIT) from None


def save_throne_key(key: str) -> None:
    try:
        _vault().set_password(SERVICE, THRONE_ACCOUNT, key)
    except Exception:
        raise RuntimeError('Не удалось сохранить ключ в хранилище паролей.') from None
