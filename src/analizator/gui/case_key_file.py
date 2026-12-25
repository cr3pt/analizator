"""Portable password-encrypted recovery-key store; no dependency on an OS credential store."""
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from analizator.filelock import locked

NAME = "bitlocker-keys.enc"
MAGIC = b"ANALIZATOR-BITLOCKER-KEYS\x00\x01"
MAX_FILE = 1 << 20
MAX_SECRET = 16_384
MIN_PASSWORD = 16
_SALT = 16
_NONCE = 12
_ACCOUNT = re.compile(r"[0-9a-f]{64}")


class KeyFileError(ValueError):
    """Generic errors only: causes may contain user material."""


class KeyFileAuthenticationError(KeyFileError):
    """The supplied password could not authenticate the encrypted key file."""


def _derive(password: str, salt: bytes) -> bytes:
    from argon2.low_level import Type, hash_secret_raw

    if not password or len(password) > 1024:
        raise KeyFileAuthenticationError("Invalid key-file password length")
    # RFC 9106's second recommended profile. Parameters are fixed by the format version.
    return hash_secret_raw(password.encode("utf-8"), salt, time_cost=3, memory_cost=65536,
                           parallelism=4, hash_len=32, type=Type.ID, version=19)


def _identity(path: Path) -> tuple[int, int]:
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode):
        raise KeyFileError("Case directory is not available")
    return st.st_dev, st.st_ino


def _read(path: Path) -> tuple[bytes, bytes, bytes]:
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE:
        raise KeyFileError("Invalid encrypted key file")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as source:
        actual = os.fstat(source.fileno())
        if not stat.S_ISREG(actual.st_mode) or (st.st_dev, st.st_ino) != (actual.st_dev, actual.st_ino):
            raise KeyFileError("Encrypted key file changed")
        raw = source.read(MAX_FILE + 1)
    if not raw.startswith(MAGIC) or not len(MAGIC) + _SALT + _NONCE + 16 <= len(raw) <= MAX_FILE:
        raise KeyFileError("Invalid encrypted key file")
    start = len(MAGIC)
    return raw[start:start + _SALT], raw[start + _SALT:start + _SALT + _NONCE], raw[start + _SALT + _NONCE:]


def _decode(key: bytes, salt: bytes, nonce: bytes, ciphertext: bytes) -> dict[str, str]:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    try:
        data = json.loads(AESGCM(key).decrypt(nonce, ciphertext, MAGIC + salt))
        if not isinstance(data, dict) or not all(
                isinstance(k, str) and _ACCOUNT.fullmatch(k) and isinstance(v, str) and len(v) <= MAX_SECRET
                for k, v in data.items()):
            raise ValueError("invalid records")
        return data
    except InvalidTag:
        raise KeyFileAuthenticationError("Incorrect key-file password or damaged key file") from None
    except (ValueError, RecursionError):
        raise KeyFileError("Invalid encrypted key file") from None


@dataclass(slots=True)
class CaseKeyFile:
    directory: Path
    _directory_identity: tuple[int, int]
    _salt: bytes = field(repr=False)
    _key: bytes = field(repr=False)
    _new: bool = False

    @property
    def path(self) -> Path:
        return self.directory / NAME

    @classmethod
    def open(cls, directory: Path, password: str) -> CaseKeyFile:
        root = directory.resolve(strict=True)
        identity = _identity(root)
        salt, nonce, ciphertext = _read(root / NAME)
        key = _derive(password, salt)
        _decode(key, salt, nonce, ciphertext)
        return cls(root, identity, salt, key)

    @classmethod
    def create(cls, directory: Path, password: str) -> CaseKeyFile:
        if len(password) < MIN_PASSWORD or not password.strip():
            raise KeyFileError("Choose a longer key-file password")
        root = directory.resolve(strict=True)
        identity = _identity(root)
        if os.path.lexists(root / NAME):
            raise KeyFileError("An encrypted key file already exists")
        salt = os.urandom(_SALT)
        return cls(root, identity, salt, _derive(password, salt), True)

    def _values(self) -> dict[str, str]:
        if _identity(self.directory) != self._directory_identity:
            raise KeyFileError("Case directory changed")
        try:
            salt, nonce, ciphertext = _read(self.path)
        except FileNotFoundError:
            if self._new:
                return {}
            raise
        if self._new or salt != self._salt:
            raise KeyFileError("Encrypted key file changed; reopen the case")
        return _decode(self._key, salt, nonce, ciphertext)

    def get_password(self, _service: str, username: str) -> str | None:
        return self._values().get(username)

    def _change(self, username: str, password: str | None) -> None:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        if not _ACCOUNT.fullmatch(username) or (password is not None and len(password) > MAX_SECRET):
            raise KeyFileError("Invalid credential record")
        if _identity(self.directory) != self._directory_identity:
            raise KeyFileError("Case directory changed")
        lock = str(self.path) + ".lock"
        if os.path.islink(lock):
            raise KeyFileError("Unexpected symbolic link for the key-file lock")
        with locked(lock, timeout=1):
            values = self._values()
            if password is None:
                if username not in values:
                    raise KeyFileError("No matching stored key")
                del values[username]
            else:
                values[username] = password
            nonce = os.urandom(_NONCE)
            plaintext = json.dumps(values, separators=(",", ":"), ensure_ascii=True).encode("ascii")
            header = MAGIC + self._salt
            output = header + nonce + AESGCM(self._key).encrypt(nonce, plaintext, header)
            if len(output) > MAX_FILE:
                raise KeyFileError("Encrypted key file is full")
            temp = None
            try:
                # The temporary file contains only authenticated ciphertext and is created privately.
                with tempfile.NamedTemporaryFile(dir=self.directory, prefix=".bitlocker-", delete=False) as out:
                    temp = out.name
                    out.write(output)
                    out.flush()
                    os.fsync(out.fileno())
                if _identity(self.directory) != self._directory_identity:
                    raise KeyFileError("Case directory changed")
                os.replace(temp, self.path)
                self._new = False
            finally:
                if temp is not None:
                    Path(temp).unlink(missing_ok=True)

    def set_password(self, _service: str, username: str, password: str) -> None:
        self._change(username, password)

    def delete_password(self, _service: str, username: str) -> None:
        self._change(username, None)
