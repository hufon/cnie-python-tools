from __future__ import annotations

from hashlib import sha256

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC


def aes_cmac(key: bytes, data: bytes) -> bytes:
    cmac = CMAC(algorithms.AES(key))
    cmac.update(data)
    return cmac.finalize()


def iso_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - ((len(data) + 1) % block_size)
    return data + b"\x80" + b"\x00" * pad_len


def iso_unpad(data: bytes) -> bytes:
    i = data.rfind(b"\x80")
    if i == -1:
        raise ValueError("ISO 7816 padding marker 0x80 not found")
    if data[i + 1:] != b"\x00" * (len(data) - i - 1):
        raise ValueError("Invalid ISO 7816 padding")
    return data[:i]


def aes_ecb_encrypt(key: bytes, data: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def aes_ecb_decrypt(key: bytes, data: bytes) -> bytes:
    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return decryptor.update(data) + decryptor.finalize()


def aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return decryptor.update(data) + decryptor.finalize()


def kdf_sha256(secret: bytes, counter: int) -> bytes:
    return sha256(secret + counter.to_bytes(4, "big")).digest()
