"""Nightly backup encryption written years ago (demo code)."""
from Crypto.Cipher import DES3
from Crypto.PublicKey import RSA

ADMIN_KEY = RSA.generate(1024)


def encrypt_backup(key: bytes, iv: bytes, blob: bytes) -> bytes:
    return DES3.new(key, DES3.MODE_CBC, iv).encrypt(blob)
