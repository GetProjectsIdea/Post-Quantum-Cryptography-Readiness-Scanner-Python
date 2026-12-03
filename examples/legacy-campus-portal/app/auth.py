"""Login tokens for the student portal (demo code with classical crypto)."""
import hashlib

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def make_signing_key():
    # RSA-2048 key for signing JWT login tokens
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def issue_token(private_key, roll_no: str) -> str:
    return jwt.encode({"sub": roll_no}, private_key, algorithm="RS256")


def verify_token(public_key, token: str) -> dict:
    return jwt.decode(token, public_key, algorithms=["RS256"])


def encrypt_marks(public_key, marks: bytes) -> bytes:
    return public_key.encrypt(marks, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))


def device_key():
    return ec.generate_private_key(ec.SECP256R1())


def legacy_password_hash(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def file_checksum(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def strong_checksum(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()
