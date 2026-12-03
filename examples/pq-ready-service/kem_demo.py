"""Key encapsulation with ML-KEM-768 via liboqs-python (demo code, not executed by the scanner)."""
import hashlib

import oqs


def new_shared_secret():
    with oqs.KeyEncapsulation("ML-KEM-768") as server:
        public_key = server.generate_keypair()
        with oqs.KeyEncapsulation("ML-KEM-768") as client:
            ciphertext, secret_client = client.encap_secret(public_key)
        secret_server = server.decap_secret(ciphertext)
    return secret_client == secret_server


def sign_result(message: bytes):
    with oqs.Signature("ML-DSA-65") as signer:
        public_key = signer.generate_keypair()
        return public_key, signer.sign(message)


def checksum(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()
