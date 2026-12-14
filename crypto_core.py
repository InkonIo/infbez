# Python 3.10+ · библиотека cryptography · крипто-ядро гибридного шифрования (без сети)
# схема: случайный AES-256-GCM ключ на сообщение, ключ запечатывается RSA-2048-OAEP(SHA-256) получателя
from __future__ import annotations

import base64
import hashlib
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
NONCE_LEN = 12
TAG_LEN = 16


class DecryptionError(Exception):
    """Ключ не подошёл или данные изменены: сообщение читать нельзя."""


@dataclass(frozen=True)
class Packet:
    sender: str
    receiver: str
    enc_key: bytes      # AES-ключ, зашифрованный публичным RSA-ключом получателя
    nonce: bytes
    ciphertext: bytes
    tag: bytes          # GCM-тег: проверка целостности

    def to_wire(self) -> dict:
        b = lambda x: base64.b64encode(x).decode()
        return {"from": self.sender, "to": self.receiver, "key": b(self.enc_key),
                "nonce": b(self.nonce), "ct": b(self.ciphertext), "tag": b(self.tag)}

    @staticmethod
    def from_wire(d: dict) -> "Packet":
        u = lambda s: base64.b64decode(s, validate=True)
        return Packet(d["from"], d["to"], u(d["key"]), u(d["nonce"]), u(d["ct"]), u(d["tag"]))


def generate_keypair() -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private, private.public_key()


def public_der(public: rsa.RSAPublicKey) -> bytes:
    return public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def load_public_der(der: bytes) -> rsa.RSAPublicKey:
    key = serialization.load_der_public_key(der)
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("ожидался RSA-ключ")
    return key


def fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()[:16]


def _aad(sender: str, receiver: str) -> bytes:
    # имена идут в проверяемые данные: сервер не сможет незаметно переадресовать пакет
    return f"{sender}>{receiver}".encode()


def encrypt_message(text: str, sender: str, receiver: str, receiver_public: rsa.RSAPublicKey) -> Packet:
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_LEN)
    sealed = AESGCM(aes_key).encrypt(nonce, text.encode("utf-8"), _aad(sender, receiver))
    ciphertext, tag = sealed[:-TAG_LEN], sealed[-TAG_LEN:]
    enc_key = receiver_public.encrypt(aes_key, OAEP)
    return Packet(sender, receiver, enc_key, nonce, ciphertext, tag)


def decrypt_message(packet: Packet, receiver_private: rsa.RSAPrivateKey) -> str:
    try:
        aes_key = receiver_private.decrypt(packet.enc_key, OAEP)
        plain = AESGCM(aes_key).decrypt(packet.nonce, packet.ciphertext + packet.tag,
                                        _aad(packet.sender, packet.receiver))
        return plain.decode("utf-8")
    except (InvalidTag, ValueError, UnicodeDecodeError) as e:
        raise DecryptionError("проверка целостности или расшифровка ключа не прошла") from e
