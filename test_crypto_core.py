# Python 3.10+ · unittest · запуск: python -m unittest -v
import unittest

from cryptography.hazmat.primitives.asymmetric import rsa

import crypto_core as cc
from crypto_core import DecryptionError, Packet

ALICE_PRIV, ALICE_PUB = cc.generate_keypair()
BOB_PRIV, BOB_PUB = cc.generate_keypair()


def flip(data: bytes, i: int = 0) -> bytes:
    b = bytearray(data)
    b[i] ^= 0x01
    return bytes(b)


class HybridTests(unittest.TestCase):
    def make(self, text="привет, Bob"):
        return cc.encrypt_message(text, "alice", "bob", BOB_PUB)

    def test_roundtrip_unicode(self):
        for text in ["hello", "привет, мир", "эмодзи 🔐", "x" * 500]:
            self.assertEqual(cc.decrypt_message(self.make(text), BOB_PRIV), text)

    def test_ciphertext_has_no_plaintext(self):
        p = self.make("секретное слово")
        blob = p.enc_key + p.nonce + p.ciphertext + p.tag
        self.assertNotIn("секретное".encode(), blob)

    def test_new_key_and_nonce_every_message(self):
        a, b = self.make("то же самое"), self.make("то же самое")
        self.assertNotEqual(a.nonce, b.nonce)
        self.assertNotEqual(a.ciphertext, b.ciphertext)
        self.assertNotEqual(a.enc_key, b.enc_key)

    def test_only_receiver_can_read(self):
        p = self.make()
        with self.assertRaises(DecryptionError):
            cc.decrypt_message(p, ALICE_PRIV)          # даже отправитель не может

    def test_tamper_ciphertext(self):
        p = self.make()
        bad = Packet(p.sender, p.receiver, p.enc_key, p.nonce, flip(p.ciphertext), p.tag)
        with self.assertRaises(DecryptionError):
            cc.decrypt_message(bad, BOB_PRIV)

    def test_tamper_tag(self):
        p = self.make()
        bad = Packet(p.sender, p.receiver, p.enc_key, p.nonce, p.ciphertext, flip(p.tag, 5))
        with self.assertRaises(DecryptionError):
            cc.decrypt_message(bad, BOB_PRIV)

    def test_tamper_nonce(self):
        p = self.make()
        bad = Packet(p.sender, p.receiver, p.enc_key, flip(p.nonce), p.ciphertext, p.tag)
        with self.assertRaises(DecryptionError):
            cc.decrypt_message(bad, BOB_PRIV)

    def test_tamper_wrapped_key(self):
        p = self.make()
        bad = Packet(p.sender, p.receiver, flip(p.enc_key, 10), p.nonce, p.ciphertext, p.tag)
        with self.assertRaises(DecryptionError):
            cc.decrypt_message(bad, BOB_PRIV)

    def test_relabelled_packet_rejected(self):
        # сервер подменил отправителя в заголовке: AAD не сойдётся
        p = self.make()
        bad = Packet("mallory", p.receiver, p.enc_key, p.nonce, p.ciphertext, p.tag)
        with self.assertRaises(DecryptionError):
            cc.decrypt_message(bad, BOB_PRIV)

    def test_wire_roundtrip(self):
        p = self.make("через json")
        self.assertEqual(cc.decrypt_message(Packet.from_wire(p.to_wire()), BOB_PRIV), "через json")

    def test_public_key_export_and_fingerprint(self):
        der = cc.public_der(BOB_PUB)
        self.assertEqual(cc.public_der(cc.load_public_der(der)), der)
        self.assertEqual(len(cc.fingerprint(der)), 16)


class WhyHybrid(unittest.TestCase):
    def test_rsa_alone_cannot_encrypt_long_messages(self):
        # RSA-2048 + OAEP-SHA256 шифрует максимум 190 байт: поэтому данные идут через AES
        BOB_PUB.encrypt(b"a" * 190, cc.OAEP)
        with self.assertRaises(ValueError):
            BOB_PUB.encrypt(b"a" * 191, cc.OAEP)

    def test_key_size(self):
        self.assertEqual(BOB_PUB.key_size, 2048)
        self.assertIsInstance(BOB_PUB, rsa.RSAPublicKey)


if __name__ == "__main__":
    unittest.main()
