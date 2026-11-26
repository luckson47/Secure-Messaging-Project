
import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class SymmetricEncryption:

    def __init__(self, key):
        if len(key) != 32:
            raise ValueError("AES-256 requires a 32-byte key")

        self.aes = AESGCM(key)

    @staticmethod
    def generate_key():
        return AESGCM.generate_key(bit_length=256)

    def encrypt(self, plaintext):
        nonce = os.urandom(12)

        ciphertext = self.aes.encrypt(
            nonce,
            plaintext.encode("utf-8"),
            None
        )

        return {
            "nonce": base64.b64encode(nonce).decode("utf-8"),
            "ciphertext": base64.b64encode(ciphertext).decode("utf-8")
        }

    def decrypt(self, encrypted_data):
        nonce = base64.b64decode(encrypted_data["nonce"])
        ciphertext = base64.b64decode(encrypted_data["ciphertext"])

        plaintext = self.aes.decrypt(
            nonce,
            ciphertext,
            None
        )

        return plaintext.decode("utf-8")
