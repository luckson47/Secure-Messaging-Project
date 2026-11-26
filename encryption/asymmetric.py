
import base64

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes


class AsymmetricEncryption:

    # ==================================================
    # DIRECT RSA ENCRYPTION (ASYMMETRIC)
    # ==================================================

    @staticmethod
    def encrypt_direct(plaintext, recipient_public_key):

        plaintext_bytes = plaintext.encode("utf-8")

        # Calculate the maximum plaintext size supported by RSA-OAEP
        key_bytes = recipient_public_key.key_size // 8
        hash_length = 32  # SHA-256 produces 32 bytes

        max_length = key_bytes - (2 * hash_length) - 2

        if len(plaintext_bytes) > max_length:
            raise ValueError(
                f"Message is too long for direct RSA encryption. "
                f"Maximum size: {max_length} bytes. "
                f"Use RSA Hybrid for longer messages."
            )

        ciphertext = recipient_public_key.encrypt(
            plaintext_bytes,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        return {
            "ciphertext": base64.b64encode(
                ciphertext
            ).decode("utf-8")
        }

    @staticmethod
    def decrypt_direct(encrypted_data, recipient_private_key):

        ciphertext = base64.b64decode(
            encrypted_data["ciphertext"]
        )

        plaintext = recipient_private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        return plaintext.decode("utf-8")

    # ==================================================
    # RSA HYBRID ENCRYPTION
    # ==================================================

    @staticmethod
    def encrypt(plaintext, recipient_public_key):

        import os

        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        # Generate a temporary AES-256 session key
        session_key = AESGCM.generate_key(bit_length=256)

        # Encrypt the message using AES-GCM
        nonce = os.urandom(12)

        ciphertext = AESGCM(session_key).encrypt(
            nonce,
            plaintext.encode("utf-8"),
            None
        )

        # Encrypt the AES session key using RSA
        encrypted_key = recipient_public_key.encrypt(
            session_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        return {
            "encrypted_key": base64.b64encode(
                encrypted_key
            ).decode("utf-8"),

            "nonce": base64.b64encode(
                nonce
            ).decode("utf-8"),

            "ciphertext": base64.b64encode(
                ciphertext
            ).decode("utf-8")
        }

    @staticmethod
    def decrypt(encrypted_data, recipient_private_key):

        import base64

        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        # Recover AES session key using RSA private key
        encrypted_key = base64.b64decode(
            encrypted_data["encrypted_key"]
        )

        session_key = recipient_private_key.decrypt(
            encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        # Decrypt the actual message using AES-GCM
        nonce = base64.b64decode(
            encrypted_data["nonce"]
        )

        ciphertext = base64.b64decode(
            encrypted_data["ciphertext"]
        )

        plaintext = AESGCM(session_key).decrypt(
            nonce,
            ciphertext,
            None
        )

        return plaintext.decode("utf-8")
