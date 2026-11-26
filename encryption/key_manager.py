
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization


class KeyManager:

    def __init__(self, key_directory="keys"):
        self.key_directory = Path(key_directory)
        self.key_directory.mkdir(parents=True, exist_ok=True)

        self.private_path = self.key_directory / "private_key.pem"
        self.public_path = self.key_directory / "public_key.pem"

    def generate_keys(self):

        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=3072
        )

        public_key = private_key.public_key()

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        self.private_path.write_bytes(private_pem)
        self.public_path.write_bytes(public_pem)

        print("[KEYS] RSA key pair generated.")
        print(f"[KEYS] Private key: {self.private_path}")
        print(f"[KEYS] Public key: {self.public_path}")

    def load_private_key(self):

        return serialization.load_pem_private_key(
            self.private_path.read_bytes(),
            password=None
        )

    def load_public_key(self):

        return serialization.load_pem_public_key(
            self.public_path.read_bytes()
        )
