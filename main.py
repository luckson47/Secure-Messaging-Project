
import json
from pathlib import Path

from core.networking import MessagingNetwork
from encryption.symmetric import SymmetricEncryption
from encryption.asymmetric import AsymmetricEncryption
from encryption.key_manager import KeyManager


# Application configuration
PORT = 5000
DEVICE_NAME = "Windows"

KEY_DIR = Path("keys")
AES_KEY_FILE = KEY_DIR / "aes_key.bin"
PEER_PUBLIC_KEY_FILE = KEY_DIR / "peer_public_key.pem"


def load_aes():
    if not AES_KEY_FILE.exists():
        raise FileNotFoundError(
            "Shared AES key not found: keys/aes_key.bin"
        )

    return SymmetricEncryption(AES_KEY_FILE.read_bytes())


def handle_incoming(message, address):
    """Process incoming messages and decrypt when necessary."""

    mode = message.get("mode")
    sender = message.get("sender", "Unknown")
    payload = message.get("payload")

    print("\n\n========== INCOMING MESSAGE ==========")
    print(f"Sender: {sender}")
    print(f"Sender IP: {address[0]}")
    print(f"Encryption: {mode}")

    try:
        if mode == "plaintext":
            plaintext = payload

        elif mode == "aes":
            encryption = load_aes()
            plaintext = encryption.decrypt(payload)

        elif mode == "rsa_hybrid":
            manager = KeyManager()
            private_key = manager.load_private_key()

            plaintext = AsymmetricEncryption.decrypt(
                payload,
                private_key
            )

        else:
            print("Unknown encryption method.")
            return

        print(f"Message: {plaintext}")

    except Exception as error:
        print(f"Unable to decrypt message: {error}")

    print("======================================")
    print("You can now reply using the menu.\n")


def send_message(network):
    destination = input("Enter recipient IP address: ").strip()

    print("\nSELECT ENCRYPTION METHOD")
    print("1. Plaintext")
    print("2. AES-256-GCM")
    print("3. RSA Hybrid Encryption")

    choice = input("Select method: ").strip()

    plaintext = input("\nEnter your message: ")

    if choice == "1":
        mode = "plaintext"
        payload = plaintext

    elif choice == "2":
        encryption = load_aes()
        mode = "aes"
        payload = encryption.encrypt(plaintext)

    elif choice == "3":
        if not PEER_PUBLIC_KEY_FILE.exists():
            print("Recipient public key not found.")
            print("Expected file: keys/peer_public_key.pem")
            return

        
        # Load the recipient's public key, not our own.
        from cryptography.hazmat.primitives import serialization

        recipient_public_key = serialization.load_pem_public_key(
            PEER_PUBLIC_KEY_FILE.read_bytes()
        )

        mode = "rsa_hybrid"
        payload = AsymmetricEncryption.encrypt(
            plaintext,
            recipient_public_key
        )

    else:
        print("Invalid encryption option.")
        return

    message = {
        "sender": DEVICE_NAME,
        "mode": mode,
        "payload": payload
    }

    try:
        response = network.send_message(
            destination,
            message
        )

        if response == "OK":
            print("\nMessage delivered to the recipient's application.")

    except Exception as error:
        print(f"\nMessage sending failed: {error}")


def main():

    KEY_DIR.mkdir(exist_ok=True)

    manager = KeyManager()

    if not manager.private_path.exists() or not manager.public_path.exists():
        print("Generating this computer's RSA key pair...")
        manager.generate_keys()

    network = MessagingNetwork(
        host="0.0.0.0",
        port=PORT,
        message_handler=handle_incoming
    )

    try:
        network.start_server()

    except OSError as error:
        print(f"Unable to start network service: {error}")
        return

    print("\n======================================")
    print("       SECURE MESSAGING SYSTEM")
    print("======================================")
    print(f"Device: {DEVICE_NAME}")
    print(f"Listening port: {PORT}")

    while True:
        print("\nMAIN MENU")
        print("1. Send a message")
        print("2. View application information")
        print("3. Exit")

        choice = input("\nChoose an option: ").strip()

        if choice == "1":
            send_message(network)

        elif choice == "2":
            print("\nDevice:", DEVICE_NAME)
            print("Port:", PORT)
            print("AES key available:", AES_KEY_FILE.exists())
            print("Peer public key available:", PEER_PUBLIC_KEY_FILE.exists())

        elif choice == "3":
            network.stop()
            print("Exiting Secure Messaging System.")
            break

        else:
            print("Invalid selection.")


if __name__ == "__main__":
    main()
