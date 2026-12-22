# Secure Messaging Project

A small Python desktop and command-line messaging application. It sends messages over TCP (port `5000`) and supports plaintext, AES-256-GCM, RSA Direct, and RSA Hybrid encryption in the GUI.

## Requirements

- Python 3.10 or newer
- Tkinter (on Ubuntu, install it with `sudo apt install python3-tk` if it is missing)
- The Python package listed in `requirements.txt`

## Install

Clone the repository and enter the project directory:

```bash
git clone https://github.com/luckson47/Secure-Messaging-Project.git
cd Secure-Messaging-Project
```

Create and activate a virtual environment, then install the Python dependency:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

On Ubuntu, install the system Tkinter package if needed:

```bash
sudo apt update
sudo apt install python3-tk
```

## Run

Start the graphical application:

```bash
python gui/app.py
```

Or start the command-line application:

```bash
python main.py
```

The application creates local keys in `keys/` when it first starts. Those files are intentionally excluded from Git.

## Connect two computers

Run the application on both computers. In the GUI, enter the recipient computer's reachable IP address; `127.0.0.1` only points to the same computer. Allow inbound TCP port `5000` through the recipient's firewall and make sure both computers can reach each other on the network.

Key setup is local to each installation, so machines cannot decrypt each other's encrypted messages until they share the required key material:

- **RSA Hybrid (recommended):** securely give the sender a copy of the recipient's `keys/public_key.pem`, saved as the sender's `keys/peer_public_key.pem`. Keep `private_key.pem` private. The GUI creates a local peer public key as a first-run fallback, which is only suitable for sending to the same installation until replaced with the recipient's public key.
- **AES-256-GCM:** securely provision the same `keys/aes_key.bin` to both computers. Each machine otherwise creates a different AES key.
- **Plaintext:** requires no keys and provides no confidentiality.

Transfer key files only over a trusted, secure channel. Never commit files from `keys/` or share a private key.

## Project layout

```text
core/networking.py          TCP message transport
encryption/                 AES and RSA encryption helpers and key manager
gui/app.py                  Tkinter graphical application
main.py                     Command-line application
requirements.txt            Python dependencies
```
