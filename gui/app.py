
import sys
import queue
import threading
import tkinter as tk
import platform

from pathlib import Path
from tkinter import ttk, messagebox
from cryptography.hazmat.primitives import serialization

# --------------------------------------------------
# PROJECT CONFIGURATION
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from core.networking import MessagingNetwork
from encryption.symmetric import SymmetricEncryption
from encryption.asymmetric import AsymmetricEncryption
from encryption.key_manager import KeyManager

PORT = 5000

DEVICE_NAME = platform.node() or platform.system()
DEFAULT_DESTINATION = "127.0.0.1"

KEY_DIR = BASE_DIR / "keys"
AES_KEY_FILE = KEY_DIR / "aes_key.bin"
PRIVATE_KEY_FILE = KEY_DIR / "private_key.pem"
PEER_PUBLIC_KEY_FILE = KEY_DIR / "peer_public_key.pem"

ENCRYPTION_OPTIONS = [
    "Plaintext",
    "AES-256-GCM",
    "RSA Direct",
    "RSA Hybrid"
]

MODE_NAMES = {
    "plaintext": "Plaintext",
    "aes": "AES-256-GCM",
    "rsa_direct": "RSA Direct",
    "rsa_hybrid": "RSA Hybrid"
}


# --------------------------------------------------
# MAIN APPLICATION
# --------------------------------------------------

class SecureMessagingGUI:

    def __init__(self, root):

        self.root = root
        self.root.title("Secure Messaging System")
        self.root.geometry("1100x780")
        self.root.minsize(850, 600)

        self.events = queue.Queue()
        self.messages = []
        self.network = None

        self.decrypt_mode = tk.StringVar(value="automatic")
        self.encryption_mode = tk.StringVar(
            value="AES-256-GCM"
        )
        self.decryption_method = tk.StringVar(
            value="AES-256-GCM"
        )

        self.destination = tk.StringVar(
            value=DEFAULT_DESTINATION
        )

        # Key file locations are stored internally.
        # They are not displayed in the GUI.
        self.key_paths = {
            "aes": AES_KEY_FILE,
            "private": PRIVATE_KEY_FILE,
            "public": PEER_PUBLIC_KEY_FILE
        }

        self.ensure_keys()

        self.create_interface()
        self.start_network()

        self.root.after(150, self.process_events)

        self.root.protocol(
            "WM_DELETE_WINDOW",
            self.close_application
        )

    # --------------------------------------------------
    # INTERFACE
    # --------------------------------------------------

    def create_interface(self):

        self.root.configure(bg="#111827")

        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Treeview",
            background="#1f2937",
            foreground="white",
            fieldbackground="#1f2937",
            rowheight=28
        )

        style.configure(
            "Treeview.Heading",
            background="#374151",
            foreground="white"
        )

        # HEADER

        header = tk.Frame(
            self.root,
            bg="#172554",
            padx=18,
            pady=15
        )
        header.pack(fill="x")

        tk.Label(
            header,
            text="SECURE MESSAGING SYSTEM",
            font=("Segoe UI", 19, "bold"),
            fg="white",
            bg="#172554"
        ).pack(side="left")

        self.status_label = tk.Label(
            header,
            text=f"{DEVICE_NAME} | Starting...",
            font=("Segoe UI", 10),
            fg="#facc15",
            bg="#172554"
        )
        self.status_label.pack(side="right")

        # SCROLLABLE CONTENT

        container = tk.Frame(
            self.root,
            bg="#111827"
        )
        container.pack(fill="both", expand=True)

        self.canvas = tk.Canvas(
            container,
            bg="#111827",
            highlightthickness=0
        )

        self.scrollbar = ttk.Scrollbar(
            container,
            orient="vertical",
            command=self.canvas.yview
        )

        self.body = tk.Frame(
            self.canvas,
            bg="#111827",
            padx=15,
            pady=12
        )

        self.body.bind(
            "<Configure>",
            lambda event: self.canvas.configure(
                scrollregion=self.canvas.bbox("all")
            )
        )

        self.canvas_window = self.canvas.create_window(
            (0, 0),
            window=self.body,
            anchor="nw"
        )

        self.canvas.configure(
            yscrollcommand=self.scrollbar.set
        )

        self.canvas.bind(
            "<Configure>",
            lambda event: self.canvas.itemconfigure(
                self.canvas_window,
                width=event.width
            )
        )

        self.canvas.pack(
            side="left",
            fill="both",
            expand=True
        )

        self.scrollbar.pack(
            side="right",
            fill="y"
        )

        self.canvas.bind_all(
            "<MouseWheel>",
            self.scroll_content
        )
        self.canvas.bind_all(
            "<Button-4>",
            self.scroll_linux_up
        )
        self.canvas.bind_all(
            "<Button-5>",
            self.scroll_linux_down
        )

        # CONNECTION

        connection = tk.LabelFrame(
            self.body,
            text=" CONNECTION ",
            fg="white",
            bg="#1f2937",
            padx=10,
            pady=10
        )
        connection.pack(fill="x", pady=(0, 10))

        tk.Label(
            connection,
            text="Recipient IP:",
            fg="white",
            bg="#1f2937"
        ).pack(side="left")

        tk.Entry(
            connection,
            textvariable=self.destination,
            width=22
        ).pack(side="left", padx=8)

        tk.Label(
            connection,
            text=f"Local device: {DEVICE_NAME}",
            fg="#93c5fd",
            bg="#1f2937"
        ).pack(side="right")

        # MESSAGE HISTORY

        history_frame = tk.LabelFrame(
            self.body,
            text=" MESSAGE HISTORY ",
            fg="white",
            bg="#1f2937",
            padx=10,
            pady=10
        )
        history_frame.pack(
            fill="both",
            expand=True,
            pady=(0, 10)
        )

        self.history = ttk.Treeview(
            history_frame,
            columns=(
                "direction",
                "sender",
                "mode",
                "status"
            ),
            show="headings",
            height=6
        )

        for column, heading in [
            ("direction", "Direction"),
            ("sender", "Sender"),
            ("mode", "Encryption"),
            ("status", "Message status")
        ]:
            self.history.heading(
                column,
                text=heading
            )

        self.history.column("direction", width=100)
        self.history.column("sender", width=130)
        self.history.column("mode", width=160)
        self.history.column("status", width=200)

        self.history.pack(
            fill="both",
            expand=True
        )

        self.history.bind(
            "<<TreeviewSelect>>",
            self.show_selected_message
        )

        # SEND MESSAGE

        sending = tk.LabelFrame(
            self.body,
            text=" SEND MESSAGE ",
            fg="white",
            bg="#1f2937",
            padx=10,
            pady=10
        )
        sending.pack(fill="x", pady=(0, 10))

        tk.Label(
            sending,
            text="Encryption method:",
            fg="white",
            bg="#1f2937"
        ).grid(
            row=0,
            column=0,
            sticky="w"
        )

        ttk.Combobox(
            sending,
            textvariable=self.encryption_mode,
            values=ENCRYPTION_OPTIONS,
            state="readonly",
            width=20
        ).grid(
            row=0,
            column=1,
            padx=8,
            sticky="w"
        )

        self.message_input = tk.Text(
            sending,
            height=3,
            bg="#030712",
            fg="white",
            insertbackground="white",
            wrap="word"
        )
        self.message_input.grid(
            row=1,
            column=0,
            columnspan=3,
            sticky="ew",
            pady=8
        )

        tk.Button(
            sending,
            text="SEND MESSAGE",
            command=self.send_message,
            bg="#2563eb",
            fg="white",
            padx=18,
            pady=7
        ).grid(
            row=2,
            column=0,
            sticky="w"
        )

        sending.columnconfigure(2, weight=1)

        # DECRYPTION CONTROLS

        decryption = tk.LabelFrame(
            self.body,
            text=" RECEIVER DECRYPTION CONTROLS ",
            fg="white",
            bg="#1f2937",
            padx=10,
            pady=10
        )
        decryption.pack(fill="x")

        tk.Radiobutton(
            decryption,
            text="Manual decryption",
            variable=self.decrypt_mode,
            value="manual",
            fg="white",
            bg="#1f2937",
            selectcolor="#374151"
        ).grid(
            row=0,
            column=0,
            sticky="w"
        )

        tk.Radiobutton(
            decryption,
            text="Automatic decryption",
            variable=self.decrypt_mode,
            value="automatic",
            fg="white",
            bg="#1f2937",
            selectcolor="#374151"
        ).grid(
            row=0,
            column=1,
            sticky="w"
        )

        tk.Label(
            decryption,
            text="Decryption method:",
            fg="white",
            bg="#1f2937"
        ).grid(
            row=1,
            column=0,
            sticky="w",
            pady=8
        )

        ttk.Combobox(
            decryption,
            textvariable=self.decryption_method,
            values=ENCRYPTION_OPTIONS,
            state="readonly",
            width=20
        ).grid(
            row=1,
            column=1,
            sticky="w"
        )

        tk.Button(
            decryption,
            text="DECRYPT SELECTED MESSAGE",
            command=self.decrypt_selected,
            bg="#15803d",
            fg="white",
            padx=15,
            pady=7
        ).grid(
            row=2,
            column=0,
            columnspan=2,
            sticky="w",
            pady=10
        )

        self.decrypted_output = tk.Text(
            decryption,
            height=3,
            bg="#030712",
            fg="#86efac",
            insertbackground="white",
            wrap="word"
        )
        tk.Label(
            decryption,
            text="Decrypted message:",
            fg="#86efac",
            bg="#1f2937"
        ).grid(row=3, column=0, sticky="w", pady=(8, 3))
        self.decrypted_output.grid(row=4, column=0, columnspan=3, sticky="ew")

        decryption.columnconfigure(1, weight=1)

    # --------------------------------------------------
    # --------------------------------------------------
    # KEY LOADING
    # --------------------------------------------------

    def ensure_keys(self):
        KEY_DIR.mkdir(parents=True, exist_ok=True)
        if not AES_KEY_FILE.exists():
            AES_KEY_FILE.write_bytes(SymmetricEncryption.generate_key())
        manager = KeyManager(KEY_DIR)
        if not manager.private_path.exists() or not manager.public_path.exists():
            manager.generate_keys()
        if not PEER_PUBLIC_KEY_FILE.exists():
            PEER_PUBLIC_KEY_FILE.write_bytes(manager.public_path.read_bytes())

    def get_aes_key(self):

        path = self.key_paths["aes"]

        if not path.is_file():
            raise FileNotFoundError(
                "Automatic AES key is missing. Restart the application to create it."
            )

        return path.read_bytes()

    def get_private_key(self):

        path = self.key_paths["private"]
        if not path.is_file():
            raise FileNotFoundError("Automatic RSA private key is missing.")
        key_data = path.read_bytes()

        key = serialization.load_pem_private_key(
            key_data,
            password=None
        )

        if not isinstance(key, rsa.RSAPrivateKey):
            raise ValueError("The loaded private key is not RSA.")

        return key

    def get_public_key(self):

        path = self.key_paths["public"]
        if not path.is_file():
            raise FileNotFoundError("Recipient public key is missing.")
        key_data = path.read_bytes()

        key = serialization.load_pem_public_key(key_data)

        if not isinstance(key, rsa.RSAPublicKey):
            raise ValueError("The loaded public key is not RSA.")

        return key

    # --------------------------------------------------
    # SCROLLING
    # --------------------------------------------------

    def scroll_content(self, event):

        if event.delta > 0:
            self.canvas.yview_scroll(-3, "units")
        elif event.delta < 0:
            self.canvas.yview_scroll(3, "units")

    def scroll_linux_up(self, event):
        self.canvas.yview_scroll(-3, "units")

    def scroll_linux_down(self, event):
        self.canvas.yview_scroll(3, "units")

    # --------------------------------------------------
    # NETWORK
    # --------------------------------------------------

    def start_network(self):

        self.network = MessagingNetwork(
            host="0.0.0.0",
            port=PORT,
            message_handler=self.receive_message
        )

        try:

            self.network.start_server()

            self.status_label.config(
                text=f"{DEVICE_NAME} | Listening on port {PORT}",
                fg="#86efac"
            )

        except OSError as error:

            self.status_label.config(
                text="Network startup failed",
                fg="#f87171"
            )

            messagebox.showerror(
                "Network error",
                str(error)
            )

    def receive_message(self, message, address):

        self.events.put(
            ("incoming", message, address)
        )

    # --------------------------------------------------
    # EVENT PROCESSING
    # --------------------------------------------------

    def process_events(self):

        while True:

            try:
                event = self.events.get_nowait()

            except queue.Empty:
                break

            event_type = event[0]

            if event_type == "incoming":

                self.add_incoming_message(
                    event[1],
                    event[2]
                )

            elif event_type == "sent":

                self.status_label.config(
                    text="Message delivered",
                    fg="#86efac"
                )

                self.add_outgoing_message(event[1])

            elif event_type == "send_error":

                self.status_label.config(
                    text="Message delivery failed",
                    fg="#f87171"
                )

                messagebox.showerror(
                    "Sending error",
                    event[1]
                )

        self.root.after(
            150,
            self.process_events
        )

    # --------------------------------------------------
    # MESSAGE HISTORY
    # --------------------------------------------------

    def add_incoming_message(self, message, address):

        record = {
            "direction": "Incoming",
            "sender": message.get("sender", "Unknown"),
            "sender_ip": address[0],
            "mode": message.get("mode"),
            "payload": message.get("payload"),
            "decrypted": None,
            "status": "Encrypted - awaiting decryption"
        }

        self.messages.append(record)
        self.refresh_history()

        index = len(self.messages) - 1

        self.history.selection_set(str(index))
        self.history.focus(str(index))

        self.show_record(record)

        if self.decrypt_mode.get() == "automatic":
            self.decrypt_record(record)

    def add_outgoing_message(self, record):

        self.messages.append(record)
        self.refresh_history()

    def refresh_history(self):

        self.history.delete(
            *self.history.get_children()
        )

        for index, record in enumerate(self.messages):

            self.history.insert(
                "",
                "end",
                iid=str(index),
                values=(
                    record["direction"],
                    record["sender"],
                    MODE_NAMES.get(
                        record["mode"],
                        record["mode"]
                    ),
                    record["status"]
                )
            )

    def show_selected_message(self, event=None):

        selected = self.history.selection()

        if not selected:
            return

        index = int(selected[0])

        self.show_record(
            self.messages[index]
        )

    def show_record(self, record):
        self.decrypted_output.delete(
            "1.0",
            "end"
        )

        if record["decrypted"] is not None:
            self.decrypted_output.insert(
                "end",
                record["decrypted"]
            )

        mode_name = MODE_NAMES.get(record["mode"], "AES-256-GCM")
        self.decryption_method.set(mode_name)

    # --------------------------------------------------
    # SEND MESSAGE
    # --------------------------------------------------

    def send_message(self):

        destination = self.destination.get().strip()

        plaintext = self.message_input.get(
            "1.0",
            "end"
        ).strip()

        if not destination or not plaintext:

            messagebox.showwarning(
                "Missing information",
                "Enter a recipient IP and message."
            )
            return

        selected_mode = self.encryption_mode.get()

        try:

            if selected_mode == "Plaintext":

                mode = "plaintext"
                payload = plaintext

            elif selected_mode == "AES-256-GCM":

                key = self.get_aes_key()

                encryption = SymmetricEncryption(key)

                mode = "aes"
                payload = encryption.encrypt(plaintext)

            elif selected_mode == "RSA Direct":

                public_key = self.get_public_key()

                mode = "rsa_direct"

                payload = AsymmetricEncryption.encrypt_direct(
                    plaintext,
                    public_key
                )

            elif selected_mode == "RSA Hybrid":

                public_key = self.get_public_key()

                mode = "rsa_hybrid"

                payload = AsymmetricEncryption.encrypt(
                    plaintext,
                    public_key
                )

            else:
                raise ValueError("Invalid encryption method.")

        except Exception as error:

            messagebox.showerror(
                "Encryption error",
                str(error)
            )
            return

        message = {
            "sender": DEVICE_NAME,
            "mode": mode,
            "payload": payload
        }

        outgoing_record = {
            "direction": "Outgoing",
            "sender": DEVICE_NAME,
            "sender_ip": "Local device",
            "mode": mode,
            "payload": payload,
            "decrypted": None,
            "status": "Sending"
        }

        self.message_input.delete(
            "1.0",
            "end"
        )

        threading.Thread(
            target=self.send_worker,
            args=(
                destination,
                message,
                outgoing_record
            ),
            daemon=True
        ).start()

    def send_worker(self, destination, message, record):

        try:

            response = self.network.send_message(
                destination,
                message
            )

            if response != "OK":
                raise ConnectionError(
                    f"Unexpected recipient response: {response}"
                )

            record["status"] = "Delivered"

            self.events.put(
                ("sent", record)
            )

        except Exception as error:

            self.events.put(
                ("send_error", str(error))
            )

    # --------------------------------------------------
    # DECRYPTION
    # --------------------------------------------------

    def decrypt_selected(self):

        selected = self.history.selection()

        if not selected:

            messagebox.showwarning(
                "No message selected",
                "Select an incoming message first."
            )
            return

        record = self.messages[int(selected[0])]

        if record["direction"] != "Incoming":

            messagebox.showwarning(
                "Invalid selection",
                "Select an incoming message."
            )
            return

        self.decrypt_record(record)

    def decrypt_record(self, record):

        method = self.decryption_method.get()
        message_mode = record["mode"]

        try:

            if method == "Plaintext":

                if message_mode != "plaintext":
                    raise ValueError(
                        "This message was not sent as plaintext."
                    )

                plaintext = record["payload"]

            elif method == "AES-256-GCM":

                if message_mode != "aes":
                    raise ValueError(
                        "This message was not encrypted using AES-256-GCM."
                    )

                key = self.get_aes_key()

                encryption = SymmetricEncryption(key)

                plaintext = encryption.decrypt(
                    record["payload"]
                )

            elif method == "RSA Direct":

                if message_mode != "rsa_direct":
                    raise ValueError(
                        "This message was not encrypted using RSA Direct."
                    )

                private_key = self.get_private_key()

                plaintext = AsymmetricEncryption.decrypt_direct(
                    record["payload"],
                    private_key
                )

            elif method == "RSA Hybrid":

                if message_mode != "rsa_hybrid":
                    raise ValueError(
                        "This message was not encrypted using RSA Hybrid."
                    )

                private_key = self.get_private_key()

                plaintext = AsymmetricEncryption.decrypt(
                    record["payload"],
                    private_key
                )

            else:
                raise ValueError("Unknown decryption method.")

            record["decrypted"] = plaintext
            record["status"] = "Successfully decrypted"

            # Refresh both message details and recovered plaintext.
            self.show_record(record)

            self.refresh_history()

            self.status_label.config(
                text="Message decrypted successfully",
                fg="#86efac"
            )

        except Exception as error:

            record["status"] = "Decryption failed"

            self.refresh_history()

            self.status_label.config(
                text="Decryption failed",
                fg="#f87171"
            )

            messagebox.showerror(
                "Decryption error",
                str(error)
            )

    # --------------------------------------------------
    # CLOSE APPLICATION
    # --------------------------------------------------

    def close_application(self):

        if self.network:
            self.network.stop()

        self.root.destroy()


# --------------------------------------------------
# START APPLICATION
# --------------------------------------------------

if __name__ == "__main__":

    KEY_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    root = tk.Tk()

    app = SecureMessagingGUI(root)

    root.mainloop()
