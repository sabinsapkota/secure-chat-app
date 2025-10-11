"""
client.py
Secure Chat Application Client Component (RSA-based Implementation)
Contains the GUI, RSA key management, encryption/decryption, and client socket logic.
"""

import tkinter as tk
from tkinter import messagebox, scrolledtext, filedialog
import socket
import threading
import json
import sqlite3
import os
import base64
import hashlib
from datetime import datetime, timedelta
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import bcrypt
import time
import secrets  # Used for fallback TOTP secret generation
from validators import InputValidator
import logging
from logging.handlers import RotatingFileHandler

# Ensure logs directory exists
log_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
os.makedirs(log_dir, exist_ok=True)
log_file = os.path.join(log_dir, "client.log")

# Configure root logger
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        RotatingFileHandler(log_file, maxBytes=10 * 1024 * 1024, backupCount=5),
        logging.StreamHandler(),
    ],
)
logger = logging.getLogger("SecureChatServer")
logger.info("Logging initialized, writing to %s", log_file)


# Check for required libraries
try:
    import pyotp

    PYOTP_AVAILABLE = True
except ImportError:
    PYOTP_AVAILABLE = False

try:
    import qrcode
    from PIL import Image, ImageTk

    QR_AVAILABLE = True
except ImportError:
    QR_AVAILABLE = False


# ==================== DATABASE MANAGER (Client-side functions only) ====================
class DatabaseManager:
    def __init__(self, db_name="secure_chat.db"):
        self.db_name = db_name
        self.init_database()

    def init_database(self):
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
            except:
                pass
            cursor = conn.cursor()

            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    rsa_public_key TEXT NOT NULL,
                    role TEXT DEFAULT 'user',
                    totp_secret TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )

            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sender TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    encrypted_message TEXT NOT NULL,
                    encrypted_aes_key TEXT,
                    encrypted_aes_key_sender TEXT,
                    ephemeral BOOLEAN DEFAULT 0,
                    expiry_timestamp TIMESTAMP,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    is_read BOOLEAN DEFAULT 0
                )
                """
            )

            conn.commit()
            self.migrate_schema(conn, cursor)
            conn.close()
        except Exception as e:
            print(f"Database init error: {e}")

    def migrate_schema(self, conn, cursor):
        try:
            cursor.execute("PRAGMA table_info(users)")
            columns = [row[1] for row in cursor.fetchall()]

            if "role" not in columns:
                cursor.execute("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'user'")
                conn.commit()

            if "totp_secret" not in columns:
                cursor.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT")
                conn.commit()

            if "rsa_public_key" not in columns and "dh_public_key" in columns:
                cursor.execute(
                    "ALTER TABLE users RENAME COLUMN dh_public_key TO rsa_public_key"
                )
                conn.commit()

            cursor.execute("PRAGMA table_info(messages)")
            columns = [row[1] for row in cursor.fetchall()]

            if "ephemeral" not in columns:
                cursor.execute(
                    "ALTER TABLE messages ADD COLUMN ephemeral BOOLEAN DEFAULT 0"
                )
                conn.commit()

            if "expiry_timestamp" not in columns:
                cursor.execute(
                    "ALTER TABLE messages ADD COLUMN expiry_timestamp TIMESTAMP"
                )
                conn.commit()

            if "encrypted_aes_key_sender" not in columns:
                cursor.execute(
                    "ALTER TABLE messages ADD COLUMN encrypted_aes_key_sender TEXT"
                )
                conn.commit()
        except Exception as e:
            print(f"Migration error: {e}")

    def register_user(
        self, username, password, rsa_public_key, role="user", totp_secret=None
    ):
        conn = sqlite3.connect(self.db_name)
        try:
            conn.execute("PRAGMA key = 'secure_chat_key';")
        except:
            pass
        cursor = conn.cursor()

        password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())

        try:
            cursor.execute(
                """
                INSERT INTO users (username, password_hash, rsa_public_key, role, totp_secret)
                VALUES (?, ?, ?, ?, ?)
                """,
                (username, password_hash, rsa_public_key, role, totp_secret),
            )
            conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False
        finally:
            conn.close()

    def authenticate_user(self, username, password, totp_code=None):
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
            except:
                pass
            cursor = conn.cursor()

            cursor.execute(
                "SELECT password_hash, role, totp_secret FROM users WHERE username = ?",
                (username,),
            )
            result = cursor.fetchone()
            conn.close()

            if not result or not bcrypt.checkpw(password.encode(), result[0]):
                return False, None

            role = result[1] if len(result) > 1 and result[1] else "user"
            totp_secret = result[2] if len(result) > 2 and result[2] else None

            # Verify 2FA if enabled and pyotp is available (Client must do this)
            if totp_secret and PYOTP_AVAILABLE:
                if not totp_code:
                    return False, None
                totp = pyotp.TOTP(totp_secret)
                if not totp.verify(totp_code, valid_window=1):
                    return False, None

            return True, role
        except Exception as e:
            logger.warning(f"Authentication failed for username: {username}")
            return False, None

    def get_rsa_public_key(self, username):
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
            except:
                pass
            cursor = conn.cursor()

            cursor.execute(
                "SELECT rsa_public_key FROM users WHERE username = ?", (username,)
            )
            result = cursor.fetchone()
            conn.close()

            return result[0] if result else None
        except Exception as e:
            return None

    def get_all_users(self):
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
            except:
                pass
            cursor = conn.cursor()

            cursor.execute("SELECT username FROM users")
            users = [row[0] for row in cursor.fetchall()]
            conn.close()

            return users
        except Exception as e:
            return []

    def get_messages(self, username):
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
            except:
                pass
            cursor = conn.cursor()

            # Clean up expired messages
            cursor.execute(
                "DELETE FROM messages WHERE expiry_timestamp < CURRENT_TIMESTAMP"
            )
            conn.commit()

            cursor.execute(
                """
                SELECT id, sender, recipient, encrypted_message, encrypted_aes_key, encrypted_aes_key_sender, timestamp, 
                        COALESCE(ephemeral, 0) as ephemeral
                FROM messages
                WHERE sender = ? OR recipient = ?
                ORDER BY timestamp
                """,
                (username, username),
            )

            messages = cursor.fetchall()
            conn.close()

            return messages
        except Exception as e:
            return []

    def delete_message_by_id(self, message_id):
        """Used by client if needed to request local deletion - not used for server delete."""
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
            except:
                pass
            cursor = conn.cursor()
            cursor.execute("DELETE FROM messages WHERE id = ?", (message_id,))
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"Local delete error: {e}")


# ==================== ENCRYPTION MANAGER ====================
class EncryptionManager:

    @staticmethod
    def _get_key_path(username, key_type="private"):
        return f"{username}_{key_type}_rsa.pem"

    @staticmethod
    def generate_rsa_keys_for_registration(username):
        try:
            # Generate RSA Key Pair
            private_key = rsa.generate_private_key(
                public_exponent=65537, key_size=2048, backend=default_backend()
            )
            public_key = private_key.public_key()

            private_pem = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )

            public_pem = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )

            # Save Private Key Locally
            with open(EncryptionManager._get_key_path(username), "wb") as f:
                f.write(private_pem)

            return public_pem.decode(), private_key
        except Exception as e:
            print(f"RSA key generation error: {e}")
            return None, None

    @staticmethod
    def load_private_key(username):
        try:
            key_path = EncryptionManager._get_key_path(username)
            with open(key_path, "rb") as f:
                private_pem = f.read()

            private_key = serialization.load_pem_private_key(
                private_pem, password=None, backend=default_backend()
            )
            return private_key
        except FileNotFoundError:
            return None
        except Exception as e:
            print(f"Error loading private key: {e}")
            return None

    @staticmethod
    def encrypt_aes_key_with_rsa(aes_key, recipient_public_pem):
        try:
            recipient_public = serialization.load_pem_public_key(
                recipient_public_pem.encode(), backend=default_backend()
            )
            encrypted_aes_key = recipient_public.encrypt(
                aes_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
            return base64.b64encode(encrypted_aes_key).decode()
        except Exception as e:
            print(f"Encrypt AES key error: {e}")
            return None

    @staticmethod
    def decrypt_aes_key_with_rsa(encrypted_aes_key_b64, private_key):
        try:
            if not encrypted_aes_key_b64:
                return None
            encrypted_aes_key = base64.b64decode(encrypted_aes_key_b64)
            aes_key = private_key.decrypt(
                encrypted_aes_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
            return aes_key
        except Exception as e:
            print(f"Decrypt AES key error: {e}")
            return None

    @staticmethod
    def encrypt_message(message, aes_key):
        try:
            iv = os.urandom(16)
            cipher = Cipher(
                algorithms.AES(aes_key), modes.CFB(iv), backend=default_backend()
            )
            encryptor = cipher.encryptor()
            encrypted = encryptor.update(message.encode()) + encryptor.finalize()
            combined = iv + encrypted
            return base64.b64encode(combined).decode()
        except Exception as e:
            logger.error(f"Encryption error: {e}", exc_info=True)
            return None

    @staticmethod
    def decrypt_message(encrypted_message_b64, aes_key):
        try:
            if not encrypted_message_b64 or not aes_key:
                return None
            combined = base64.b64decode(encrypted_message_b64)
            iv = combined[:16]
            encrypted = combined[16:]
            cipher = Cipher(
                algorithms.AES(aes_key), modes.CFB(iv), backend=default_backend()
            )
            decryptor = cipher.decryptor()
            decrypted = decryptor.update(encrypted) + decryptor.finalize()
            return decrypted.decode()
        except Exception as e:
            return None  # Return None if decryption fails


# ==================== 2FA QR CODE WINDOW ====================
class TwoFactorSetupWindow:
    def __init__(self, parent, username, totp_secret):
        self.window = tk.Toplevel(parent)
        self.window.title("Setup Google Authenticator")
        self.window.geometry("400x550")
        self.window.resizable(False, False)
        self.window.grab_set()

        self.totp_secret = totp_secret
        self.username = username

        self.create_widgets()

    def create_widgets(self):
        title = tk.Label(
            self.window,
            text="Two-Factor Authentication Setup",
            font=("Arial", 14, "bold"),
        )
        title.pack(pady=15)

        if QR_AVAILABLE and PYOTP_AVAILABLE:
            instructions = tk.Label(
                self.window,
                text="Scan this QR code with Google Authenticator app:",
                font=("Arial", 10),
                wraplength=350,
            )
            instructions.pack(pady=5)

            try:
                qr_frame = tk.Frame(self.window)
                qr_frame.pack(pady=10)

                provisioning_uri = pyotp.totp.TOTP(self.totp_secret).provisioning_uri(
                    name=self.username, issuer_name="SecureChat"
                )

                qr = qrcode.QRCode(version=1, box_size=10, border=5)
                qr.add_data(provisioning_uri)
                qr.make(fit=True)

                qr_image = qr.make_image(fill_color="black", back_color="white")
                qr_image = qr_image.resize((250, 250))

                self.qr_photo = ImageTk.PhotoImage(qr_image)
                qr_label = tk.Label(qr_frame, image=self.qr_photo)
                qr_label.pack()
            except Exception as e:
                error_label = tk.Label(
                    self.window, text=f"QR Code generation failed: {str(e)}", fg="red"
                )
                error_label.pack(pady=10)
        else:
            warning = tk.Label(
                self.window,
                text="⚠️ QR Code display not available\n"
                "Install: pip install qrcode pillow pyotp",
                font=("Arial", 10),
                fg="orange",
                wraplength=350,
            )
            warning.pack(pady=20)

        manual_label = tk.Label(
            self.window,
            text="Enter this key manually in Google Authenticator:",
            font=("Arial", 9),
        )
        manual_label.pack(pady=(10, 5))

        secret_frame = tk.Frame(self.window)
        secret_frame.pack(pady=5)

        self.secret_entry = tk.Entry(
            secret_frame, width=30, font=("Courier", 10), justify="center"
        )
        self.secret_entry.insert(0, self.totp_secret)
        self.secret_entry.config(state="readonly")
        self.secret_entry.pack()

        copy_btn = tk.Button(
            self.window, text="Copy Secret Key", command=self.copy_to_clipboard
        )
        copy_btn.pack(pady=5)

        warning = tk.Label(
            self.window,
            text="⚠️ Save this secret key securely!\nYou'll need it to log in.",
            font=("Arial", 9),
            fg="red",
            wraplength=350,
        )
        warning.pack(pady=10)

        steps = tk.Label(
            self.window,
            text="Steps:\n"
            "1. Open Google Authenticator app\n"
            "2. Tap '+' to add an account\n"
            "3. Scan QR code or enter key manually\n"
            "4. Use the 6-digit code to login",
            font=("Arial", 9),
            justify="left",
            wraplength=350,
        )
        steps.pack(pady=10)

        ok_btn = tk.Button(
            self.window,
            text="I've Saved the Key",
            command=self.window.destroy,
            width=20,
            bg="#4CAF50",
            fg="white",
            font=("Arial", 10, "bold"),
        )
        ok_btn.pack(pady=15)

    def copy_to_clipboard(self):
        try:
            self.window.clipboard_clear()
            self.window.clipboard_append(self.totp_secret)
            messagebox.showinfo("Copied", "Secret key copied to clipboard!")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to copy: {e}")


# ==================== LOGIN/REGISTRATION WINDOW ====================
class AuthWindow:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("Secure Chat - Login")
        self.root.geometry("400x450")
        self.root.resizable(False, False)

        self.db = DatabaseManager()
        self.username = None
        self.role = None

        self.create_widgets()

    def create_widgets(self):
        title = tk.Label(
            self.root, text="Secure Chat Application", font=("Arial", 16, "bold")
        )
        title.pack(pady=10)

        if not PYOTP_AVAILABLE or not QR_AVAILABLE:
            warning = tk.Label(
                self.root,
                text="⚠️ 2FA libraries not fully installed\n"
                "Run: pip install pyotp qrcode pillow",
                font=("Arial", 8),
                fg="orange",
            )
            warning.pack(pady=5)

        tk.Label(self.root, text="Username:", font=("Arial", 10)).pack(pady=5)
        self.username_entry = tk.Entry(self.root, width=30)
        self.username_entry.pack(pady=5)

        tk.Label(self.root, text="Password:", font=("Arial", 10)).pack(pady=5)
        self.password_entry = tk.Entry(self.root, width=30, show="*")
        self.password_entry.pack(pady=5)

        tk.Label(self.root, text="2FA Code:", font=("Arial", 10)).pack(pady=5)
        self.totp_entry = tk.Entry(self.root, width=30)
        self.totp_entry.pack(pady=5)

        button_frame = tk.Frame(self.root)
        button_frame.pack(pady=20)

        login_btn = tk.Button(button_frame, text="Login", width=12, command=self.login)
        login_btn.grid(row=0, column=0, padx=5)

        register_btn = tk.Button(
            button_frame, text="Register", width=12, command=self.register
        )
        register_btn.grid(row=0, column=1, padx=5)

        self.password_entry.bind("<Return>", lambda e: self.login())

    def register(self):
        """Register new user with validation"""
        try:
            username = self.username_entry.get().strip()
            password = self.password_entry.get()

            # Validate username
            is_valid, message = InputValidator.validate_username(username)
            if not is_valid:
                messagebox.showerror("Validation Error", message)
                return

            # Validate password
            is_valid, message = InputValidator.validate_password(password)
            if not is_valid:
                messagebox.showerror("Validation Error", message)
                return

            # Sanitize username (extra safety)
            username = InputValidator.sanitize_input(username)

            # Generate RSA keys and SAVE private key locally
            public_key_pem, private_key = (
                EncryptionManager.generate_rsa_keys_for_registration(username)
            )

            if not public_key_pem:
                messagebox.showerror("Error", "Failed to generate encryption keys")
                return

            # Generate TOTP secret
            if PYOTP_AVAILABLE:
                totp_secret = pyotp.random_base32()
            else:
                totp_secret = base64.b32encode(secrets.token_bytes(20)).decode("utf-8")

            # Role: admin for first user, user for others
            role = "admin" if not self.db.get_all_users() else "user"

            if self.db.register_user(
                username, password, public_key_pem, role, totp_secret
            ):

                if PYOTP_AVAILABLE:
                    TwoFactorSetupWindow(self.root, username, totp_secret)

                    messagebox.showinfo(
                        "Success",
                        f"✅ Registration successful!\n\n"
                        f"Role: {role}\n"
                        f"Username: {username}\n\n"
                        "Two-Factor Authentication has been enabled.\n"
                        "Please scan the QR code with Google Authenticator.",
                    )
                else:
                    messagebox.showinfo(
                        "Success",
                        f"✅ Registration successful!\n\n"
                        f"Role: {role}\n"
                        f"Username: {username}\n\n"
                        "Note: 2FA is disabled (pyotp not installed)",
                    )
            else:
                messagebox.showerror("Error", "❌ Username already exists")
        except Exception as e:
            messagebox.showerror("Error", f"❌ Registration failed: {str(e)}")
            print(f"Registration error details: {e}")

    # Also update the login method to use Config
    def login(self):
        """Login with validation"""
        username = self.username_entry.get().strip()
        password = self.password_entry.get()
        totp_code = self.totp_entry.get().strip()

        if not username or not password:
            messagebox.showerror("Error", "❌ Please enter both username and password")
            return

        # Validate username format
        is_valid, message = InputValidator.validate_username(username)
        if not is_valid:
            messagebox.showerror("Validation Error", message)
            return

        # Validate 2FA code format if provided
        if totp_code:
            is_valid, message = InputValidator.validate_totp_code(totp_code)
            if not is_valid:
                messagebox.showerror("Validation Error", message)
                return

        success, role = self.db.authenticate_user(username, password, totp_code)
        if success:
            self.username = username
            self.role = role
            self.root.destroy()
        else:
            messagebox.showerror("Error", "❌ Invalid credentials or 2FA code")

    def run(self):
        self.root.mainloop()
        return self.username, self.role


# ==================== MAIN CHAT APPLICATION ====================
class SecureChatApp:
    def __init__(self, username, role):
        self.root = tk.Tk()
        self.root.title(f"Secure Chat - {username}")
        self.root.geometry("900x650")

        self.username = username
        self.role = role
        self.db = DatabaseManager()
        self.current_chat_user = None

        # Load keys from local file and DB
        self.private_rsa_key = EncryptionManager.load_private_key(username)
        self.public_rsa_key = self.db.get_rsa_public_key(username)

        if not self.private_rsa_key:
            messagebox.showerror(
                "Key Error", "Could not load private key. Please re-register."
            )
            self.root.quit()
            return

        self.sock = None
        self.dark_mode = False
        self.ephemeral_mode = False
        self.logged_in = False  # track login success from server

        # Map of message id -> UI text index if needed
        self.message_ids = []

        self.create_widgets()
        self.apply_theme()
        self.connect_to_server()
        self.root.protocol("WM_DELETE_WINDOW", self.on_closing)

    def connect_to_server(self):
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.connect(("localhost", 12345))

            # Send login message after connecting (Server handles success/fail response)
            self.sock.sendall(
                json.dumps({"action": "login", "username": self.username}).encode()
                + b"\n"
            )

            # Wait for server response (blocking short period)
            self.sock.settimeout(3.0)
            try:
                response = self.sock.recv(1024).decode()
            except socket.timeout:
                response = ""
            self.sock.settimeout(None)

            if "LOGIN_SUCCESS" in response:
                print("Connected to server.")
                self.logged_in = True
                threading.Thread(target=self.receive_messages, daemon=True).start()
                # Give receive thread a moment to start
                time.sleep(0.05)
                self.load_history()
            else:
                messagebox.showwarning(
                    "Warning",
                    f"Server connection failed or no ACK: {response}\nYou can still view message history.",
                )

        except Exception as e:
            messagebox.showwarning(
                "Warning",
                f"Failed to connect to server: {e}\nYou can still view message history.",
            )

    def receive_messages(self):
        buffer = ""
        while True:
            try:
                data = self.sock.recv(4096).decode()
                if not data:
                    break
                buffer += data
                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)
                    if not line.strip():
                        continue
                    try:
                        msg = json.loads(line)
                        action = msg.get("action")
                        if action == "message":
                            msgdata = msg.get("data", {})
                            # If incoming is for this user, display or notify
                            if msgdata.get("recipient") == self.username:
                                self.root.after(
                                    0,
                                    lambda m=msgdata: self.display_received_message(m),
                                )
                        elif action in ["user_joined", "user_left", "new_message"]:
                            self.root.after(0, self.load_users)
                        elif action == "message_deleted":
                            # Server notified that a message was deleted: reload history
                            self.root.after(0, self.load_chat_history)
                    except json.JSONDecodeError:
                        print(f"Received invalid JSON line: {line}")
            except Exception as e:
                break

    def load_users(self):
        self.user_listbox.delete(0, tk.END)
        all_users = self.db.get_all_users()

        for user in all_users:
            if user != self.username:
                self.user_listbox.insert(tk.END, user)

    def on_user_select(self, event):
        try:
            selected_index = self.user_listbox.curselection()[0]
            self.current_chat_user = self.user_listbox.get(selected_index)
            self.chat_title.config(text=f"Chatting with: {self.current_chat_user}")
            self.load_chat_history()
        except IndexError:
            self.current_chat_user = None
            self.chat_title.config(text="Select a user to chat")
            self.message_area.config(state="normal")
            self.message_area.delete(1.0, tk.END)
            self.message_area.config(state="disabled")

    def send_message(self):
        message = self.message_entry.get().strip()
        if not message or not self.current_chat_user:
            return

        # Ensure socket logged in & ready
        if not self.sock or not self.logged_in:
            messagebox.showwarning("Not ready", "Not connected to server yet.")
            return

        # Get recipient's public key
        recipient_public_pem = self.db.get_rsa_public_key(self.current_chat_user)
        if not recipient_public_pem:
            messagebox.showerror(
                "Error", f"Could not get public key for {self.current_chat_user}."
            )
            return

        # Generate random AES key for this message
        aes_key = os.urandom(32)

        # Encrypt message with AES
        encrypted_message = EncryptionManager.encrypt_message(message, aes_key)
        if not encrypted_message:
            return

        # Encrypt AES key with recipient's RSA public key
        encrypted_aes_key_recipient = EncryptionManager.encrypt_aes_key_with_rsa(
            aes_key, recipient_public_pem
        )
        if not encrypted_aes_key_recipient:
            return

        # Encrypt AES key for sender (so sender can decrypt their own saved messages)
        sender_public_pem = self.public_rsa_key
        encrypted_aes_key_sender = EncryptionManager.encrypt_aes_key_with_rsa(
            aes_key, sender_public_pem
        )
        if not encrypted_aes_key_sender:
            return

        message_data = {
            "action": "message",
            "sender": self.username,
            "recipient": self.current_chat_user,
            "encrypted_message": encrypted_message,
            "encrypted_aes_key": encrypted_aes_key_recipient,
            "encrypted_aes_key_sender": encrypted_aes_key_sender,
            "ephemeral": self.ephemeral_mode,
            "timestamp": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
        }

        # Send to server
        try:
            self.sock.sendall(json.dumps(message_data).encode() + b"\n")

            # Display sent message immediately (plaintext)
            timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
            ephemeral_tag = "[Ephemeral] " if self.ephemeral_mode else ""
            display_text = f"[{timestamp}] (You) {ephemeral_tag}>> {message}\n"

            self.message_area.config(state="normal")
            self.message_area.insert(tk.END, display_text, "sent")
            self.message_area.yview(tk.END)
            self.message_area.config(state="disabled")
            self.message_entry.delete(0, tk.END)

        except Exception as e:
            messagebox.showerror("Send Error", f"Failed to send message: {e}")

    def display_received_message(self, msg_data):
        sender = msg_data.get("sender")

        # If this message isn't from the current chat user, show popup and return
        if sender != self.current_chat_user:
            messagebox.showinfo("New Message", f"New message received from {sender}")
            return

        # Decrypt AES key with own private key (recipient)
        aes_key = EncryptionManager.decrypt_aes_key_with_rsa(
            msg_data.get("encrypted_aes_key"), self.private_rsa_key
        )
        if not aes_key:
            decrypted_message = "❌ [Could not decrypt AES key]"
        else:
            # Decrypt message
            decrypted_message = EncryptionManager.decrypt_message(
                msg_data.get("encrypted_message"), aes_key
            )
            if not decrypted_message:
                decrypted_message = "❌ [Could not decrypt message]"

        timestamp = (
            datetime.strptime(msg_data.get("timestamp"), "%Y-%m-%d %H:%M:%S")
            if msg_data.get("timestamp")
            else datetime.utcnow()
        )
        ephemeral_tag = "[Ephemeral] " if msg_data.get("ephemeral") else ""
        display_text = f"[{timestamp.strftime('%Y-%m-%d %H:%M:%S')}] ({sender}) {ephemeral_tag}<< {decrypted_message}\n"

        self.message_area.config(state="normal")
        self.message_area.insert(tk.END, display_text, "received")
        self.message_area.yview(tk.END)
        self.message_area.config(state="disabled")

    def load_chat_history(self):
        self.message_area.config(state="normal")
        self.message_area.delete(1.0, tk.END)
        self.message_ids = []

        messages = self.db.get_messages(self.username)

        for (
            msg_id,
            sender,
            recipient,
            encrypted_msg,
            enc_aes_key,
            enc_aes_key_sender,
            timestamp_str,
            ephemeral,
        ) in messages:
            peer = sender if sender != self.username else recipient

            if peer == self.current_chat_user:
                # Choose which encrypted key to use: if this client is the sender, use enc_aes_key_sender
                if sender == self.username:
                    aes_key_encrypted_for_me = enc_aes_key_sender
                else:
                    aes_key_encrypted_for_me = enc_aes_key

                if encrypted_msg == "This message was deleted.":
                    decrypted_message = "This message was deleted."
                else:
                    aes_key = EncryptionManager.decrypt_aes_key_with_rsa(
                        aes_key_encrypted_for_me, self.private_rsa_key
                    )
                    if not aes_key and sender != self.username:
                        decrypted_message = "❌ [Could not decrypt AES key]"
                    elif not aes_key and sender == self.username:
                        # In case sender key missing, but sender should always have had it
                        decrypted_message = "❌ [Could not decrypt AES key]"
                    else:
                        decrypted_message = EncryptionManager.decrypt_message(
                            encrypted_msg, aes_key
                        )
                        if decrypted_message is None:
                            decrypted_message = "❌ [Could not decrypt message]"

                ephemeral_tag = "[Ephemeral] " if ephemeral else ""

                if sender == self.username:
                    tag = "sent"
                    prefix = "(You)"
                else:
                    tag = "received"
                    prefix = f"({sender})"

                display_text = f"[{timestamp_str}] {prefix} {ephemeral_tag}>> {decrypted_message}\n"
                self.message_area.insert(tk.END, display_text, tag)

                # keep track of displayed message ids (for manage UI)
                self.message_ids.append(
                    (msg_id, sender, recipient, decrypted_message, timestamp_str)
                )

        self.message_area.yview(tk.END)
        self.message_area.config(state="disabled")

    def load_history(self):
        # Initial load to clean up expired messages and ensure DB is ready
        self.db.get_messages(self.username)
        self.load_users()

    def on_closing(self):
        # Send logout signal to server before quitting
        if self.sock:
            try:
                self.sock.sendall(json.dumps({"action": "logout"}).encode() + b"\n")
            except:
                pass  # Server might already be down
            try:
                self.sock.close()
            except:
                pass
        self.root.destroy()

    def create_widgets(self):
        menubar = tk.Menu(self.root)
        self.root.config(menu=menubar)

        settings_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="Settings", menu=settings_menu)
        settings_menu.add_command(
            label="Toggle Dark Mode", command=self.toggle_dark_mode
        )
        settings_menu.add_command(
            label="Toggle Ephemeral Mode", command=self.toggle_ephemeral
        )
        if self.role == "admin":
            settings_menu.add_command(
                label="View Admin Logs", command=self.view_admin_logs
            )
        settings_menu.add_separator()
        settings_menu.add_command(label="Logout", command=self.root.quit)

        help_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="Help", menu=help_menu)
        help_menu.add_command(label="About", command=self.show_about)

        main_frame = tk.Frame(self.root)
        main_frame.pack(fill=tk.BOTH, expand=True)

        left_frame = tk.Frame(main_frame, width=220, relief=tk.RIDGE, borderwidth=2)
        left_frame.pack(side=tk.LEFT, fill=tk.BOTH, padx=5, pady=5)
        left_frame.pack_propagate(False)

        tk.Label(left_frame, text="Users", font=("Arial", 12, "bold")).pack(pady=10)

        self.user_listbox = tk.Listbox(left_frame, font=("Arial", 10))
        self.user_listbox.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        self.user_listbox.bind("<<ListboxSelect>>", self.on_user_select)

        refresh_btn = tk.Button(
            left_frame, text="Refresh Users", command=self.load_users
        )
        refresh_btn.pack(pady=5)

        manage_btn = tk.Button(
            left_frame, text="Manage Messages", command=self.open_manage_messages
        )
        manage_btn.pack(pady=5)

        right_frame = tk.Frame(main_frame)
        right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=5, pady=5)

        self.chat_title = tk.Label(
            right_frame, text="Select a user to chat", font=("Arial", 12, "bold")
        )
        self.chat_title.pack(pady=5)

        self.message_area = scrolledtext.ScrolledText(
            right_frame,
            height=20,
            width=80,
            state="disabled",
            font=("Arial", 10),
            wrap=tk.WORD,
        )
        self.message_area.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        # Configure tags for sent/received messages
        self.message_area.tag_config("sent", foreground="blue", justify="right")
        self.message_area.tag_config("received", foreground="green", justify="left")

        input_frame = tk.Frame(right_frame)
        input_frame.pack(fill=tk.X, padx=5, pady=5)

        self.message_entry = tk.Entry(input_frame, font=("Arial", 10))
        self.message_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))
        self.message_entry.bind("<Return>", lambda e: self.send_message())

        send_btn = tk.Button(
            input_frame, text="Send", command=self.send_message, width=10
        )
        send_btn.pack(side=tk.LEFT)

        attach_btn = tk.Button(input_frame, text="📎", command=self.send_file, width=3)
        attach_btn.pack(side=tk.LEFT, padx=5)

        self.status_bar = tk.Label(
            self.root, text="Ready", relief=tk.SUNKEN, anchor=tk.W
        )
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)

        self.load_users()

    def apply_theme(self):
        if self.dark_mode:
            bg_color = "#2b2b2b"
            fg_color = "#ffffff"
            entry_bg = "#3c3c3c"
        else:
            bg_color = "#f0f0f0"
            fg_color = "#000000"
            entry_bg = "#ffffff"

        self.root.config(bg=bg_color)
        self.message_area.config(bg=entry_bg, fg=fg_color)
        self.message_entry.config(bg=entry_bg, fg=fg_color)

    def toggle_dark_mode(self):
        self.dark_mode = not self.dark_mode
        self.apply_theme()
        self.status_bar.config(text=f"Dark mode: {'ON' if self.dark_mode else 'OFF'}")

    def toggle_ephemeral(self):
        self.ephemeral_mode = not self.ephemeral_mode
        self.status_bar.config(
            text=f"Ephemeral mode: {'ON' if self.ephemeral_mode else 'OFF'}"
        )

    def view_admin_logs(self):
        try:
            conn = sqlite3.connect("secure_chat.db")
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
            except:
                pass
            cursor = conn.cursor()

            cursor.execute(
                """
                SELECT sender, recipient, timestamp, encrypted_message FROM messages ORDER BY timestamp DESC LIMIT 100
                """
            )

            logs = cursor.fetchall()
            conn.close()

            log_window = tk.Toplevel(self.root)
            log_window.title("Admin Logs")
            log_window.geometry("800x700")

            log_text = scrolledtext.ScrolledText(log_window, wrap=tk.WORD)
            log_text.pack(fill=tk.BOTH, expand=True)

            for sender, recipient, timestamp, encrypted_message in logs:
                log_text.insert(
                    tk.END,
                    f"{timestamp}: {sender} -> {recipient} -> {encrypted_message} \n",
                )
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load logs: {e}")

    def send_file(self):
        if not self.current_chat_user:
            messagebox.showwarning("Warning", "Please select a user to chat with")
            return

        file_path = filedialog.askopenfilename()
        if file_path:
            try:
                # Get recipient's public key
                recipient_public_pem = self.db.get_rsa_public_key(
                    self.current_chat_user
                )
                if not recipient_public_pem:
                    messagebox.showerror(
                        "Error",
                        f"Could not get public key for {self.current_chat_user}.",
                    )
                    return

                # Generate random AES key for this file
                aes_key = os.urandom(32)

                # Encrypt file with AES
                with open(file_path, "rb") as f:
                    file_data = f.read()

                iv = os.urandom(16)
                cipher = Cipher(
                    algorithms.AES(aes_key), modes.CFB(iv), backend=default_backend()
                )
                encryptor = cipher.encryptor()
                encrypted = encryptor.update(file_data) + encryptor.finalize()
                combined = iv + encrypted
                encrypted_file = base64.b64encode(combined).decode()

                file_name = os.path.basename(file_path)
                message = f"[FILE:{file_name}]"

                # Encrypt message with AES
                encrypted_message = EncryptionManager.encrypt_message(message, aes_key)

                # Encrypt AES key with recipient's RSA public key
                encrypted_aes_key_recipient = (
                    EncryptionManager.encrypt_aes_key_with_rsa(
                        aes_key, recipient_public_pem
                    )
                )
                # Encrypt AES key for sender
                encrypted_aes_key_sender = EncryptionManager.encrypt_aes_key_with_rsa(
                    aes_key, self.public_rsa_key
                )

                if (
                    not encrypted_message
                    or not encrypted_aes_key_recipient
                    or not encrypted_aes_key_sender
                ):
                    return

                msg_data = {
                    "action": "message",
                    "recipient": self.current_chat_user,
                    "encrypted_message": encrypted_message,
                    "encrypted_aes_key": encrypted_aes_key_recipient,
                    "encrypted_aes_key_sender": encrypted_aes_key_sender,
                    "ephemeral": self.ephemeral_mode,
                    "file_data": encrypted_file,
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                }

                if self.sock:
                    self.sock.sendall(json.dumps(msg_data).encode() + b"\n")

                self.display_message(f"You: [Sent file: {file_name}]", "right")
                self.status_bar.config(text=f"File {file_name} sent")

            except Exception as e:
                messagebox.showerror("Error", f"Failed to send file: {str(e)}")

    def display_message(self, message, alignment="left"):
        self.message_area.config(state="normal")

        if alignment == "right":
            self.message_area.insert(tk.END, " " * 40)

        self.message_area.insert(tk.END, message + "\n")
        self.message_area.config(state="disabled")
        self.message_area.yview(tk.END)

    def show_about(self):
        about_text = """
        Secure Chat Application
        Version 2.1 (RSA-based with Google Authenticator 2FA)
        
        Features:
        • End-to-End Encryption (RSA + AES)
        • Google Authenticator 2FA
        • RBAC (Role-Based Access Control)
        • Ephemeral Messages
        • Admin Panel
        • Real-time Socket Communication
        • File Encryption
        • Dark Mode
        • Message delete (Delete for Everyone)
        
        Built with Python & Cryptography
        
        Required packages:
        pip install bcrypt cryptography pyotp qrcode pillow
        """
        messagebox.showinfo("About", about_text)

    # ----------------- Message Management UI (Delete feature) -----------------
    def open_manage_messages(self):
        """Open a simple window listing messages sent by this user with Delete buttons."""
        try:
            msgs = self.db.get_messages(self.username)
            sent_msgs = []
            for (
                msg_id,
                sender,
                recipient,
                enc_msg,
                enc_aes,
                enc_aes_sender,
                ts,
                ephemeral,
            ) in msgs:
                if sender == self.username:
                    # Try to decrypt using sender key
                    if enc_msg == "This message was deleted.":
                        plaintext = "This message was deleted."
                    else:
                        aes_key = EncryptionManager.decrypt_aes_key_with_rsa(
                            enc_aes_sender, self.private_rsa_key
                        )
                        if aes_key:
                            plaintext = (
                                EncryptionManager.decrypt_message(enc_msg, aes_key)
                                or "[Could not decrypt]"
                            )
                        else:
                            plaintext = "[No key]"
                    sent_msgs.append((msg_id, recipient, plaintext, ts))

            win = tk.Toplevel(self.root)
            win.title("Manage Your Messages")
            win.geometry("700x400")

            list_frame = tk.Frame(win)
            list_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

            for idx, (msg_id, recipient, plaintext, ts) in enumerate(
                reversed(sent_msgs)
            ):
                row = tk.Frame(list_frame)
                row.pack(fill=tk.X, pady=2)

                info = tk.Label(
                    row,
                    text=f"To: {recipient} @ {ts} - {plaintext}",
                    anchor="w",
                    justify="left",
                    wraplength=480,
                )
                info.pack(side=tk.LEFT, fill=tk.X, expand=True)

                def make_delete(mid):
                    return lambda: self.request_delete_message(mid)

                del_btn = tk.Button(
                    row, text="Delete for Everyone", command=make_delete(msg_id)
                )
                del_btn.pack(side=tk.RIGHT, padx=5)

        except Exception as e:
            messagebox.showerror("Error", f"Failed to open Manage Messages: {e}")

    def request_delete_message(self, message_id):
        if not message_id:
            return
        if not self.sock or not self.logged_in:
            messagebox.showwarning(
                "Not connected", "Cannot send delete request while disconnected."
            )
            return
        try:
            payload = {"action": "delete_message", "message_id": message_id}
            self.sock.sendall(json.dumps(payload).encode() + b"\n")
            # After server processes, it will broadcast message_deleted and we reload history
        except Exception as e:
            messagebox.showerror("Error", f"Delete request failed: {e}")

    # -------------------------------------------------------------------------

    def run(self):
        self.root.mainloop()


# ==================== MAIN EXECUTION ====================
if __name__ == "__main__":
    print("Starting Secure Chat Client...")
    print(f"pyotp available: {PYOTP_AVAILABLE}")
    print(f"QR code available: {QR_AVAILABLE}")

    auth_window = AuthWindow()
    username, role = auth_window.run()

    if username and role:
        app = SecureChatApp(username, role)
        if app.private_rsa_key:  # Check if key loaded successfully
            app.run()
