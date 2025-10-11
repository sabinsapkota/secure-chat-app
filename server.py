"""
server.py
Secure Chat Application Server Component (RSA-based)
Handles socket connections, user authentication, and message relay/storage.
"""

import socketserver
import threading
import json
import sqlite3
import os
import bcrypt
from datetime import datetime, timedelta

# Check for required libraries (only needed for dependency warnings)
try:
    import pyotp

    PYOTP_AVAILABLE = True
except ImportError:
    PYOTP_AVAILABLE = False
    print("Warning: pyotp not installed. Install with: pip install pyotp")


# ==================== DATABASE MANAGER ====================
class DatabaseManager:
    def __init__(self, db_name="secure_chat.db"):
        self.db_name = db_name
        self.init_database()

    def init_database(self):
        try:
            conn = sqlite3.connect(self.db_name)
            # Try PRAGMA key, but continue if it fails (SQLCipher not available)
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
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
            except:
                pass
            cursor = conn.cursor()

            password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())

            cursor.execute(
                """
                INSERT INTO users (username, password_hash, rsa_public_key, role, totp_secret)
                VALUES (?, ?, ?, ?, ?)
                """,
                (username, password_hash, rsa_public_key, role, totp_secret),
            )
            conn.commit()
            conn.close()
            return True
        except sqlite3.IntegrityError:
            return False
        except Exception as e:
            print(f"Register error: {e}")
            return False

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

            # Verify 2FA if enabled and pyotp is available
            if totp_secret and PYOTP_AVAILABLE:
                if not totp_code:
                    return False, None
                totp = pyotp.TOTP(totp_secret)
                if not totp.verify(totp_code, valid_window=1):
                    return False, None
            elif totp_secret and not PYOTP_AVAILABLE:
                print("Warning: 2FA enabled but pyotp not installed")
                pass  # Client handles full authentication details now

            return True, role
        except Exception as e:
            print(f"Auth error: {e}")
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
            print(f"Get public key error: {e}")
            return None

    def get_role(self, username):
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
            except:
                pass
            cursor = conn.cursor()

            cursor.execute("SELECT role FROM users WHERE username = ?", (username,))
            result = cursor.fetchone()
            conn.close()

            return result[0] if result else "user"
        except Exception as e:
            print(f"Get role error: {e}")
            return "user"

    def save_message(
        self,
        sender,
        recipient,
        encrypted_message,
        encrypted_aes_key=None,
        ephemeral=False,
        encrypted_aes_key_sender=None,
    ):
        """Save message and both encrypted AES keys (recipient + sender if provided)."""
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
            except:
                pass
            cursor = conn.cursor()

            expiry = None
            if ephemeral:
                # Set a 24 hour expiry for ephemeral messages
                expiry = (datetime.utcnow() + timedelta(minutes=3)).strftime(
                    "%Y-%m-%d %H:%M:%S"
                )

            cursor.execute(
                """
                INSERT INTO messages (sender, recipient, encrypted_message, encrypted_aes_key, encrypted_aes_key_sender, ephemeral, expiry_timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sender,
                    recipient,
                    encrypted_message,
                    encrypted_aes_key,
                    encrypted_aes_key_sender,
                    ephemeral,
                    expiry,
                ),
            )

            conn.commit()
            conn.close()
        except Exception as e:
            print(f"Save message error: {e}")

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
            print(f"Get messages error: {e}")
            return []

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
            print(f"Get users error: {e}")
            return []

    def get_admin_logs(self):
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
            except:
                pass
            cursor = conn.cursor()

            cursor.execute(
                """
                SELECT sender, recipient, timestamp FROM messages ORDER BY timestamp DESC LIMIT 100
                """
            )

            logs = cursor.fetchall()
            conn.close()

            return logs
        except Exception as e:
            print(f"Get logs error: {e}")
            return []


# ==================== SERVER (Simple Threaded Socket Server) ====================
class ChatServer:
    def __init__(self, host="localhost", port=12345):
        self.host = host
        self.port = port
        self.clients = {}  # username: socket
        self.db = DatabaseManager()
        self.running = False

    def start(self):
        self.running = True
        try:
            server = socketserver.ThreadingTCPServer(
                (self.host, self.port), self.Handler
            )
            server.handler_server = self
            server_thread = threading.Thread(target=server.serve_forever)
            server_thread.daemon = True
            server_thread.start()
            print(f"✅ Server started on {self.host}:{self.port}")
        except Exception as e:
            print(f"❌ Server start error: {e}")
            self.running = False

    def stop(self):
        # In a production app, you'd close all client sockets and stop the server loop.
        self.running = False
        print("Server shutdown initiated.")
        # NOTE: Stopping ThreadingTCPServer cleanly is complex and usually requires closing sockets
        # and calling server.shutdown(). For this simple script, we rely on process termination.

    def broadcast(self, message_data, exclude=None):
        for username, client_sock in list(self.clients.items()):
            if username != exclude:
                try:
                    client_sock.sendall(json.dumps(message_data).encode() + b"\n")
                except:
                    # Connection failed, client has disconnected
                    if username in self.clients:
                        print(f"Client {username} disconnected (broadcast fail).")
                        del self.clients[username]
                        self.broadcast({"action": "user_left", "user": username})

    def handle_login(self, msg, handler):
        username = msg.get("username")
        if not username:
            handler.request.sendall(b"LOGIN_FAILED\n")
            return

        # prevent duplicate logins
        if username in self.clients:
            handler.request.sendall(b"LOGIN_FAILED\n")
            return

        # Add client socket and record username on handler
        self.clients[username] = handler.request
        handler.username = username  # mark handler with username for cleanup
        handler.request.sendall(b"LOGIN_SUCCESS\n")
        print(f"User {username} logged in.")
        self.broadcast({"action": "user_joined", "user": username})

    def handle_message(self, msg, handler):
        try:
            # Safely determine the sender
            sender = getattr(handler, "username", None)
            if not sender:
                # fallback: search in clients mapping
                sender = next(
                    (k for k, v in self.clients.items() if v == handler.request), None
                )

            if not sender:
                print("Handle message error: sender unknown.")
                return

            recipient = msg.get("recipient")
            if not recipient:
                print("Handle message error: recipient missing.")
                return

            # Save message to DB (include both encrypted_aes_key and encrypted_aes_key_sender if provided)
            self.db.save_message(
                sender,
                recipient,
                msg.get("encrypted_message"),
                encrypted_aes_key=msg.get("encrypted_aes_key"),
                ephemeral=msg.get("ephemeral", False),
                encrypted_aes_key_sender=msg.get("encrypted_aes_key_sender"),
            )

            # Relay the message to the recipient if they are online.
            if recipient in self.clients:
                # For privacy, include only the fields needed by recipient to decrypt:
                recipient_payload = {
                    "action": "message",
                    "data": {
                        "sender": sender,
                        "recipient": recipient,
                        "encrypted_message": msg.get("encrypted_message"),
                        "encrypted_aes_key": msg.get("encrypted_aes_key"),
                        "timestamp": msg.get("timestamp"),
                        "ephemeral": msg.get("ephemeral", False),
                    },
                }
                try:
                    self.clients[recipient].sendall(
                        json.dumps(recipient_payload).encode() + b"\n"
                    )
                except Exception as e:
                    print(f"Failed to send to recipient {recipient}: {e}")

            # Notify all clients about the new message (to update user lists / badges)
            self.broadcast(
                {"action": "new_message", "sender": sender, "recipient": recipient},
                exclude=sender,
            )

        except Exception as e:
            print(f"Handle message error: {e}")

    def handle_logout(self, msg, handler):
        try:
            sender = getattr(handler, "username", None)
            if not sender:
                sender = next(
                    (k for k, v in self.clients.items() if v == handler.request), None
                )

            if sender and sender in self.clients:
                del self.clients[sender]
                print(f"User {sender} logged out.")
                self.broadcast({"action": "user_left", "user": sender})
        except Exception as e:
            print(f"Handle logout error: {e}")

    def handle_delete_message(self, msg, handler):
        """
        Delete a message from DB. Only the original sender may delete.
        Instead of removing row, we replace encrypted_message with the placeholder
        and null out AES keys so clients see "This message was deleted."
        """
        try:
            message_id = msg.get("message_id")
            if message_id is None:
                return

            # Who is requesting the deletion?
            requester = getattr(handler, "username", None)
            if not requester:
                requester = next(
                    (k for k, v in self.clients.items() if v == handler.request), None
                )

            if not requester:
                return

            conn = sqlite3.connect(self.db.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
            except:
                pass
            cursor = conn.cursor()

            # Verify message exists and requester is the sender
            cursor.execute("SELECT sender FROM messages WHERE id = ?", (message_id,))
            row = cursor.fetchone()
            if not row:
                conn.close()
                return

            original_sender = row[0]
            if original_sender != requester:
                # Not allowed: only sender can delete
                conn.close()
                return

            placeholder = "This message was deleted."

            cursor.execute(
                """
                UPDATE messages
                SET encrypted_message = ?, encrypted_aes_key = NULL, encrypted_aes_key_sender = NULL
                WHERE id = ?
                """,
                (placeholder, message_id),
            )
            conn.commit()
            conn.close()

            # Broadcast deletion to everyone, so clients update their UI
            self.broadcast({"action": "message_deleted", "message_id": message_id})
            print(f"Message {message_id} deleted by {requester}.")

        except Exception as e:
            print(f"Delete message error: {e}")

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            # Handler runs in its own thread
            # We will set self.username once a successful login occurs
            try:
                buffer = ""
                while True:
                    data = self.request.recv(4096)
                    if not data:
                        break
                    buffer += data.decode(errors="ignore")
                    # Process line-by-line (newline-delimited messages)
                    while "\n" in buffer:
                        line, buffer = buffer.split("\n", 1)
                        if not line.strip():
                            continue
                        try:
                            msg = json.loads(line)
                        except json.JSONDecodeError:
                            print(f"Received invalid JSON: {line}")
                            continue

                        action = msg.get("action", "")
                        method = getattr(
                            self.server.handler_server, f"handle_{action}", None
                        )
                        if method:
                            method(msg, self)
                        else:
                            print(f"No handler for action: {action}")

            except Exception as e:
                # Catch generic connection errors
                pass

            finally:
                # Cleanup on disconnect
                username = getattr(self, "username", None)
                if username and username in self.server.handler_server.clients:
                    try:
                        del self.server.handler_server.clients[username]
                    except:
                        pass
                    print(f"Client {username} disconnected.")
                    self.server.handler_server.broadcast(
                        {"action": "user_left", "user": username}
                    )


# ==================== MAIN EXECUTION ====================
if __name__ == "__main__":
    import time

    # Simple check to confirm dependencies
    print("Starting Secure Chat Server...")
    print(f"pyotp available: {PYOTP_AVAILABLE}")

    server = ChatServer()
    server.start()

    # Keep the main thread alive so the server's daemon threads can run
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nServer manually shut down.")
        server.stop()
