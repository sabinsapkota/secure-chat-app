import socketserver
import threading
import json
import sqlite3
import os
import bcrypt
from datetime import datetime, timedelta
import logging
from logging.handlers import RotatingFileHandler
from validators import InputValidator  # Assuming InputValidator is available

# Ensure logs directory exists
log_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "logs"))
try:
    os.makedirs(log_dir, exist_ok=True)
    logger = logging.getLogger("SecureChatServer")
    logger.debug("Logs directory created or exists: %s", log_dir)
except Exception as e:
    print(f"Failed to create logs directory: {e}")
    raise
log_file = os.path.join(log_dir, "server.log")

# Configure logging
logging.basicConfig(
    level=logging.DEBUG,  # Set to DEBUG for detailed output
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        RotatingFileHandler(log_file, maxBytes=10 * 1024 * 1024, backupCount=5),
        logging.StreamHandler(),
    ],
)
logger = logging.getLogger("SecureChatServer")
logger.debug("Logging initialized, writing to %s", log_file)

# Check for required libraries
try:
    import pyotp

    PYOTP_AVAILABLE = True
    logger.info("pyotp library available")
except ImportError:
    PYOTP_AVAILABLE = False
    logger.warning("pyotp not installed. Install with: pip install pyotp")


# ==================== DATABASE MANAGER ====================
class DatabaseManager:
    def __init__(self, db_name="secure_chat.db"):
        self.db_name = db_name
        logger.info(f"Initializing DatabaseManager with db: {db_name}")
        self.init_database()

    def init_database(self):
        logger.info("Creating database schema")
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
                logger.debug("Applied PRAGMA key for database encryption")
            except Exception as e:
                logger.warning(f"PRAGMA key failed: {e}")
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
            logger.info("Database schema created successfully")
            self.migrate_schema(conn, cursor)
            conn.close()
        except Exception as e:
            logger.error(
                f"Database initialization error for {self.db_name}: {e}", exc_info=True
            )

    def migrate_schema(self, conn, cursor):
        logger.info("Checking for schema migrations")
        try:
            cursor.execute("PRAGMA table_info(users)")
            columns = [row[1] for row in cursor.fetchall()]
            if "role" not in columns:
                cursor.execute("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'user'")
                conn.commit()
                logger.info("Added 'role' column to users table")
            if "totp_secret" not in columns:
                cursor.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT")
                conn.commit()
                logger.info("Added 'totp_secret' column to users table")
            if "rsa_public_key" not in columns and "dh_public_key" in columns:
                cursor.execute(
                    "ALTER TABLE users RENAME COLUMN dh_public_key TO rsa_public_key"
                )
                conn.commit()
                logger.info(
                    "Renamed 'dh_public_key' to 'rsa_public_key' in users table"
                )

            cursor.execute("PRAGMA table_info(messages)")
            columns = [row[1] for row in cursor.fetchall()]
            if "ephemeral" not in columns:
                cursor.execute(
                    "ALTER TABLE messages ADD COLUMN ephemeral BOOLEAN DEFAULT 0"
                )
                conn.commit()
                logger.info("Added 'ephemeral' column to messages table")
            if "expiry_timestamp" not in columns:
                cursor.execute(
                    "ALTER TABLE messages ADD COLUMN expiry_timestamp TIMESTAMP"
                )
                conn.commit()
                logger.info("Added 'expiry_timestamp' column to messages table")
            if "encrypted_aes_key_sender" not in columns:
                cursor.execute(
                    "ALTER TABLE messages ADD COLUMN encrypted_aes_key_sender TEXT"
                )
                conn.commit()
                logger.info("Added 'encrypted_aes_key_sender' column to messages table")
            logger.info("Schema migrations completed")
        except Exception as e:
            logger.error(f"Schema migration error: {e}", exc_info=True)

    def register_user(
        self, username, password, rsa_public_key, role="user", totp_secret=None
    ):
        logger.info(f"Registering user: {username}")
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
                logger.debug("Applied PRAGMA key for user registration")
            except Exception as e:
                logger.warning(f"PRAGMA key failed: {e}")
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
            logger.info(f"User {username} registered successfully")
            return True
        except sqlite3.IntegrityError:
            logger.warning(
                f"Registration failed for {username}: Username already exists"
            )
            return False
        except Exception as e:
            logger.error(f"User registration error for {username}: {e}", exc_info=True)
            return False

    def authenticate_user(self, username, password, totp_code=None):
        logger.info(f"Authenticating user: {username}")
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
                logger.debug("Applied PRAGMA key for authentication")
            except Exception as e:
                logger.warning(f"PRAGMA key failed: {e}")
            cursor = conn.cursor()

            cursor.execute(
                "SELECT password_hash, role, totp_secret FROM users WHERE username = ?",
                (username,),
            )
            result = cursor.fetchone()
            conn.close()

            if not result or not bcrypt.checkpw(password.encode(), result[0]):
                logger.warning(
                    f"Authentication failed for {username}: Invalid credentials"
                )
                return False, None

            role = result[1] if len(result) > 1 and result[1] else "user"
            totp_secret = result[2] if len(result) > 2 and result[2] else None

            if totp_secret and PYOTP_AVAILABLE:
                if not totp_code:
                    logger.warning(
                        f"Authentication failed for {username}: Missing TOTP code"
                    )
                    return False, None
                totp = pyotp.TOTP(totp_secret)
                if not totp.verify(totp_code, valid_window=1):
                    logger.warning(
                        f"Authentication failed for {username}: Invalid TOTP code"
                    )
                    return False, None
            elif totp_secret and not PYOTP_AVAILABLE:
                logger.warning("2FA enabled but pyotp not installed")
                pass

            logger.info(f"User {username} authenticated successfully with role: {role}")
            return True, role
        except Exception as e:
            logger.error(f"Authentication error for {username}: {e}", exc_info=True)
            return False, None

    def get_rsa_public_key(self, username):
        logger.info(f"Retrieving RSA public key for {username}")
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
                logger.debug("Applied PRAGMA key for public key retrieval")
            except Exception as e:
                logger.warning(f"PRAGMA key failed: {e}")
            cursor = conn.cursor()

            cursor.execute(
                "SELECT rsa_public_key FROM users WHERE username = ?", (username,)
            )
            result = cursor.fetchone()
            conn.close()

            if result:
                logger.info(f"RSA public key retrieved for {username}")
                return result[0]
            logger.warning(f"No RSA public key found for {username}")
            return None
        except Exception as e:
            logger.error(
                f"Error retrieving public key for {username}: {e}", exc_info=True
            )
            return None

    def get_role(self, username):
        logger.info(f"Retrieving role for {username}")
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
                logger.debug("Applied PRAGMA key for role retrieval")
            except Exception as e:
                logger.warning(f"PRAGMA key failed: {e}")
            cursor = conn.cursor()

            cursor.execute("SELECT role FROM users WHERE username = ?", (username,))
            result = cursor.fetchone()
            conn.close()

            role = result[0] if result else "user"
            logger.info(f"Role for {username}: {role}")
            return role
        except Exception as e:
            logger.error(f"Error retrieving role for {username}: {e}", exc_info=True)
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
        logger.info(
            f"Saving message from {sender} to {recipient}, ephemeral={ephemeral}"
        )
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
                logger.debug("Applied PRAGMA key for message save")
            except Exception as e:
                logger.warning(f"PRAGMA key failed: {e}")
            cursor = conn.cursor()

            expiry = None
            if ephemeral:
                expiry = (datetime.utcnow() + timedelta(minutes=3)).strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
                logger.debug(f"Set ephemeral message expiry: {expiry}")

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
            logger.info(f"Message from {sender} to {recipient} saved successfully")
        except Exception as e:
            logger.error(
                f"Error saving message from {sender} to {recipient}: {e}", exc_info=True
            )

    def get_messages(self, username):
        logger.info(f"Retrieving messages for {username}")
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
                logger.debug("Applied PRAGMA key for message retrieval")
            except Exception as e:
                logger.warning(f"PRAGMA key failed: {e}")
            cursor = conn.cursor()

            cursor.execute(
                "DELETE FROM messages WHERE expiry_timestamp < CURRENT_TIMESTAMP"
            )
            conn.commit()
            logger.debug("Cleaned up expired messages")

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
            logger.info(f"Retrieved {len(messages)} messages for {username}")
            return messages
        except Exception as e:
            logger.error(
                f"Error retrieving messages for {username}: {e}", exc_info=True
            )
            return []

    def get_all_users(self):
        logger.info("Retrieving all users")
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
                logger.debug("Applied PRAGMA key for user list retrieval")
            except Exception as e:
                logger.warning(f"PRAGMA key failed: {e}")
            cursor = conn.cursor()

            cursor.execute("SELECT username FROM users")
            users = [row[0] for row in cursor.fetchall()]
            conn.close()
            logger.info(f"Retrieved {len(users)} users")
            return users
        except Exception as e:
            logger.error(f"Error retrieving users: {e}", exc_info=True)
            return []

    def get_admin_logs(self):
        logger.info("Retrieving admin logs")
        try:
            conn = sqlite3.connect(self.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
                logger.debug("Applied PRAGMA key for admin logs")
            except Exception as e:
                logger.warning(f"PRAGMA key failed: {e}")
            cursor = conn.cursor()

            cursor.execute(
                """
                SELECT sender, recipient, timestamp FROM messages ORDER BY timestamp DESC LIMIT 100
                """
            )
            logs = cursor.fetchall()
            conn.close()
            logger.info(f"Retrieved {len(logs)} admin log entries")
            return logs
        except Exception as e:
            logger.error(f"Error retrieving admin logs: {e}", exc_info=True)
            return []


# ==================== SERVER (Simple Threaded Socket Server) ====================
class ChatServer:
    def __init__(self, host="localhost", port=12345):
        self.host = host
        self.port = port
        self.clients = {}
        self.db = DatabaseManager()
        self.running = False
        self.login_attempts = {}  # Track login attempts for rate-limiting
        logger.info(f"Initializing ChatServer on {host}:{port}")

    def start(self):
        self.running = True
        logger.info(f"Starting server on {self.host}:{self.port}")
        try:
            server = socketserver.ThreadingTCPServer(
                (self.host, self.port), self.Handler
            )
            server.handler_server = self
            server_thread = threading.Thread(target=server.serve_forever)
            server_thread.daemon = True
            server_thread.start()
            logger.info(f"✅ Server started successfully on {self.host}:{self.port}")
        except Exception as e:
            logger.error(f"❌ Server start error: {e}", exc_info=True)
            self.running = False
            raise

    def stop(self):
        self.running = False
        logger.info("Server shutdown initiated")
        # Note: Clean shutdown requires closing sockets and server.shutdown()

    def broadcast(self, message_data, exclude=None):
        logger.info(f"Broadcasting message: {message_data.get('action', 'unknown')}")
        for username, client_sock in list(self.clients.items()):
            if username != exclude:
                try:
                    client_sock.sendall(json.dumps(message_data).encode() + b"\n")
                    logger.debug(f"Sent broadcast to {username}")
                except Exception as e:
                    logger.warning(f"Failed to broadcast to {username}: {e}")
                    if username in self.clients:
                        logger.info(f"Client {username} disconnected during broadcast")
                        del self.clients[username]
                        self.broadcast({"action": "user_left", "user": username})

    def handle_login(self, msg, handler):
        username = msg.get("username")
        password = msg.get("password")
        logger.info(f"Handling login for {username}")
        if not username or not password:
            logger.warning("Login failed: Missing username or password")
            handler.request.sendall(b"LOGIN_FAILED: Missing credentials\n")
            return

        # Rate-limiting
        if username in self.login_attempts and self.login_attempts[username] > 5:
            logger.warning(f"Rate limit exceeded for {username}")
            handler.request.sendall(b"LOGIN_FAILED: Too many attempts\n")
            return
        self.login_attempts[username] = self.login_attempts.get(username, 0) + 1

        if username in self.clients:
            logger.warning(f"Login failed for {username}: Already logged in")
            handler.request.sendall(b"LOGIN_FAILED: Already logged in\n")
            return

        # Validate credentials
        authenticated, role = self.db.authenticate_user(username, password)
        if not authenticated:
            logger.warning(f"Login failed for {username}: Invalid credentials")
            handler.request.sendall(b"LOGIN_FAILED: Invalid credentials\n")
            return

        self.clients[username] = handler.request
        handler.username = username
        handler.request.sendall(b"LOGIN_SUCCESS\n")
        logger.info(f"User {username} logged in successfully with role: {role}")
        self.broadcast({"action": "user_joined", "user": username})

    def handle_message(self, msg, handler):
        logger.info(f"Handling message: {msg.get('action', 'unknown')}")
        try:
            sender = getattr(handler, "username", None)
            if not sender:
                sender = next(
                    (k for k, v in self.clients.items() if v == handler.request), None
                )
            if not sender:
                logger.warning("Message handling failed: Sender not authenticated")
                handler.request.sendall(b"ERROR: Not authenticated\n")
                return

            recipient = msg.get("recipient")
            if not recipient:
                logger.warning(
                    f"Message handling failed for {sender}: Recipient missing"
                )
                handler.request.sendall(b"ERROR: Recipient missing\n")
                return

            # Validate and sanitize message
            message = msg.get("encrypted_message")
            if not message:
                logger.warning(f"Message handling failed for {sender}: Message missing")
                handler.request.sendall(b"ERROR: Message missing\n")
                return

            # Check for malicious inputs
            sanitized_message = InputValidator.sanitize_input(message)
            if len(message) > 10000:  # Prevent buffer overflow
                logger.warning(f"Message too large from {sender}")
                handler.request.sendall(b"ERROR: Message too large\n")
                return
            if message != sanitized_message:
                logger.warning(f"Malicious input detected from {sender}: {message}")
                handler.request.sendall(b"ERROR: Invalid message content\n")
                return

            # Verify recipient exists
            if recipient not in self.db.get_all_users():
                logger.warning(f"Recipient {recipient} does not exist")
                handler.request.sendall(b"ERROR: Invalid recipient\n")
                return

            self.db.save_message(
                sender,
                recipient,
                sanitized_message,
                encrypted_aes_key=msg.get("encrypted_aes_key"),
                ephemeral=msg.get("ephemeral", False),
                encrypted_aes_key_sender=msg.get("encrypted_aes_key_sender"),
            )

            if recipient in self.clients:
                recipient_payload = {
                    "action": "message",
                    "data": {
                        "sender": sender,
                        "recipient": recipient,
                        "encrypted_message": sanitized_message,
                        "encrypted_aes_key": msg.get("encrypted_aes_key"),
                        "timestamp": msg.get("timestamp"),
                        "ephemeral": msg.get("ephemeral", False),
                    },
                }
                try:
                    self.clients[recipient].sendall(
                        json.dumps(recipient_payload).encode() + b"\n"
                    )
                    logger.info(f"Message relayed from {sender} to {recipient}")
                    handler.request.sendall(b"MESSAGE_SENT\n")
                except Exception as e:
                    logger.warning(f"Failed to send message to {recipient}: {e}")
                    handler.request.sendall(b"ERROR: Failed to send message\n")
            else:
                logger.info(f"Recipient {recipient} offline, message saved")
                handler.request.sendall(b"MESSAGE_SENT\n")

            self.broadcast(
                {"action": "new_message", "sender": sender, "recipient": recipient},
                exclude=sender,
            )
        except Exception as e:
            logger.error(
                f"Message handling error from {sender} to {recipient}: {e}",
                exc_info=True,
            )
            handler.request.sendall(b"ERROR: Server error\n")

    def handle_logout(self, msg, handler):
        logger.info(f"Handling logout request")
        try:
            sender = getattr(handler, "username", None)
            if not sender:
                sender = next(
                    (k for k, v in self.clients.items() if v == handler.request), None
                )
            if sender and sender in self.clients:
                del self.clients[sender]
                logger.info(f"User {sender} logged out successfully")
                self.broadcast({"action": "user_left", "user": sender})
                handler.request.sendall(b"LOGOUT_SUCCESS\n")
            else:
                logger.warning(f"Logout failed: Sender {sender} not found")
                handler.request.sendall(b"ERROR: Not logged in\n")
        except Exception as e:
            logger.error(f"Logout error: {e}", exc_info=True)
            handler.request.sendall(b"ERROR: Server error\n")

    def handle_delete_message(self, msg, handler):
        logger.info(f"Handling message deletion request: {msg.get('message_id')}")
        try:
            message_id = msg.get("message_id")
            if message_id is None:
                logger.warning("Message deletion failed: Missing message_id")
                handler.request.sendall(b"ERROR: Missing message_id\n")
                return

            requester = getattr(handler, "username", None)
            if not requester:
                requester = next(
                    (k for k, v in self.clients.items() if v == handler.request), None
                )
            if not requester:
                logger.warning("Message deletion failed: Requester not authenticated")
                handler.request.sendall(b"ERROR: Not authenticated\n")
                return

            conn = sqlite3.connect(self.db.db_name)
            try:
                conn.execute("PRAGMA key = 'secure_chat_key';")
                logger.debug("Applied PRAGMA key for message deletion")
            except Exception as e:
                logger.warning(f"PRAGMA key failed: {e}")
            cursor = conn.cursor()

            cursor.execute("SELECT sender FROM messages WHERE id = ?", (message_id,))
            row = cursor.fetchone()
            if not row:
                conn.close()
                logger.warning(
                    f"Message deletion failed: Message {message_id} not found"
                )
                handler.request.sendall(b"ERROR: Message not found\n")
                return

            original_sender = row[0]
            if original_sender != requester:
                conn.close()
                logger.warning(
                    f"Message deletion failed: {requester} not authorized to delete {message_id}"
                )
                handler.request.sendall(b"ERROR: Not authorized\n")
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

            self.broadcast({"action": "message_deleted", "message_id": message_id})
            logger.info(f"Message {message_id} deleted by {requester}")
            handler.request.sendall(b"MESSAGE_DELETED\n")
        except Exception as e:
            logger.error(
                f"Message deletion error for message {message_id}: {e}", exc_info=True
            )
            handler.request.sendall(b"ERROR: Server error\n")

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            logger.info("New client connection established")
            self.request.settimeout(5)  # Prevent server-side hangs
            try:
                buffer = ""
                while True:
                    try:
                        data = self.request.recv(4096)
                        if not data:
                            logger.info("Client disconnected: No data received")
                            break
                        buffer += data.decode(errors="ignore")
                        while "\n" in buffer:
                            line, buffer = buffer.split("\n", 1)
                            if not line.strip():
                                continue
                            try:
                                msg = json.loads(line)
                                logger.debug(f"Received message: {msg}")
                                action = msg.get("action", "")
                                method = getattr(
                                    self.server.handler_server, f"handle_{action}", None
                                )
                                if method:
                                    method(msg, self)
                                else:
                                    logger.warning(f"No handler for action: {action}")
                                    self.request.sendall(b"ERROR: Invalid action\n")
                            except json.JSONDecodeError as e:
                                logger.warning(
                                    f"Received invalid JSON: {line}, error: {e}"
                                )
                                self.request.sendall(b"ERROR: Invalid JSON\n")
                    except socket.timeout:
                        logger.warning("Client connection timed out")
                        break
                    except Exception as e:
                        logger.error(f"Client connection error: {e}", exc_info=True)
                        break
            finally:
                username = getattr(self, "username", None)
                if username and username in self.server.handler_server.clients:
                    del self.server.handler_server.clients[username]
                    logger.info(f"Client {username} disconnected")
                    self.server.handler_server.broadcast(
                        {"action": "user_left", "user": username}
                    )


# ==================== MAIN EXECUTION ====================
if __name__ == "__main__":
    import time

    logger.info("Starting Secure Chat Server")
    logger.info(f"pyotp available: {PYOTP_AVAILABLE}")

    # Register a test user for DAST tests
    db = DatabaseManager()
    db.register_user("alice", "password123", "dummy_rsa_key", role="user")
    db.register_user("bob", "password123", "dummy_rsa_key", role="user")
    db.register_user("admin", "adminpass", "dummy_rsa_key", role="admin")

    server = ChatServer()
    server.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        logger.info("Server manually shut down")
        server.stop()
