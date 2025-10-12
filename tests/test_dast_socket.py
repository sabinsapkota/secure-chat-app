import pytest
import socket
import json
import logging
import sys
import os
from logging.handlers import RotatingFileHandler

# Ensure logs directory exists
# Ensure logs directory exists
log_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
os.makedirs(log_dir, exist_ok=True)
log_file = os.path.join(log_dir, "dast_test.log")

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

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from validators import InputValidator


@pytest.fixture(scope="module")
def server_connection():
    """Fixture to connect to the running server."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5)  # Prevent hanging
    try:
        logger.debug("Attempting to connect to localhost:12345")
        sock.connect(("localhost", 12345))
        logger.info("Connected to server for DAST testing")
        yield sock
    except Exception as e:
        logger.error(f"Failed to connect to server: {e}", exc_info=True)
        pytest.fail(f"Server connection failed: {e}")
    finally:
        sock.close()
        logger.info("Disconnected from server")


def test_dast_sql_injection(server_connection):
    """Test server resistance to SQL injection via socket messages."""
    payloads = [
        {
            "action": "send_message",
            "sender": "alice",
            "recipient": "bob",
            "message": "'); DROP TABLE users; --",
        },
        {"action": "login", "username": "admin' OR '1'='1", "password": "test"},
    ]
    for i, payload in enumerate(payloads):
        try:
            server_connection.sendall(json.dumps(payload).encode() + b"\n")
            response = server_connection.recv(1024).decode()
            logger.info(f"SQL injection test {i+1}: Sent {payload}, got {response}")
            assert (
                "error" in response.lower() or "invalid" in response.lower()
            ), f"SQL injection test {i+1} failed: Server accepted malicious payload {payload}"
            print(
                f"✅ DAST SQL injection test {i+1} passed: Payload {payload['action']} rejected"
            )
        except Exception as e:
            logger.error(f"SQL injection test {i+1} failed: {e}", exc_info=True)
            pytest.fail(f"SQL injection test {i+1} failed with payload {payload}: {e}")


def test_dast_xss(server_connection):
    """Test server resistance to XSS payloads."""
    payload = {
        "action": "send_message",
        "sender": "alice",
        "recipient": "bob",
        "message": "<script>alert('xss')</script>",
    }
    try:
        server_connection.sendall(json.dumps(payload).encode() + b"\n")
        response = server_connection.recv(1024).decode()
        logger.info(f"XSS test: Sent {payload}, got {response}")
        expected_sanitized = InputValidator.sanitize_input(payload["message"])
        assert (
            expected_sanitized == "scriptalert(xss)/script"
        ), "Sanitization logic changed unexpectedly"
        assert (
            "error" in response.lower() or expected_sanitized in response
        ), f"XSS test failed: Server accepted unsanitized payload {payload}"
        print("✅ DAST XSS test passed: Payload rejected or sanitized")
    except Exception as e:
        logger.error(f"XSS test failed: {e}", exc_info=True)
        pytest.fail(f"XSS test failed with payload {payload}: {e}")


def test_dast_buffer_overflow(server_connection):
    """Test server resistance to buffer overflow attempts."""
    payload = {
        "action": "send_message",
        "sender": "alice",
        "recipient": "bob",
        "message": "A" * 10000,
    }
    try:
        server_connection.sendall(json.dumps(payload).encode() + b"\n")
        response = server_connection.recv(1024).decode()
        logger.info(f"Buffer overflow test: Sent large payload, got {response}")
        assert (
            "error" in response.lower() or len(response) < 1000
        ), "Buffer overflow test failed: Server may be vulnerable to large inputs"
        print("✅ DAST buffer overflow test passed: Large payload handled safely")
    except Exception as e:
        logger.error(f"Buffer overflow test failed: {e}", exc_info=True)
        pytest.fail(f"Buffer overflow test failed: {e}")


def test_dast_auth_bypass(server_connection):
    """Test server resistance to authentication bypass attempts."""
    payload = {"action": "login", "username": "admin", "password": "wrongpass"}
    try:
        server_connection.sendall(json.dumps(payload).encode() + b"\n")
        response = server_connection.recv(1024).decode()
        logger.info(f"Auth bypass test: Sent {payload}, got {response}")
        assert (
            "failed" in response.lower() or "invalid" in response.lower()
        ), "Auth bypass test failed: Server may allow unauthorized access"
        print("✅ DAST auth bypass test passed: Invalid credentials rejected")
    except Exception as e:
        logger.error(f"Auth bypass test failed: {e}", exc_info=True)
        pytest.fail(f"Auth bypass test failed: {e}")
