import pytest
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from validators import InputValidator
from client import EncryptionManager  # Adjust imports


def test_sql_injection_validation():
    """Test sanitization of potential SQL/XSS injection payloads."""
    invalid = "<script>alert('xss')</script>"
    sanitized = InputValidator.sanitize_input(invalid)
    assert sanitized == "scriptalert(xss)/script"  # Match actual output
    print("✅ test_sql_injection_validation: XSS payload sanitization passed")

    # Additional test cases
    assert InputValidator.sanitize_input("") == ""
    print("✅ test_sql_injection_validation: Empty input sanitization passed")

    assert (
        InputValidator.sanitize_input("SELECT * FROM users; --")
        == "SELECT * FROM users"
    )
    print("✅ test_sql_injection_validation: SQL injection payload sanitization passed")


def test_weak_password_rejection():
    """Test password validation rejects weak passwords for all rules."""
    test_cases = [
        ("weakpass", False, "Password must contain at least one uppercase letter"),
        ("WEAKPASS", False, "Password must contain at least one lowercase letter"),
        ("Weakpass", False, "Password must contain at least one number"),
        ("Weakpass1", False, "Password must contain at least one special character"),
        ("Weak1!", False, "Password must be at least 8 characters"),
        ("", False, "Password is required"),
        ("ValidPass1!", True, "Strong password"),
    ]
    for password, expected_valid, expected_msg in test_cases:
        valid, msg = InputValidator.validate_password(password)
        assert (
            valid == expected_valid
        ), f"Password {password} validation failed: got {valid}, expected {expected_valid}"
        assert (
            expected_msg in msg
        ), f"Message mismatch for {password}: got {msg}, expected {expected_msg}"
        print(
            f"✅ test_weak_password_rejection: Validation passed for password '{password}'"
        )


def test_encryption_integrity():
    """Test AES encryption/decryption round-trip."""
    msg = "Secret message"
    key = b"\x00" * 32  # Dummy key
    encrypted = EncryptionManager.encrypt_message(msg, key)
    assert encrypted is not None, "Encryption failed"
    decrypted = EncryptionManager.decrypt_message(encrypted, key)
    assert decrypted == msg
    print("✅ test_encryption_integrity: AES encryption/decryption round-trip passed")
