"""
Simple tests for validators
Run with: pytest tests/
"""

import sys
import os

# Add parent directory to path so we can import validators
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from validators import InputValidator


def test_valid_username():
    """Test that valid usernames pass"""
    is_valid, msg = InputValidator.validate_username("john_doe")
    assert is_valid == True
    print("✅ Valid username test passed")


def test_invalid_username_short():
    """Test that short usernames fail"""
    is_valid, msg = InputValidator.validate_username("ab")
    assert is_valid == False
    print("✅ Short username test passed")


def test_valid_password():
    """Test that strong passwords pass"""
    is_valid, msg = InputValidator.validate_password("SecurePass123!")
    assert is_valid == True
    print("✅ Valid password test passed")


def test_invalid_password_weak():
    """Test that weak passwords fail"""
    is_valid, msg = InputValidator.validate_password("weak")
    assert is_valid == False
    print("✅ Weak password test passed")


def test_sanitize_input():
    """Test input sanitization"""
    dangerous = "<script>alert('xss')</script>"
    sanitized = InputValidator.sanitize_input(dangerous)
    assert "<" not in sanitized
    assert ">" not in sanitized
    print("✅ Sanitization test passed")


if __name__ == "__main__":
    # Run tests manually
    print("\n=== Running Tests ===\n")
    test_valid_username()
    test_invalid_username_short()
    test_valid_password()
    test_invalid_password_weak()
    test_sanitize_input()
    print("\n✅ All tests passed!\n")
