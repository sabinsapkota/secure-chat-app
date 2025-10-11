"""
Input validation for Secure Chat Application
Validates usernames, passwords, and sanitizes inputs
"""

import re


class InputValidator:
    """Validates user inputs for security"""

    @staticmethod
    def validate_username(username):
        """
        Validate username
        Rules: 3-20 characters, letters, numbers, underscore only
        """
        if not username or not isinstance(username, str):
            return False, "❌ Username is required"

        username = username.strip()

        if len(username) < 3:
            return False, "❌ Username must be at least 3 characters"

        if len(username) > 20:
            return False, "❌ Username must be less than 20 characters"

        if not re.match(r"^[a-zA-Z0-9_]+$", username):
            return (
                False,
                "❌ Username can only contain letters, numbers, and underscore",
            )

        return True, "✅ Valid username"

    @staticmethod
    def validate_password(password):
        """
        Validate password strength
        Rules:
        - At least 8 characters
        - At least one uppercase letter
        - At least one lowercase letter
        - At least one number
        - At least one special character
        """
        if not password or not isinstance(password, str):
            return False, "❌ Password is required"

        if len(password) < 8:
            return False, "❌ Password must be at least 8 characters"

        if not re.search(r"[A-Z]", password):
            return False, "❌ Password must contain at least one uppercase letter"

        if not re.search(r"[a-z]", password):
            return False, "❌ Password must contain at least one lowercase letter"

        if not re.search(r"\d", password):
            return False, "❌ Password must contain at least one number"

        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            return (
                False,
                "❌ Password must contain at least one special character (!@#$%^&*...)",
            )

        return True, "✅ Strong password"

    @staticmethod
    def sanitize_input(input_string):
        """
        Remove dangerous characters from input
        Prevents SQL injection and XSS attacks
        """
        if not input_string:
            return ""

        # Convert to string
        sanitized = str(input_string)

        # Remove dangerous characters
        dangerous_chars = ["<", ">", '"', "'", ";", "--", "/*", "*/"]

        for char in dangerous_chars:
            sanitized = sanitized.replace(char, "")

        return sanitized.strip()

    @staticmethod
    def validate_totp_code(totp_code):
        """Validate 2FA code format"""
        if not totp_code:
            return False, "❌ 2FA code is required"

        if not totp_code.isdigit():
            return False, "❌ 2FA code must contain only numbers"

        if len(totp_code) != 6:
            return False, "❌ 2FA code must be 6 digits"

        return True, "✅ Valid 2FA code format"


# Test the validator
if __name__ == "__main__":
    print("\n=== Testing Input Validator ===\n")

    # Test usernames
    test_usernames = ["john", "john_doe", "user@123", "ab", "valid_user_123"]

    print("Testing Usernames:")
    for username in test_usernames:
        valid, message = InputValidator.validate_username(username)
        print(f"  '{username}': {message}")

    print("\nTesting Passwords:")
    test_passwords = ["weak", "StrongPass1!", "nospecial123A", "Short1!"]

    for password in test_passwords:
        valid, message = InputValidator.validate_password(password)
        print(f"  '{password}': {message}")

    print("\nTesting Sanitization:")
    dangerous = "<script>alert('xss')</script>"
    sanitized = InputValidator.sanitize_input(dangerous)
    print(f"  Original: {dangerous}")
    print(f"  Sanitized: {sanitized}")
