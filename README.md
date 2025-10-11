# Secure Chat Application

A secure end-to-end encrypted chat application with DevSecOps practices.

# Security Features

- **End-to-End Encryption**: RSA-2048 + AES-256
- **Two-Factor Authentication**: Google Authenticator (TOTP)
- **Role-Based Access Control**: Admin and User roles
- **Input Validation**: Prevents injection attacks
- **Secure Key Management**: Environment-based configuration
- **Ephemeral Messages**: Auto-delete after time limit
- **Audit Logging**: Track security events

#Prerequisites

- Python 3.8 or higher
- pip (Python package manager)

## Installation

1. Clone the repository:

- git clone https://github.com/sabinsapkota/secure-chat-app.git
- cd secure-chat-app
- pip install -r requirements.txt

2. Running the Application

- python server.py
- python client.py in new terminal

# First Time Setup

- Register with a strong password
- Scan QR code with Google Authenticator
- Save your 2FA secret key

# Sending Messages

- Select a user from the list
- Type your message
- Press Enter or click Send

# Ephemeral Messages

- Go to Settings → Toggle Ephemeral Mode
- Messages will auto-delete after 24 hours
