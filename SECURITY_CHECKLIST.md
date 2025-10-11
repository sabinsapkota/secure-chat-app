# Security Checklist for Secure Chat Application

## Pre-Deployment Checklist

### Code Security

- [ ] All passwords are validated (min 8 chars, complexity)
- [ ] All usernames are validated
- [ ] No hardcoded passwords in code
- [ ] Input sanitization is enabled
- [ ] SQL injection prevention (parameterized queries)

### Cryptography

- [ ] Using RSA-2048 or higher
- [ ] Using AES-256 for message encryption
- [ ] Private keys are stored securely
- [ ] 2FA is enabled and working
- [ ] TOTP secrets are randomly generated

### File Security

- [ ] .gitignore includes sensitive files
- [ ] Private keys not committed to Git
- [ ] .env file not committed to Git
- [ ] Database file permissions are restricted

### Dependencies

- [ ] All packages are from requirements.txt
- [ ] No known vulnerabilities (run: safety check)
- [ ] Packages are up to date

### Testing

- [ ] Basic tests pass
- [ ] Security scan shows no HIGH issues
- [ ] Manual testing completed
