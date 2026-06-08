# This file contains FAKE credentials for testing RepoShield.
# None of these are real. Do not use them.

# AWS - should be detected
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# GitHub token - should be detected
GITHUB_TOKEN = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890"


# Database URL - should be detected
DATABASE_URL = "postgresql://admin:supersecretpassword123@db.example.com:5432/mydb"

# JWT secret - should be detected
JWT_SECRET = "my-super-secret-jwt-signing-key-that-is-long-enough"

# Private key header - should be detected
PRIVATE_KEY_START = "-----BEGIN RSA PRIVATE KEY-----"

# These should NOT be detected (placeholders)
API_KEY = "your_api_key_here"
PASSWORD = "changeme"
SECRET = "xxxxxxxxxx"
TEST_TOKEN = "test_fake_token_12345"
EXAMPLE_KEY = "example-key-replace-this"
