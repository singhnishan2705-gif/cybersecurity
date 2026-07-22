"""
Configuration for CyberShield Honeypots.
"""

# Safe, non-privileged ports
SSH_PORT = 2222
HTTP_PORT = 8080

HOST = "0.0.0.0"

SSH_TIMEOUT = 30
HTTP_TIMEOUT = 30

MAX_CONNECTIONS = 100

LOG_ALL_REQUESTS = True

PROJECT_NAME = "CyberShield"

VERSION = "1.0"

FAKE_HOSTNAME = "ubuntu-server"

FAKE_DOMAIN = "cybershield.local"