"""
ssh_honeypot.py

CyberShield SSH Honeypot Simulator

Generates realistic SSH login events for SIEM testing.
"""

import random
import threading
import time

from honeypots.base_honeypot import BaseHoneypot
from logs.logger import Logger
from database.utils import current_timestamp


class SSHHoneypot(BaseHoneypot):

    def __init__(self):

        super().__init__("SSH Honeypot")

        self.logger = Logger()

        self.running = False

        self.fake_users = [
            "root",
            "admin",
            "ubuntu",
            "test",
            "guest"
        ]

        self.fake_passwords = [
            "admin",
            "password",
            "123456",
            "qwerty",
            "root"
        ]

        self.fake_ips = [
            "203.0.113.10",
            "198.51.100.23",
            "192.0.2.45",
            "45.12.23.90",
            "91.210.15.7"
        ]

    def simulate_login_attempt(self):

        ip = random.choice(self.fake_ips)

        username = random.choice(self.fake_users)

        password = random.choice(self.fake_passwords)

        status = random.choice(["FAILED", "FAILED", "FAILED", "SUCCESS"])

        self.logger.log_ssh(
            ip,
            username,
            password,
            status
        )

        print(
            f"[{current_timestamp()}] "
            f"SSH EVENT "
            f"{ip} "
            f"{username} "
            f"{status}"
        )

    def run(self):

        self.start()

        while self.running:

            self.simulate_login_attempt()

            time.sleep(random.randint(2, 5))

    def run_background(self):

        thread = threading.Thread(
            target=self.run,
            daemon=True
        )

        thread.start()

        return thread
    