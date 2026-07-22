"""
http_honeypot.py

CyberShield HTTP Honeypot Simulator
"""

import random
import threading
import time

from honeypots.base_honeypot import BaseHoneypot
from logs.logger import Logger
from database.utils import current_timestamp


class HTTPHoneypot(BaseHoneypot):

    def __init__(self):

        super().__init__("HTTP Honeypot")

        self.logger = Logger()

        self.running = False

        self.paths = [

            "/",

            "/login",

            "/admin",

            "/.env",

            "/phpmyadmin",

            "/wp-login.php",

            "/robots.txt",

            "/config.php"

        ]

        self.methods = [

            "GET",

            "POST"

        ]

        self.user_agents = [

            "Mozilla/5.0",

            "curl/8.0",

            "python-requests/2.32",

            "Nmap Scripting Engine"

        ]

        self.fake_ips = [

            "203.0.113.11",

            "198.51.100.42",

            "192.0.2.66",

            "91.210.15.100"

        ]

    def simulate_request(self):

        ip = random.choice(self.fake_ips)

        method = random.choice(self.methods)

        path = random.choice(self.paths)

        agent = random.choice(self.user_agents)

        if path in ["/admin", "/.env", "/phpmyadmin"]:
            status = "403"
        elif path == "/":
            status = "200"
        else:
            status = "404"

        self.logger.log_http(
            ip,
            method,
            path,
            agent,
            status
        )

        print(
            f"[{current_timestamp()}] "
            f"HTTP EVENT "
            f"{ip} "
            f"{method} "
            f"{path}"
        )

    def run(self):

        self.start()

        while self.running:

            self.simulate_request()

            time.sleep(random.randint(1, 4))

    def run_background(self):

        thread = threading.Thread(
            target=self.run,
            daemon=True
        )

        thread.start()

        return thread