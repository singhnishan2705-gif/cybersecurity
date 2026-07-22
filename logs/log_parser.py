"""
log_parser.py

Reads raw honeypot logs and converts them
into structured Python dictionaries.
"""

import re

from pathlib import Path


RAW_LOG_DIR = Path(__file__).resolve().parent / "raw"


class LogParser:

    SSH_PATTERN = re.compile(

        r"\[(.*?)\]\s+"
        r"IP=(.*?)\s+"
        r"USER=(.*?)\s+"
        r"PASSWORD=(.*?)\s+"
        r"STATUS=(.*)"

    )

    HTTP_PATTERN = re.compile(

        r"\[(.*?)\]\s+"
        r"IP=(.*?)\s+"
        r"METHOD=(.*?)\s+"
        r"URL=(.*?)\s+"
        r"AGENT=(.*?)\s+"
        r"STATUS=(.*)"

    )

    # ------------------------------------------------------

    def parse_ssh(self):

        ssh_file = RAW_LOG_DIR / "ssh.log"

        events = []

        if not ssh_file.exists():

            return events

        with open(ssh_file, "r", encoding="utf-8") as file:

            for line in file:

                match = self.SSH_PATTERN.match(line.strip())

                if match:

                    events.append({

                        "timestamp": match.group(1),

                        "source_ip": match.group(2),

                        "username": match.group(3),

                        "password": match.group(4),

                        "status": match.group(5)

                    })

        return events

    # ------------------------------------------------------

    def parse_http(self):

        http_file = RAW_LOG_DIR / "http.log"

        events = []

        if not http_file.exists():

            return events

        with open(http_file, "r", encoding="utf-8") as file:

            for line in file:

                match = self.HTTP_PATTERN.match(line.strip())

                if match:

                    events.append({

                        "timestamp": match.group(1),

                        "source_ip": match.group(2),

                        "method": match.group(3),

                        "url": match.group(4),

                        "user_agent": match.group(5),

                        "status": match.group(6)

                    })

        return events

    # ------------------------------------------------------

    def parse_all(self):

        return {

            "ssh": self.parse_ssh(),

            "http": self.parse_http()

        }