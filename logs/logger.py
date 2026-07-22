"""
logger.py

CyberShield Logging System

Responsible for writing raw honeypot logs.
"""

from pathlib import Path

from database.utils import (
    current_timestamp,
    ensure_directory,
)

RAW_LOG_DIR = Path(__file__).resolve().parent / "raw"

ensure_directory(RAW_LOG_DIR)


class Logger:

    def __init__(self):

        self.ssh_log = RAW_LOG_DIR / "ssh.log"

        self.http_log = RAW_LOG_DIR / "http.log"

    # ------------------------------------------------------

    def _write(self, file_path, message):

        with open(file_path, "a", encoding="utf-8") as file:

            file.write(message + "\n")

    # ------------------------------------------------------

    def log_ssh(
        self,
        source_ip,
        username,
        password,
        status,
    ):

        log = (

            f"[{current_timestamp()}] "

            f"IP={source_ip} "

            f"USER={username} "

            f"PASSWORD={password} "

            f"STATUS={status}"

        )

        self._write(self.ssh_log, log)

    # ------------------------------------------------------

    def log_http(

        self,

        source_ip,

        method,

        url,

        user_agent,

        status,

    ):

        log = (

            f"[{current_timestamp()}] "

            f"IP={source_ip} "

            f"METHOD={method} "

            f"URL={url} "

            f"AGENT={user_agent} "

            f"STATUS={status}"

        )

        self._write(self.http_log, log)

    # ------------------------------------------------------

    def log_system(self, message):

        system_log = RAW_LOG_DIR / "system.log"

        log = f"[{current_timestamp()}] {message}"

        self._write(system_log, log)