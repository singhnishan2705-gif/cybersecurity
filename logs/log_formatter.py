"""
log_formatter.py

Converts honeypot events into a normalized dictionary.
"""


class LogFormatter:

    @staticmethod
    def ssh_event(

        timestamp,

        source_ip,

        username,

        password,

        status,

    ):

        return {

            "timestamp": timestamp,

            "source_ip": source_ip,

            "honeypot": "SSH",

            "event_type": "LOGIN_ATTEMPT",

            "severity": "LOW",

            "username": username,

            "credential_attempt": f"{username}:{password}",

            "action": "Authentication",

            "status": status,

        }

    # ------------------------------------------------------

    @staticmethod
    def http_event(

        timestamp,

        source_ip,

        method,

        url,

        user_agent,

        status,

    ):

        return {

            "timestamp": timestamp,

            "source_ip": source_ip,

            "honeypot": "HTTP",

            "event_type": "HTTP_REQUEST",

            "severity": "LOW",

            "url": url,

            "http_method": method,

            "user_agent": user_agent,

            "action": "Web Request",

            "status": status,

        }