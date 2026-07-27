"""
indicators.py
=============

CyberShield Threat Intelligence

Purpose
-------
Stores Indicators of Compromise (IOCs) used by
the detection engine.

Author: CyberShield
"""

from typing import Set


class ThreatIndicators:
    """
    Stores threat intelligence used by
    CyberShield detection rules.
    """

    def __init__(self):

        # ==================================================
        # MALICIOUS IP ADDRESSES
        # ==================================================

        self.malicious_ips: Set[str] = {

            # Documentation IPs (RFC 5737)
            "203.0.113.10",
            "203.0.113.20",

            "198.51.100.15",
            "198.51.100.23",

            "192.0.2.99"

        }

        # ==================================================
        # SUSPICIOUS USER AGENTS
        # ==================================================

        self.suspicious_user_agents: Set[str] = {

            "curl/8.0",

            "python-requests/2.32",

            "python-urllib",

            "wget",

            "sqlmap",

            "Nikto",

            "Nmap Scripting Engine",

            "masscan"

        }

        # ==================================================
        # SENSITIVE HTTP PATHS
        # ==================================================

        self.sensitive_paths: Set[str] = {

            "/admin",

            "/login",

            "/administrator",

            "/wp-login.php",

            "/phpmyadmin",

            "/.git",

            "/.env",

            "/config.php",

            "/backup.zip",

            "/database.sql"

        }

        # ==================================================
        # COMMON SSH USERNAMES
        # ==================================================

        self.suspicious_usernames: Set[str] = {

            "root",

            "admin",

            "administrator",

            "ubuntu",

            "oracle",

            "postgres",

            "test",

            "guest"

        }

        print("[Threat Indicators] Loaded.")

    # ======================================================
    # IP LOOKUP
    # ======================================================

    def is_malicious_ip(
        self,
        ip_address: str
    ) -> bool:
        """
        Check whether an IP address
        exists in the IOC database.
        """

        return ip_address in self.malicious_ips

    # ======================================================
    # USER AGENT LOOKUP
    # ======================================================

    def is_suspicious_user_agent(
        self,
        user_agent: str
    ) -> bool:
        """
        Check whether a User-Agent
        is suspicious.
        """

        return user_agent in self.suspicious_user_agents

        # ======================================================
    # PATH LOOKUP
    # ======================================================

    def is_sensitive_path(
        self,
        path: str
    ) -> bool:
        """
        Check whether an HTTP path is sensitive.
        """

        return path in self.sensitive_paths

    # ======================================================
    # USERNAME LOOKUP
    # ======================================================

    def is_suspicious_username(
        self,
        username: str
    ) -> bool:
        """
        Check whether an SSH username is suspicious.
        """

        return username in self.suspicious_usernames

    # ======================================================
    # MALICIOUS IP MANAGEMENT
    # ======================================================

    def add_malicious_ip(
        self,
        ip_address: str
    ):
        """
        Add a malicious IP address.
        """

        self.malicious_ips.add(ip_address)

    def remove_malicious_ip(
        self,
        ip_address: str
    ):
        """
        Remove a malicious IP address.
        """

        self.malicious_ips.discard(ip_address)

    # ======================================================
    # USER AGENT MANAGEMENT
    # ======================================================

    def add_user_agent(
        self,
        user_agent: str
    ):
        """
        Add a suspicious User-Agent.
        """

        self.suspicious_user_agents.add(
            user_agent
        )

    def remove_user_agent(
        self,
        user_agent: str
    ):
        """
        Remove a suspicious User-Agent.
        """

        self.suspicious_user_agents.discard(
            user_agent
        )

    # ======================================================
    # SENSITIVE PATH MANAGEMENT
    # ======================================================

    def add_sensitive_path(
        self,
        path: str
    ):
        """
        Add a sensitive HTTP path.
        """

        self.sensitive_paths.add(path)

    def remove_sensitive_path(
        self,
        path: str
    ):
        """
        Remove a sensitive HTTP path.
        """

        self.sensitive_paths.discard(path)

    # ======================================================
    # USERNAME MANAGEMENT
    # ======================================================

    def add_username(
        self,
        username: str
    ):
        """
        Add a suspicious username.
        """

        self.suspicious_usernames.add(
            username
        )

    def remove_username(
        self,
        username: str
    ):
        """
        Remove a suspicious username.
        """

        self.suspicious_usernames.discard(
            username
        )

            # ======================================================
    # LIST INDICATORS
    # ======================================================

    def list_malicious_ips(self):
        """
        Return all malicious IP addresses.
        """
        return sorted(self.malicious_ips)

    def list_user_agents(self):
        """
        Return all suspicious User-Agent strings.
        """
        return sorted(self.suspicious_user_agents)

    def list_sensitive_paths(self):
        """
        Return all sensitive HTTP paths.
        """
        return sorted(self.sensitive_paths)

    def list_usernames(self):
        """
        Return all suspicious SSH usernames.
        """
        return sorted(self.suspicious_usernames)

    # ======================================================
    # STATISTICS
    # ======================================================

    def statistics(self):
        """
        Return threat intelligence statistics.
        """

        return {

            "malicious_ips":
                len(self.malicious_ips),

            "user_agents":
                len(self.suspicious_user_agents),

            "sensitive_paths":
                len(self.sensitive_paths),

            "usernames":
                len(self.suspicious_usernames)

        }

    # ======================================================
    # RESET
    # ======================================================

    def reset(self):
        """
        Remove all indicators.

        Useful for testing.
        """

        self.malicious_ips.clear()

        self.suspicious_user_agents.clear()

        self.sensitive_paths.clear()

        self.suspicious_usernames.clear()

        print(
            "[Threat Indicators] Reset completed."
        )

    # ======================================================
    # STATUS
    # ======================================================

    def status(self):
        """
        Return current module status.
        """

        return {

            "module":
                "Threat Indicators",

            "loaded":
                True,

            "statistics":
                self.statistics()

        }

    # ======================================================
    # HEALTH CHECK
    # ======================================================

    def health_check(self):
        """
        Verify all indicator collections exist.
        """

        return {

            "malicious_ips":
                isinstance(
                    self.malicious_ips,
                    set
                ),

            "user_agents":
                isinstance(
                    self.suspicious_user_agents,
                    set
                ),

            "sensitive_paths":
                isinstance(
                    self.sensitive_paths,
                    set
                ),

            "usernames":
                isinstance(
                    self.suspicious_usernames,
                    set
                )

        }

    # ======================================================
    # EXPORT
    # ======================================================

    def export(self):
        """
        Export all indicators as a dictionary.

        Can later be saved to JSON.
        """

        return {

            "malicious_ips":
                self.list_malicious_ips(),

            "user_agents":
                self.list_user_agents(),

            "sensitive_paths":
                self.list_sensitive_paths(),

            "usernames":
                self.list_usernames()

        }