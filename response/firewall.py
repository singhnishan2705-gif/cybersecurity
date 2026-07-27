"""
firewall.py
===========

CyberShield Firewall Manager

Purpose
-------
Provides a safe interface for managing malicious
IP addresses as part of CyberShield's automated
response system.

By default, the manager operates in SIMULATION
mode and does not modify the operating system's
firewall.

Author: CyberShield
"""

from datetime import datetime


class FirewallManager:
    """
    Manages firewall response actions.
    """

    def __init__(self, simulation_mode=True):

        # ==========================================
        # CONFIGURATION
        # ==========================================

        self.simulation_mode = simulation_mode

        # ==========================================
        # STATE
        # ==========================================

        self.blocked_ips = set()

        self.block_history = []

        self.actions_executed = 0

        self.failed_actions = 0

        self.last_action = None

        print(
            f"[Firewall] Initialized "
            f"(Simulation={self.simulation_mode})"
        )

    # =====================================================
    # BLOCK IP
    # =====================================================

    def block_ip(
        self,
        ip_address
    ):
        """
        Block an IP address.
        """

        if ip_address in self.blocked_ips:

            print(
                f"[Firewall] {ip_address} already blocked."
            )

            return False

        try:

            if self.simulation_mode:

                print(
                    f"[SIMULATION] Blocking {ip_address}"
                )

            else:

                # Real firewall integration can be
                # implemented later.
                pass

            self.blocked_ips.add(
                ip_address
            )

            self.block_history.append({

                "timestamp":
                    datetime.now(),

                "action":
                    "BLOCK",

                "ip":
                    ip_address

            })

            self.actions_executed += 1

            self.last_action = datetime.now()

            return True

        except Exception as error:

            self.failed_actions += 1

            print(error)

            return False

    # =====================================================
    # UNBLOCK IP
    # =====================================================

    def unblock_ip(
        self,
        ip_address
    ):
        """
        Remove an IP from the blocked list.
        """

        if ip_address not in self.blocked_ips:

            return False

        try:

            if self.simulation_mode:

                print(
                    f"[SIMULATION] Unblocking {ip_address}"
                )

            else:

                # Real firewall integration can be
                # implemented later.
                pass

            self.blocked_ips.remove(
                ip_address
            )

            self.block_history.append({

                "timestamp":
                    datetime.now(),

                "action":
                    "UNBLOCK",

                "ip":
                    ip_address

            })

            self.actions_executed += 1

            self.last_action = datetime.now()

            return True

        except Exception as error:

            self.failed_actions += 1

            print(error)

            return False

            # =====================================================
    # BLOCK STATUS
    # =====================================================

    def is_blocked(
        self,
        ip_address
    ):
        """
        Check whether an IP address
        is currently blocked.
        """

        return ip_address in self.blocked_ips

    # =====================================================
    # LIST BLOCKED IPS
    # =====================================================

    def list_blocked_ips(self):
        """
        Return all blocked IP addresses.
        """

        return sorted(
            self.blocked_ips
        )

    # =====================================================
    # BLOCK HISTORY
    # =====================================================

    def get_history(self):
        """
        Return firewall action history.
        """

        return self.block_history

    # =====================================================
    # CLEAR BLOCKED IPS
    # =====================================================

    def clear_blocks(self):
        """
        Remove every blocked IP.
        """

        self.blocked_ips.clear()

        self.block_history.append({

            "timestamp":
                datetime.now(),

            "action":
                "CLEAR_ALL",

            "ip":
                "ALL"

        })

        self.actions_executed += 1

        self.last_action = datetime.now()

        print(
            "[Firewall] All IP blocks cleared."
        )

    # =====================================================
    # BLOCK MULTIPLE IPS
    # =====================================================

    def block_multiple(
        self,
        ip_addresses
    ):
        """
        Block multiple IP addresses.
        """

        results = {}

        for ip in ip_addresses:

            results[ip] = self.block_ip(
                ip
            )

        return results

    # =====================================================
    # UNBLOCK MULTIPLE IPS
    # =====================================================

    def unblock_multiple(
        self,
        ip_addresses
    ):
        """
        Unblock multiple IP addresses.
        """

        results = {}

        for ip in ip_addresses:

            results[ip] = self.unblock_ip(
                ip
            )

        return results

    # =====================================================
    # BLOCK COUNT
    # =====================================================

    def total_blocked(self):
        """
        Return the number of blocked IPs.
        """

        return len(
            self.blocked_ips
        )

    # =====================================================
    # ACTION COUNTERS
    # =====================================================

    def total_actions(self):
        """
        Return successful firewall actions.
        """

        return self.actions_executed

    def total_failures(self):
        """
        Return failed firewall actions.
        """

        return self.failed_actions

        # =====================================================
    # FIREWALL STATISTICS
    # =====================================================

    def statistics(self):
        """
        Return firewall statistics.
        """

        return {

            "blocked_ips":
                len(self.blocked_ips),

            "actions_executed":
                self.actions_executed,

            "failed_actions":
                self.failed_actions,

            "history_entries":
                len(self.block_history),

            "simulation_mode":
                self.simulation_mode,

            "last_action":
                self.last_action

        }

    # =====================================================
    # STATUS
    # =====================================================

    def status(self):
        """
        Return firewall status.
        """

        return {

            "module":
                "Firewall Manager",

            "running":
                True,

            "statistics":
                self.statistics()

        }

    # =====================================================
    # HEALTH CHECK
    # =====================================================

    def health_check(self):
        """
        Verify firewall manager state.
        """

        return {

            "initialized":
                True,

            "simulation_mode":
                self.simulation_mode,

            "history_available":
                isinstance(self.block_history, list),

            "blocked_ip_store":
                isinstance(self.blocked_ips, set)

        }

    # =====================================================
    # EXPORT BLOCK LIST
    # =====================================================

    def export_block_list(self):
        """
        Export blocked IPs as a list.
        Useful for reports or dashboards.
        """

        return list(self.blocked_ips)

    # =====================================================
    # RESET
    # =====================================================

    def reset(self):
        """
        Reset firewall manager state.
        """

        self.blocked_ips.clear()

        self.block_history.clear()

        self.actions_executed = 0

        self.failed_actions = 0

        self.last_action = None

        print(
            "[Firewall] Reset completed."
        )

    # =====================================================
    # SHUTDOWN
    # =====================================================

    def shutdown(self):
        """
        Shutdown firewall manager.
        """

        print(
            "[Firewall] Shutdown complete."
        )

    # =====================================================
    # SUMMARY
    # =====================================================

    def summary(self):
        """
        Return a concise firewall summary.
        """

        return {

            "blocked_ips":
                len(self.blocked_ips),

            "actions":
                self.actions_executed,

            "failures":
                self.failed_actions,

            "simulation":
                self.simulation_mode

        }

    # =====================================================
    # PRINT SUMMARY
    # =====================================================

    def print_summary(self):
        """
        Display firewall statistics.
        """

        summary = self.summary()

        print("\n========== Firewall Summary ==========")

        print(
            f"Blocked IPs : {summary['blocked_ips']}"
        )

        print(
            f"Actions     : {summary['actions']}"
        )

        print(
            f"Failures    : {summary['failures']}"
        )

        print(
            f"Simulation  : {summary['simulation']}"
        )

        print("======================================\n")