"""
playbooks.py
============

CyberShield Response Playbooks

Purpose
-------
Implements automated response playbooks for
security incidents detected by CyberShield.

Playbooks coordinate defensive actions based
on incident severity.

Author: CyberShield
"""

from response.actions import ResponseActions


class PlaybookEngine:
    """
    Executes predefined response playbooks.
    """

    def __init__(self):

        self.actions = ResponseActions()

        self.playbooks_executed = 0

        self.failed_playbooks = 0

        self.last_playbook = None

        print("[Playbook Engine] Initialized.")

    # =====================================================
    # MAIN EXECUTION
    # =====================================================

    def execute(
        self,
        severity,
        incident
    ):
        """
        Execute a playbook based on severity.
        """

        severity = severity.upper()

        try:

            if severity == "LOW":

                self.low_playbook(
                    incident
                )

            elif severity == "MEDIUM":

                self.medium_playbook(
                    incident
                )

            elif severity == "HIGH":

                self.high_playbook(
                    incident
                )

            elif severity == "CRITICAL":

                self.critical_playbook(
                    incident
                )

            else:

                print(
                    f"[Playbook] Unknown severity: {severity}"
                )

                return False

            self.playbooks_executed += 1

            return True

        except Exception as error:

            self.failed_playbooks += 1

            print(
                "[Playbook]",
                error
            )

            return False

    # =====================================================
    # LOW PLAYBOOK
    # =====================================================

    def low_playbook(
        self,
        incident
    ):
        """
        LOW severity response.
        """

        print(
            "[Playbook] LOW Response"
        )

        self.actions.log_incident(
            incident
        )

    # =====================================================
    # MEDIUM PLAYBOOK
    # =====================================================

    def medium_playbook(
        self,
        incident
    ):
        """
        MEDIUM severity response.
        """

        print(
            "[Playbook] MEDIUM Response"
        )

        self.actions.log_incident(
            incident
        )

        self.actions.notify_analyst(
            incident
        )
            # =====================================================
    # HIGH PLAYBOOK
    # =====================================================

    def high_playbook(
        self,
        incident
    ):
        """
        HIGH severity response.
        """

        print(
            "[Playbook] HIGH Response"
        )

        self.actions.log_incident(
            incident
        )

        self.actions.notify_analyst(
            incident
        )

        source_ip = getattr(
            incident,
            "source_ip",
            None
        )

        if source_ip:

            self.actions.block_ip(

                source_ip,

                "High Severity Incident"

            )

    # =====================================================
    # CRITICAL PLAYBOOK
    # =====================================================

    def critical_playbook(
        self,
        incident
    ):
        """
        CRITICAL severity response.
        """

        print(
            "[Playbook] CRITICAL Response"
        )

        self.actions.log_incident(
            incident
        )

        self.actions.notify_analyst(
            incident
        )

        source_ip = getattr(
            incident,
            "source_ip",
            None
        )

        if source_ip:

            self.actions.block_ip(

                source_ip,

                "Critical Incident"

            )

        hostname = getattr(
            incident,
            "hostname",
            None
        )

        if hostname:

            self.actions.quarantine_host(
                hostname
            )

    # =====================================================
    # DEFAULT PLAYBOOK
    # =====================================================

    def default_playbook(
        self,
        incident
    ):
        """
        Fallback response.
        """

        self.actions.log_incident(
            incident
        )

    # =====================================================
    # EXECUTE MULTIPLE PLAYBOOKS
    # =====================================================

    def execute_multiple(
        self,
        incidents
    ):
        """
        Execute playbooks for multiple incidents.
        """

        results = []

        for incident in incidents:

            severity = getattr(

                incident,

                "severity",

                "LOW"

            )

            results.append(

                self.execute(

                    severity,

                    incident

                )

            )

        return results

    # =====================================================
    # PLAYBOOK INFORMATION
    # =====================================================

    def available_playbooks(self):
        """
        Return available playbooks.
        """

        return [

            "LOW",

            "MEDIUM",

            "HIGH",

            "CRITICAL"

        ]

    # =====================================================
    # STATISTICS
    # =====================================================

    def statistics(self):
        """
        Return playbook statistics.
        """

        return {

            "executed":
                self.playbooks_executed,

            "failed":
                self.failed_playbooks,

            "available":
                len(

                    self.available_playbooks()

                )

        }

    # =====================================================
    # STATUS
    # =====================================================

    def status(self):
        """
        Return playbook engine status.
        """

        return {

            "module":
                "Playbook Engine",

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
        Verify playbook engine.
        """

        return {

            "actions_loaded":

                self.actions is not None,

            "available_playbooks":

                len(

                    self.available_playbooks()

                ) > 0

        }

    # =====================================================
    # RESET
    # =====================================================

    def reset(self):
        """
        Reset playbook statistics.
        """

        self.playbooks_executed = 0

        self.failed_playbooks = 0

        self.last_playbook = None

        print(
            "[Playbook Engine] Reset completed."
        )

    # =====================================================
    # SHUTDOWN
    # =====================================================

    def shutdown(self):
        """
        Shutdown playbook engine.
        """

        print(
            "[Playbook Engine] Shutdown complete."
        )

    # =====================================================
    # SUMMARY
    # =====================================================

    def summary(self):
        """
        Return summary information.
        """

        return {

            "executed":
                self.playbooks_executed,

            "failed":
                self.failed_playbooks

        }

    # =====================================================
    # PRINT SUMMARY
    # =====================================================

    def print_summary(self):
        """
        Display playbook statistics.
        """

        summary = self.summary()

        print("\n========== Playbook Summary ==========")

        print(
            f"Executed : {summary['executed']}"
        )

        print(
            f"Failed   : {summary['failed']}"
        )

        print("======================================\n")