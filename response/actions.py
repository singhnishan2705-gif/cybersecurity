"""
actions.py
==========

CyberShield Response Actions

Purpose
-------
Implements defensive response actions that can
be executed by the Response Engine or Playbooks.

Responsibilities
----------------
1. Block malicious IPs
2. Quarantine attackers
3. Notify analysts
4. Log response actions
5. Isolate compromised hosts (simulation)

Author: CyberShield
"""

from datetime import datetime

from response.firewall import FirewallManager
from response.notifier import Notifier
from response.quarantine import QuarantineManager
from response.logger import ResponseLogger

logger = ResponseLogger()

class ResponseActions:
    """
    Collection of defensive response actions.
    """

    def __init__(self):

        # ==========================================
        # COMPONENTS
        # ==========================================

        self.firewall = FirewallManager()

        self.notifier = Notifier()

        self.quarantine = QuarantineManager()

        self.logger = ResponseLogger()

        # ==========================================
        # STATISTICS
        # ==========================================

        self.actions_executed = 0

        self.failed_actions = 0

        self.last_action = None

        print("[Response Actions] Initialized.")

    # ==================================================
    # BLOCK IP
    # ==================================================

    def block_ip(
        self,
        ip_address,
        reason="Malicious Activity"
    ):
        """
        Block a malicious IP address.
        """

        try:

            self.firewall.block_ip(
                ip_address
            )

            self.logger.log_action(

                "BLOCK_IP",

                ip_address,

                reason

            )

            self.actions_executed += 1

            self.last_action = datetime.now()

            print(
                f"[ACTION] Blocked {ip_address}"
            )

            return True

        except Exception as error:

            self.failed_actions += 1

            print(error)

            return False

    # ==================================================
    # UNBLOCK IP
    # ==================================================

    def unblock_ip(
        self,
        ip_address
    ):
        """
        Remove a firewall block.
        """

        try:

            self.firewall.unblock_ip(
                ip_address
            )

            self.logger.log_action(

                "UNBLOCK_IP",

                ip_address,

                "Manual Removal"

            )

            self.actions_executed += 1

            self.last_action = datetime.now()

            return True

        except Exception as error:

            self.failed_actions += 1

            print(error)

            return False

    # ==================================================
    # QUARANTINE
    # ==================================================

    def quarantine_host(
        self,
        host
    ):
        """
        Quarantine a compromised host.
        """

        try:

            self.quarantine.quarantine(
                host
            )

            self.logger.log_action(

                "QUARANTINE",

                host,

                "Host Isolation"

            )

            self.actions_executed += 1

            self.last_action = datetime.now()

            return True

        except Exception as error:

            self.failed_actions += 1

            print(error)

            return False

    # NOTIFY ANALYST
  

    def notify_analyst(
        self,
        incident,
        message=None
    ):
        """
        Notify the security analyst about an incident.
        """

        try:

            if message is None:

                severity = getattr(
                    incident,
                    "severity",
                    "LOW"
                )

                source_ip = getattr(
                    incident,
                    "source_ip",
                    "Unknown"
                )

                message = (
                    f"[{severity}] "
                    f"Incident detected from "
                    f"{source_ip}"
                )

            self.notifier.send_alert(
                message
            )

            self.logger.log_action(

                "NOTIFY_ANALYST",

                getattr(
                    incident,
                    "source_ip",
                    "Unknown"
                ),

                message

            )

            self.actions_executed += 1

            self.last_action = datetime.now()

            return True

        except Exception as error:

            self.failed_actions += 1

            print(error)

            return False

    
    # LOG INCIDENT
    

    def log_incident(
        self,
        incident
    ):
        """
        Store an incident in the response log.
        """

        try:

            self.logger.log(
                incident,
                "INCIDENT_LOGGED"
            )

            self.actions_executed += 1

            self.last_action = datetime.now()

            return True

        except Exception as error:

            self.failed_actions += 1

            print(error)

            return False

   
    # HOST ISOLATION (SIMULATION)
    
    def isolate_host(
        self,
        hostname
    ):
        """
        Simulate isolating a compromised host.
        """

        try:

            print(
                f"[ACTION] Host '{hostname}' "
                "has been isolated."
            )

            self.logger.log_action(

                "ISOLATE_HOST",

                hostname,

                "Host Isolation"

            )

            self.actions_executed += 1

            self.last_action = datetime.now()

            return True

        except Exception as error:

            self.failed_actions += 1

            print(error)

            return False


    # EXECUTE MULTIPLE ACTIONS
   

    def execute_actions(
        self,
        actions
    ):
        """
        Execute multiple response actions.

        Each action should be supplied as:
        (function, args, kwargs)
        """

        results = []

        for action in actions:

            function = action[0]

            args = action[1] if len(action) > 1 else ()

            kwargs = action[2] if len(action) > 2 else {}

            try:

                result = function(
                    *args,
                    **kwargs
                )

                results.append(result)

            except Exception as error:

                self.failed_actions += 1

                print(error)

                results.append(False)

        return results

    
    # INCIDENT RESPONSE
    

    def respond_to_incident(
        self,
        incident
    ):
        """
        Perform the default response workflow.
        """

        source_ip = getattr(
            incident,
            "source_ip",
            None
        )

        if source_ip:

            self.block_ip(
                source_ip,
                "Automated Response"
            )

        self.notify_analyst(
            incident
        )

        self.log_incident(
            incident
        )

            
    # ACTION STATISTICS
    

    def statistics(self):
        """
        Return response action statistics.
        """

        return {

            "actions_executed":
                self.actions_executed,

            "failed_actions":
                self.failed_actions,

            "last_action":
                self.last_action

        }

    
    # STATUS
    

    def status(self):
        """
        Return current action engine status.
        """

        return {

            "module":
                "Response Actions",

            "running":
                True,

            "statistics":
                self.statistics()

        }

    
    # HEALTH CHECK
    

    def health_check(self):
        """
        Verify all response components
        are initialized correctly.
        """

        return {

            "firewall":
                self.firewall is not None,

            "notifier":
                self.notifier is not None,

            "quarantine":
                self.quarantine is not None,

            "logger":
                self.logger is not None

        }

    
    # RESET
    

    def reset(self):
        """
        Reset action statistics.
        """

        self.actions_executed = 0

        self.failed_actions = 0

        self.last_action = None

        print(
            "[Response Actions] Reset completed."
        )

    
    # SHUTDOWN
    

    def shutdown(self):
        """
        Shutdown response actions.
        """

        print(
            "[Response Actions] Shutting down..."
        )

        print(
            "[Response Actions] Shutdown complete."
        )

    
    # SUMMARY


    def summary(self):
        """
        Return a concise summary.
        """

        return {

            "executed":
                self.actions_executed,

            "failed":
                self.failed_actions,

            "last_action":
                self.last_action

        }

    
    # PRINT SUMMARY
    

    def print_summary(self):
        """
        Display response action statistics.
        """

        summary = self.summary()

        print("\n========== Response Actions ==========")

        print(
            f"Executed : {summary['executed']}"
        )

        print(
            f"Failed   : {summary['failed']}"
        )

        print(
            f"Last     : {summary['last_action']}"
        )

        print("======================================\n")