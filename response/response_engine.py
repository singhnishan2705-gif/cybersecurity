"""
response_engine.py
==================

CyberShield Automated Response Engine

Purpose
-------
The Response Engine receives validated security
incidents from the Correlation Engine and
coordinates defensive response actions.

Responsibilities
----------------
1. Receive correlated incidents
2. Determine response severity
3. Execute response playbooks
4. Log every response
5. Track response statistics

Author: CyberShield
"""

from datetime import datetime

from response.actions import ResponseActions
from response.playbooks import PlaybookEngine
from response.logger import ResponseLogger

logger = ResponseLogger()

class ResponseEngine:
    """
    Coordinates automated defensive responses.
    """

    def __init__(self):

        # ============================================
        # COMPONENTS
        # ============================================

        self.actions = ResponseActions()

        self.playbooks = PlaybookEngine()

        self.logger = ResponseLogger()

        # ============================================
        # STATISTICS
        # ============================================

        self.responses_executed = 0

        self.failed_responses = 0

        self.last_response = None

        print("[Response Engine] Initialized.")

    # ==================================================
    # MAIN ENTRY POINT
    # ==================================================

    def process_incident(self, incident):
        """
        Receive a correlated incident and
        execute the appropriate response.
        """

        if incident is None:
            return

        severity = getattr(
            incident,
            "severity",
            "LOW"
        ).upper()

        try:

            if severity == "CRITICAL":

                self.handle_critical(
                    incident
                )

            elif severity == "HIGH":

                self.handle_high(
                    incident
                )

            elif severity == "MEDIUM":

                self.handle_medium(
                    incident
                )

            else:

                self.handle_low(
                    incident
                )

            self.responses_executed += 1

            self.last_response = datetime.now()

        except Exception as error:

            self.failed_responses += 1

            print(
                "[Response Engine]",
                error
            )

    # ==================================================
    # RESPONSE HANDLERS
    # ==================================================

    def handle_critical(
        self,
        incident
    ):
        """
        Response for CRITICAL incidents.
        """

        print(
            "[CRITICAL] Executing response..."
        )

        self.logger.log(
            incident,
            "CRITICAL"
        )

        self.playbooks.execute(
            "critical",
            incident
        )

    def handle_high(
        self,
        incident
    ):
        """
        Response for HIGH incidents.
        """

        print(
            "[HIGH] Executing response..."
        )

        self.logger.log(
            incident,
            "HIGH"
        )

        self.playbooks.execute(
            "high",
            incident
        )

    def handle_medium(
        self,
        incident
    ):
        """
        Response for MEDIUM incidents.
        """

        print(
            "[MEDIUM] Executing response..."
        )

        self.logger.log(
            incident,
            "MEDIUM"
        )

        self.playbooks.execute(
            "medium",
            incident
        )

    def handle_low(
        self,
        incident
    ):
        """
        Response for LOW incidents.
        """

        print(
            "[LOW] Executing response..."
        )

        self.logger.log(
            incident,
            "LOW"
        )

        self.playbooks.execute(
            "low",
            incident
        )

    # ==================================================
    # INCIDENT VALIDATION
    # ==================================================

    def validate_incident(self, incident):
        """
        Validate that the incident contains the
        required fields before processing.
        """

        required_fields = [

            "severity",

            "source_ip",

            "timestamp"

        ]

        for field in required_fields:

            if not hasattr(incident, field):

                print(
                    f"[Response Engine] Missing field: {field}"
                )

                return False

        return True

    # ==================================================
    # BATCH PROCESSING
    # ==================================================

    def process_incidents(
        self,
        incidents
    ):
        """
        Process multiple incidents.
        """

        for incident in incidents:

            if self.validate_incident(
                incident
            ):

                self.process_incident(
                    incident
                )

    # ==================================================
    # MANUAL RESPONSE
    # ==================================================

    def execute_response(
        self,
        severity,
        incident
    ):
        """
        Execute a response manually.
        """

        severity = severity.upper()

        handlers = {

            "LOW": self.handle_low,

            "MEDIUM": self.handle_medium,

            "HIGH": self.handle_high,

            "CRITICAL": self.handle_critical

        }

        handler = handlers.get(severity)

        if handler:

            handler(incident)

            self.responses_executed += 1

            self.last_response = datetime.now()

            self.add_history(
            incident
            )

        else:

            print(
                f"[Response Engine] Unknown severity: {severity}"
            )

    # ==================================================
    # RESPONSE HISTORY
    # ==================================================

    def add_history(
        self,
        incident
    ):
        """
        Store processed incidents.
        """

        if not hasattr(
            self,
            "history"
        ):

            self.history = []

        self.history.append(

            {

                "timestamp":
                    datetime.now(),

                "source_ip":
                    getattr(
                        incident,
                        "source_ip",
                        "Unknown"
                    ),

                "severity":
                    getattr(
                        incident,
                        "severity",
                        "LOW"
                    )

            }

        )

    def get_history(self):
        """
        Return response history.
        """

        if not hasattr(
            self,
            "history"
        ):

            self.history = []

        return self.history

    # ==================================================
    # RESPONSE COUNTERS
    # ==================================================

    def total_responses(self):
        """
        Total successful responses.
        """

        return self.responses_executed

    def total_failures(self):
        """
        Total failed responses.
        """

        return self.failed_responses 

         # ==================================================
    # RESPONSE STATISTICS
    # ==================================================

    def statistics(self):
        """
        Return response engine statistics.
        """

        history_size = 0

        if hasattr(self, "history"):
            history_size = len(self.history)

        return {

            "responses_executed":
                self.responses_executed,

            "failed_responses":
                self.failed_responses,

            "history_size":
                history_size,

            "last_response":
                self.last_response

        }

    # ==================================================
    # STATUS
    # ==================================================

    def status(self):
        """
        Return engine status.
        """

        return {

            "engine":
                "Response Engine",

            "running":
                True,

            "statistics":
                self.statistics()

        }

    # ==================================================
    # HEALTH CHECK
    # ==================================================

    def health_check(self):
        """
        Verify required components are available.
        """

        return {

            "actions":
                self.actions is not None,

            "playbooks":
                self.playbooks is not None,

            "logger":
                self.logger is not None

        }

    # ==================================================
    # RESET
    # ==================================================

    def reset(self):
        """
        Reset engine statistics.
        """

        self.responses_executed = 0

        self.failed_responses = 0

        self.last_response = None

        if hasattr(self, "history"):
            self.history.clear()

        print(
            "[Response Engine] Reset completed."
        )

    # ==================================================
    # SHUTDOWN
    # ==================================================

    def shutdown(self):
        """
        Gracefully shut down the response engine.
        """

        print(
            "[Response Engine] Saving state..."
        )

        print(
            "[Response Engine] Shutdown complete."
        )

    # ==================================================
    # SUMMARY
    # ==================================================

    def summary(self):
        """
        Return a concise response summary.
        """

        return {

            "responses":
                self.responses_executed,

            "failures":
                self.failed_responses,

            "last_response":
                self.last_response

        }

    # ==================================================
    # PRINT SUMMARY
    # ==================================================

    def print_summary(self):
        """
        Display response engine summary.
        """

        summary = self.summary()

        print("\n========== Response Summary ==========")

        print(
            f"Responses Executed : {summary['responses']}"
        )

        print(
            f"Failed Responses   : {summary['failures']}"
        )

        print(
            f"Last Response      : {summary['last_response']}"
        )

        print("======================================\n")
