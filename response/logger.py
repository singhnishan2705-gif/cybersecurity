"""
response_logger.py
==================

CyberShield Response Logger

Purpose
-------
Centralized logging for all automated response
actions executed by the Response subsystem.

Responsibilities
----------------
1. Log incidents
2. Log response actions
3. Store audit records
4. Write logs to disk
5. Provide response history

Author: CyberShield
"""

import json

from pathlib import Path

from datetime import datetime


class ResponseLogger:
    """
    Centralized logger for response actions.
    """

    def __init__(self):

        # ==================================================
        # LOG DIRECTORY
        # ==================================================

        self.log_directory = Path("logs")

        self.log_directory.mkdir(

            parents=True,

            exist_ok=True

        )

        self.log_file = (

            self.log_directory /

            "response.log"

        )

        self.audit_file = (

            self.log_directory /

            "response_audit.json"

        )

        # ==================================================
        # STATISTICS
        # ==================================================

        self.entries_written = 0

        self.failed_writes = 0

        self.last_entry = None

        self.history = []

        print(

            "[Response Logger] Initialized."

        )

    # ==================================================
    # INTERNAL WRITE
    # ==================================================

    def _write_line(
        self,
        text
    ):
        """
        Write a text entry to response.log.
        """

        with open(

            self.log_file,

            "a",

            encoding="utf-8"

        ) as file:

            file.write(

                text + "\n"

            )

    # ==================================================
    # LOG INCIDENT
    # ==================================================

    def log(
        self,
        incident,
        action
    ):
        """
        Log a response incident.
        """

        timestamp = datetime.now()

        entry = {

            "timestamp":

                timestamp.isoformat(),

            "action":

                action,

            "severity":

                getattr(

                    incident,

                    "severity",

                    "UNKNOWN"

                ),

            "source_ip":

                getattr(

                    incident,

                    "source_ip",

                    "UNKNOWN"

                ),

            "honeypot":

                getattr(

                    incident,

                    "honeypot",

                    "UNKNOWN"

                )

        }

        try:

            self.history.append(

                entry

            )

            self._write_line(

                json.dumps(

                    entry

                )

            )

            self.entries_written += 1

            self.last_entry = timestamp

            return True

        except Exception as error:

            self.failed_writes += 1

            print(

                "[Response Logger]",

                error

            )

            return False

    # ==================================================
    # LOG ACTION
    # ==================================================

    def log_action(
        self,
        action,
        target,
        reason
    ):
        """
        Log an automated response action.
        """

        timestamp = datetime.now()

        entry = {

            "timestamp":

                timestamp.isoformat(),

            "action":

                action,

            "target":

                target,

            "reason":

                reason

        }

        try:

            self.history.append(

                entry

            )

            self._write_line(

                json.dumps(

                    entry

                )

            )

            self.entries_written += 1

            self.last_entry = timestamp

            return True

        except Exception as error:

            self.failed_writes += 1

            print(error)

            return False

            # ==================================================
    # LOG MULTIPLE INCIDENTS
    # ==================================================

    def log_multiple(
        self,
        incidents,
        action="BATCH_LOG"
    ):
        """
        Log multiple incidents.
        """

        results = []

        for incident in incidents:

            results.append(

                self.log(
                    incident,
                    action
                )

            )

        return results

    # ==================================================
    # EXPORT AUDIT LOG
    # ==================================================

    def export_audit(self):
        """
        Export complete audit history.
        """

        try:

            with open(

                self.audit_file,

                "w",

                encoding="utf-8"

            ) as file:

                json.dump(

                    self.history,

                    file,

                    indent=4

                )

            return True

        except Exception as error:

            self.failed_writes += 1

            print(error)

            return False

    # ==================================================
    # GET HISTORY
    # ==================================================

    def get_history(self):
        """
        Return all response history.
        """

        return self.history

    # ==================================================
    # SEARCH BY IP
    # ==================================================

    def search_ip(
        self,
        ip_address
    ):
        """
        Search history by IP.
        """

        return [

            entry

            for entry in self.history

            if entry.get(

                "source_ip"

            ) == ip_address

            or entry.get(

                "target"

            ) == ip_address

        ]

    # ==================================================
    # SEARCH BY ACTION
    # ==================================================

    def search_action(
        self,
        action
    ):
        """
        Search history by action.
        """

        return [

            entry

            for entry in self.history

            if entry.get(

                "action"

            ) == action

        ]

    # ==================================================
    # SEARCH BY SEVERITY
    # ==================================================

    def search_severity(
        self,
        severity
    ):
        """
        Search history by severity.
        """

        severity = severity.upper()

        return [

            entry

            for entry in self.history

            if entry.get(

                "severity",

                ""

            ).upper() == severity

        ]

    # ==================================================
    # CLEAR HISTORY
    # ==================================================

    def clear_history(self):
        """
        Remove stored history.
        """

        self.history.clear()

        print(
            "[Response Logger] History cleared."
        )

    # ==================================================
    # STATISTICS
    # ==================================================

    def statistics(self):
        """
        Return logger statistics.
        """

        return {

            "entries_written":
                self.entries_written,

            "failed_writes":
                self.failed_writes,

            "history_entries":
                len(self.history),

            "last_entry":
                self.last_entry

        }

    # ==================================================
    # STATUS
    # ==================================================

    def status(self):
        """
        Return logger status.
        """

        return {

            "module":
                "Response Logger",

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
        Verify logger resources.
        """

        return {

            "log_directory":
                self.log_directory.exists(),

            "log_file":
                self.log_file.exists(),

            "audit_file":
                self.audit_file.exists()

        }

    # ==================================================
    # RESET
    # ==================================================

    def reset(self):
        """
        Reset logger statistics.
        """

        self.entries_written = 0

        self.failed_writes = 0

        self.last_entry = None

        self.history.clear()

        print(
            "[Response Logger] Reset completed."
        )

    # ==================================================
    # SHUTDOWN
    # ==================================================

    def shutdown(self):
        """
        Shutdown logger.
        """

        self.export_audit()

        print(
            "[Response Logger] Shutdown complete."
        )

    # ==================================================
    # SUMMARY
    # ==================================================

    def summary(self):
        """
        Return summary information.
        """

        return {

            "entries":
                self.entries_written,

            "failed":
                self.failed_writes,

            "history":
                len(self.history)

        }

    # ==================================================
    # PRINT SUMMARY
    # ==================================================

    def print_summary(self):
        """
        Display logger statistics.
        """

        summary = self.summary()

        print("\n========== Response Logger ==========")

        print(
            f"Entries : {summary['entries']}"
        )

        print(
            f"Failed  : {summary['failed']}"
        )

        print(
            f"History : {summary['history']}"
        )

        print("=====================================\n")    