"""
notifier.py
===========

CyberShield Notification Manager

Purpose
-------
Provides notification capabilities for the
CyberShield automated response system.

Current Features
----------------
1. Console notifications
2. File logging
3. Email placeholder
4. Webhook placeholder

Author: CyberShield
"""

from datetime import datetime
from pathlib import Path


class Notifier:
    """
    Sends notifications to analysts and logs alerts.
    """

    def __init__(self):

        # ==========================================
        # CONFIGURATION
        # ==========================================

        self.console_enabled = True

        self.file_logging_enabled = True

        self.email_enabled = False

        self.webhook_enabled = False

        # ==========================================
        # LOG FILE
        # ==========================================

        self.log_directory = Path("logs")

        self.log_directory.mkdir(
            parents=True,
            exist_ok=True
        )

        self.log_file = self.log_directory / "notifications.log"

        # ==========================================
        # STATISTICS
        # ==========================================

        self.notifications_sent = 0

        self.failed_notifications = 0

        self.last_notification = None

        print("[Notifier] Initialized.")

    # =====================================================
    # SEND ALERT
    # =====================================================

    def send_alert(
        self,
        message,
        severity="INFO"
    ):
        """
        Send an alert notification.
        """

        timestamp = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        formatted_message = (
            f"[{timestamp}] "
            f"[{severity.upper()}] "
            f"{message}"
        )

        try:

            if self.console_enabled:

                print(formatted_message)

            if self.file_logging_enabled:

                with open(
                    self.log_file,
                    "a",
                    encoding="utf-8"
                ) as log:

                    log.write(
                        formatted_message + "\n"
                    )

            self.notifications_sent += 1

            self.last_notification = datetime.now()

            return True

        except Exception as error:

            self.failed_notifications += 1

            print(
                f"[Notifier] {error}"
            )

            return False

    # =====================================================
    # SEND INCIDENT ALERT
    # =====================================================

    def send_incident(
        self,
        incident
    ):
        """
        Create and send a notification
        from an incident object.
        """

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

        honeypot = getattr(
            incident,
            "honeypot",
            "Unknown"
        )

        message = (
            f"Incident detected | "
            f"Severity={severity} | "
            f"Source={source_ip} | "
            f"Honeypot={honeypot}"
        )

        return self.send_alert(
            message,
            severity
        )
        # =====================================================
    # BATCH NOTIFICATIONS
    # =====================================================

    def send_multiple(
        self,
        messages,
        severity="INFO"
    ):
        """
        Send multiple notifications.
        """

        results = []

        for message in messages:

            results.append(

                self.send_alert(
                    message,
                    severity
                )

            )

        return results

    # =====================================================
    # ENABLE/DISABLE FEATURES
    # =====================================================

    def enable_console(self):
        """
        Enable console notifications.
        """

        self.console_enabled = True

    def disable_console(self):
        """
        Disable console notifications.
        """

        self.console_enabled = False

    def enable_file_logging(self):
        """
        Enable notification logging.
        """

        self.file_logging_enabled = True

    def disable_file_logging(self):
        """
        Disable notification logging.
        """

        self.file_logging_enabled = False

    def enable_email(self):
        """
        Enable email notifications.
        Placeholder for future SMTP support.
        """

        self.email_enabled = True

    def disable_email(self):
        """
        Disable email notifications.
        """

        self.email_enabled = False

    def enable_webhook(self):
        """
        Enable webhook notifications.
        """

        self.webhook_enabled = True

    def disable_webhook(self):
        """
        Disable webhook notifications.
        """

        self.webhook_enabled = False

    # =====================================================
    # EMAIL PLACEHOLDER
    # =====================================================

    def send_email(
        self,
        subject,
        message
    ):
        """
        Placeholder for future email support.
        """

        if not self.email_enabled:

            return False

        print(
            f"[EMAIL] {subject}"
        )

        return True

    # =====================================================
    # WEBHOOK PLACEHOLDER
    # =====================================================

    def send_webhook(
        self,
        payload
    ):
        """
        Placeholder for webhook integrations.
        """

        if not self.webhook_enabled:

            return False

        print(
            "[WEBHOOK] Notification sent."
        )

        return True

    # =====================================================
    # STATISTICS
    # =====================================================

    def statistics(self):
        """
        Return notifier statistics.
        """

        return {

            "notifications_sent":
                self.notifications_sent,

            "failed_notifications":
                self.failed_notifications,

            "last_notification":
                self.last_notification,

            "console_enabled":
                self.console_enabled,

            "file_logging":
                self.file_logging_enabled,

            "email_enabled":
                self.email_enabled,

            "webhook_enabled":
                self.webhook_enabled

        }

    # =====================================================
    # STATUS
    # =====================================================

    def status(self):
        """
        Return notifier status.
        """

        return {

            "module":
                "Notifier",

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
        Verify notifier configuration.
        """

        return {

            "console":
                self.console_enabled,

            "log_directory":
                self.log_directory.exists(),

            "log_file":
                self.log_file.exists()

        }

    # =====================================================
    # RESET
    # =====================================================

    def reset(self):
        """
        Reset notifier statistics.
        """

        self.notifications_sent = 0

        self.failed_notifications = 0

        self.last_notification = None

        print(
            "[Notifier] Reset completed."
        )

    # =====================================================
    # SHUTDOWN
    # =====================================================

    def shutdown(self):
        """
        Shutdown notifier.
        """

        print(
            "[Notifier] Shutdown complete."
        )

    # =====================================================
    # SUMMARY
    # =====================================================

    def summary(self):
        """
        Return notification summary.
        """

        return {

            "sent":
                self.notifications_sent,

            "failed":
                self.failed_notifications,

            "last":
                self.last_notification

        }

    # =====================================================
    # PRINT SUMMARY
    # =====================================================

    def print_summary(self):
        """
        Display notifier summary.
        """

        summary = self.summary()

        print("\n========== Notification Summary ==========")

        print(
            f"Sent     : {summary['sent']}"
        )

        print(
            f"Failed   : {summary['failed']}"
        )

        print(
            f"Last     : {summary['last']}"
        )

        print("==========================================\n")