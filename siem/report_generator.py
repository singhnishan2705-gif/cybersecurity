"""
report_generator.py

CyberShield SIEM Report Generator

Generates reports using data collected from the
Alert, Incident and Log managers.
"""

import json
import csv
from datetime import datetime
from pathlib import Path


class ReportGenerator:
    """
    Creates SIEM reports for analysis and auditing.
    """

    def __init__(
        self,
        alert_manager,
        incident_manager,
        log_manager,
        output_directory="reports"
    ):

        self.alert_manager = alert_manager
        self.incident_manager = incident_manager
        self.log_manager = log_manager

        self.output_directory = Path(output_directory)
        self.output_directory.mkdir(
            parents=True,
            exist_ok=True
        )

        print("[Report Generator] Initialized.")

    # -------------------------------------------------
    # Build report data
    # -------------------------------------------------

    def generate_summary(self):
        """
        Build a summary report from SIEM data.
        """

        report = {

            "generated_at":
                datetime.now().isoformat(),

            "alerts":
                self.alert_manager.statistics(),

            "incidents":
                self.incident_manager.statistics(),

            "logs":
                self.log_manager.statistics()

        }

        return report

    # -------------------------------------------------
    # Alert report
    # -------------------------------------------------

    def alert_report(self):
        """
        Return all recorded alerts.
        """

        return self.alert_manager.list_alerts()

    # -------------------------------------------------
    # Incident report
    # -------------------------------------------------

    def incident_report(self):
        """
        Return all recorded incidents.
        """

        return self.incident_manager.list_incidents()

    # -------------------------------------------------
    # Log report
    # -------------------------------------------------

    def log_report(self):
        """
        Return every stored log entry.
        """

        return self.log_manager.get_logs()
        # -------------------------------------------------
    # Top attacking IP addresses
    # -------------------------------------------------

    def top_attackers(self, limit=10):
        """
        Return the most active source IP addresses.
        """

        counts = {}

        for incident in self.incident_manager.list_incidents():

            ip = incident.get("source_ip", "UNKNOWN")

            counts[ip] = counts.get(ip, 0) + 1

        return sorted(

            counts.items(),

            key=lambda item: item[1],

            reverse=True

        )[:limit]

    # -------------------------------------------------
    # Severity distribution
    # -------------------------------------------------

    def severity_distribution(self):
        """
        Count incidents by severity.
        """

        distribution = {

            "LOW": 0,

            "MEDIUM": 0,

            "HIGH": 0,

            "CRITICAL": 0

        }

        for incident in self.incident_manager.list_incidents():

            severity = incident.get(

                "severity",

                "LOW"

            ).upper()

            distribution[severity] = (

                distribution.get(severity, 0) + 1

            )

        return distribution

    # -------------------------------------------------
    # Save report as JSON
    # -------------------------------------------------

    def export_json(self, filename="security_report.json"):
        """
        Save the report as JSON.
        """

        report = self.generate_summary()

        file_path = self.output_directory / filename

        with open(

            file_path,

            "w",

            encoding="utf-8"

        ) as file:

            json.dump(

                report,

                file,

                indent=4

            )

        return file_path

    # -------------------------------------------------
    # Save report as CSV
    # -------------------------------------------------

    def export_csv(self, filename="incidents.csv"):
        """
        Export incidents to CSV.
        """

        file_path = self.output_directory / filename

        incidents = self.incident_manager.list_incidents()

        with open(

            file_path,

            "w",

            newline="",

            encoding="utf-8"

        ) as file:

            writer = csv.writer(file)

            writer.writerow([

                "Incident ID",

                "Severity",

                "Status",

                "Source IP",

                "Rule",

                "Created"

            ])

            for incident in incidents:

                writer.writerow([

                    incident["id"],

                    incident["severity"],

                    incident["status"],

                    incident["source_ip"],

                    incident["rule"],

                    incident["created_at"]

                ])

        return file_path
        # -------------------------------------------------
    # Dashboard statistics
    # -------------------------------------------------

    def dashboard_data(self):
        """
        Return statistics used by the dashboard.
        """

        return {

            "alerts":

                self.alert_manager.statistics(),

            "incidents":

                self.incident_manager.statistics(),

            "logs":

                self.log_manager.statistics(),

            "top_attackers":

                self.top_attackers(),

            "severity_distribution":

                self.severity_distribution()

        }

    # -------------------------------------------------
    # Status
    # -------------------------------------------------

    def status(self):
        """
        Return generator status.
        """

        return {

            "module": "Report Generator",

            "running": True,

            "output_directory":

                str(self.output_directory)

        }

    # -------------------------------------------------
    # Health check
    # -------------------------------------------------

    def health_check(self):
        """
        Verify required components.
        """

        return {

            "alert_manager":

                self.alert_manager is not None,

            "incident_manager":

                self.incident_manager is not None,

            "log_manager":

                self.log_manager is not None

        }

    # -------------------------------------------------
    # Reset
    # -------------------------------------------------

    def reset(self):
        """
        Reset the report generator.
        """

        print("[Report Generator] Reset complete.")

    # -------------------------------------------------
    # Shutdown
    # -------------------------------------------------

    def shutdown(self):
        """
        Shutdown the report generator.
        """

        print("[Report Generator] Shutdown complete.")

    # -------------------------------------------------
    # Summary
    # -------------------------------------------------

    def summary(self):
        """
        Return a report summary.
        """

        return self.generate_summary()

    # -------------------------------------------------
    # Print summary
    # -------------------------------------------------

    def print_summary(self):
        """
        Display report statistics.
        """

        report = self.generate_summary()

        print("\n========= CyberShield Report =========")

        print(

            f"Alerts    : "

            f"{report['alerts']['total_alerts']}"

        )

        print(

            f"Incidents : "

            f"{report['incidents']['total_incidents']}"

        )

        print(

            f"Logs      : "

            f"{report['logs']['total_logs']}"

        )

        print("======================================\n")