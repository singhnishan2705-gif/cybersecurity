"""
dashboard_api.py

CyberShield Dashboard API

Provides dashboard-ready data collected from the
SIEM components. The methods in this class can be
used directly by a Flask or FastAPI application.
"""

from datetime import datetime


class DashboardAPI:
    """
    Provides data for the CyberShield dashboard.
    """

    def __init__(
        self,
        alert_manager,
        incident_manager,
        log_manager,
        report_generator
    ):

        self.alert_manager = alert_manager
        self.incident_manager = incident_manager
        self.log_manager = log_manager
        self.report_generator = report_generator

        print("[Dashboard API] Initialized.")

    # -------------------------------------------------
    # Dashboard Overview
    # -------------------------------------------------

    def overview(self):
        """
        Return the main dashboard overview.
        """

        return {

            "generated_at":
                datetime.now().isoformat(),

            "alerts":
                self.alert_manager.statistics(),

            "incidents":
                self.incident_manager.statistics(),

            "logs":
                self.log_manager.statistics()

        }

    # -------------------------------------------------
    # Recent Alerts
    # -------------------------------------------------

    def recent_alerts(self, limit=10):
        """
        Return the most recent alerts.
        """

        alerts = self.alert_manager.list_alerts()

        return alerts[-limit:]

    # -------------------------------------------------
    # Recent Incidents
    # -------------------------------------------------

    def recent_incidents(self, limit=10):
        """
        Return the most recent incidents.
        """

        incidents = self.incident_manager.list_incidents()

        return incidents[-limit:]

    # -------------------------------------------------
    # Recent Logs
    # -------------------------------------------------

    def recent_logs(self, limit=20):
        """
        Return the most recent log entries.
        """

        logs = self.log_manager.get_logs()

        return logs[-limit:]
        # -------------------------------------------------
    # Dashboard statistics
    # -------------------------------------------------

    def dashboard_statistics(self):
        """
        Return dashboard statistics.
        """

        return self.report_generator.dashboard_data()

    # -------------------------------------------------
    # Active alerts
    # -------------------------------------------------

    def active_alerts(self):
        """
        Return all open alerts.
        """

        return self.alert_manager.find_by_status("OPEN")

    # -------------------------------------------------
    # Open incidents
    # -------------------------------------------------

    def open_incidents(self):
        """
        Return all open incidents.
        """

        return self.incident_manager.find_by_status("OPEN")

    # -------------------------------------------------
    # Top attacking IP addresses
    # -------------------------------------------------

    def top_attackers(self):
        """
        Return the most active source IPs.
        """

        return self.report_generator.top_attackers()

    # -------------------------------------------------
    # Severity distribution
    # -------------------------------------------------

    def severity_distribution(self):
        """
        Return incident severity statistics.
        """

        return self.report_generator.severity_distribution()

    # -------------------------------------------------
    # System health
    # -------------------------------------------------

    def system_health(self):
        """
        Return the health of all dashboard components.
        """

        return {

            "alert_manager":
                self.alert_manager.health_check(),

            "incident_manager":
                self.incident_manager.health_check(),

            "log_manager":
                self.log_manager.health_check(),

            "report_generator":
                self.report_generator.health_check()

        }
        # -------------------------------------------------
    # Export dashboard snapshot
    # -------------------------------------------------

    def export_dashboard(self):
        """
        Return a complete dashboard snapshot.
        """

        return {

            "overview":
                self.overview(),

            "statistics":
                self.dashboard_statistics(),

            "recent_alerts":
                self.recent_alerts(),

            "recent_incidents":
                self.recent_incidents(),

            "recent_logs":
                self.recent_logs()

        }

    # -------------------------------------------------
    # Status
    # -------------------------------------------------

    def status(self):
        """
        Return dashboard status.
        """

        return {

            "module": "Dashboard API",

            "running": True

        }

    # -------------------------------------------------
    # Health check
    # -------------------------------------------------

    def health_check(self):
        """
        Verify all required components exist.
        """

        return {

            "alert_manager":
                self.alert_manager is not None,

            "incident_manager":
                self.incident_manager is not None,

            "log_manager":
                self.log_manager is not None,

            "report_generator":
                self.report_generator is not None

        }

    # -------------------------------------------------
    # Reset
    # -------------------------------------------------

    def reset(self):
        """
        Reset dashboard state.
        """

        print("[Dashboard API] Reset complete.")

    # -------------------------------------------------
    # Shutdown
    # -------------------------------------------------

    def shutdown(self):
        """
        Shutdown dashboard services.
        """

        print("[Dashboard API] Shutdown complete.")

    # -------------------------------------------------
    # Summary
    # -------------------------------------------------

    def summary(self):
        """
        Return dashboard summary.
        """

        return self.overview()

    # -------------------------------------------------
    # Print summary
    # -------------------------------------------------

    def print_summary(self):
        """
        Display dashboard statistics.
        """

        overview = self.overview()

        print("\n========== Dashboard Summary ==========")

        print(
            f"Alerts    : "
            f"{overview['alerts']['total_alerts']}"
        )

        print(
            f"Incidents : "
            f"{overview['incidents']['total_incidents']}"
        )

        print(
            f"Logs      : "
            f"{overview['logs']['total_logs']}"
        )

        print("=======================================\n")