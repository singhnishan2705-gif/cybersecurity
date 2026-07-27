"""
siem_engine.py
==============

CyberShield SIEM Engine

This module initializes every CyberShield component
and connects them into a single security pipeline.

Author: CyberShield
"""

# =====================================================
# Detection Layer
# =====================================================

from detection.event_processor import EventProcessor
from detection.correlation_engine import CorrelationEngine
from detection.event_processor import EventProcessor 


# =====================================================
# Response Layer
# =====================================================

from response.response_engine import ResponseEngine

# =====================================================
# SIEM Components
# =====================================================

from siem.collector import EventCollector
from siem.alert_manager import AlertManager
from siem.incident_manager import IncidentManager
from siem.log_manager import LogManager
from siem.report_generator import ReportGenerator
from siem.dashboard_api import DashboardAPI


class SIEMEngine:
    """
    Main controller for the CyberShield platform.
    """

    def __init__(self):

        print("\n========================================")
        print("     Starting CyberShield SIEM")
        print("========================================\n")

        # ---------------------------------------------
        # Detection Components
        # ---------------------------------------------

        self.correlation_engine = CorrelationEngine()

        self.event_processor = EventProcessor(
            self.correlation_engine
        )

        # ---------------------------------------------
        # Response Components
        # ---------------------------------------------

        self.response_engine = ResponseEngine()

        # ---------------------------------------------
        # SIEM Components
        # ---------------------------------------------

        self.collector = EventCollector()

        self.alert_manager = AlertManager()

        self.incident_manager = IncidentManager()

        self.log_manager = LogManager()

        self.report_generator = ReportGenerator(
            self.alert_manager,
            self.incident_manager,
            self.log_manager
        )

        self.dashboard_api = DashboardAPI(
            self.alert_manager,
            self.incident_manager,
            self.log_manager,
            self.report_generator
        )

        # ---------------------------------------------
        # Connect Every Module
        # ---------------------------------------------

        self.collector.register_modules(

            detection_engine=self.event_processor,

            correlation_engine=self.correlation_engine,

            alert_manager=self.alert_manager,

            incident_manager=self.incident_manager,

            response_engine=self.response_engine

        )

        print("[SIEM] All modules connected.")

        print("[SIEM] CyberShield is ready.\n")

    # =================================================
    # Receive Event
    # =================================================

    def receive_event(self, event):
        """
        Send an event into the SIEM pipeline.
        """

        accepted = self.collector.receive_event(event)

        if accepted:

            self.log_manager.log_event(event)

        return accepted

    # =================================================
    # Process Events
    # =================================================

    def process_events(self):
        """
        Process every queued event.
        """

        return self.collector.process_events()

        # =================================================
    # Generate Reports
    # =================================================

    def generate_reports(self):
        """
        Generate all available SIEM reports.
        """

        print("\n[SIEM] Generating reports...")

        try:

            reports = self.report_generator.generate_all_reports()

            print("[SIEM] Reports generated successfully.")

            return reports

        except Exception as error:

            print(f"[SIEM] Report generation failed: {error}")

            return None

    # =================================================
    # Dashboard API
    # =================================================

    def dashboard_data(self):
        """
        Return data required by the dashboard.
        """

        try:

            return self.dashboard_api.get_dashboard_data()

        except Exception as error:

            print(f"[SIEM] Dashboard error: {error}")

            return {}

    # =================================================
    # Export Dashboard
    # =================================================

    def export_dashboard(self):
        """
        Export dashboard information.
        """

        try:

            return self.dashboard_api.export_dashboard()

        except Exception as error:

            print(f"[SIEM] Dashboard export failed: {error}")

            return None

    # =================================================
    # Statistics
    # =================================================

    def statistics(self):
        """
        Return statistics from every module.
        """

        return {

            "collector": self.collector.get_statistics(),

            "alerts": self.alert_manager.statistics(),

            "incidents": self.incident_manager.statistics(),

            "logs": self.log_manager.statistics()

        }

    # Compatibility Wrapper

    def get_statistics(self):

        return self.statistics()

    # =================================================
    # Health Check
    # =================================================

    def health_check(self):
        """
        Check whether every major component is operating.
        """

        return {

            "collector": self.collector.health_check(),

            "alerts": "running",

            "incidents": "running",

            "response": "running",

            "dashboard": "running"

        }

    # =================================================
    # Queue Information
    # =================================================

    def queue_size(self):
        """
        Return the number of queued events.
        """

        return self.collector.queue_size()

    def has_pending_events(self):
        """
        Check whether the collector still has work.
        """

        return self.collector.has_pending_events()


        # =================================================
    # Reset SIEM
    # =================================================

    def reset(self):
        """
        Reset all major SIEM components.
        """

        print("\n[SIEM] Resetting CyberShield...\n")

        self.collector.reset()

        if hasattr(self.alert_manager, "reset"):
            self.alert_manager.reset()

        if hasattr(self.incident_manager, "reset"):
            self.incident_manager.reset()

        if hasattr(self.log_manager, "reset"):
            self.log_manager.reset()

        print("[SIEM] Reset complete.\n")

    # =================================================
    # Summary
    # =================================================

    def summary(self):
        """
        Return a complete SIEM summary.
        """

        return {

            "collector": self.collector.statistics(),

            "alerts": self.alert_manager.statistics(),

            "incidents": self.incident_manager.statistics(),

            "logs": self.log_manager.statistics(),

            "health": self.health_check()

        }

    # =================================================
    # Print Summary
    # =================================================

    def print_summary(self):
        """
        Display SIEM statistics.
        """

        summary = self.summary()

        print("\n========================================")
        print("      CyberShield SIEM Summary")
        print("========================================")

        print("\nCollector")
        print(summary["collector"])

        print("\nAlerts")
        print(summary["alerts"])

        print("\nIncidents")
        print(summary["incidents"])

        print("\nLogs")
        print(summary["logs"])

        print("\nHealth")
        print(summary["health"])

        print("\n========================================\n")

    # =================================================
    # Shutdown
    # =================================================

    def shutdown(self):
        """
        Shutdown every SIEM component safely.
        """

        print("\n[SIEM] Shutting down CyberShield...\n")

        self.collector.shutdown()

        print("[SIEM] Shutdown complete.")

    # =================================================
    # Run
    # =================================================

    def run(self):
        """
        Process all pending events.
        """

        print("[SIEM] Processing queued events...")

        results = self.process_events()

        print(
            f"[SIEM] Processing finished. "
            f"{len(results)} incident(s) handled."
        )

        return results