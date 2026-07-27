"""
incident_manager.py
===================

CyberShield SIEM Incident Manager

Responsible for creating, tracking and managing
security incidents detected by the SIEM.
"""

from datetime import datetime
from uuid import uuid4


class IncidentManager:
    """
    Creates and manages security incidents.
    """

    def __init__(self):

        self.incidents = []

        self.incident_index = {}

        self.total_created = 0

        self.open_incidents = 0

        self.closed_incidents = 0

        print("[Incident Manager] Initialized.")

    # -------------------------------------------------
    # Create a new incident
    # -------------------------------------------------

    def create_incident(self, alert):
        """
        Create a new incident from an alert.
        """

        incident = {

            "id": str(uuid4()),

            "created_at": datetime.now(),

            "status": "OPEN",

            "severity": alert.get("severity", "LOW"),

            "source_ip": alert.get("source_ip", "UNKNOWN"),

            "rule": alert.get("rule", "Unknown Rule"),

            "alert": alert,

            "notes": []

        }

        self.incidents.append(incident)

        self.incident_index[incident["id"]] = incident

        self.total_created += 1

        self.open_incidents += 1

        print(
            f"[Incident] {incident['id']} created "
            f"({incident['severity']})"
        )

        return incident

    # -------------------------------------------------
    # Retrieve an incident
    # -------------------------------------------------

    def get_incident(self, incident_id):
        """
        Return an incident by its ID.
        """

        return self.incident_index.get(incident_id)

    # -------------------------------------------------
    # Return all incidents
    # -------------------------------------------------

    def list_incidents(self):
        """
        Return every recorded incident.
        """

        return self.incidents

        # -------------------------------------------------
    # Update incident status
    # -------------------------------------------------

    def update_status(self, incident_id, status):
        """
        Update the status of an incident.
        """

        incident = self.get_incident(incident_id)

        if incident is None:
            return False

        old_status = incident["status"]
        incident["status"] = status.upper()

        if old_status != "CLOSED" and incident["status"] == "CLOSED":
            self.open_incidents -= 1
            self.closed_incidents += 1

        return True

    # -------------------------------------------------
    # Add investigation notes
    # -------------------------------------------------

    def add_note(self, incident_id, note):
        """
        Add an investigation note to an incident.
        """

        incident = self.get_incident(incident_id)

        if incident is None:
            return False

        incident["notes"].append({
            "timestamp": datetime.now(),
            "note": note
        })

        return True

    # -------------------------------------------------
    # Search incidents by severity
    # -------------------------------------------------

    def find_by_severity(self, severity):
        """
        Return incidents matching a severity.
        """

        severity = severity.upper()

        return [

            incident

            for incident in self.incidents

            if incident["severity"].upper() == severity

        ]

    # -------------------------------------------------
    # Search incidents by status
    # -------------------------------------------------

    def find_by_status(self, status):
        """
        Return incidents matching a status.
        """

        status = status.upper()

        return [

            incident

            for incident in self.incidents

            if incident["status"] == status

        ]

    # -------------------------------------------------
    # Search incidents by source IP
    # -------------------------------------------------

    def find_by_ip(self, ip_address):
        """
        Return incidents for a source IP.
        """

        return [

            incident

            for incident in self.incidents

            if incident["source_ip"] == ip_address

        ]
        # -------------------------------------------------
    # Statistics
    # -------------------------------------------------

    def statistics(self):
        """
        Return incident statistics.
        """

        return {

            "total_incidents": self.total_created,

            "open_incidents": self.open_incidents,

            "closed_incidents": self.closed_incidents

        }

    # -------------------------------------------------
    # Status
    # -------------------------------------------------

    def status(self):
        """
        Return manager status.
        """

        return {

            "module": "Incident Manager",

            "running": True,

            "statistics": self.statistics()

        }

    # -------------------------------------------------
    # Health check
    # -------------------------------------------------

    def health_check(self):
        """
        Verify manager state.
        """

        return {

            "incident_store": isinstance(self.incidents, list),

            "incident_index": isinstance(self.incident_index, dict)

        }

    # -------------------------------------------------
    # Reset
    # -------------------------------------------------

    def reset(self):
        """
        Reset all incident data.
        """

        self.incidents.clear()

        self.incident_index.clear()

        self.total_created = 0

        self.open_incidents = 0

        self.closed_incidents = 0

        print("[Incident Manager] Reset complete.")

    # -------------------------------------------------
    # Shutdown
    # -------------------------------------------------

    def shutdown(self):
        """
        Shutdown the incident manager.
        """

        print("[Incident Manager] Shutdown complete.")

    # -------------------------------------------------
    # Summary
    # -------------------------------------------------

    def summary(self):
        """
        Return a summary of incidents.
        """

        return {

            "total": self.total_created,

            "open": self.open_incidents,

            "closed": self.closed_incidents

        }

    # -------------------------------------------------
    # Print summary
    # -------------------------------------------------

    def print_summary(self):
        """
        Display incident statistics.
        """

        summary = self.summary()

        print("\n========== Incident Summary ==========")

        print(f"Total   : {summary['total']}")

        print(f"Open    : {summary['open']}")

        print(f"Closed  : {summary['closed']}")

        print("======================================\n")
        