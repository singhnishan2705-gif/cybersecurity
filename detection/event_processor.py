"""
event_processor.py
==================

CyberShield Event Processor

Receives validated events from the SIEM Collector,
performs basic validation and preprocessing,
then forwards them to the detection pipeline.

Author: CyberShield
"""

from datetime import datetime


class EventProcessor:
    """
    Processes incoming security events before they
    enter the detection pipeline.
    """

    def __init__(self, correlation_engine=None):

        self.correlation_engine = correlation_engine

        self.events_processed = 0

        self.invalid_events = 0

        print("[Event Processor] Ready.")

    # ==================================================
    # Event Validation
    # ==================================================

    def validate_event(self, event):
        """
        Validate an incoming event dictionary.
        """

        if not isinstance(event, dict):

            print("[Event Processor] Event is not a dictionary.")

            return False

        required_fields = [

            "timestamp",
            "source_ip",
            "event_type"

        ]

        missing = []

        for field in required_fields:

            if field not in event:

                missing.append(field)

        if missing:

            print(
                "[Event Processor] Missing field(s):",
                ", ".join(missing)
            )

            self.invalid_events += 1

            return False

        return True

   

        ss


        # ==================================================
    # Event Enrichment
    # ==================================================

    def enrich_event(self, event):
        """
        Add additional information that may help
        later stages of the SIEM pipeline.
        """

        event["processor"] = "CyberShield"

        event["analysis_status"] = "completed"

        if "severity" not in event:

            event["severity"] = "LOW"

        if "protocol" not in event:

            event["protocol"] = "UNKNOWN"

        if "destination_ip" not in event:

            event["destination_ip"] = "UNKNOWN"

        return event

    # ==================================================
    # Threat Classification
    # ==================================================

    def classify_event(self, event):
        """
        Assign a simple threat score based on
        the event type.
        """

        event_type = event.get("event_type", "").upper()

        high_risk = [

            "FAILED_LOGIN",
            "BRUTE_FORCE",
            "MALWARE",
            "RANSOMWARE",
            "PRIVILEGE_ESCALATION"

        ]

        medium_risk = [

            "PORT_SCAN",
            "SUSPICIOUS_PROCESS",
            "FILE_CHANGE"

        ]

        if event_type in high_risk:

            event["risk_score"] = 90

            event["threat_level"] = "HIGH"

        elif event_type in medium_risk:

            event["risk_score"] = 60

            event["threat_level"] = "MEDIUM"

        else:

            event["risk_score"] = 20

            event["threat_level"] = "LOW"

        return event

    # ==================================================
    # Detection Pipeline
    # ==================================================

    def process_events(self, events):
        """
        Process multiple events.
        """

        processed_events = []

        for event in events:

            result = self.process_event(event)

            if result:

                processed_events.extend(result)

        return processed_events

    # ==================================================
    # Process Event (Updated)
    # ==================================================

    def process_event(self, event):
        """
        Process a single security event.
        """

        if not self.validate_event(event):

            return []

        self.events_processed += 1

        processed_event = dict(event)

        processed_event["processed_at"] = (
            datetime.now().isoformat()
        )

        processed_event = self.enrich_event(
            processed_event
        )

        processed_event = self.classify_event(
            processed_event
        )

        print(
            f"[Event Processor] "
            f"{processed_event['event_type']} "
            f"-> {processed_event['threat_level']}"
        )

        return [processed_event]

        # ==================================================
    # Statistics
    # ==================================================

    def statistics(self):
        """
        Return processor statistics.
        """

        return {

            "events_processed": self.events_processed,

            "invalid_events": self.invalid_events

        }

    def get_statistics(self):
        """
        Compatibility wrapper.
        """

        return self.statistics()

    # ==================================================
    # Health Check
    # ==================================================

    def health_check(self):
        """
        Return processor health.
        """

        return {

            "status": "healthy",

            "processed_events": self.events_processed,

            "invalid_events": self.invalid_events

        }

    # ==================================================
    # Reset
    # ==================================================

    def reset(self):
        """
        Reset processor statistics.
        """

        self.events_processed = 0

        self.invalid_events = 0

        print("[Event Processor] Reset complete.")

    # ==================================================
    # Summary
    # ==================================================

    def summary(self):
        """
        Return a summary of the processor.
        """

        return {

            "module": "Event Processor",

            "statistics": self.statistics(),

            "health": self.health_check()

        }

    def print_summary(self):
        """
        Print processor summary.
        """

        stats = self.statistics()

        print("\n========== Event Processor ==========")

        print(f"Processed Events : {stats['events_processed']}")

        print(f"Invalid Events   : {stats['invalid_events']}")

        print("=====================================\n")
