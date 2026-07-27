"""
collector.py
============

CyberShield SIEM Event Collector

Receives security events, validates them,
stores them in a queue, and forwards them
to the processing pipeline.

Author: CyberShield
"""

from datetime import datetime


class EventCollector:
    """
    Collects, validates and queues incoming events.
    """

    def __init__(self):

        # Connected modules
        self.detection_engine = None
        self.correlation_engine = None
        self.alert_manager = None
        self.incident_manager = None
        self.response_engine = None

        # Event storage
        self.event_queue = []
        self.event_history = []

        # Statistics
        self.events_received = 0
        self.events_processed = 0
        self.invalid_events = 0

        print("[Collector] Event Collector initialized.")

    # ==================================================
    # Register Connected Modules
    # ==================================================

    def register_modules(
        self,
        detection_engine=None,
        correlation_engine=None,
        alert_manager=None,
        incident_manager=None,
        response_engine=None
    ):
        """
        Register all SIEM components.
        """

        self.detection_engine = detection_engine
        self.correlation_engine = correlation_engine
        self.alert_manager = alert_manager
        self.incident_manager = incident_manager
        self.response_engine = response_engine

    # ==================================================
    # Event Validation
    # ==================================================

    def validate_event(self, event):
        """
        Validate an incoming event.
        """

        if not isinstance(event, dict):

            print("[Collector] Invalid event type.")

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
                "[Collector] Missing fields:",
                ", ".join(missing)
            )

            return False

        return True

    # ==================================================
    # Receive Event
    # ==================================================

    def receive_event(self, event):
        """
        Accept an incoming event.
        """

        self.events_received += 1

        if not self.validate_event(event):

            self.invalid_events += 1

            return False

        event["received_at"] = datetime.now().isoformat()

        self.event_queue.append(event)

        self.event_history.append(event)

        print(
            f"[Collector] Event queued: {event['event_type']}"
        )

        return True

    # ==================================================
    # Compatibility Method
    # ==================================================

    def add_event(self, event):
        """
        Compatibility wrapper for SIEMEngine.
        """

        return self.receive_event(event)


        # ==================================================
    # Process Next Event
    # ==================================================

    def process_next_event(self):
        """
        Process the next event waiting in the queue.
        """

        if not self.event_queue:

            return None

        event = self.event_queue.pop(0)

        self.events_processed += 1

        print(
            f"[Collector] Processing: {event['event_type']}"
        )

        detections = []

        # ===============================================
        # Detection Engine
        # ===============================================

        if self.detection_engine:

            try:

                detections = (
                    self.detection_engine.process_event(event)
                )

            except Exception as error:

                print(
                    f"[Collector] Detection error: {error}"
                )

                detections = []

        else:

            detections = [event]

        # ===============================================
        # Correlation Engine
        # ===============================================

        correlated_events = detections

        if self.correlation_engine:

            try:

                correlated_events = (
                    self.correlation_engine.process(
                        detections
                    )
                )

            except Exception as error:

                print(
                    f"[Collector] Correlation error: {error}"
                )

        # ===============================================
        # Alert Manager
        # ===============================================

        alerts = correlated_events

        if self.alert_manager:

            generated_alerts = []

            for item in correlated_events:

                try:

                    alert = (
                        self.alert_manager.create_alert(item)
                    )

                    if alert:

                        generated_alerts.append(alert)

                except Exception as error:

                    print(
                        f"[Collector] Alert error: {error}"
                    )

            alerts = generated_alerts

        # ===============================================
        # Incident Manager
        # ===============================================

        incidents = alerts

        if self.incident_manager:

            generated_incidents = []

            for alert in alerts:

                try:

                    incident = (
                        self.incident_manager.create_incident(
                            alert
                        )
                    )

                    if incident:

                        generated_incidents.append(
                            incident
                        )

                except Exception as error:

                    print(
                        f"[Collector] Incident error: {error}"
                    )

            incidents = generated_incidents

        # ===============================================
        # Response Engine
        # ===============================================

        if self.response_engine:

            for incident in incidents:

                try:

                    self.response_engine.handle_incident(
                        incident
                    )

                except Exception as error:

                    print(
                        f"[Collector] Response error: {error}"
                    )

        return incidents

    # ==================================================
    # Process Entire Queue
    # ==================================================

    def process_all_events(self):
        """
        Process every queued event.
        """

        processed_events = []

        while self.event_queue:

            result = self.process_next_event()

            if result:

                processed_events.extend(result)

        return processed_events

    # ==================================================
    # Compatibility Method
    # ==================================================

    def process_events(self):
        """
        Compatibility wrapper used by SIEMEngine.
        """

        return self.process_all_events()


        # ==================================================
    # Queue Information
    # ==================================================

    def queue_size(self):
        """
        Return the number of events currently waiting
        in the processing queue.
        """

        return len(self.event_queue)

    def has_pending_events(self):
        """
        Check whether the queue still contains events.
        """

        return len(self.event_queue) > 0

    # ==================================================
    # Event History
    # ==================================================

    def get_history(self):
        """
        Return all events received since startup.
        """

        return list(self.event_history)

    def clear_history(self):
        """
        Remove all stored event history.
        """

        self.event_history.clear()

    # ==================================================
    # Statistics
    # ==================================================

    def statistics(self):
        """
        Return collector statistics.
        """

        return {

            "events_received": self.events_received,

            "events_processed": self.events_processed,

            "invalid_events": self.invalid_events,

            "queued_events": len(self.event_queue),

            "history_size": len(self.event_history)

        }

    def get_statistics(self):
        """
        Compatibility wrapper.
        """

        return self.statistics()

    # ==================================================
    # Collector Status
    # ==================================================

    def status(self):
        """
        Return the current collector status.
        """

        return {

            "collector": "CyberShield Event Collector",

            "state": "running",

            "queue_size": len(self.event_queue),

            "events_processed": self.events_processed

        }

    # ==================================================
    # Health Check
    # ==================================================

    def health_check(self):
        """
        Return collector health information.
        """

        return {

            "healthy": True,

            "queue_size": len(self.event_queue),

            "processed_events": self.events_processed,

            "invalid_events": self.invalid_events

        }

    # ==================================================
    # Reset Collector
    # ==================================================

    def reset(self):
        """
        Reset the collector to its initial state.
        """

        self.event_queue.clear()

        self.event_history.clear()

        self.events_received = 0

        self.events_processed = 0

        self.invalid_events = 0

        print("[Collector] Collector has been reset.")

    # ==================================================
    # Summary
    # ==================================================

    def summary(self):
        """
        Return a summary of the collector.
        """

        return {

            "collector": "CyberShield",

            "statistics": self.statistics(),

            "health": self.health_check()

        }

    def print_summary(self):
        """
        Display collector statistics.
        """

        stats = self.statistics()

        print("\n========== Collector Summary ==========")

        print(f"Events Received : {stats['events_received']}")

        print(f"Events Processed: {stats['events_processed']}")

        print(f"Invalid Events  : {stats['invalid_events']}")

        print(f"Queue Size      : {stats['queued_events']}")


        print(f"History Size    : {stats['history_size']}")

        print("=======================================\n")

    # ==================================================
    # Shutdown
    # ==================================================

    def shutdown(self):
        """
        Shutdown the collector.
        """

        print("[Collector] Shutting down...")

        self.event_queue.clear()

        print("[Collector] Shutdown complete.")