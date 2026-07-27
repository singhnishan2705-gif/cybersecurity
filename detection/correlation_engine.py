"""
correlation_engine.py
=====================

CyberShield Correlation Engine

Responsibilities
----------------
1. Receive detections from Detection Engine
2. Correlate detections within a configurable time window
3. Detect multi-stage attacks
4. Escalate attack severity
5. Create incidents

Author: CyberShield
"""

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List

from database.models import Detection
from database.models import Incident
from database.operations import DatabaseOperations
from database.utils import (
    current_timestamp,
    generate_incident_id
)


class CorrelationEngine:

    def __init__(self):

        self.db = DatabaseOperations()

        # ----------------------------------------

        # Detection cache grouped by source IP

        self.detection_cache: Dict[
            str,
            List[Detection]
        ] = defaultdict(list)

        # ----------------------------------------

        # Correlation configuration

        self.time_window = timedelta(
            minutes=10
        )

        self.minimum_correlated_events = 2

        # ----------------------------------------

        self.incident_cache = {}

        self.cooldown_minutes = 30

        # ----------------------------------------

        print(
            "[Correlation Engine] Initialized."
        )

    # =====================================================
    # MAIN ENTRY POINT
    # =====================================================

    def process_detection(
        self,
        detection: Detection
    ):

        """
        Receive a detection from the
        Detection Engine.
        """

        self.detection_cache[
            detection.source_ip
        ].append(
            detection
        )

        self.remove_expired_events()

        self.correlate_ip(
            detection.source_ip
        )

    # =====================================================
    # CACHE HELPERS
    # =====================================================

    def get_detections(
        self,
        source_ip
    ):

        return self.detection_cache.get(
            source_ip,
            []
        )

    def clear_cache(self):

        self.detection_cache.clear()

    def cache_size(self):

        return len(
            self.detection_cache
        )

    # =====================================================
    # TIME WINDOW
    # =====================================================

    def remove_expired_events(self):

        """
        Remove detections that are outside
        the correlation window.
        """

        now = datetime.now()

        for ip in list(
            self.detection_cache.keys()
        ):

            valid = []

            for detection in self.detection_cache[ip]:

                try:

                    timestamp = datetime.strptime(

                        detection.timestamp,

                        "%Y-%m-%d %H:%M:%S"

                    )

                except Exception:

                    continue

                if now - timestamp <= self.time_window:

                    valid.append(
                        detection
                    )

            self.detection_cache[ip] = valid

    # =====================================================
    # CORRELATION
    # =====================================================

    def correlate_ip(
        self,
        source_ip
    ):

        """
        Correlate all detections
        belonging to a source IP.
        """

        detections = self.get_detections(
            source_ip
        )

        if len(detections) < self.minimum_correlated_events:

            return

        rules = {

            d.rule_name

            for d in detections

        }

        # More advanced correlation
        # rules will be added later.

        self.detect_multi_stage_attack(

            source_ip,

            detections,

            rules

        )

    # =====================================================
    # INCIDENT CREATION
    # =====================================================

    def create_incident(

        self,

        source_ip,

        severity,

        title,

        description,

        confidence,

        detections

    ):

        """
        Create a SOC incident.
        """

        incident = Incident(

            incident_id=generate_incident_id(),

            timestamp=current_timestamp(),

            source_ip=source_ip,

            severity=severity,

            title=title,

            description=description,

            confidence=confidence,

            status="OPEN"

        )

        self.db.insert_incident(

            incident

        )

        self.db.increment_incident(

            source_ip

        )

        print(

            "[INCIDENT]",

            incident.incident_id,

            source_ip

        )

        return incident

        # =====================================================
    # MULTI-STAGE ATTACK DETECTION
    # =====================================================

    def detect_multi_stage_attack(
        self,
        source_ip,
        detections,
        rules
    ):
        """
        Detect a multi-stage attack by correlating
        different detection types from the same source.
        """

        required_rules = {
            "SSH Brute Force",
            "HTTP Scan Detected",
            "Sensitive Path Access"
        }

        matched_rules = rules.intersection(required_rules)

        if len(matched_rules) >= 2:

            if self.is_duplicate_incident(
                source_ip,
                "MULTI_STAGE_ATTACK"
            ):
                return

            confidence = self.calculate_confidence(detections)

            self.create_incident(
                source_ip=source_ip,
                severity="CRITICAL",
                title="Multi-Stage Attack",
                description=(
                    "Multiple attack techniques were "
                    "observed from the same source IP."
                ),
                confidence=confidence,
                detections=detections
            )

    # =====================================================
    # BRUTE FORCE ESCALATION
    # =====================================================

    def detect_bruteforce_escalation(
        self,
        source_ip,
        detections
    ):
        """
        Escalate repeated brute-force detections
        into a higher severity incident.
        """

        brute_force = [

            d for d in detections

            if d.rule_name == "SSH Brute Force"

        ]

        if len(brute_force) >= 3:

            if self.is_duplicate_incident(
                source_ip,
                "BRUTE_FORCE_ESCALATION"
            ):
                return

            confidence = self.calculate_confidence(brute_force)

            self.create_incident(
                source_ip=source_ip,
                severity="CRITICAL",
                title="SSH Brute Force Escalation",
                description=(
                    f"{len(brute_force)} brute-force "
                    "detections were correlated."
                ),
                confidence=confidence,
                detections=brute_force
            )

    # =====================================================
    # DUPLICATE INCIDENT SUPPRESSION
    # =====================================================

    def is_duplicate_incident(
        self,
        source_ip,
        incident_type
    ):

        key = (source_ip, incident_type)

        now = datetime.now()

        previous = self.incident_cache.get(key)

        if previous is None:

            self.incident_cache[key] = now

            return False

        elapsed = (now - previous).total_seconds()

        if elapsed < (self.cooldown_minutes * 60):

            return True

        self.incident_cache[key] = now

        return False

    # =============================
    # CONFIDENCE CALCULATION
    # ============================
    def calculate_confidence(
        self,
        detections
    ):
        """
        Calculate an average confidence score
        from the correlated detections.
        """

        if not detections:

            return 0

        total = sum(

            d.confidence

            for d in detections

        )

        return round(

            total / len(detections)

        )           






    

    
    # UPDATED CORRELATION
    

        def correlate_ip(
        self,
        source_ip
        ):

         detections = self.get_detections(
            source_ip
        )

        if len(detections) < self.minimum_correlated_events:

            return

        rules = {

            d.rule_name

            for d in detections

        }

        self.detect_multi_stage_attack(
            source_ip,
            detections,
            rules
        )

        self.detect_bruteforce_escalation(
            source_ip,
            detections
        )










            
    # STATISTICS
    

    def statistics(self):
        """
        Return engine statistics.
        """

        total_detections = sum(
            len(events)
            for events in self.detection_cache.values()
        )

        return {

            "tracked_ips": len(self.detection_cache),

            "cached_detections": total_detections,

            "time_window_minutes":
                int(self.time_window.total_seconds() / 60),

            "minimum_correlated_events":
                self.minimum_correlated_events,

            "cooldown_minutes":
                self.cooldown_minutes

        }

    
    # CACHE MAINTENANCE
    

    def cleanup_cache(
        self,
        max_events_per_ip=100
    ):
        """
        Prevent unlimited cache growth.
        """

        for ip in list(self.detection_cache.keys()):

            events = self.detection_cache[ip]

            if len(events) > max_events_per_ip:

                self.detection_cache[ip] = \
                    events[-max_events_per_ip:]

    # ======
    # RESET
    # ======

    def reset(self):
        """
        Clear all cached detections and incidents.
        """

        self.detection_cache.clear()

        self.incident_cache.clear()

        print(
            "[Correlation Engine] Reset completed."
        )

    # =======
    # STATUS
    # =======

    def status(self):

        return {

            "engine": "Correlation Engine",

            "running": True,

            "tracked_ips":
                len(self.detection_cache),

            "cached_incidents":
                len(self.incident_cache),

            "time_window":
                str(self.time_window),

            "rules": [

                "Multi-Stage Attack",

                "SSH Brute Force Escalation"

            ]

        }

    # =============
    # ENGINE HEALTH
    # ==============

    def health_check(self):
        """
        Return basic engine health information.
        """

        return {

            "database_connected": self.db is not None,

            "cache_ready": isinstance(
                self.detection_cache,
                dict
            ),

            "incident_cache_ready": isinstance(
                self.incident_cache,
                dict
            )

        }

    # ============================
    # RESPONSE ENGINE INTEGRATION
    # ============================

    def attach_response_engine(
        self,
        response_engine
    ):
        """
        Register the response engine.

        The response engine will be notified
        whenever a new incident is created.
        """

        self.response_engine = response_engine

    def notify_response_engine(
        self,
        incident
    ):

        if hasattr(self, "response_engine"):

            self.response_engine.process_incident(
                incident
            )
            