"""
detection_engine.py
===================

CyberShield SIEM Detection Engine

Responsibilities:
- Receive normalized events
- Execute detection rules
- Generate detections
- Store detections in SQLite
- Forward detections to Correlation Engine

Author: CyberShield
"""

from collections import defaultdict
from typing import Dict, List

from database.models import Event, Detection
from database.operations import DatabaseOperations
from database.utils import current_timestamp
from detection.rule_engine import RuleEngine

# Correlation engine will be connected later
# from detection.correlation_engine import CorrelationEngine


class DetectionEngine:

    def __init__(self):

        self.db = DatabaseOperations()

        # self.correlation = CorrelationEngine()

        # Store events grouped by source IP
        self.event_cache: Dict[str, List[Event]] = defaultdict(list)

        # Detection thresholds
        self.SSH_BRUTE_FORCE_THRESHOLD = 5

        self.HTTP_SCAN_THRESHOLD = 10

        self.HIGH_RISK_PATHS = {

            "/admin",

            "/login",

            "/.env",

            "/wp-login.php",

            "/phpmyadmin",

            "/config.php",

            "/.git",

            "/backup.zip"

        }

    # ==========================================================
    # MAIN ENTRY POINT
    # ==========================================================

    def process_event(self, event: Event):

        """
        Process a normalized event.
        """

        self.event_cache[event.source_ip].append(event)

        if event.honeypot == "SSH":

            self.detect_ssh_bruteforce(event)

        elif event.honeypot == "HTTP":

            self.detect_http_scanning(event)

            self.detect_sensitive_path(event)

    # ==========================================================
    # DETECTION CREATION
    # ==========================================================

    def create_detection(

        self,

        rule_name,

        source_ip,

        severity,

        confidence,

        description,

        event_count

    ):

        detection = Detection(

            timestamp=current_timestamp(),

            rule_name=rule_name,

            source_ip=source_ip,

            severity=severity,

            confidence=confidence,

            description=description,

            event_count=event_count,

            status="OPEN"

        )

        self.db.insert_detection(detection)

        self.db.increment_detection(source_ip)

        print(

            f"[DETECTION] "

            f"{rule_name} "

            f"{source_ip}"

        )

        # Later
        # self.correlation.process_detection(detection)

    # ==========================================================
    # SSH BRUTE FORCE
    # ==========================================================

    def detect_ssh_bruteforce(

        self,

        event: Event

    ):

        """
        Detect repeated failed SSH logins.
        """

        if event.status != "FAILED":

            return

        events = self.event_cache[event.source_ip]

        failed = [

            e for e in events

            if

            e.honeypot == "SSH"

            and

            e.status == "FAILED"

        ]

        if len(failed) >= self.SSH_BRUTE_FORCE_THRESHOLD:

            self.create_detection(

                rule_name="SSH Brute Force",

                source_ip=event.source_ip,

                severity="HIGH",

                confidence=90,

                description=(

                    f"{len(failed)} "

                    "failed SSH login attempts"

                ),

                event_count=len(failed)

            )

    # ==========================================================
    # CACHE HELPERS
    # ==========================================================

    def get_events(self, ip):

        return self.event_cache.get(ip, [])

    def clear_cache(self):

        self.event_cache.clear()

    def cache_size(self):

        return len(self.event_cache)

        # ==========================================================
    # HTTP SCANNING DETECTION
    # ==========================================================

    def detect_http_scanning(self, event: Event):
        """
        Detect excessive HTTP requests from the same IP.
        """

        events = self.event_cache[event.source_ip]

        http_events = [
            e for e in events
            if e.honeypot == "HTTP"
        ]

        if len(http_events) >= self.HTTP_SCAN_THRESHOLD:

            self.create_detection(
                rule_name="HTTP Scan Detected",
                source_ip=event.source_ip,
                severity="MEDIUM",
                confidence=80,
                description=(
                    f"{len(http_events)} HTTP requests "
                    "observed from the same source."
                ),
                event_count=len(http_events)
            )

    # ==========================================================
    # SENSITIVE PATH DETECTION
    # ==========================================================

    def detect_sensitive_path(self, event: Event):
        """
        Detect requests for sensitive or commonly targeted paths.
        """

        url = getattr(event, "url", None)

        if not url:
            return

        if url in self.HIGH_RISK_PATHS:

            self.create_detection(
                rule_name="Sensitive Path Access",
                source_ip=event.source_ip,
                severity="HIGH",
                confidence=95,
                description=(
                    f"Attempted access to sensitive resource: {url}"
                ),
                event_count=1
            )

    # ==========================================================
    # THREAT INTELLIGENCE MATCHING
    # ==========================================================

    def detect_known_ioc(self, event: Event):
        """
        Check whether the source IP exists
        in the Threat Intelligence table.
        """

        indicator = self.db.get_threat_indicator(event.source_ip)

        if indicator is None:
            return

        self.create_detection(
            rule_name="Known Threat Indicator",
            source_ip=event.source_ip,
            severity="CRITICAL",
            confidence=100,
            description=(
                "Source IP matched a threat intelligence indicator."
            ),
            event_count=1
        )

    # ==========================================================
    # RULE DISPATCHER
    # ==========================================================

    def run_detection_rules(self, event: Event):
        """
        Execute all detection rules for a single event.
        """

        if event.honeypot == "SSH":

            self.detect_ssh_bruteforce(event)

        elif event.honeypot == "HTTP":

            self.detect_http_scanning(event)

            self.detect_sensitive_path(event)

        # IOC check applies to every event
        self.detect_known_ioc(event)

    # ==========================================================
    # UPDATED EVENT PROCESSOR
    # ==========================================================

    def process_event(self, event: Event):
        """
        Process an incoming normalized event.
        """

        self.event_cache[event.source_ip].append(event)

        self.run_detection_rules(event)

    # ==========================================================
    # DETECTION STATISTICS
    # ==========================================================

    def detection_summary(self):
        """
        Return basic engine statistics.
        """

        return {

            "cached_ips": len(self.event_cache),

            "ssh_threshold": self.SSH_BRUTE_FORCE_THRESHOLD,

            "http_threshold": self.HTTP_SCAN_THRESHOLD,

            "high_risk_paths": len(self.HIGH_RISK_PATHS)

        }

    # ==========================================================
    # ENGINE RESET
    # ==========================================================

    def reset(self):
        """
        Clear all cached events.
        """

        self.event_cache.clear()

        print("[Detection Engine] Cache cleared.")

            # ==========================================================
    # DUPLICATE DETECTION SUPPRESSION
    # ==========================================================

    def __init_duplicate_cache(self):
        """
        Internal cache used to suppress duplicate detections.
        """

        self.detection_cache = {}

        self.cooldown_seconds = 300

    def is_duplicate_detection(
        self,
        rule_name,
        source_ip
    ):

        from datetime import datetime

        key = (rule_name, source_ip)

        now = datetime.now()

        previous = self.detection_cache.get(key)

        if previous is None:

            self.detection_cache[key] = now

            return False

        elapsed = (now - previous).total_seconds()

        if elapsed < self.cooldown_seconds:

            return True

        self.detection_cache[key] = now

        return False

    # ==========================================================
    # UPDATED DETECTION CREATION
    # ==========================================================

    def create_detection(
        self,
        rule_name,
        source_ip,
        severity,
        confidence,
        description,
        event_count
    ):

        if self.is_duplicate_detection(
            rule_name,
            source_ip
        ):
            return

        detection = Detection(

            timestamp=current_timestamp(),

            rule_name=rule_name,

            source_ip=source_ip,

            severity=severity,

            confidence=confidence,

            description=description,

            event_count=event_count,

            status="OPEN"

        )

        self.db.insert_detection(detection)

        self.db.increment_detection(source_ip)

        print(
            "[DETECTION]",
            severity,
            rule_name,
            source_ip
        )

        # Future integration
        #
        # self.correlation.process_detection(detection)

    # ==========================================================
    # SEVERITY HELPERS
    # ==========================================================

    def severity_score(self, severity):

        table = {

            "INFO": 1,

            "LOW": 2,

            "MEDIUM": 3,

            "HIGH": 4,

            "CRITICAL": 5

        }

        return table.get(

            severity.upper(),

            0

        )

    # ==========================================================
    # CONFIDENCE HELPERS
    # ==========================================================

    def confidence_label(
        self,
        confidence
    ):

        if confidence >= 95:

            return "Very High"

        if confidence >= 80:

            return "High"

        if confidence >= 60:

            return "Medium"

        return "Low"

    # ==========================================================
    # RULE STATISTICS
    # ==========================================================

    def statistics(self):

        return {

            "cached_ips": len(

                self.event_cache

            ),

            "cooldown_seconds": self.cooldown_seconds,

            "ssh_threshold":

                self.SSH_BRUTE_FORCE_THRESHOLD,

            "http_threshold":

                self.HTTP_SCAN_THRESHOLD,

            "high_risk_paths":

                len(self.HIGH_RISK_PATHS)

        }

    # ==========================================================
    # CACHE MAINTENANCE
    # ==========================================================

    def clear_old_events(
        self,
        max_events=100
    ):

        """
        Prevent unlimited cache growth.
        """

        for ip in self.event_cache:

            events = self.event_cache[ip]

            if len(events) > max_events:

                self.event_cache[ip] = events[-max_events:]

    # ==========================================================
    # ENGINE STATUS
    # ==========================================================

    def status(self):

        return {

            "engine": "Detection Engine",

            "running": True,

            "tracked_ips": len(

                self.event_cache

            ),

            "rules": [

                "SSH Brute Force",

                "HTTP Scan",

                "Sensitive Path",

                "Threat Intelligence IOC"

            ]

        }

    # ==========================================================
    # INITIALIZATION
    # ==========================================================

    def initialize(self):

        self.__init_duplicate_cache()

        print(

            "[Detection Engine] Initialized."

        )

