"""
rules.py
========

CyberShield Detection Rules

Each rule receives a normalized Event object.

If the rule matches:
    -> return Detection

Else:
    -> return None

Author: CyberShield
"""

from database.models import Detection
from database.utils import current_timestamp
from detection.indicators import ThreatIndicators

indicators = ThreatIndicators()




# ==========================================================
# BASE RULE
# ==========================================================

class DetectionRule:

    RULE_NAME = "Base Rule"

    SEVERITY = "LOW"

    CONFIDENCE = 50

    def evaluate(self, event):

        raise NotImplementedError


# ==========================================================
# SSH BRUTE FORCE
# ==========================================================

class SSHBruteForceRule(DetectionRule):

    RULE_NAME = "SSH Brute Force"

    SEVERITY = "HIGH"

    CONFIDENCE = 90

    def evaluate(self, event):

        if event.honeypot != "SSH":

            return None

        if event.status != "FAILED":

            return None

        return Detection(

            timestamp=current_timestamp(),

            rule_name=self.RULE_NAME,

            source_ip=event.source_ip,

            severity=self.SEVERITY,

            confidence=self.CONFIDENCE,

            description="Failed SSH authentication attempt",

            event_count=1,

            status="OPEN"

        )


# ==========================================================
# HTTP SCAN
# ==========================================================

class HTTPScanRule(DetectionRule):

    RULE_NAME = "HTTP Scan"

    SEVERITY = "MEDIUM"

    CONFIDENCE = 75

    def evaluate(self, event):

        if event.honeypot != "HTTP":

            return None

        return Detection(

            timestamp=current_timestamp(),

            rule_name=self.RULE_NAME,

            source_ip=event.source_ip,

            severity=self.SEVERITY,

            confidence=self.CONFIDENCE,

            description="HTTP request observed",

            event_count=1,

            status="OPEN"

        )


# ==========================================================
# SENSITIVE PATH
# ==========================================================

class SensitivePathRule(DetectionRule):

    RULE_NAME = "Sensitive Path"

    SEVERITY = "HIGH"

    CONFIDENCE = 95


    def evaluate(self, event):

        if event.honeypot != "HTTP":

            return None

        if not indicators.is_sensitive_path(

            getattr(event, "url", "")

        ):
            return None

        return Detection(

            timestamp=current_timestamp(),

            rule_name=self.RULE_NAME,

            source_ip=event.source_ip,

            severity=self.SEVERITY,

            confidence=self.CONFIDENCE,

            description=f"Sensitive path requested: {event.url}",

            event_count=1,

            status="OPEN"

        )


# ==========================================================
# KNOWN IOC
# ==========================================================

class KnownIOCRule(DetectionRule):

    RULE_NAME = "Known IOC"

    SEVERITY = "CRITICAL"

    CONFIDENCE = 100

   

    def evaluate(self, event):

        if not indicators.is_malicious_ip(
            event.source_ip
        ):
            return None

           

        return Detection(

            timestamp=current_timestamp(),

            rule_name=self.RULE_NAME,

            source_ip=event.source_ip,

            severity=self.SEVERITY,

            confidence=self.CONFIDENCE,

            description="Source IP matched threat intelligence IOC",

            event_count=1,

            status="OPEN"

        )


# ==========================================================
# SUSPICIOUS USER AGENT
# ==========================================================

class SuspiciousUserAgentRule(DetectionRule):

    RULE_NAME = "Suspicious User Agent"

    SEVERITY = "MEDIUM"

    CONFIDENCE = 80

  

    def evaluate(self, event):

        if event.honeypot != "HTTP":

            return None

        agent = getattr(event, "user_agent", "")

        if agent not in self.BAD_AGENTS:

            return None

        return Detection(

            timestamp=current_timestamp(),

            rule_name=self.RULE_NAME,

            source_ip=event.source_ip,

            severity=self.SEVERITY,

            confidence=self.CONFIDENCE,

            description=f"Suspicious User-Agent: {agent}",

            event_count=1,

            status="OPEN"

        )


# ==========================================================
# RULE REGISTRY
# ==========================================================

RULES = [

    SSHBruteForceRule(),

    HTTPScanRule(),

    SensitivePathRule(),

    KnownIOCRule(),

    SuspiciousUserAgentRule()

]