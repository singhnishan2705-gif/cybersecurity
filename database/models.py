"""
models.py

Database models used throughout CyberShield.
"""

from dataclasses import dataclass
from typing import Optional


# -----------------------------
# Event
# -----------------------------

@dataclass
class Event:

    timestamp: str

    source_ip: str

    honeypot: str

    event_type: str

    severity: str

    username: Optional[str] = None

    credential_attempt: Optional[str] = None

    url: Optional[str] = None

    http_method: Optional[str] = None

    user_agent: Optional[str] = None

    action: Optional[str] = None

    status: Optional[str] = None

    raw_log: Optional[str] = None


# -----------------------------
# Detection
# -----------------------------

@dataclass
class Detection:

    timestamp: str

    rule_name: str

    source_ip: str

    severity: str

    confidence: int

    description: str

    event_count: int

    status: str


# -----------------------------
# Incident
# -----------------------------

@dataclass
class Incident:

    timestamp: str

    incident_name: str

    severity: str

    source_ip: str

    description: str

    detection_ids: str

    status: str

    assigned_to: Optional[str] = None


# -----------------------------
# Alert
# -----------------------------

@dataclass
class Alert:

    timestamp: str

    incident_id: int

    severity: str

    alert_type: str

    destination: str

    status: str


# -----------------------------
# Response Action
# -----------------------------

@dataclass
class ResponseAction:

    timestamp: str

    incident_id: int

    action: str

    target: str

    result: str


# -----------------------------
# Threat Intelligence
# -----------------------------

@dataclass
class ThreatIntel:

    indicator: str

    indicator_type: str

    threat_name: str

    confidence: int

    source: str


# -----------------------------
# Attacker Profile
# -----------------------------

@dataclass
class AttackerIP:

    source_ip: str

    first_seen: str

    last_seen: str

    ssh_attempts: int = 0

    http_requests: int = 0

    detections: int = 0

    incidents: int = 0

    blocked: int = 0