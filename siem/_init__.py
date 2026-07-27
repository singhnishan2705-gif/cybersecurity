"""
CyberShield SIEM Package

This package provides the core Security Information
and Event Management (SIEM) components used by
CyberShield.

Modules
-------
- collector
- alert_manager
- incident_manager
- log_manager
- report_generator
- dashboard_api
- siem_engine
"""

from .collector import EventCollector
from .alert_manager import AlertManager
from .incident_manager import IncidentManager
from .log_manager import LogManager
from .report_generator import ReportGenerator
from .dashboard_api import DashboardAPI
from .siem_engine import SIEMEngine

__all__ = [
    "EventCollector",
    "AlertManager",
    "IncidentManager",
    "LogManager",
    "ReportGenerator",
    "DashboardAPI",
    "SIEMEngine",
]

__version__ = "1.0.0"
__author__ = "CyberShield"