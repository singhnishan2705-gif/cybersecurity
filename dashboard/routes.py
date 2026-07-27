"""
routes.py

CyberShield Dashboard Routes

Defines the web routes for the CyberShield
dashboard.
"""

from flask import Blueprint
from flask import render_template
from flask import jsonify

from siem.siem_engine import SIEMEngine


dashboard = Blueprint(

    "dashboard",

    __name__

)

# -------------------------------------------------
# Initialize SIEM
# -------------------------------------------------

siem = SIEMEngine()


# -------------------------------------------------
# Home Page
# -------------------------------------------------

@dashboard.route("/")
def index():
    """
    Dashboard home page.
    """

    return render_template(

        "index.html",

        overview=siem.dashboard_api.overview()

    )


# -------------------------------------------------
# Alerts Page
# -------------------------------------------------

@dashboard.route("/alerts")
def alerts():
    """
    Display security alerts.
    """

    return render_template(

        "alerts.html",

        alerts=siem.alert_manager.list_alerts()

    )


# -------------------------------------------------
# Incidents Page
# -------------------------------------------------

@dashboard.route("/incidents")
def incidents():
    """
    Display security incidents.
    """

    return render_template(

        "incidents.html",

        incidents=siem.incident_manager.list_incidents()

    )


# -------------------------------------------------
# Logs Page
# -------------------------------------------------

@dashboard.route("/logs")
def logs():
    """
    Display SIEM logs.
    """

    return render_template(

        "logs.html",

        logs=siem.log_manager.get_logs()

    )
# -------------------------------------------------
# Reports Page
# -------------------------------------------------

@dashboard.route("/reports")
def reports():
    """
    Display generated reports.
    """

    return render_template(

        "reports.html",

        report=siem.report_generator.summary()

    )


# -------------------------------------------------
# Dashboard Statistics API
# -------------------------------------------------

@dashboard.route("/api/statistics")
def statistics():
    """
    Return dashboard statistics.
    """

    return jsonify(

        siem.statistics()

    )


# -------------------------------------------------
# Dashboard Health API
# -------------------------------------------------

@dashboard.route("/api/health")
def health():
    """
    Return system health.
    """

    return jsonify(

        siem.health_check()

    )


# -------------------------------------------------
# Dashboard Overview API
# -------------------------------------------------

@dashboard.route("/api/overview")
def overview():
    """
    Return dashboard overview.
    """

    return jsonify(

        siem.dashboard_api.overview()

    )


# -------------------------------------------------
# Dashboard Summary API
# -------------------------------------------------

@dashboard.route("/api/summary")
def summary():
    """
    Return overall SIEM summary.
    """

    return jsonify(

        siem.summary()

    )
# -------------------------------------------------
# Export Reports
# -------------------------------------------------

@dashboard.route("/export/json")
def export_json():
    """
    Export report as JSON.
    """

    report = siem.report_generator.export_json()

    return jsonify({

        "status": "success",

        "file": str(report)

    })


@dashboard.route("/export/csv")
def export_csv():
    """
    Export report as CSV.
    """

    report = siem.report_generator.export_csv()

    return jsonify({

        "status": "success",

        "file": str(report)

    })


# -------------------------------------------------
# Dashboard Status
# -------------------------------------------------

@dashboard.route("/status")
def status():
    """
    Return dashboard status.
    """

    return jsonify({

        "dashboard": "running",

        "system": siem.health_check()

    })


# -------------------------------------------------
# Error Handler
# -------------------------------------------------

@dashboard.app_errorhandler(404)
def page_not_found(error):
    """
    Handle unknown pages.
    """

    return (

        render_template(

            "404.html"

        ),

        404

    )


# -------------------------------------------------
# Internal Server Error
# -------------------------------------------------

@dashboard.app_errorhandler(500)
def internal_error(error):
    """
    Handle server errors.
    """

    return (

        render_template(

            "500.html"

        ),

        500

    )
