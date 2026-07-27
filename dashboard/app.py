"""
app.py
======

CyberShield Dashboard

Application entry point for the Flask dashboard.
"""

from dashboard import create_app


# Create Flask application
app = create_app()


def start_dashboard():
    """
    Start the CyberShield dashboard.
    """

    print("\n" + "=" * 55)
    print("        CyberShield SIEM Dashboard")
    print("=" * 55)
    print("Dashboard URL : http://127.0.0.1:5000")
    print("Press Ctrl+C to stop the server.")
    print("=" * 55 + "\n")

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )


if __name__ == "__main__":
    start_dashboard() 