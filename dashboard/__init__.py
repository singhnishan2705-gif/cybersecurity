"""
CyberShield Dashboard Package
=============================

Initializes the CyberShield web dashboard.
"""

from flask import Flask


def create_app():
    """
    Create and configure the Flask application.
    """

    app = Flask(__name__)

    from .routes import dashboard

    app.register_blueprint(dashboard)

    return app