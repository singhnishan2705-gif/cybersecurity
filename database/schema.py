"""
schema.py

Creates every database table required by CyberShield.
"""

from database.database import Database


class Schema:

    def __init__(self):

        self.db = Database()

        self.cursor = self.db.connect()

    def create_tables(self):

        # --------------------------------------------------
        # EVENTS
        # --------------------------------------------------

        self.cursor.execute("""

        CREATE TABLE IF NOT EXISTS events (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            timestamp TEXT NOT NULL,

            source_ip TEXT NOT NULL,

            honeypot TEXT NOT NULL,

            event_type TEXT NOT NULL,

            severity TEXT,

            username TEXT,

            credential_attempt TEXT,

            url TEXT,

            http_method TEXT,

            user_agent TEXT,

            action TEXT,

            status TEXT,

            raw_log TEXT

        );

        """)

        # --------------------------------------------------
        # DETECTIONS
        # --------------------------------------------------

        self.cursor.execute("""

        CREATE TABLE IF NOT EXISTS detections (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            timestamp TEXT,

            rule_name TEXT,

            source_ip TEXT,

            severity TEXT,

            confidence INTEGER,

            description TEXT,

            event_count INTEGER,

            status TEXT

        );

        """)

        # --------------------------------------------------
        # INCIDENTS
        # --------------------------------------------------

        self.cursor.execute("""

        CREATE TABLE IF NOT EXISTS incidents (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            timestamp TEXT,

            incident_name TEXT,

            severity TEXT,

            source_ip TEXT,

            description TEXT,

            detection_ids TEXT,

            status TEXT,

            assigned_to TEXT

        );

        """)

        # --------------------------------------------------
        # ALERTS
        # --------------------------------------------------

        self.cursor.execute("""

        CREATE TABLE IF NOT EXISTS alerts (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            timestamp TEXT,

            incident_id INTEGER,

            severity TEXT,

            alert_type TEXT,

            destination TEXT,

            status TEXT

        );

        """)

        # --------------------------------------------------
        # RESPONSE ACTIONS
        # --------------------------------------------------

        self.cursor.execute("""

        CREATE TABLE IF NOT EXISTS response_actions (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            timestamp TEXT,

            incident_id INTEGER,

            action TEXT,

            target TEXT,

            result TEXT

        );

        """)

        # --------------------------------------------------
        # THREAT INTELLIGENCE
        # --------------------------------------------------

        self.cursor.execute("""

        CREATE TABLE IF NOT EXISTS threat_intelligence (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            indicator TEXT,

            indicator_type TEXT,

            threat_name TEXT,

            confidence INTEGER,

            source TEXT

        );

        """)

        # --------------------------------------------------
        # ATTACKER PROFILE
        # --------------------------------------------------

        self.cursor.execute("""

        CREATE TABLE IF NOT EXISTS attacker_ips (

            source_ip TEXT PRIMARY KEY,

            first_seen TEXT,

            last_seen TEXT,

            ssh_attempts INTEGER DEFAULT 0,

            http_requests INTEGER DEFAULT 0,

            detections INTEGER DEFAULT 0,

            incidents INTEGER DEFAULT 0,

            blocked INTEGER DEFAULT 0

        );

        """)

        self.db.commit()

    def initialize(self):

        self.create_tables()

        print("[+] CyberShield database initialized successfully.")

        self.db.close()