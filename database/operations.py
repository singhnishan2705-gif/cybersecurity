"""
operations.py
=============

Database CRUD operations for CyberShield.

Every module in the project should interact with the SQLite database
through this class instead of executing SQL directly.

Author: CyberShield
"""

from typing import List, Optional

from database.database import Database

from database.models import (
    Event,
    Detection,
    Incident,
    Alert,
    ResponseAction,
    ThreatIntel,
    AttackerIP
)


class DatabaseOperations:

    def __init__(self):

        self.db = Database()

        self.cursor = self.db.connect()

    # ==========================================================
    # EVENT OPERATIONS
    # ==========================================================

    def insert_event(self, event: Event):

        query = """
        INSERT INTO events
        (
            timestamp,
            source_ip,
            honeypot,
            event_type,
            severity,
            username,
            credential_attempt,
            url,
            http_method,
            user_agent,
            action,
            status,
            raw_log
        )

        VALUES

        (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        self.cursor.execute(
            query,
            (
                event.timestamp,
                event.source_ip,
                event.honeypot,
                event.event_type,
                event.severity,
                event.username,
                event.credential_attempt,
                event.url,
                event.http_method,
                event.user_agent,
                event.action,
                event.status,
                event.raw_log
            )
        )

        self.db.commit()

    # ----------------------------------------------------------

    def get_all_events(self):

        self.cursor.execute("""

        SELECT *

        FROM events

        ORDER BY id DESC

        """)

        return self.cursor.fetchall()

    # ----------------------------------------------------------

    def get_recent_events(self, limit=100):

        self.cursor.execute("""

        SELECT *

        FROM events

        ORDER BY timestamp DESC

        LIMIT ?

        """, (limit,))

        return self.cursor.fetchall()

    # ----------------------------------------------------------

    def get_events_by_ip(self, source_ip):

        self.cursor.execute("""

        SELECT *

        FROM events

        WHERE source_ip=?

        ORDER BY timestamp DESC

        """, (source_ip,))

        return self.cursor.fetchall()

    # ----------------------------------------------------------

    def get_events_by_honeypot(self, honeypot):

        self.cursor.execute("""

        SELECT *

        FROM events

        WHERE honeypot=?

        ORDER BY timestamp DESC

        """, (honeypot,))

        return self.cursor.fetchall()

    # ----------------------------------------------------------

    def get_events_by_type(self, event_type):

        self.cursor.execute("""

        SELECT *

        FROM events

        WHERE event_type=?

        ORDER BY timestamp DESC

        """, (event_type,))

        return self.cursor.fetchall()

    # ----------------------------------------------------------

    def delete_old_events(self, days):

        self.cursor.execute("""

        DELETE FROM events

        WHERE
        julianday('now') - julianday(timestamp) > ?

        """, (days,))

        self.db.commit()

    # ==========================================================
    # ATTACKER OPERATIONS
    # ==========================================================

    def insert_attacker(self, attacker: AttackerIP):

        query = """

        INSERT OR IGNORE INTO attacker_ips

        (

            source_ip,

            first_seen,

            last_seen,

            ssh_attempts,

            http_requests,

            detections,

            incidents,

            blocked

        )

        VALUES

        (?, ?, ?, ?, ?, ?, ?, ?)

        """

        self.cursor.execute(

            query,

            (

                attacker.source_ip,

                attacker.first_seen,

                attacker.last_seen,

                attacker.ssh_attempts,

                attacker.http_requests,

                attacker.detections,

                attacker.incidents,

                attacker.blocked

            )

        )

        self.db.commit()

    # ----------------------------------------------------------

    def update_last_seen(self, source_ip, timestamp):

        self.cursor.execute("""

        UPDATE attacker_ips

        SET last_seen=?

        WHERE source_ip=?

        """, (timestamp, source_ip))

        self.db.commit()

    # ----------------------------------------------------------

    def increment_ssh_attempt(self, source_ip):

        self.cursor.execute("""

        UPDATE attacker_ips

        SET ssh_attempts = ssh_attempts + 1

        WHERE source_ip=?

        """, (source_ip,))

        self.db.commit()

    # ----------------------------------------------------------

    def increment_http_requests(self, source_ip):

        self.cursor.execute("""

        UPDATE attacker_ips

        SET http_requests = http_requests + 1

        WHERE source_ip=?

        """, (source_ip,))

        self.db.commit()

    # ----------------------------------------------------------

    def increment_detection(self, source_ip):

        self.cursor.execute("""

        UPDATE attacker_ips

        SET detections = detections + 1

        WHERE source_ip=?

        """, (source_ip,))

        self.db.commit()

    # ----------------------------------------------------------

    def increment_incident(self, source_ip):

        self.cursor.execute("""

        UPDATE attacker_ips

        SET incidents = incidents + 1

        WHERE source_ip=?

        """, (source_ip,))

        self.db.commit()

    # ----------------------------------------------------------

    def block_ip(self, source_ip):

        self.cursor.execute("""

        UPDATE attacker_ips

        SET blocked=1

        WHERE source_ip=?

        """, (source_ip,))

        self.db.commit()

    # ----------------------------------------------------------

    def unblock_ip(self, source_ip):

        self.cursor.execute("""

        UPDATE attacker_ips

        SET blocked=0

        WHERE source_ip=?

        """, (source_ip,))

        self.db.commit()

    # ----------------------------------------------------------

    def get_attacker(self, source_ip):

        self.cursor.execute("""

        SELECT *

        FROM attacker_ips

        WHERE source_ip=?

        """, (source_ip,))

        return self.cursor.fetchone()

    # ----------------------------------------------------------

    def get_all_attackers(self):

        self.cursor.execute("""

        SELECT *

        FROM attacker_ips

        ORDER BY detections DESC

        """)

        return self.cursor.fetchall()

    # ----------------------------------------------------------

    def get_top_attackers(self, limit=10):

        self.cursor.execute("""

        SELECT *

        FROM attacker_ips

        ORDER BY

        detections DESC,

        incidents DESC,

        ssh_attempts DESC,

        http_requests DESC

        LIMIT ?

        """, (limit,))

        return self.cursor.fetchall()


        # ==========================================================
    # DETECTION OPERATIONS
    # ==========================================================

    def insert_detection(self, detection: Detection):

        query = """

        INSERT INTO detections

        (

            timestamp,

            rule_name,

            source_ip,

            severity,

            confidence,

            description,

            event_count,

            status

        )

        VALUES

        (?, ?, ?, ?, ?, ?, ?, ?)

        """

        self.cursor.execute(

            query,

            (

                detection.timestamp,

                detection.rule_name,

                detection.source_ip,

                detection.severity,

                detection.confidence,

                detection.description,

                detection.event_count,

                detection.status

            )

        )

        self.db.commit()

    # ----------------------------------------------------------

    def get_detections(self):

        self.cursor.execute("""

        SELECT *

        FROM detections

        ORDER BY timestamp DESC

        """)

        return self.cursor.fetchall()

    # ----------------------------------------------------------

    def get_detections_by_ip(self, source_ip):

        self.cursor.execute("""

        SELECT *

        FROM detections

        WHERE source_ip=?

        ORDER BY timestamp DESC

        """, (source_ip,))

        return self.cursor.fetchall()

    # ==========================================================
    # INCIDENT OPERATIONS
    # ==========================================================

    def insert_incident(self, incident: Incident):

        query = """

        INSERT INTO incidents

        (

            timestamp,

            incident_name,

            severity,

            source_ip,

            description,

            detection_ids,

            status,

            assigned_to

        )

        VALUES

        (?, ?, ?, ?, ?, ?, ?, ?)

        """

        self.cursor.execute(

            query,

            (

                incident.timestamp,

                incident.incident_name,

                incident.severity,

                incident.source_ip,

                incident.description,

                incident.detection_ids,

                incident.status,

                incident.assigned_to

            )

        )

        self.db.commit()

    # ----------------------------------------------------------

    def get_incidents(self):

        self.cursor.execute("""

        SELECT *

        FROM incidents

        ORDER BY timestamp DESC

        """)

        return self.cursor.fetchall()

    # ----------------------------------------------------------

    def get_open_incidents(self):

        self.cursor.execute("""

        SELECT *

        FROM incidents

        WHERE status='OPEN'

        ORDER BY severity DESC

        """)

        return self.cursor.fetchall()

    # ----------------------------------------------------------

    def close_incident(self, incident_id):

        self.cursor.execute("""

        UPDATE incidents

        SET status='CLOSED'

        WHERE id=?

        """, (incident_id,))

        self.db.commit()

    # ==========================================================
    # ALERT OPERATIONS
    # ==========================================================

    def insert_alert(self, alert: Alert):

        query = """

        INSERT INTO alerts

        (

            timestamp,

            incident_id,

            severity,

            alert_type,

            destination,

            status

        )

        VALUES

        (?, ?, ?, ?, ?, ?)

        """

        self.cursor.execute(

            query,

            (

                alert.timestamp,

                alert.incident_id,

                alert.severity,

                alert.alert_type,

                alert.destination,

                alert.status

            )

        )

        self.db.commit()

    # ----------------------------------------------------------

    def get_alerts(self):

        self.cursor.execute("""

        SELECT *

        FROM alerts

        ORDER BY timestamp DESC

        """)

        return self.cursor.fetchall()

    # ==========================================================
    # RESPONSE ACTIONS
    # ==========================================================

    def insert_response_action(self, response: ResponseAction):

        query = """

        INSERT INTO response_actions

        (

            timestamp,

            incident_id,

            action,

            target,

            result

        )

        VALUES

        (?, ?, ?, ?, ?)

        """

        self.cursor.execute(

            query,

            (

                response.timestamp,

                response.incident_id,

                response.action,

                response.target,

                response.result

            )

        )

        self.db.commit()

    # ----------------------------------------------------------

    def get_response_actions(self):

        self.cursor.execute("""

        SELECT *

        FROM response_actions

        ORDER BY timestamp DESC

        """)

        return self.cursor.fetchall()

        # ==========================================================
    # THREAT INTELLIGENCE OPERATIONS
    # ==========================================================

    def insert_threat_indicator(self, threat: ThreatIntel):

        query = """
        INSERT INTO threat_intelligence
        (
            indicator,
            indicator_type,
            threat_name,
            confidence,
            feed_name
        )
        VALUES
        (?, ?, ?, ?, ?)
        """

        self.cursor.execute(
            query,
            (
                threat.indicator,
                threat.indicator_type,
                threat.threat_name,
                threat.confidence,
                threat.feed_name
            )
        )

        self.db.commit()

    # ----------------------------------------------------------

    def get_threat_indicator(self, indicator):

        self.cursor.execute("""

        SELECT *

        FROM threat_intelligence

        WHERE indicator=?

        """, (indicator,))

        return self.cursor.fetchone()

    # ----------------------------------------------------------

    def get_all_threat_indicators(self):

        self.cursor.execute("""

        SELECT *

        FROM threat_intelligence

        ORDER BY confidence DESC

        """)

        return self.cursor.fetchall()

    # ==========================================================
    # DASHBOARD STATISTICS
    # ==========================================================

    def count_events(self):

        self.cursor.execute("SELECT COUNT(*) FROM events")

        return self.cursor.fetchone()[0]

    # ----------------------------------------------------------

    def count_detections(self):

        self.cursor.execute("SELECT COUNT(*) FROM detections")

        return self.cursor.fetchone()[0]

    # ----------------------------------------------------------

    def count_incidents(self):

        self.cursor.execute("SELECT COUNT(*) FROM incidents")

        return self.cursor.fetchone()[0]

    # ----------------------------------------------------------

    def count_alerts(self):

        self.cursor.execute("SELECT COUNT(*) FROM alerts")

        return self.cursor.fetchone()[0]

    # ----------------------------------------------------------

    def count_blocked_ips(self):

        self.cursor.execute("""

        SELECT COUNT(*)

        FROM attacker_ips

        WHERE blocked=1

        """)

        return self.cursor.fetchone()[0]

    # ----------------------------------------------------------

    def dashboard_summary(self):

        return {

            "events": self.count_events(),

            "detections": self.count_detections(),

            "incidents": self.count_incidents(),

            "alerts": self.count_alerts(),

            "blocked_ips": self.count_blocked_ips()

        }

    # ==========================================================
    # SEARCH HELPERS
    # ==========================================================

    def search_events(self, keyword):

        keyword = f"%{keyword}%"

        self.cursor.execute("""

        SELECT *

        FROM events

        WHERE

        source_ip LIKE ?

        OR username LIKE ?

        OR event_type LIKE ?

        OR honeypot LIKE ?

        OR severity LIKE ?

        ORDER BY timestamp DESC

        """,

        (

            keyword,

            keyword,

            keyword,

            keyword,

            keyword

        ))

        return self.cursor.fetchall()

    # ==========================================================
    # DATABASE MAINTENANCE
    # ==========================================================

    def vacuum(self):

        self.cursor.execute("VACUUM")

        self.db.commit()

    # ----------------------------------------------------------

    def clear_events(self):

        self.cursor.execute("DELETE FROM events")

        self.db.commit()

    # ----------------------------------------------------------

    def clear_alerts(self):

        self.cursor.execute("DELETE FROM alerts")

        self.db.commit()

    # ----------------------------------------------------------

    def clear_incidents(self):

        self.cursor.execute("DELETE FROM incidents")

        self.db.commit()

    # ----------------------------------------------------------

    def clear_detections(self):

        self.cursor.execute("DELETE FROM detections")

        self.db.commit()

    # ==========================================================
    # CLOSE DATABASE
    # ==========================================================

    def close(self):

        self.db.close()