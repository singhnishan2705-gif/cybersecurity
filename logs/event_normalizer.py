"""
event_normalizer.py

Converts parsed log dictionaries into CyberShield Event objects.
"""

from database.models import Event


class EventNormalizer:

    @staticmethod
    def normalize_ssh(event):

        return Event(

            timestamp=event["timestamp"],

            source_ip=event["source_ip"],

            honeypot="SSH",

            event_type="LOGIN_ATTEMPT",

            severity="LOW",

            username=event["username"],

            credential_attempt=f'{event["username"]}:{event["password"]}',

            action="Authentication",

            status=event["status"],

            raw_log=str(event)

        )

    # ----------------------------------------------------------

    @staticmethod
    def normalize_http(event):

        return Event(

            timestamp=event["timestamp"],

            source_ip=event["source_ip"],

            honeypot="HTTP",

            event_type="HTTP_REQUEST",

            severity="LOW",

            url=event["url"],

            http_method=event["method"],

            user_agent=event["user_agent"],

            action="Web Request",

            status=event["status"],

            raw_log=str(event)

        )

    # ----------------------------------------------------------

    def normalize_all(self, parsed_logs):

        events = []

        for ssh in parsed_logs.get("ssh", []):

            events.append(

                self.normalize_ssh(ssh)

            )

        for http in parsed_logs.get("http", []):

            events.append(

                self.normalize_http(http)

            )

        return events