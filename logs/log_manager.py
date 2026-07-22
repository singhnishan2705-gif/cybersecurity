"""
log_manager.py

Coordinates the complete logging pipeline.
"""

from logs.logger import Logger
from logs.log_parser import LogParser
from logs.event_normalizer import EventNormalizer


class LogManager:

    def __init__(self):

        self.logger = Logger()

        self.parser = LogParser()

        self.normalizer = EventNormalizer()

    def process_logs(self):

        parsed = self.parser.parse_all()

        normalized = self.normalizer.normalize_all(parsed)

        return normalized