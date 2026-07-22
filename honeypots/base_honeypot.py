"""
Base class for all CyberShield honeypots.
"""

from abc import ABC, abstractmethod

from logs.logger import Logger


class BaseHoneypot(ABC):

    def __init__(self, name):

        self.name = name

        self.logger = Logger()

        self.running = False

    def start(self):

        self.running = True

        self.logger.log_system(

            f"{self.name} started."

        )

    def stop(self):

        self.running = False

        self.logger.log_system(

            f"{self.name} stopped."

        )

    @abstractmethod
    def run(self):

        """
        Start the honeypot service.
        """
        pass
    