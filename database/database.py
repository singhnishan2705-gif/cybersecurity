"""
database.py
============

Database connection manager for CyberShield.

Responsibilities:
- Open SQLite connection
- Return cursor
- Commit transactions
- Rollback on failure
- Close connection safely
"""

from pathlib import Path
import sqlite3
from typing import Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATABASE_DIR = PROJECT_ROOT / "database"
DATABASE_DIR.mkdir(exist_ok=True)

DATABASE_PATH = DATABASE_DIR / "events.db"


class Database:
    """
    SQLite database connection manager.
    """

    def __init__(self):

        self.connection: Optional[sqlite3.Connection] = None
        self.cursor: Optional[sqlite3.Cursor] = None

    def connect(self):

        if self.connection is None:

            self.connection = sqlite3.connect(DATABASE_PATH)

            self.connection.row_factory = sqlite3.Row

            self.cursor = self.connection.cursor()

        return self.cursor

    def commit(self):

        if self.connection:

            self.connection.commit()

    def rollback(self):

        if self.connection:

            self.connection.rollback()

    def close(self):

        if self.connection:

            self.connection.close()

            self.connection = None

            self.cursor = None