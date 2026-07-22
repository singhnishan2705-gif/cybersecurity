"""
log_watcher.py

Monitors raw log files for newly appended entries.
"""

from pathlib import Path


class LogWatcher:

    def __init__(self):

        self.positions = {}

    def has_changed(self, file_path):

        file_path = Path(file_path)

        if not file_path.exists():

            return False

        size = file_path.stat().st_size

        previous = self.positions.get(file_path, 0)

        if size > previous:

            self.positions[file_path] = size

            return True

        return False

    def reset(self):

        self.positions.clear()