"""
utils.py
========

Utility functions used throughout the CyberShield project.

This module provides helper functions for:

- Timestamp handling
- IP address validation
- JSON file operations

These utilities are shared by the honeypots, SIEM engine,
dashboard, and incident response modules.
"""

from __future__ import annotations

import json
import ipaddress
from pathlib import Path
from datetime import datetime, timezone
from typing import Any
import shutil
import hashlib
import uuid
from pprint import pprint


# ==========================================================
# TIME UTILITIES
# ==========================================================

def current_timestamp() -> str:
    """
    Return the current local timestamp.

    Format:
        YYYY-MM-DD HH:MM:SS
    """

    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def utc_timestamp() -> str:
    """
    Return the current UTC timestamp.

    Format:
        YYYY-MM-DDTHH:MM:SSZ
    """

    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def format_timestamp(timestamp: datetime) -> str:
    """
    Convert a datetime object into a standard string.

    Args:
        timestamp: datetime object

    Returns:
        Formatted timestamp string.
    """

    return timestamp.strftime("%Y-%m-%d %H:%M:%S")


# ==========================================================
# IP ADDRESS UTILITIES
# ==========================================================

def is_valid_ip(ip: str) -> bool:
    """
    Check whether an IP address is valid.

    Supports both IPv4 and IPv6.

    Args:
        ip: IP address string

    Returns:
        True if valid, otherwise False.
    """

    try:
        ipaddress.ip_address(ip)
        return True

    except ValueError:
        return False


def is_private_ip(ip: str) -> bool:
    """
    Check if an IP belongs to a private network.

    Args:
        ip: IP address string

    Returns:
        True if private, otherwise False.
    """

    try:
        return ipaddress.ip_address(ip).is_private

    except ValueError:
        return False


def normalize_ip(ip: str) -> str:
    """
    Normalize an IP address.

    Removes whitespace and validates it.

    Args:
        ip: IP address string

    Returns:
        Normalized IP string.

    Raises:
        ValueError if IP is invalid.
    """

    normalized = ip.strip()

    if not is_valid_ip(normalized):
        raise ValueError(f"Invalid IP address: {ip}")

    return normalized


# ==========================================================
# JSON UTILITIES
# ==========================================================

def save_json(data: Any, file_path: str | Path, indent: int = 4) -> None:
    """
    Save Python data to a JSON file.

    Args:
        data: Python object
        file_path: Destination path
        indent: JSON indentation
    """

    file_path = Path(file_path)

    file_path.parent.mkdir(parents=True, exist_ok=True)

    with open(file_path, "w", encoding="utf-8") as file:

        json.dump(
            data,
            file,
            indent=indent,
            ensure_ascii=False
        )


def load_json(file_path: str | Path) -> Any:
    """
    Load a JSON file.

    Args:
        file_path: JSON file location

    Returns:
        Python object represented by the JSON file.

    Raises:
        FileNotFoundError
        json.JSONDecodeError
    """

    file_path = Path(file_path)

    with open(file_path, "r", encoding="utf-8") as file:

        return json.load(file)
     
    import shutil
import hashlib
from pathlib import Path


# ==========================================================
# FILE & DIRECTORY UTILITIES
# ==========================================================

def ensure_directory(directory: str | Path) -> Path:
    """
    Create a directory if it does not exist.

    Args:
        directory: Directory path

    Returns:
        Path object
    """

    directory = Path(directory)

    directory.mkdir(parents=True, exist_ok=True)

    return directory


def file_exists(file_path: str | Path) -> bool:
    """
    Check whether a file exists.
    """

    return Path(file_path).exists()


def delete_file(file_path: str | Path) -> bool:
    """
    Delete a file if it exists.

    Returns:
        True if deleted
        False otherwise
    """

    file_path = Path(file_path)

    if file_path.exists():

        file_path.unlink()

        return True

    return False


def list_files(directory: str | Path):

    """
    Return all files inside a directory.
    """

    directory = Path(directory)

    if not directory.exists():

        return []

    return list(directory.iterdir())


# ==========================================================
# LOG ROTATION
# ==========================================================

def rotate_log(log_file: str | Path, max_size_mb: int = 5):
    """
    Rotate a log file when it exceeds max_size_mb.

    Example:

        ssh.log
            ↓

        ssh.log.20260722_143055

    A new empty ssh.log is then created.
    """

    log_file = Path(log_file)

    if not log_file.exists():

        return

    max_size = max_size_mb * 1024 * 1024

    if log_file.stat().st_size < max_size:

        return

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    backup_name = log_file.with_name(
        f"{log_file.stem}.{timestamp}{log_file.suffix}"
    )

    shutil.move(log_file, backup_name)

    log_file.touch()


# ==========================================================
# DATABASE BACKUP
# ==========================================================

def backup_database(
    database_path: str | Path,
    backup_directory: str | Path
):
    """
    Create a timestamped backup of the SQLite database.

    Example:

    events.db

    becomes

    events_20260722_143500.db
    """

    database_path = Path(database_path)

    backup_directory = ensure_directory(backup_directory)

    if not database_path.exists():

        raise FileNotFoundError(database_path)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    backup_file = backup_directory / (
        f"{database_path.stem}_{timestamp}{database_path.suffix}"
    )

    shutil.copy2(database_path, backup_file)

    return backup_file

# ==========================================================
# SECURITY HELPERS
# ==========================================================

SEVERITY_MAP = {
    "INFO": 1,
    "LOW": 2,
    "MEDIUM": 3,
    "HIGH": 4,
    "CRITICAL": 5
}


def calculate_sha256(file_path: str | Path) -> str:
    """
    Calculate the SHA-256 hash of a file.

    Args:
        file_path: Path to the file.

    Returns:
        SHA-256 hash as a hexadecimal string.
    """

    file_path = Path(file_path)

    if not file_path.exists():
        raise FileNotFoundError(file_path)

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:

        while True:

            chunk = file.read(4096)

            if not chunk:
                break

            sha256.update(chunk)

    return sha256.hexdigest()


def verify_file_integrity(file_path: str | Path,
                          expected_hash: str) -> bool:
    """
    Verify a file against a known SHA-256 hash.
    """

    return calculate_sha256(file_path) == expected_hash


def severity_score(severity: str) -> int:
    """
    Convert a severity string into a numeric score.

    INFO      -> 1
    LOW       -> 2
    MEDIUM    -> 3
    HIGH      -> 4
    CRITICAL  -> 5
    """

    return SEVERITY_MAP.get(
        severity.upper(),
        0
    )


# ==========================================================
# INCIDENT HELPERS
# ==========================================================

def generate_incident_id(prefix: str = "INC") -> str:
    """
    Generate a unique incident identifier.

    Example:

    INC-6F5A93D1
    """

    uid = uuid.uuid4().hex[:8].upper()

    return f"{prefix}-{uid}"


def generate_alert_id(prefix: str = "ALT") -> str:
    """
    Generate a unique alert identifier.
    """

    uid = uuid.uuid4().hex[:8].upper()

    return f"{prefix}-{uid}"


def generate_case_id(prefix: str = "CASE") -> str:
    """
    Generate a SOC case identifier.
    """

    uid = uuid.uuid4().hex[:8].upper()

    return f"{prefix}-{uid}"


# ==========================================================
# DISPLAY HELPERS
# ==========================================================

def pretty_print(data):
    """
    Print Python objects in a readable format.
    """

    pprint(data)


def print_banner(title: str):
    """
    Display a formatted console banner.

    Example:

    ==========================
       CyberShield Started
    ==========================
    """

    line = "=" * 60

    print()

    print(line)

    print(title.center(60))

    print(line)

    print()


def print_section(title: str):
    """
    Print a section heading.
    """

    print()

    print("-" * 60)

    print(title)

    print("-" * 60)


# ==========================================================
# PROJECT INFORMATION
# ==========================================================

PROJECT_NAME = "CyberShield"

PROJECT_VERSION = "1.0.0"

AUTHOR = "CyberShield Team"


def project_info():
    """
    Return project metadata.
    """

    return {

        "project": PROJECT_NAME,

        "version": PROJECT_VERSION,

        "author": AUTHOR

    }


# ==========================================================
# CLEANUP HELPERS
# ==========================================================

def clear_directory(directory: str | Path):
    """
    Remove every file inside a directory.

    The directory itself is preserved.
    """

    directory = Path(directory)

    if not directory.exists():
        return

    for file in directory.iterdir():

        if file.is_file():

            file.unlink()


def timestamped_filename(filename: str) -> str:
    """
    Add a timestamp to a filename.

    Example:

    report.html

    becomes

    report_20260722_154522.html
    """

    path = Path(filename)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    return f"{path.stem}_{timestamp}{path.suffix}"

# ==========================================================
# FILE HASHING HELPERS
# ==========================================================

def calculate_md5(file_path: str | Path) -> str:
    """
    Calculate the MD5 hash of a file.
    Useful for comparing malware samples or demo artifacts.
    """

    file_path = Path(file_path)

    if not file_path.exists():
        raise FileNotFoundError(file_path)

    md5 = hashlib.md5()

    with open(file_path, "rb") as file:

        for chunk in iter(lambda: file.read(4096), b""):

            md5.update(chunk)

    return md5.hexdigest()


# ==========================================================
# LOG HELPERS
# ==========================================================

def append_log(file_path: str | Path, message: str):
    """
    Append a timestamped message to a log file.
    """

    file_path = Path(file_path)

    file_path.parent.mkdir(parents=True, exist_ok=True)

    with open(file_path, "a", encoding="utf-8") as file:

        file.write(
            f"[{current_timestamp()}] {message}\n"
        )


def read_log(file_path: str | Path):

    """
    Read all lines from a log file.
    """

    file_path = Path(file_path)

    if not file_path.exists():

        return []

    with open(file_path, "r", encoding="utf-8") as file:

        return file.readlines()


# ==========================================================
# DIRECTORY SIZE
# ==========================================================

def directory_size(directory: str | Path):

    """
    Calculate directory size in bytes.
    """

    directory = Path(directory)

    total = 0

    for file in directory.rglob("*"):

        if file.is_file():

            total += file.stat().st_size

    return total


# ==========================================================
# EVENT COUNTERS
# ==========================================================

def severity_label(score: int):

    """
    Convert severity score back to text.
    """

    reverse = {

        1: "INFO",

        2: "LOW",

        3: "MEDIUM",

        4: "HIGH",

        5: "CRITICAL"

    }

    return reverse.get(score, "UNKNOWN")


# ==========================================================
# END OF FILE
# ==========================================================