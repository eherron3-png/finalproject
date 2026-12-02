"""Load and validate an OpenSSH/syslog authentication log."""
import ipaddress
import re
from datetime import datetime
from pathlib import Path

import pandas as pd

REQUIRED_COLUMNS = ["timestamp", "pid", "user", "ip", "port", "success", "invalid_user"]

# "Mar  7 01:15:09 web01 sshd[4410]: <message>"
_HEADER = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<prog>[\w.-]+)\[(?P<pid>\d+)\]:\s(?P<msg>.*)$"
)
# "Failed password for invalid user admin from 203.0.113.45 port 40118 ssh2"
_LOGIN = re.compile(
    r"^(?P<status>Accepted|Failed) password for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+) ssh2$"
)


def parse_line(line: str, year: int = 2025) -> dict | None:
    """Parse one syslog line into a login-attempt record.

    Parameters
    ----------
    line : str
        A single line of the log (no trailing newline needed).
    year : int
        Year to attach to the timestamp. Syslog lines do not contain a year.

    Returns
    -------
    dict or None
        ``{"timestamp", "pid", "user", "ip", "port", "success", "invalid_user"}`` for an
        ``Accepted``/``Failed password`` line, or ``None`` for a blank line or a
        well-formed line that is not a login attempt (session or connection noise).

    Raises
    ------
    ValueError
        If the line is malformed: wrong syslog header, empty process id, impossible time
        (e.g. second = 60), invalid IP address, or port outside 0-65535.
    """
    line = line.strip()
    if not line:
        return None
    header = _HEADER.match(line)
    if header is None:
        raise ValueError(f"Malformed syslog line: {line!r}")
    if not header["msg"].startswith(("Accepted password", "Failed password")):
        return None  # valid line, but not a login attempt
    login = _LOGIN.match(header["msg"])
    if login is None:
        raise ValueError(f"Malformed login line: {line!r}")
    try:
        timestamp = datetime.strptime(
            f"{year} {header['mon']} {header['day']} {header['time']}", "%Y %b %d %H:%M:%S"
        )
        ipaddress.ip_address(login["ip"])
    except ValueError as exc:
        raise ValueError(f"Malformed login line ({exc}): {line!r}") from exc
    port = int(login["port"])
    if not 0 <= port <= 65535:
        raise ValueError(f"Port out of range 0-65535: {line!r}")
    return {
        "timestamp": timestamp,
        "pid": int(header["pid"]),
        "user": login["user"],
        "ip": login["ip"],
        "port": port,
        "success": login["status"] == "Accepted",
        "invalid_user": login["invalid"] is not None,
    }


def load_auth_log(path: str | Path, year: int = 2025) -> pd.DataFrame:
    """Load an authentication log into a table of login attempts.

    Parameters
    ----------
    path : str or Path
        Path to a text log in OpenSSH/syslog format.
    year : int
        Year of the log (syslog timestamps have none). A log that spans New Year is
        not supported.

    Returns
    -------
    pandas.DataFrame
        One row per login attempt with the columns in ``REQUIRED_COLUMNS``. Malformed
        lines are skipped and listed in ``df.attrs["rejected"]`` as
        ``(line_number, text)`` tuples, so the caller decides what to do with them.

    Raises
    ------
    FileNotFoundError
        If the file does not exist.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")
    records, rejected = [], []
    with path.open(encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            try:
                record = parse_line(line, year=year)
            except ValueError:
                rejected.append((number, line.rstrip("\n")))
                continue
            if record is not None:
                records.append(record)
    df = pd.DataFrame(records, columns=REQUIRED_COLUMNS)
    df.attrs["rejected"] = rejected
    return df


def validate_auth_log(
    df: pd.DataFrame, required: list[str] = REQUIRED_COLUMNS
) -> pd.DataFrame:
    """Check that a login-attempt table is complete and internally consistent.

    Parameters
    ----------
    df : pandas.DataFrame
        Table produced by :func:`load_auth_log`.
    required : list of str
        Column names that must be present.

    Returns
    -------
    pandas.DataFrame
        The same DataFrame, so calls can be chained.

    Raises
    ------
    ValueError
        If the table is empty, a required column is missing, a required column has
        missing values, an IP address is invalid, or a port is outside 0-65535.
    """
    if df.empty:
        raise ValueError("The log table is empty")
    missing = [c for c in required if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required column(s): {missing}")
    has_nulls = [c for c in required if df[c].isna().any()]
    if has_nulls:
        raise ValueError(f"Missing values in column(s): {has_nulls}")
    for value in df["ip"].unique():
        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError(f"Invalid IP address in 'ip' column: {value!r}") from exc
    if not df["port"].between(0, 65535).all():
        raise ValueError("port must be between 0 and 65535")
    return df
