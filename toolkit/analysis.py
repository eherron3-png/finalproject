"""Detection functions for brute-force and password-guessing attacks."""
import ipaddress

import numpy as np
import pandas as pd


def _require(df: pd.DataFrame, columns: list[str]) -> None:
    """Raise ValueError if ``df`` lacks any of ``columns``."""
    missing = [c for c in columns if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required column(s): {missing}")


def _failures(df: pd.DataFrame) -> pd.DataFrame:
    """Return only the failed login attempts."""
    return df[~df["success"]]


def failures_per_ip_per_hour(df: pd.DataFrame) -> pd.DataFrame:
    """Count failed logins for each source IP in each clock hour.

    Parameters
    ----------
    df : pandas.DataFrame
        Login attempts from :func:`toolkit.io.load_auth_log`.

    Returns
    -------
    pandas.DataFrame
        Columns ``ip``, ``hour`` (timestamp truncated to the hour) and ``failures``
        (count of failed attempts), sorted by ``failures`` descending.

    Raises
    ------
    ValueError
        If ``df`` has no ``timestamp``, ``ip`` or ``success`` column.
    """
    _require(df, ["timestamp", "ip", "success"])
    failed = _failures(df).assign(hour=lambda t: t["timestamp"].dt.floor("h"))
    counts = failed.groupby(["ip", "hour"]).size().rename("failures").reset_index()
    return counts.sort_values("failures", ascending=False, ignore_index=True)


def flag_brute_force(df: pd.DataFrame, threshold: int = 30) -> pd.DataFrame:
    """Flag IP addresses with many failed logins within one clock hour.

    Parameters
    ----------
    df : pandas.DataFrame
        Login attempts from :func:`toolkit.io.load_auth_log`.
    threshold : int
        Minimum failures per IP per hour (count) to flag. Default 30.

    Returns
    -------
    pandas.DataFrame
        The ``ip``/``hour``/``failures`` rows with ``failures >= threshold``.

    Raises
    ------
    ValueError
        If ``threshold`` is less than 1.
    """
    if threshold < 1:
        raise ValueError("threshold must be at least 1")
    counts = failures_per_ip_per_hour(df)
    return counts[counts["failures"] >= threshold].reset_index(drop=True)


def distinct_users_per_ip(df: pd.DataFrame) -> pd.Series:
    """Count how many different usernames each IP tried unsuccessfully.

    A high count from one IP with few attempts per name indicates password spraying.

    Parameters
    ----------
    df : pandas.DataFrame
        Login attempts from :func:`toolkit.io.load_auth_log`.

    Returns
    -------
    pandas.Series
        Number of distinct usernames (count) per IP, sorted descending.

    Raises
    ------
    ValueError
        If ``df`` has no ``user``, ``ip`` or ``success`` column.
    """
    _require(df, ["user", "ip", "success"])
    return _failures(df).groupby("ip")["user"].nunique().sort_values(ascending=False)


def failure_ratio_per_ip(df: pd.DataFrame) -> pd.Series:
    """Fraction of each IP's login attempts that failed.

    Parameters
    ----------
    df : pandas.DataFrame
        Login attempts from :func:`toolkit.io.load_auth_log`.

    Returns
    -------
    pandas.Series
        Failure ratio per IP, a dimensionless number from 0 to 1.

    Raises
    ------
    ValueError
        If ``df`` has no ``ip`` or ``success`` column.
    """
    _require(df, ["ip", "success"])
    return 1.0 - df.groupby("ip")["success"].mean()


def flag_subnets(df: pd.DataFrame, threshold: int = 100, prefix: int = 24) -> pd.DataFrame:
    """Flag subnets with many failures in one day, to catch distributed attacks.

    Per-IP thresholds miss attacks spread over many addresses; summing failures over
    a subnet makes them visible.

    Parameters
    ----------
    df : pandas.DataFrame
        Login attempts from :func:`toolkit.io.load_auth_log`.
    threshold : int
        Minimum failures per subnet per calendar day (count) to flag.
    prefix : int
        Subnet prefix length in bits, 0-32 (24 means a /24 network).

    Returns
    -------
    pandas.DataFrame
        Columns ``subnet``, ``day``, ``failures``, ``distinct_ips`` for flagged rows.

    Raises
    ------
    ValueError
        If ``threshold`` is less than 1 or ``prefix`` is outside 0-32.
    """
    if threshold < 1:
        raise ValueError("threshold must be at least 1")
    if not 0 <= prefix <= 32:
        raise ValueError("prefix must be between 0 and 32")
    _require(df, ["timestamp", "ip", "success"])
    failed = _failures(df).copy()
    failed["subnet"] = [
        str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False)) for ip in failed["ip"]
    ]
    failed["day"] = failed["timestamp"].dt.floor("D")
    grouped = failed.groupby(["subnet", "day"]).agg(
        failures=("ip", "size"), distinct_ips=("ip", "nunique")
    )
    flagged = grouped[grouped["failures"] >= threshold].reset_index()
    return flagged.sort_values("failures", ascending=False, ignore_index=True)


def find_compromises(
    df: pd.DataFrame, min_failures: int = 20, window_minutes: float = 120
) -> pd.DataFrame:
    """Find successful logins that follow a burst of failures from the same IP.

    Parameters
    ----------
    df : pandas.DataFrame
        Login attempts from :func:`toolkit.io.load_auth_log`.
    min_failures : int
        Failures from the same IP (count) needed before a success to raise suspicion.
    window_minutes : float
        Look-back window before the success, in minutes.

    Returns
    -------
    pandas.DataFrame
        One row per suspicious success: ``timestamp``, ``user``, ``ip``,
        ``prior_failures``.

    Raises
    ------
    ValueError
        If ``min_failures`` is less than 1 or ``window_minutes`` is not positive.
    """
    if min_failures < 1:
        raise ValueError("min_failures must be at least 1")
    if window_minutes <= 0:
        raise ValueError("window_minutes must be positive")
    _require(df, ["timestamp", "user", "ip", "success"])
    window = pd.Timedelta(minutes=window_minutes)
    rows = []
    for ip, group in df.groupby("ip"):
        fail_times = np.sort(group.loc[~group["success"], "timestamp"].to_numpy())
        for _, ok in group[group["success"]].iterrows():
            start = np.searchsorted(fail_times, (ok["timestamp"] - window).to_datetime64())
            end = np.searchsorted(fail_times, ok["timestamp"].to_datetime64())
            if end - start >= min_failures:
                rows.append((ok["timestamp"], ok["user"], ip, int(end - start)))
    out = pd.DataFrame(rows, columns=["timestamp", "user", "ip", "prior_failures"])
    return out.sort_values("timestamp", ignore_index=True)


def external_successes(df: pd.DataFrame, internal: str = "10.0.0.0/8") -> pd.DataFrame:
    """List successful logins from outside the internal network.

    Parameters
    ----------
    df : pandas.DataFrame
        Login attempts from :func:`toolkit.io.load_auth_log`.
    internal : str
        Internal network in CIDR notation.

    Returns
    -------
    pandas.DataFrame
        The successful rows whose ``ip`` is not inside ``internal``.

    Raises
    ------
    ValueError
        If ``internal`` is not a valid CIDR network.
    """
    try:
        network = ipaddress.ip_network(internal)
    except ValueError as exc:
        raise ValueError(f"Invalid internal network: {internal!r}") from exc
    _require(df, ["ip", "success"])
    outside = [ipaddress.ip_address(ip) not in network for ip in df["ip"]]
    return df[df["success"] & np.array(outside, dtype=bool)].reset_index(drop=True)
