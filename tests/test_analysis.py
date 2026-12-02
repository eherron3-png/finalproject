import numpy as np
import pandas as pd
import pytest

from toolkit.analysis import (
    distinct_users_per_ip,
    external_successes,
    failure_ratio_per_ip,
    failures_per_ip_per_hour,
    find_compromises,
    flag_brute_force,
    flag_subnets,
)

# Hand-built log (all on 2025-03-07). Columns: time, user, ip, success.
#   203.0.113.9  : 4 failures (01:05 root, 01:20 root, 01:40 admin, 02:10 root), then
#                  a success for root at 02:30      -> 5 attempts, users {root, admin}
#   203.0.113.10 : 2 failures (01:10, 01:50 root)   -> same /24 as .9
#   10.0.0.5     : 1 success (08:10)                -> ratio 0
#   10.0.0.6     : 1 failure (09:00) + 1 success    -> ratio 1/2
#   10.0.0.7     : 1 failure + 2 successes          -> ratio 1/3
ROWS = [
    ("01:05", "root", "203.0.113.9", False),
    ("01:10", "root", "203.0.113.10", False),
    ("01:20", "root", "203.0.113.9", False),
    ("01:40", "admin", "203.0.113.9", False),
    ("01:50", "root", "203.0.113.10", False),
    ("02:10", "root", "203.0.113.9", False),
    ("02:30", "root", "203.0.113.9", True),
    ("08:10", "alice", "10.0.0.5", True),
    ("09:00", "bob", "10.0.0.6", False),
    ("09:00", "bob", "10.0.0.6", True),
    ("10:00", "carol", "10.0.0.7", False),
    ("10:05", "carol", "10.0.0.7", True),
    ("10:10", "carol", "10.0.0.7", True),
]


@pytest.fixture
def attempts():
    return pd.DataFrame(
        {
            "timestamp": [pd.Timestamp(f"2025-03-07 {t}:00") for t, *_ in ROWS],
            "user": [r[1] for r in ROWS],
            "ip": [r[2] for r in ROWS],
            "success": [r[3] for r in ROWS],
        }
    )


# ---- failures_per_ip_per_hour --------------------------------------------------------
def test_failures_per_ip_per_hour_known_answer(attempts):
    # Hand count for 203.0.113.9: hour 01 -> 01:05, 01:20, 01:40 = 3; hour 02 -> 02:10 = 1.
    out = failures_per_ip_per_hour(attempts).set_index(["ip", "hour"])["failures"]
    assert out[("203.0.113.9", pd.Timestamp("2025-03-07 01:00"))] == 3
    assert out[("203.0.113.9", pd.Timestamp("2025-03-07 02:00"))] == 1
    assert out[("203.0.113.10", pd.Timestamp("2025-03-07 01:00"))] == 2


def test_failures_per_ip_per_hour_requires_columns(attempts):
    with pytest.raises(ValueError, match="Missing required"):
        failures_per_ip_per_hour(attempts.drop(columns="timestamp"))


# ---- flag_brute_force ----------------------------------------------------------------
def test_flag_brute_force_known_answer(attempts):
    # Only 203.0.113.9 reaches 3 failures within a single hour (hour 01).
    flagged = flag_brute_force(attempts, threshold=3)
    assert flagged["ip"].tolist() == ["203.0.113.9"]
    assert flagged["failures"].tolist() == [3]


def test_flag_brute_force_rejects_bad_threshold(attempts):
    with pytest.raises(ValueError, match="threshold"):
        flag_brute_force(attempts, threshold=0)


# ---- distinct_users_per_ip -----------------------------------------------------------
def test_distinct_users_per_ip_known_answer(attempts):
    # Failures from .9 name root and admin (2 users); .10 names only root (1 user).
    out = distinct_users_per_ip(attempts)
    assert out["203.0.113.9"] == 2
    assert out["203.0.113.10"] == 1
    assert "10.0.0.5" not in out.index  # never failed


# ---- failure_ratio_per_ip (tolerance tests) ------------------------------------------
def test_failure_ratio_tolerance_one_third(attempts):
    # 10.0.0.7: 1 failure out of 3 attempts. 1/3 is not exact in floating point.
    assert failure_ratio_per_ip(attempts)["10.0.0.7"] == pytest.approx(1 / 3)


def test_failure_ratio_all_ips_allclose(attempts):
    # .9: 4/5, .10: 2/2, 10.0.0.5: 0/1, 10.0.0.6: 1/2, 10.0.0.7: 1/3
    ratios = failure_ratio_per_ip(attempts).sort_index()
    expected = pd.Series(
        {
            "10.0.0.5": 0.0,
            "10.0.0.6": 0.5,
            "10.0.0.7": 1 / 3,
            "203.0.113.10": 1.0,
            "203.0.113.9": 0.8,
        }
    ).sort_index()
    np.testing.assert_allclose(ratios.to_numpy(), expected.to_numpy(), rtol=1e-9)


# ---- flag_subnets --------------------------------------------------------------------
def test_flag_subnets_catches_what_per_ip_threshold_misses(attempts):
    # Per IP per hour the most is 3 failures, so a threshold of 6 flags nobody ...
    assert flag_brute_force(attempts, threshold=6).empty
    # ... but the /24 holds 4 + 2 = 6 failures from 2 distinct IPs on one day.
    flagged = flag_subnets(attempts, threshold=6, prefix=24)
    assert flagged["subnet"].tolist() == ["203.0.113.0/24"]
    assert flagged["failures"].tolist() == [6]
    assert flagged["distinct_ips"].tolist() == [2]


def test_flag_subnets_rejects_bad_prefix(attempts):
    with pytest.raises(ValueError, match="prefix"):
        flag_subnets(attempts, prefix=40)


# ---- find_compromises ----------------------------------------------------------------
def test_find_compromises_known_answer(attempts):
    # Success at 02:30; look-back of 120 min starts 00:30 and contains all 4 failures from .9.
    out = find_compromises(attempts, min_failures=4, window_minutes=120)
    assert out["user"].tolist() == ["root"]
    assert out["ip"].tolist() == ["203.0.113.9"]
    assert out["prior_failures"].tolist() == [4]


def test_find_compromises_window_too_short(attempts):
    # A 30-minute window (02:00-02:30) holds only the 02:10 failure, so nothing is flagged.
    assert find_compromises(attempts, min_failures=4, window_minutes=30).empty


def test_find_compromises_rejects_bad_window(attempts):
    with pytest.raises(ValueError, match="window_minutes"):
        find_compromises(attempts, window_minutes=0)


# ---- external_successes --------------------------------------------------------------
def test_external_successes_known_answer(attempts):
    # Of 6 successes, only the 02:30 login from 203.0.113.9 is outside 10.0.0.0/8.
    out = external_successes(attempts)
    assert out["ip"].tolist() == ["203.0.113.9"]
    assert out["user"].tolist() == ["root"]


def test_external_successes_rejects_bad_network(attempts):
    with pytest.raises(ValueError, match="Invalid internal network"):
        external_successes(attempts, internal="not-a-network")
