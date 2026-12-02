from pathlib import Path

import pandas as pd
import pytest

from toolkit.io import load_auth_log, parse_line, validate_auth_log

_LINE = (
    "Mar 14 {time} web01 sshd[5531]: Accepted password for carol "
    "from {ip} port {port} ssh2"
)
SAMPLE = Path(__file__).resolve().parent.parent / "data" / "sample" / "auth.log"

ACCEPTED = (
    "Mar  3 08:14:52 web01 sshd[2231]: Accepted password for alice "
    "from 10.0.4.23 port 51234 ssh2"
)
SESSION_NOISE = (
    "Mar  3 08:14:52 web01 sshd[2231]: pam_unix(sshd:session): "
    "session opened for user alice by (uid=0)"
)
FAILED_INVALID = (
    "Mar  7 01:15:11 web01 sshd[4412]: Failed password for invalid user admin "
    "from 203.0.113.45 port 40118 ssh2"
)


@pytest.fixture
def tiny_log(tmp_path):
    """Hand-built log: 2 failures, 1 success, 1 noise line, 1 blank line, 1 malformed line."""
    lines = [
        ACCEPTED,
        SESSION_NOISE,
        "",
        FAILED_INVALID,
        "Mar  7 01:15:09 web01 sshd[4410]: Failed password for root "
        "from 203.0.113.45 port 40112 ssh2",
        "Mar  7 04:1",
    ]
    path = tmp_path / "tiny_auth.log"
    path.write_text("\n".join(lines) + "\n")
    return path


@pytest.fixture
def good_table():
    return pd.DataFrame(
        {
            "timestamp": [pd.Timestamp("2025-03-03 08:14:52")],
            "pid": [2231],
            "user": ["alice"],
            "ip": ["10.0.4.23"],
            "port": [51234],
            "success": [True],
            "invalid_user": [False],
        }
    )


# ---- parse_line ----------------------------------------------------------------------
def test_parse_line_accepted_known_answer():
    # Read by hand from the line: Mar 3 08:14:52 2025, pid 2231, alice, 10.0.4.23:51234, success
    rec = parse_line(ACCEPTED, year=2025)
    assert rec["timestamp"] == pd.Timestamp("2025-03-03 08:14:52")
    assert (rec["pid"], rec["user"], rec["ip"], rec["port"]) == (2231, "alice", "10.0.4.23", 51234)
    assert rec["success"] is True
    assert rec["invalid_user"] is False


def test_parse_line_failed_invalid_user():
    rec = parse_line(FAILED_INVALID)
    assert rec["user"] == "admin"
    assert rec["success"] is False
    assert rec["invalid_user"] is True


def test_parse_line_noise_and_blank_return_none():
    assert parse_line(SESSION_NOISE) is None
    assert parse_line("   ") is None


@pytest.mark.parametrize(
    "bad_line",
    [
        "Mar  7 04:1",  # truncated
        "web01 sshd[99]: Failed password for",  # no timestamp
        "Mar 10 11:02:33 web01 sshd[]: Failed password for root from port ssh2",  # no pid
        "\x00\x00\x00",  # NUL bytes
        _LINE.format(time="23:59:60", ip="10.0.4.12", port=50122),  # second = 60
        _LINE.format(time="12:00:00", ip="10.0.300.12", port=50122),  # IP octet 300
        _LINE.format(time="12:00:00", ip="10.0.0.12", port=70000),  # port too large
    ],
)
def test_parse_line_rejects_malformed_lines(bad_line):
    with pytest.raises(ValueError):
        parse_line(bad_line)


# ---- load_auth_log -------------------------------------------------------------------
def test_load_auth_log_missing_file():
    with pytest.raises(FileNotFoundError):
        load_auth_log("no_such_file.log")


def test_load_auth_log_handbuilt_table(tiny_log):
    # Data test: 3 login attempts (1 success + 2 failures), 1 rejected line (number 6).
    df = load_auth_log(tiny_log)
    assert len(df) == 3
    assert int(df["success"].sum()) == 1
    assert df.attrs["rejected"] == [(6, "Mar  7 04:1")]


def test_load_auth_log_sample_file():
    # Data test on the committed sample: 127 login attempts (26 successes, 101 failures).
    df = load_auth_log(SAMPLE)
    assert len(df) == 127
    assert int(df["success"].sum()) == 26
    assert df.attrs["rejected"] == []


# ---- validate_auth_log ---------------------------------------------------------------
def test_validate_accepts_good_table(good_table):
    assert validate_auth_log(good_table) is good_table


def test_validate_rejects_empty_table(good_table):
    with pytest.raises(ValueError, match="empty"):
        validate_auth_log(good_table.iloc[0:0])


def test_validate_rejects_missing_column(good_table):
    with pytest.raises(ValueError, match="Missing required"):
        validate_auth_log(good_table.drop(columns="ip"))


def test_validate_rejects_missing_values(good_table):
    good_table.loc[0, "user"] = None
    with pytest.raises(ValueError, match="Missing values"):
        validate_auth_log(good_table)


def test_validate_rejects_invalid_ip(good_table):
    good_table.loc[0, "ip"] = "10.0.300.12"
    with pytest.raises(ValueError, match="Invalid IP"):
        validate_auth_log(good_table)


def test_validate_rejects_bad_port(good_table):
    good_table.loc[0, "port"] = 70000
    with pytest.raises(ValueError, match="port"):
        validate_auth_log(good_table)


def test_validate_rejects_log_with_only_noise_lines(tmp_path):
    # A log with no login attempts loads as an empty table, which validation must reject.
    path = tmp_path / "noise.log"
    path.write_text(SESSION_NOISE + "\n")
    with pytest.raises(ValueError, match="empty"):
        validate_auth_log(load_auth_log(path))


def test_load_auth_log_uses_given_year(tiny_log):
    # Syslog lines have no year, so the year argument must end up in every timestamp.
    df = load_auth_log(tiny_log, year=2024)
    assert df["timestamp"].dt.year.eq(2024).all()
