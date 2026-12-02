# SSH Brute-Force Detection Toolkit

**Question:** Can we flag brute-force login attempts in an authentication log, and did any of them succeed?

**Track:** Cybersecurity engineering

## Data
- **Source:** Synthetic cybersecurity dataset, Programming for Problem Solving in Sciences course, 2025. Two weeks (3-16 March 2025) of OpenSSH log lines from a fictional server `web01`.
- **License:** CC0 1.0 (public domain). No real people or computers are involved.
- The full log goes in `data/raw/auth.log` (not committed). A 150-line sample is committed in `data/sample/auth.log` and is used by the tests and the demo.

## Install
```bash
git clone https://github.com/eherron3-png/finalproject.git
cd finalproject
pip install -r requirements.txt
```

## Run
```bash
pytest -v                    # run the tests
ruff check .                 # lint
python demo.py               # demo on the sample log
python demo.py data/raw/auth.log   # demo on the full log (if you copied it into data/raw/)
```

## What the toolkit does
| Function | Purpose |
|---|---|
| `toolkit.io.parse_line` | Parse one log line; skip noise; raise `ValueError` on malformed lines |
| `toolkit.io.load_auth_log` | Load a log file into a table of login attempts; malformed lines are listed in `df.attrs["rejected"]` |
| `toolkit.io.validate_auth_log` | Check columns, missing values, IP addresses and ports |
| `toolkit.analysis.failures_per_ip_per_hour` | Failed logins per source IP per clock hour |
| `toolkit.analysis.flag_brute_force` | IPs at or above a failures-per-hour threshold |
| `toolkit.analysis.distinct_users_per_ip` | Usernames tried per IP (password spraying) |
| `toolkit.analysis.failure_ratio_per_ip` | Fraction of attempts that failed, per IP |
| `toolkit.analysis.flag_subnets` | Failures per subnet per day (distributed attacks) |
| `toolkit.analysis.find_compromises` | Successful logins that follow a burst of failures from the same IP |
| `toolkit.analysis.external_successes` | Successful logins from outside the internal network |

## Team
| Name | GitHub | Role |
|---|---|---|
| Evan Herron | @eherron3-png | Repository owner |
