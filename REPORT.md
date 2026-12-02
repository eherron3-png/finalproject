# Report: SSH Brute-Force Detection Toolkit

## Question
Can we flag brute-force login attempts in an authentication log, and did any of them succeed?

## What the toolkit does
The toolkit parses OpenSSH/syslog lines into a table of login attempts (`toolkit/io.py`),
validates the table, and applies detection rules (`toolkit/analysis.py`): failures per IP per
hour, distinct usernames per IP, failures per subnet per day, success-after-failures, and
successful logins from outside the internal network. Malformed lines are rejected on load and
listed instead of crashing the run. The test suite has 35 test cases covering every public
function: known-answer, tolerance, invalid-input and data tests.

## Results on the data
The full log has 6,074 login attempts (2,616 successful), and 5 malformed lines were rejected.
A threshold of 30 failures per IP per hour flagged three external addresses:
- 203.0.113.45: 758, 637 and 405 failures in three consecutive hours on 7 March (1,800 total).
- 203.0.113.200: 221 and 129 failures in two hours on 15 March (350 total).
- 198.51.100.77: 34 to 48 failures per hour for six hours on 11 March. It tried 120 different
  usernames (about 2 attempts each), which is the pattern of password spraying.

The per-IP rule missed 15 addresses in 192.0.2.0/24 that each made only a few attempts per
hour. Summing failures per /24 subnet caught them: 395 failures on 13 March and 505 on 14 March.

The key finding is a likely compromise: user `dbadmin` logged in from 203.0.113.200 on
15 March at 03:30:17 after 350 failures from the same address. It is also the only successful
login from outside the internal 10.0.0.0/8 network. No internal address appeared in the
flagged lists.

## What works and what doesn't
Each rule catches a different attack and no single rule catches all of them: the hourly rule
finds brute force, the distinct-user count finds spraying, the subnet rule finds the
distributed attack, and the success-after-failures rule finds the compromise. The
thresholds (30 per hour, 100 per subnet per day) were chosen by hand and are not tuned. The
compromise rule only links a success to failures from the same IP, so an attacker who
changes address between guessing and logging in would be missed.

## Limitations
- Syslog lines carry no year, so the year is a parameter, and a log that spans New Year is
  not supported.
- Only password logins are parsed, not key-based logins or other programs.
- The data are synthetic, so real logs will be noisier and the thresholds would need tuning.
- I did not measure false positives on real traffic.

## Who did what
This was a solo project. I worked alone, so I did all the work and I answer for all of it.
I used an AI assistant (Claude) to help write the first version of the code and tests. I
ran everything myself, read the code, and can explain each function.

| Name | GitHub | Contribution |
|---|---|---|
| Evan Herron | @eherron3-png | Repository setup, data loading and validation, detection functions, tests, demo script, README and report |
