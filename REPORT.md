# Report: SSH Brute-Force Detection Toolkit

## Question
Can we flag brute-force login attempts in an authentication log, and did any of them succeed?

## What the toolkit does
It parses OpenSSH/syslog lines into a table of login attempts, validates the table, and applies
detection rules: failures per IP per hour, distinct usernames per IP, failures per subnet per
day, and successful logins that follow a burst of failures.

## Results on the data
TODO (team): fill in from `python demo.py` (sample) and `python demo.py data/raw/auth.log` (full log).
Write the numbers in your own words after you have run it, for example how many IP/hour pairs
were flagged at the 30-per-hour threshold and which login looks like a compromise.

## What works and what doesn't
TODO (team). Points to consider: which attack patterns each rule catches or misses, false
positives from the threshold choice, the 5 malformed lines that are rejected on load.

## Limitations
- Syslog lines carry no year, so the year is a parameter and logs spanning New Year are not supported.
- Only password logins are parsed (not key-based logins or other programs).
- Thresholds are fixed numbers chosen by hand, not learned from normal behaviour.

## Who did what
| Name | GitHub | Contribution |
|---|---|---|
| Evan Herron | @eherron3-png | TODO |
