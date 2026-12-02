"""Live demo: run the toolkit on the committed sample (or a path given on the command line).

Usage:  python demo.py [path/to/auth.log]
"""
import sys

from toolkit.analysis import (
    distinct_users_per_ip,
    external_successes,
    find_compromises,
    flag_brute_force,
    flag_subnets,
)
from toolkit.io import load_auth_log, validate_auth_log

path = sys.argv[1] if len(sys.argv) > 1 else "data/sample/auth.log"
df = validate_auth_log(load_auth_log(path))
print(f"{len(df)} login attempts, {int(df['success'].sum())} successful")
print(f"Rejected (malformed) lines: {len(df.attrs['rejected'])}")
print("\nBrute-force flags (>= 30 failures per IP per hour):")
print(flag_brute_force(df, threshold=30).to_string(index=False))
print("\nDistinct usernames tried per IP (top 3):")
print(distinct_users_per_ip(df).head(3).to_string())
print("\nSubnets with >= 100 failures in a day:")
print(flag_subnets(df, threshold=100).to_string(index=False))
print("\nSuccess after a burst of failures:")
print(find_compromises(df).to_string(index=False))
print("\nSuccessful logins from outside 10.0.0.0/8:")
print(external_successes(df)[["timestamp", "user", "ip"]].to_string(index=False))
