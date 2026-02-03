
from collections import Counter

LOG_DATA = """
INFO User login successful from 10.0.0.2
WARNING Multiple failed login attempts from 192.168.1.10
ALERT Possible brute force attack from 192.168.1.10
INFO User logout from 10.0.0.2
WARNING Suspicious access attempt from 172.16.0.5
ALERT Malware signature detected on host 172.16.0.5
"""

def analyze_events(log_text):
    events = Counter()

    for line in log_text.splitlines():
        if "INFO" in line:
            events["INFO"] += 1
        elif "WARNING" in line:
            events["WARNING"] += 1
        elif "ALERT" in line:
            events["ALERT"] += 1

    return events


def generate_report(events):
    print("=== SIEM Event Correlation Report ===\n")

    for level, count in events.items():
        print(f"{level}: {count} events")

    if events.get("ALERT", 0) > 0:
        print("\nATTENTION: Security alerts detected!")


if __name__ == "__main__":
    results = analyze_events(LOG_DATA)
    generate_report(results)
