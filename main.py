import time
from detector import detect_activity

# Sample network events for testing
sample_events = [
    {
        "source_ip": "192.168.1.10",
        "destination_ip": "192.168.1.20",
        "destination_port": 80,
        "failed_attempts": 0
    },
    {
        "source_ip": "192.168.1.15",
        "destination_ip": "192.168.1.20",
        "destination_port": 23,
        "failed_attempts": 0
    },
    {
        "source_ip": "192.168.1.30",
        "destination_ip": "192.168.1.20",
        "destination_port": 443,
        "failed_attempts": 7
    }
]

print("=" * 45)
print(" CODEALPHA NETWORK INTRUSION DETECTION SYSTEM")
print("=" * 45)

try:
    while True:

        for event in sample_events:

            print("\nMonitoring network event...")
            print("Source IP:", event["source_ip"])
            print("Destination IP:", event["destination_ip"])
            print("Destination Port:", event["destination_port"])

            alerts = detect_activity(event)

            if alerts:
                print("STATUS: SUSPICIOUS ACTIVITY")
            else:
                print("STATUS: NORMAL")

            time.sleep(2)

except KeyboardInterrupt:
    print("\nNIDS monitoring stopped.")