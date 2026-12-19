import json
from datetime import datetime

with open("rules.json", "r") as file:
    rules = json.load(file)


def detect_activity(event):

    alerts = []

    port = event.get("destination_port", 0)

    if port in rules["suspicious_ports"]:
        alerts.append(
            f"Suspicious port activity: {port}"
        )

    if event.get("failed_attempts", 0) >= rules["max_attempts"]:
        alerts.append("Multiple failed attempts detected")

    for alert in alerts:

        message = f"{datetime.now()} | ALERT: {alert}"

        print(message)

        with open("alerts.log", "a") as log:
            log.write(message + "\n")

        with open("response.log", "a") as response:
            response.write(
                f"{datetime.now()} | Response: "
                f"Event flagged for investigation | {alert}\n"
            )

    return alerts