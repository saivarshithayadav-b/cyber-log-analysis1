import re
from datetime import datetime

def parse_log(file_path):
    with open(file_path, 'r') as file:
        data = file.read()

    blocks = data.strip().split("\n\n")
    return blocks


def analyze_block(block):
    lines = block.split("\n")
    ip = lines[0].strip()
    requests = lines[1:]

    timestamps = []
    api_calls = []
    login_found = False

    for req in requests:
        parts = req.split()

        if len(parts) < 3:
            continue

        time_str = parts[0]
        endpoint = parts[2]

        try:
            time = datetime.strptime(time_str, "%H:%M:%S")
            timestamps.append(time)
        except:
            continue

        if "login" in endpoint.lower():
            login_found = True

        if "api" in endpoint.lower():
            api_calls.append(time)

    # Detect fixed interval API calls
    intervals = []
    for i in range(1, len(api_calls)):
        diff = (api_calls[i] - api_calls[i-1]).seconds
        intervals.append(diff)

    suspicious = False

    if len(intervals) > 3 and len(set(intervals)) == 1:
        suspicious = True

    if not login_found and len(api_calls) > 0:
        suspicious = True

    return ip, suspicious, intervals


def main():
    blocks = parse_log("web_requests.log")

    print("\n--- Suspicious Activity Report ---\n")

    for block in blocks:
        ip, suspicious, intervals = analyze_block(block)

        if suspicious:
            print(f"[!] Suspicious IP: {ip}")
            print(f"    Repeating Intervals: {intervals}")
            print()


if __name__ == "__main__":
    main()
