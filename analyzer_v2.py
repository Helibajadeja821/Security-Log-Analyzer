failed_count = 0
suspicious_ips = {}

with open("logs.txt", "r") as file:
    for line in file:
        if "LOGIN FAILED" in line:
            failed_count += 1

            ip = line.strip().split()[-1]

            if ip in suspicious_ips:
                suspicious_ips[ip] += 1
            else:
                suspicious_ips[ip] = 1

report = "===== Security Log Analysis Report =====\n"
report += f"Total Failed Login Attempts: {failed_count}\n\n"
report += "Suspicious IP Addresses:\n"

for ip, count in suspicious_ips.items():
    if count >= 2:
        report += f"{ip} - {count} failed attempts\n"

print(report)

with open("report.txt", "w") as file:
    file.write(report)

print("\nReport saved successfully in report.txt")