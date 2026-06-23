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

print("===== Security Log Analysis Report =====")
print("Total Failed Login Attempts:", failed_count)

print("\nSuspicious IP Addresses:")
for ip, count in suspicious_ips.items():
    if count >= 2:
        print(ip, "-", count, "failed attempts")