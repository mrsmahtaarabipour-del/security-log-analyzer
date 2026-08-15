failed_attempts = {}
last_attempts = {}
total_failed_attempts = 0
suspicious_count = 0
with open("login.log","r") as file:
    for line in file :
        if "LOGIN_FAILED" in line :
            total_failed_attempts += 1
            parts = line.split()
            ip = parts[3]

            date = parts[0]
            time = parts[1]
            last_attempts[ip] = f"{date}  {time}"
            if ip in failed_attempts :
                failed_attempts[ip] +=1
            else:
                failed_attempts[ip] = 1
            suspicious_count = 0
sorted_attempts = sorted(failed_attempts.items(),
                         key = lambda x: x[1],
                         reverse=True
                         )
for ip, count in sorted_attempts:
                if count >=3:
                        print(ip, "->", count, "attempts -> SASPICIOUS")
                        suspicious_count += 1
                else:
                        print(ip, "->", count, "attempts -> NORMAL")
print("suspicious IPs :",suspicious_count)

with open("report.txt" , "w") as report :
       report.write("====SECURITY REPORT==== \n")
       report.write("\n Failed Login Attempts : \n")
       report.write(f"\nSuspicious IPs : {suspicious_count}\n")
       report.write(f"Total Failed Attempts : {total_failed_attempts}\n")

       for ip, count in failed_attempts.items():
            if count >= 3 :
                severity = "HIGH"
            elif count == 2 :
                severity = "MEDIUM"
            else :
                severity = "LOW"
            report.write(f"{ip} -> {count} attempts \n")
            print(ip,"->",count,"attempts ->",severity)
            report.write(f"Severity : {severity}\n")
            report.write(f"Last attempts : {last_attempts[ip]}\n")

       if suspicious_count > 0 :
                        report.write("Status : WARNING \n")
       else:
                        report.write("Status : SAFE \n")
