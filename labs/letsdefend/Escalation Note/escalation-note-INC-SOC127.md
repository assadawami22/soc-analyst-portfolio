[ESCALATION] High – Possible successful SQL injection on WebServer1000 (172.16.20.12)

Ticket:         INC-SOC127

What happened:  External IP 118.194.247[.]28 ran a port scan, then sent 42 sqlmap
                SQL injection requests in 3 minutes to the "id" parameter.
                The server answered all of them with HTTP 200.
                
Affected:       WebServer1000 · 172.16.20.12

Attacker IOCs:  118.194.247[.]28 (VirusTotal 8/92) · User-Agent sqlmap/1.7.2 (supporting)

Evidence:       - 2024-03-07 12:51 (+03:00) – SOC127 alert, Device Action: Allowed (SIEM)
                - 12:53 – GET /index.php?id=1 ORDER BY 8991-- → 200, 865 bytes (web log)
                - 42 requests in 3 min, all 200 with the same size (web log)
                
Done so far:    Checked IP reputation (VirusTotal) · searched email: no planned test ·
                blocked the source IP
                
Unknown:        Whether data was extracted. The responses were the same size, but blind
                SQL injection can succeed without changing the response size.
                
Ask:            Review database logs at this time · search for the same IP on other hosts ·
                ask the web team to check the "id" parameter


Executive Summary:

               An outside attacker targeted our public website server and tried to read information from its database.
               We have blocked the attacker's address, but we cannot yet confirm whether any data was taken.
               The senior security team is now checking the database records. Next update: 15:00 today.
