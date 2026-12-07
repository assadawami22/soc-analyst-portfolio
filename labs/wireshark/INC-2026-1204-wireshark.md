Ticket:    INC-2026-1204
Priority:  High
Alert:     Suspicious outbound traffic from workstation WS-2207 (10.0.0.42)
Request:   Analyze the attached packet capture (task-ws2207.pcap).
           Determine what happened, whether the host is compromised,
           and what data (if any) left the network.
           Provide IOCs, a timeline, and recommended actions.


## What I looked at
- ip.addr == 10.0.0.42 (all traffic from the victim)
- dns (first lookup of the malicious domain)
- http.request (pages, download, C2 calls)
- frame contains "MZ" (confirm the download is a Windows executable)
- Follow TCP Stream on the C2 sessions
- ip.addr == 93.184.215.30 → normal web traffic, ruled out

## Findings
- Victim: 10.0.0.42 / WS-2207 / k.aldosari
- How it started: the host asked the DNS server for hr-docs-share.example,
  and DNS replied with 203.0.113.91. The user opened /portal/view.
- What was downloaded: the page shows a link "Salary_Update_2027.pdf",
  but the real file is Salary_Update_2027.pdf.exe (double extension).
  Content-Type is application/octet-stream and the body starts with "MZ",
  so it is a Windows executable, not a PDF.
- C2 server: 198.51.100.150:8080
  - POST /api/v2/status every ~30 seconds (beaconing)
  - User-Agent: Go-http-client/1.1
  - First beacon sent host and user: {"host":"WS-2207","user":"k.aldosari","ver":"2.1"}
- Commands from the attacker:
  1. net user /domain → result POSTed to /api/v2/result
     (domain user list: administrator, k.aldosari, s.alotaibi, m.alharbi, svc_backup ...)
  2. Upload vpn_accounts.xlsx → POST /api/v2/upload?name=vpn_accounts.xlsx
- Data that left the network (~1.8 KB in total):
  - Hostname and username (beacon)
  - Domain user list (net user output)
  - vpn_accounts.xlsx (frame 160, 216.93s, ~1.8 KB)

## IOCs (defanged)
- Delivery domain: hr-docs-share[.]example
- Delivery IP: 203.0.113[.]91
- Delivery URL: hxxp://hr-docs-share[.]example/portal/view
- Malicious file: Salary_Update_2027.pdf.exe (SHA256: export it via File → Export Objects → HTTP, then sha256sum)
- C2 IP:port: 198.51.100[.]150:8080
- C2 URLs: /api/v2/status · /api/v2/result · /api/v2/upload
- C2 User-Agent: Go-http-client/1.1

## Timeline
- [2026-12-04T12:00:45.072060000Z] DNS query for hr-docs-share.example → 203.0.113.91
- [2026-12-04T12:00:45.542059000Z] GET /portal/view
- [2026-12-04T12:00:49.892059000Z] GET /download/Salary_Update_2027.pdf.exe (MZ)
- [2026-12-04T12:01:25.025053000Z] First beacon to 198.51.100.150:8080/api/v2/status
- [2026-12-04T12:02:35.808163000Z] C2 tasks net user /domain → result POSTed
- [2026-12-04T12:03:39Z] POST /api/v2/upload?name=vpn_accounts.xlsx (exfiltration)
## Verdict
- Compromised: Yes, True Positive. Malware was downloaded and run,
  beaconed to C2, ran discovery commands, and exfiltrated a file.
- Severity: Critical (active C2 + data theft of VPN account information)
- MITRE: T1204.002 · T1071.001 · T1087.002 · T1041

## Recommended actions
1. Isolate WS-2207 from the network (keep it powered on for forensics).
2. Escalate to L2 / IR.
3. Block the domain, 203.0.113.91 and 198.51.100.150 at the firewall, proxy and DNS.
4. Reset the password of k.aldosari and every account in vpn_accounts.xlsx.
5. Search the SIEM for any other host that contacted these IOCs.
6. Find how the user got the link (email? chat?) and check other recipients.

## Things I wasn't sure about
- How the user received the link (not visible in the pcap).
- 93.184.215.30: checked, normal web traffic, not related.
