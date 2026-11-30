# Splunk Log Investigation — Windows Logons & Web Server Attacks

*Practice investigation on a synthetic training dataset (not real company data).*

**Date analyzed:** 2026-11-30
**Tool:** Splunk Enterprise (free trial)
**Data:** `windows_logons.csv` (287 Windows logon events) · `web_access.log` (484 web requests)
**Result:** 7 attacks identified, 4 successful


## Summary

Windows logon events and the Apache access log from the company's online shop were
investigated in Splunk Enterprise. Seven attacks were found: four were successful, two
failed, and one could not be confirmed. The most critical finding is the compromised
account `m.alharbi` (password spraying), which gave the attacker access to the file server.
The successful SQL injection, path traversal and the downloaded `backup.zip` may also have
exposed sensitive data. All successful attacks should be escalated to Tier 2.

## Setup

| Item | Value |
|---|---|
| Index `windows` | Windows logon events, sourcetype `csv` |
| Index `web` | Apache access logs, sourcetype `access_combined` |
| Time range | All time |

## Findings

### 1. Brute force — Failed

```
index=windows EventCode=4625 | stats count by src_ip, user | where count > 10 | sort -count
```

- `203.0.113[.]33` made **60 failed attempts** on `administrator`.
- No `4624` from this IP → **not successful**.

### 2. Password spraying — Successful 🔴

```
index=windows EventCode=4625
| stats dc(user) as users, values(Status) as codes, count by src_ip
| where users >= 10
| sort -users
```

```
index=windows EventCode=4624 src_ip="198.51.100.12"
```

- `198.51.100[.]12` tried **25 different users**, one failure each, code `0xC000006A`.
- A `4624` followed from the same IP → **`m.alharbi` compromised**, about 52 minutes after the spraying started.

### 3. Username guessing — Failed

- `192.0.2[.]8` also appeared with 10+ users, but with code `0xC0000064` (users don't exist).
- This is **username guessing**, not spraying. No success.

### 4. SQL injection — Successful 🔴

```
index=web useragent="*sqlmap*" | stats count by bytes, status
```

- `198.51.100[.]77` sent automated requests with `sqlmap`.
- All responses were **5120 bytes**, except one `UNION SELECT username,password,email FROM users`
  request that returned **9876 bytes** → data was most likely returned.

### 5. Directory brute force — Successful 🔴

```
index=web useragent="*gobuster*" | stats count by status
```

- `192.0.2[.]200` used `gobuster`. Almost all requests returned `404`.
- One request returned `200`: `/backup.zip`, **1,048,576 bytes (1 MB)** → a sensitive file was downloaded.

### 6. Path traversal — Successful 🔴

```
index=web uri="*download.php*" | table _time clientip uri status bytes useragent
```

- `203.0.113[.]44` used `curl` to request system files through `download.php`.
- `../../../../etc/passwd` → `200`, **2291 bytes** (not the 210-byte error page) → file returned.
- `win.ini` → `404` (failed) · `/etc/shadow` → `403` (blocked).

### 7. XSS — Unconfirmed

```
index=web uri="*search.php*" uri="*%3C*"
```

- `203.0.113[.]5` searched for `<script>alert(document.cookie)</script>`.
- `200` with **1452 bytes**, a normal search page size. Server logs can't show whether the
  script ran in a user's browser → **cannot be confirmed**.

## Results

| # | Attack | Attacker | Target | Result |
|---|---|---|---|---|
| 1 | Brute force | `203.0.113[.]33` | `administrator` | Failed |
| 2 | Password spraying | `198.51.100[.]12` | 25 accounts | **`m.alharbi` compromised** |
| 3 | Username guessing | `192.0.2[.]8` | Non-existent users | Failed |
| 4 | SQL injection | `198.51.100[.]77` | `products.php` | **Data returned** |
| 5 | Directory brute force | `192.0.2[.]200` | Web server | **`/backup.zip` downloaded** |
| 6 | Path traversal | `203.0.113[.]44` | `download.php` | **`/etc/passwd` returned** |
| 7 | XSS | `203.0.113[.]5` | `search.php` | Unconfirmed |
## Recommended Actions

1. Disable `m.alharbi`, reset the password, and review its activity after the login.
2. Fix the SQL injection in `products.php` and reset passwords for accounts in the `users` table.
3. Remove `/backup.zip` from the web server and rotate any credentials inside it.
4. Block the attacker IPs.
5. Escalate the three successful attacks to Tier 2.

## Lessons Learned



- **`stats` removes other fields.** My first query showed an empty `user` column, because
  after `stats count by src_ip` only `count` and `src_ip` remain. I had to group by both:
  `by src_ip, user`.
- **Group by what you want to find.** To check if an attack succeeded, I needed the response
  size. Including it in the grouping (`stats count by bytes, status`) made the one unusual
  size easy to notice.
- **One success among many failures matters.** When a scanner gets one `200` among many
  `404`s, it found something real. The next step is to check the `uri` and `bytes` to see
  what was exposed.

  
