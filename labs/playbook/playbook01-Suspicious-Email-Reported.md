# Playbook: Suspicious Email Reported

## 1. Trigger
This playbook starts when any of these happens:
- A user reports a suspicious email (via the "Report Phishing" button or the phishing@ mailbox).
- An email security tool (Defender for Office 365, Proofpoint, Mimecast) flags a malicious link or attachment.
- A SIEM correlation rule fires: a user clicked a URL known to be malicious.
- Threat intel warns about a phishing campaign targeting our sector.

## 2. Triage (first questions)
- Is this a known phishing simulation or a known legitimate sender?
- What does the email want: click a link, open an attachment, or send money/data?
- How many users received it?
- Did anyone click the link, open the attachment, or enter data?
- Is the recipient high-value (executive, finance, IT admin)?

## 3. Investigation steps
### Email analysis (get the .eml, never open links or attachments directly)
1. Header: From vs Return-Path vs Reply-To · Received path · Message-ID domain matches the sender?
2. Authentication: SPF / DKIM / DMARC results (pass = identity, not intent)
3. Links: extract and defang → urlscan.io, VirusTotal · check domain age (WHOIS)
4. Attachment: SHA256 → VirusTotal · sandbox report (Any.run) · double extension?

### Scope in the SIEM (use the IOCs from the email as search terms)
1. Who else got it:
index=email sender="hr@evil-domain.example"
| stats count values(recipient) as recipients by sender, subject

2. Who clicked (proxy or DNS):
index=proxy url="*evil-domain.example*"
| stats count values(user) as users by src_ip

index=dns query="*evil-domain.example*"
| stats count by src_ip

3. Who ran the attachment (Sysmon Event 1 = process created):
index=sysmon EventCode=1 Image="*Invoice*.exe"
| table _time host user Image ParentImage CommandLine

4. Who submitted a password:
index=proxy url="*evil-domain.example*" http_method=POST
| table _time user src_ip url
→ then check that user's sign-in logs for logins from an unusual IP or country

## 4. Decision
| Situation                                       | Verdict          | Severity  |
|-------------------------------------------------|------------------|-----------|
| Phishing simulation / legitimate email          | Benign / FP      | –         |
| Phishing delivered, nobody clicked or opened    | TP (attempt)     | Medium    |
| Link clicked, no data entered                   | TP (attempt)     | Medium    |
| Credentials entered on the fake page            | TP (compromise)  | High      |
| Attachment executed                             | TP (compromise)  | High      |
| Compromise on a privileged/executive account    | TP (compromise)  | Critical  |

## 5. Containment (what L1 can do)
- Delete (purge) the email from all mailboxes.
- Block the sender, domain and URL on the email gateway and proxy (not the IP: it may be shared).
- Credentials entered → disable the account or force a password reset, and revoke active sessions (per policy).
- Attachment executed → isolate the host in EDR.
- Submit the email to the vendor as malicious (e.g. Microsoft).

## 6. Escalation (when → to whom)
- Credentials entered on the fake page → L2 + SOC lead immediately.
- Attachment executed (exe, macro document, script) → L2 + SOC lead immediately.
- Privileged/executive account involved → L2 + SOC lead, Critical.
- Delivered or clicked only, no data entered → no escalation; purge, block, document and close.

## 7. Documentation (what goes in the ticket)
- Reporter · sender · subject · time received · number of recipients
- Auth results (SPF/DKIM/DMARC) · domain matches sender? · Reply-To matches From?
- IOCs: sender address, domain, URL, attachment name + SHA256 (defanged)
- Who clicked / submitted / executed + evidence (log source + time)
- Actions taken (emails purged, blocks, resets, isolation) · verdict · escalated to whom
