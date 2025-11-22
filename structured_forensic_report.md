# Forensic Report

Title: Web and Host Log Enumeration Analysis
Case Identifier: (not provided)
Report Version: 1.0
Date Generated: 2025-11-15T11:56:27Z (same as source report)
Prepared By: (analyst name not provided)

## Executive Summary
A review of supplied web access, authentication, package, timeline, PCAP summary, and file hash inventory data identified intensive automated enumeration activity against a web service on 2025-08-30 between 14:24 and 14:30 UTC (minute request counts up to 14,020 vs. a calculated spike threshold of 3,389.30). Web traffic is dominated by HTTP 404 responses (91,360 of 92,189 total requests ≈ 99.10%), consistent with broad probing of non-existent paths. The user-agent string associated with DirBuster generated 83,459 requests (≈ 90.6% of total), and a Hydra user-agent appears 128 times. Repeated access to /login.php (136 requests from 192.168.1.173 and 22 from 127.0.0.1) and multiple administrative or installation-related URIs were logged. Authentication event parsing shows zero recorded failed or successful login events, while sudo session entries (pam_unix(sudo:session): 215; dev: 109) are present. Correlation identified three IPs marked suspicious (127.0.0.1, 192.168.1.173, ::1). No brute force login indicators were produced by the provided auth dataset. File hash inventory presents sizes and SHA-256 hashes for supplied artifacts (excerpt included). Further verification and external intelligence checks have not yet been performed.

## Background
Objective: Analyze provided artifacts (web access log derivatives, authentication logs, package logs, timeline correlations, PCAP summaries, and file hashes) to identify indicators of compromise and noteworthy activity. Scope is limited to supplied parsed CSV summaries and excerpts; no live system interaction or packet payload inspection was conducted in this report.

## Methodology
1. Data Sources: Parsed CSV outputs (access_events, auth_events, dpkg_events), timeline.csv, PCAP summary text and flow files, and evidence hash inventory.
2. Processing: Existing summarized analytics (access and auth analysis summaries, correlation summary) were consumed directly without re-computation.
3. Metrics Considered: Request volume, status code distribution, method distribution, URI frequency (including hotspot threshold ≥20), user-agent prevalence, minute-level spikes (spike factor 2.5), authentication failure/success counts, sudo usage counts, and correlated suspicious IP list.
4. Integrity: File sizes and SHA-256 hashes recorded for artifacts (excerpt). No comparative baseline hashes provided; therefore only current state documented.
5. Constraints: No chain-of-custody metadata supplied; raw original log lines and full PCAP payloads were not re-validated here. Authentication parser produced zero login events—accuracy of parsing not independently confirmed.

## Findings
### Web Access
- Total Requests: 92,189
- Average Requests/Minute: 1,355.72; Spike Threshold: 3,389.30; Observed spikes (>= 6,005 up to 14,020) between 14:24–14:30 2025-08-30.
- Status Codes (top): 404 (91,360), 200 (671), 400 (81), 301 (36), 500 (12), 403 (8), others <10 each; numerous anomalous tokens appear interpreted as status codes (e.g., 'server')::html, 10966, monitor, 2345, SQL fragment, quality=80 (each 1–2 occurrences).
- Suspicious URIs (selection with counts ≥2): /login.php (161), /uploads/data.sql.php (7), /index.php (6), /admin/ (5), /test.php (4), /install.php (4), multiple /moadmin* variants (4 each), /signup.php (3), /database.sql (3), /info.php (3), legacy/alternative index/login paths (/index.asp, /login.asp, /index.cgi) (2 each).
- User-Agents: DirBuster-1.0-RC1 (83,459), Mozilla/5.0 (Hydra) (128). No rare user-agents enumerated beyond these; rare list reported as none.
- Top Source IPs: 192.168.1.173 (91,660), 127.0.0.1 (318), 192.168.1.170 (76), 192.168.1.100 (65), 192.168.1.28 (37), ::1 (20), 192.168.1.190 (13).
- Hotspot IP/URI Pairs (≥20): 192.168.1.173 /login.php (136); 192.168.1.173 / (115); 127.0.0.1 /_next/data/.../teams.json?slug=teams (39); 127.0.0.1 /_next/data/.../index.json (30); 127.0.0.1 /_next/data/.../pricing.json?slug=pricing (30); 127.0.0.1 /_next/data/.../careers.json?slug=careers (29); 127.0.0.1 /login.php (22); ::1 * (20). (Ellipses denote repeated prefix 'replit.com--K--aMq9k8pUaSS05W-RYS').
- Method Distribution: HEAD (83,184), GET (8,841), POST (131), OPTIONS (23), TRACE (2), TRACK (2), PUT (1), and single occurrences of VZMEOPJL, DEBUG, PROPFIND, INDEX, SEARCH.

### Authentication
- Total Parsed Events: 324.
- Failed Logins: 0 recorded.
- Successful Logins: 0 recorded.
- Brute Force Candidates: none (no FAILED_LOGIN events present).
- Sudo Usage Counts: pam_unix(sudo:session) (215), dev (109). (Format reflects source summary; additional role/context not provided.)

### Correlation
- Suspicious IP Count: 3 (127.0.0.1, 192.168.1.173, ::1) as flagged in correlation summary.
- Events Extracted (timeline correlation): 91,998.

### File Integrity (Excerpt)
Select entries (file_path, size_bytes, mtime_iso8601, sha256):
- access.log (17,604,065 bytes, 2025-08-30T15:11:09Z, c64953a4...20d77)
- auth.log (103,306 bytes, 2025-08-31T19:34:13Z, 82dfe678...2ba2b)
- dpkg.log (368,803 bytes, 2025-08-31T19:34:13Z, d81fc9ea...0257)
- kern.log (498,118 bytes, 2025-08-31T19:34:13Z, 7fb92619...5a68)
- error.log (6,915,914 bytes, 2025-08-30T15:11:17Z, 095bbc4c...fa9e5)
(Full inventory available in the source hash CSV; only excerpted here.)

## Conclusion
The supplied artifacts show extensive automated enumeration characterized by high volumes of 404 responses, predominant DirBuster user-agent activity, concentrated minute-level request spikes, and repeated access to login and administrative-style URIs. Authentication data, as parsed, does not contain recorded successful or failed login events; therefore no brute force indicators were established from that dataset. Three IPs were flagged in correlation output. File integrity hashes are documented for reference without baseline comparison. Further validation and external correlation steps (e.g., threat intelligence, raw PCAP payload review) remain outstanding.

## Limitations
- Absence of chain-of-custody documentation for provided files.
- Authentication parser output shows zero login events; potential parsing or source completeness limitations not assessed.
- Some status code tokens appear malformed or non-standard; original raw lines not included for verification.
- No contextual business or system configuration information supplied; impact analysis is out of scope.
- No packet payload or destination reputation analysis performed.

## Recommended Next Actions (Fact-Based Planning)
1. Verify parsing accuracy for authentication logs to confirm absence of login events.
2. Examine raw access.log lines corresponding to anomalous status tokens and rare HTTP methods (e.g., VZMEOPJL) for potential log corruption or injection attempts.
3. Perform deeper PCAP flow and payload inspection for 192.168.1.173 during spike window (14:24–14:30 2025-08-30 UTC).
4. Cross-reference suspicious IPs and user-agents with current threat intelligence sources.
5. Assess application endpoint security related to enumerated URIs (/login.php, /admin/, installation/config paths).
6. Conduct differential file integrity comparison if baseline hashes or historical versions become available.
7. Correlate dpkg.log installation timestamps with web spike timestamps for potential deployment changes.
8. Review sudo session records and associated user activity for privilege use patterns.

## Appendices
### A. Data Sources
- parsed/access_events.csv
- parsed/auth_events.csv
- parsed/dpkg_events.csv
- timeline.csv
- pcap_summary/ (capinfos, flows, protocols)
- evidence_hashes.csv

### B. Detailed Tables
Refer to original forensic_report.md for full enumerations; salient excerpts included in Findings.

### C. Hash Inventory (Full)
Available in evidence_hashes.csv (not reproduced entirely here).

### D. Methodology Parameters
- Hotspot Threshold: 20
- Spike Factor: 2.5
- Spike Threshold (calculated): 3,389.30

### E. Suspicious URIs List (Counts ≥2)
/login.php (161); /uploads/data.sql.php (7); /index.php (6); /admin/ (5); /test.php (4); /install.php (4); /moadmin.php (4); /phpmoadmin/moadmin.php (4); /wu-moadmin/moadmin.php (4); /moadmin/moadmin.php (4); /wu-moadmin.php (4); /phpmoadmin/wu-moadmin.php (4); /wu-moadmin/wu-moadmin.php (4); /moadmin/wu-moadmin.php (4); /signup.php (3); /database.sql (3); /info.php (3); /index.asp (2); /login.asp (2); /index.cgi (2).

### F. User-Agent Summary
DirBuster-1.0-RC1 (83,459); Mozilla/5.0 (Hydra) (128); Rare UAs: none.

### G. Sudo Usage Summary
pam_unix(sudo:session): 215; dev: 109.

### H. Correlated Suspicious IPs
127.0.0.1; 192.168.1.173; ::1.

### I. Minute-Level Spikes (≥ Spike Threshold)
14:24 (8,191); 14:25 (13,446); 14:26 (13,903); 14:27 (14,020); 14:28 (13,945); 14:29 (13,957); 14:30 (6,005) UTC on 2025-08-30.

---
End of Report.

