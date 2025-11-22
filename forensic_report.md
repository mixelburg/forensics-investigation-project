# Forensic Investigation Report

Date Generated: 2025-11-15T11:56:27Z

## Scope
Analysis of provided log and network capture artifacts to identify indicators of compromise (IoCs).

## Data Sources
- Web Access Events CSV: parsed/access_events.csv
- Authentication Events CSV: parsed/auth_events.csv
- Package Events CSV: parsed/dpkg_events.csv
- Timeline CSV: timeline.csv
- PCAP Summary Directory: pcap_summary/
- Hash Inventory CSV: ../temp/evidence_hashes.csv

## Methodology
Structured log analysis: baseline establishment; anomaly detection (traffic spikes, repeated resource access, suspicious URIs/user-agents); authentication review (failed vs. successful logins); correlation across sources; reporting.

## Web Access Log Findings
```
ACCESS LOG ANALYSIS SUMMARY
Input: ../temp/parsed/access_events.csv
Output Dir: ../temp/analysis
Total Requests: 92189
Hotspot Threshold: 20
Spike Factor: 2.5
Average Requests/Minute: 1355.72
Spike Threshold: 3389.30

== Top Status Codes ==
  404: 91360
  200: 671
  400: 81
  301: 36
  500: 12
  403: 8
  501: 7
  405: 3
  0: 3
  'server')::html: 2
  417: 1
  10966: 1
  monitor: 1
  2345: 1
  concat((select%20(select%20concat(session_id))%20FROM%20jml_session%20LIMIT%200: 1
  quality=80: 1

== Minute Spikes ==
  2025-08-30T14:27: 14020 (avg 1355.72 thr 3389.30)
  2025-08-30T14:29: 13957 (avg 1355.72 thr 3389.30)
  2025-08-30T14:28: 13945 (avg 1355.72 thr 3389.30)
  2025-08-30T14:26: 13903 (avg 1355.72 thr 3389.30)
  2025-08-30T14:25: 13446 (avg 1355.72 thr 3389.30)
  2025-08-30T14:24: 8191 (avg 1355.72 thr 3389.30)
  2025-08-30T14:30: 6005 (avg 1355.72 thr 3389.30)

== Suspicious URIs ==
  /login.php: 161
  /uploads/data.sql.php: 7
  /index.php: 6
  /admin/: 5
  /test.php: 4
  /install.php: 4
  /moadmin.php: 4
  /phpmoadmin/moadmin.php: 4
  /wu-moadmin/moadmin.php: 4
  /moadmin/moadmin.php: 4
  /wu-moadmin.php: 4
  /phpmoadmin/wu-moadmin.php: 4
  /wu-moadmin/wu-moadmin.php: 4
  /moadmin/wu-moadmin.php: 4
  /signup.php: 3
  /database.sql: 3
  /info.php: 3
  /index.asp: 2
  /login.asp: 2
  /index.cgi: 2

== Suspicious User-Agents ==
  DirBuster-1.0-RC1 (http://www.owasp.org/index.php/Category:OWASP_DirBuster_Project): 83459
  Mozilla/5.0 (Hydra): 128

== Rare User-Agents ==
  (none)

== Top IPs ==
  192.168.1.173: 91660
  127.0.0.1: 318
  192.168.1.170: 76
  192.168.1.100: 65
  192.168.1.28: 37
  ::1: 20
  192.168.1.190: 13

== Hotspot IP+URI ==
  127.0.0.1 /_next/data/replit.com--K--aMq9k8pUaSS05W-RYS/index.json: 30
  127.0.0.1 /_next/data/replit.com--K--aMq9k8pUaSS05W-RYS/pricing.json?slug=pricing: 30
  127.0.0.1 /_next/data/replit.com--K--aMq9k8pUaSS05W-RYS/careers.json?slug=careers: 29
  127.0.0.1 /_next/data/replit.com--K--aMq9k8pUaSS05W-RYS/teams.json?slug=teams: 39
  127.0.0.1 /login.php: 22
  ::1 *: 20
  192.168.1.173 /: 115
  192.168.1.173 /login.php: 136

== Method Distribution ==
  HEAD: 83184
  GET: 8841
  POST: 131
  OPTIONS: 23
  TRACE: 2
  TRACK: 2
  PUT: 1
  VZMEOPJL: 1
  DEBUG: 1
  PROPFIND: 1
  INDEX: 1
  SEARCH: 1

Notes:
  - Hotspots may indicate enumeration, scraping, or exploitation attempts.
  - Minute spikes could correlate with automated scans or DoS bursts.
  - Suspicious URIs reflect common probing of admin, backup, or config endpoints.
  - Rare UAs sometimes represent custom tools/scripts.

```

## Authentication Log Findings
```
AUTH LOG ANALYSIS SUMMARY
Input: ../temp/parsed/auth_events.csv
Output Dir: ../temp/analysis
Total Events: 324
Total Failed Logins: 0
Total Successful Logins: 0
Fail Threshold: 5

== Brute Force Candidates ==
  (none) - no FAILED_LOGIN events observed in log; brute force attempts absent or not recorded.

== Successful Remote Logins ==
  (none)

== Top Failed (user,ip,count) ==

== Sudo Usage Counts ==
  pam_unix(sudo:session): 215
  dev: 109

```

## Correlation Summary
```
CORRELATION SUMMARY
Timeline: ../temp/timeline.csv
Suspicious IP Count: 3
Events Extracted: 91998

Suspicious IPs:
  127.0.0.1
  192.168.1.173
  ::1

```

## Indicators of Compromise (Preliminary)
### Brute Force Candidates
```
user,ip,failed_count,success_count,first_fail_ts,last_fail_ts,first_success_ts
```
### Access Hotspots
```
ip,uri,count
192.168.1.173,/login.php,136
192.168.1.173,/,115
127.0.0.1,/_next/data/replit.com--K--aMq9k8pUaSS05W-RYS/teams.json?slug=teams,39
127.0.0.1,/_next/data/replit.com--K--aMq9k8pUaSS05W-RYS/index.json,30
127.0.0.1,/_next/data/replit.com--K--aMq9k8pUaSS05W-RYS/pricing.json?slug=pricing,30
127.0.0.1,/_next/data/replit.com--K--aMq9k8pUaSS05W-RYS/careers.json?slug=careers,29
127.0.0.1,/login.php,22
::1,*,20
```

## File Integrity Inventory (excerpt)
```
file_path,filename,size_bytes,mtime_iso8601,sha256
../input/PCAPS/1.txt,1.txt,1,2025-08-31T19:29:40Z,01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b
../input/PCAPS/access.log,access.log,17604065,2025-08-30T15:11:09Z,c64953a4b7421d86e859723894073c74370512c79a53553d3f63f92768320d77
../input/PCAPS/alternatives.log,alternatives.log,34810,2025-08-31T19:34:13Z,b055005d112e8b12919a3216fd98a90a028f5229dfda6f5f87460cb978c4a70a
../input/PCAPS/auth.log,auth.log,103306,2025-08-31T19:34:13Z,82dfe6786e193500141062ceb5a567a652a8be33be18f43e879a8bad5602ba2b
../input/PCAPS/bash_history.txt,bash_history.txt,4214,2025-08-31T19:30:39Z,ccdcabcc815351a1670e97ec42891ce42bacd7a1e0ebcb102e20ea4718c219fe
../input/PCAPS/boot.log,boot.log,66045,2025-08-31T19:34:13Z,f4c9f85b34bd1402d42bd32eadcc31f9c5a312b748050d7064e5ecb6e1ba3d81
../input/PCAPS/bootstrap.log,bootstrap.log,0,2025-08-31T19:34:13Z,e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
../input/PCAPS/btmp,btmp,768,2025-08-31T19:34:13Z,761259b5e4239de88d7cebebdf97846815f86af963a4aa45d2bac5955145baeb
../input/PCAPS/dmesg,dmesg,48973,2025-08-31T19:34:13Z,357f99e9c3bae4d4fb48ac37a6ac1b2d12007e11f1210bd99cf3d00fa455def8
../input/PCAPS/dmesg.0,dmesg.0,49349,2025-08-31T19:34:13Z,6173fc5aa0a560c5dc31f4e0110c96188d755c3e4ac97a94aa08391877e601c6
../input/PCAPS/dmesg.1.gz,dmesg.1.gz,15154,2025-08-31T19:34:13Z,81da62407e3189627103598263e2904a7f60df1c1697bf4e6a8746abb40ae0aa
../input/PCAPS/dmesg.2.gz,dmesg.2.gz,15285,2025-08-31T19:34:13Z,b684ef20c62c57d5a3a424bf3237889418d73ed3e88d14f5cc753af19ce311ab
../input/PCAPS/dmesg.3.gz,dmesg.3.gz,15183,2025-08-31T19:34:13Z,d9abf26b8c8e5752e2bd3124c75a12df7c1b7a3db98aa4fce600328bd0f5b55f
../input/PCAPS/dmesg.4.gz,dmesg.4.gz,15137,2025-08-31T19:34:13Z,0cc6a74a176de2376fe6fb59f1b94c763856949048f1e9b00ce77d65545511f1
../input/PCAPS/dpkg.log,dpkg.log,368803,2025-08-31T19:34:13Z,d81fc9ea55d3a874a200cfcb0952ef01733c363ab0ace90b1a6b7e38ee0d0257
../input/PCAPS/error.log,error.log,6915914,2025-08-30T15:11:17Z,095bbc4c3ca10bb3a01790f16eb8e12f1ba5fdf32c4e27f69fe4e486747fa9e5
../input/PCAPS/faillog,faillog,0,2025-08-31T19:34:13Z,e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
../input/PCAPS/fontconfig.log,fontconfig.log,5212,2025-08-31T19:34:13Z,fc7dff53cbf6507b16e04972ce295489683e5defcc1e262069d727376fb4744d
../input/PCAPS/gpu-manager.log,gpu-manager.log,1296,2025-08-31T19:34:13Z,df2980d49927e422af877279127f10234db5699fba96ace4be77ff7e57431ba0
../input/PCAPS/kern.log,kern.log,498118,2025-08-31T19:34:13Z,7fb92619dec1c8a8b4a8e0de8669aa81ac1620ce3b049084c725b1020e2a5a68
../input/PCAPS/lastlog,lastlog,292292,2025-08-31T19:34:13Z,e331f26ae8f0f82df91782603e28249c40cc5e6fde26eca99fabb1a60aa733ec
../input/PCAPS/mintsystem.log,mintsystem.log,2826,2025-08-31T19:34:13Z,c075621fd2a66646746a624cd5f30ce6f51aba81d3db5fe1d881960a936589b0
../input/PCAPS/mintsystem.timestamps,mintsystem.timestamps,885,2025-08-31T19:34:13Z,09dc19be42a44fa635c76334cee797beac9438d0811af9808e6008d198276b93
../input/PCAPS/README,README,1041,2025-08-31T19:34:13Z,8c89ac70ed581dc651aa075af6f654a8ec3c5820f1e203219d073d13c4cb6831
```
(Truncated; see full file)

## Recommended Next Steps
- Cross-check suspicious IPs/domains against threat intelligence feeds.
- Validate any unexpected user-agent strings against known scanners.
- Review PCAP flows for periodic beaconing or anomalous outbound destinations.
- Perform integrity diff on frequently accessed application files.
- Correlate package install times with suspect activity windows.
- Extend analysis to system, error, and WAF logs for broader context.
