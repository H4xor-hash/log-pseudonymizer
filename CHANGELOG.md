# Changelog

## 1.0.0 (2026-12-10)

First public release.

- Guided four-step workflow: open a log, check the fields, settings, download.
- Reads JSON arrays, NDJSON and single export documents (Rapid7 InsightIDR, Elastic, Wazuh, Sentinel, CloudTrail), including gzip and UTF-16 files.
- First guess for every field: Swap, Clean, Keep or Remove.
- Opens JSON written inside text fields, such as the Rapid7 `message` field.
- Consistent stand-ins for users, computers, domains, IP and MAC addresses, SIDs (RID kept), email addresses, org units and resource IDs.
- IPv4 stand-ins keep the last two numbers by default (`ip-int-01.5.17`).
- Detection inside text:
  - Windows event messages, event XML and `key=value` pairs
  - `DOMAIN\user`, profile folders, UNC shares and distinguished names
- Passwords and tokens are removed. PowerShell `-EncodedCommand` is decoded and pseudonymized.
- Your organisation's domains and company names are swapped everywhere. Other domains can stay readable as clues.
- Optional: public IP addresses stay readable, while users' own addresses in VPN logins are still swapped.
- Role tags in stand-ins (`host-dc-001`, `user-adm-001`). Look-alike account names stay readable.
- Context file for AI chats, with your own descriptions of hosts, accounts and subnets.
- Swap list as JSON (reusable) and CSV. Put real names back into AI answers, including queries.
- Runs offline in one HTML file, with a Content Security Policy that blocks all network access.
