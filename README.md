# Security Write-ups — TryHackMe, PortSwigger & HackTheBox

Hands-on notes from my penetration testing practice. Goal: document the reasoning,
not just the commands.

**Focus areas:** web application security (access control, authentication, injection),
network services, Linux privilege escalation, Windows & Active Directory.

## TryHackMe
| # | Room | Topic | Notes |
|---|------|-------|-------|
| 01 | Network Services | FTP, SMB, Telnet enumeration | [link](./tryhackme/01-network-services.md) |
| 02 | Vulnversity | File upload bypass, SUID privesc | [link](./tryhackme/02-vulnversity.md) |

## PortSwigger Web Security Academy
| # | Labs | Topic | Notes |
|---|------|-------|-------|
| 01 | 3 labs | SQL injection — data disclosure, auth bypass, DB fingerprinting | [link](./portswigger/sql-injection-labs.md) |
| 02 | 3 labs | UNION-based extraction — column count, cross-table data, schema discovery | [link](./portswigger/sql-injection-union.md) |
| 03 | 12 labs | Broken access control — escalation, mass assignment, IDOR, and 3 bypass techniques (header, method, workflow) | [link](./portswigger/access-control.md) |
| 04 | 4 labs | Business logic — client-side price trust, missing workflow validation, state-machine auth bypass, dual-use endpoint takeover | [link](./portswigger/business-logic.md) |
| 05 | 4 labs | SSRF — no validation, blacklist bypass by double encoding, chaining an open redirect, whitelist bypass (Expert) | [link](./portswigger/writeup-ssrf.md) |
| 06 | 5 labs | XXE — external entities, SSRF via XXE, XInclude, SVG upload, local DTD repurposing (Expert) | [link](./portswigger/writeup-xxe.md) |
| 07 | 3 labs | API testing — mass assignment, undocumented write verb, server-side parameter pollution in a REST URL (Expert) | [link](./portswigger/writeup-api-testing.md) |

## HackTheBox — Starting Point
*In progress — Tier 0 write-ups coming soon.*

## Methodology
1. Enumerate before exploiting — always
2. Understand the vulnerability, then use the tool
3. Write down what I missed, not only what worked

*Write-ups are published only for retired machines and rooms where publication is permitted.
Flags and active-room answers are never included.*
