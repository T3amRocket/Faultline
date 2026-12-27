# Security

Faultline is a study project with a simulated boiler. **Do not use it on real equipment, and do not put it on the internet.** It listens on this computer only.

## Reporting a problem

Please open a private security advisory on GitHub (tab "Security", then "Report a vulnerability"). If that is not possible, open an issue that only says that you found something, without details.

## How it is protected

- Passwords are hashed with Argon2id. Two-factor secrets and notification tokens are encrypted in the database.
- There are no default passwords. The first start creates demo accounts with random ones, in `data/demo-accounts.txt`. Git ignores that folder.
- Every role is checked on the server. A test tries every route with every role.
- The [threat model](docs/THREAT_MODEL.md) lists attackers, protections and known gaps.

## Known problems in the pinned packages

Checked on 27 December 2026 with `pip-audit`. The versions in `requirements.txt` are the ones that Faultline was tested with. One of them has a known problem.

| Package | Problem | Does it affect Faultline? |
| --- | --- | --- |
| Pillow 13.0.0 | CVE-2026-137940: a prepared TIFF image can crash a program that divides pixels with `ImageMath` | No. Faultline does not use `ImageMath`, and opens no images from outside |

There is no fixed version yet, so the dependency check in CI skips this one entry. It still fails for every other known problem.
