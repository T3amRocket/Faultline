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

Checked on 27 December 2026 against the package index (PyPI). The versions in `requirements.txt` are the ones that Faultline was tested with. Two of them have known problems.

| Package | Problem | Does it affect Faultline? |
| --- | --- | --- |
| Starlette 1.0.0 | CVE-2026-48818: a web address can make Windows contact another computer | It did. Faultline now refuses such addresses itself, and a test proves it |
| | CVE-2026-48710 and CVE-2026-54282: a forged Host header changes what the program thinks the address is | No. Any other Host is refused first, and the path is not taken from there |
| | CVE-2026-48817 and CVE-2026-54283: problems with `HTTPEndpoint` and with forms | No, neither is used |
| cryptography 46.0.5 | Five problems with certificates, PKCS#7 and unusual memory buffers | No, none of these is used |
| | GHSA-537c-gmf6-5ccf: the package contains an OpenSSL version with a known problem | **Not clear.** The notice does not say which functions are affected |

Newer versions fix all of these (Starlette from 1.3.1, cryptography from 50.0.0). They still have to be tested with Faultline. Until then, the dependency check in CI reports them on purpose.
