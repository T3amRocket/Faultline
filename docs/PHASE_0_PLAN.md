# Faultline: Phase 0 plan

> **Replaced.** This was the first plan, with Docker. Before any code was written, the decision was to build Faultline without Docker. What was really built is in [ARCHITECTURE.md](ARCHITECTURE.md), and why in [DECISIONS.md](DECISIONS.md). The plan stays here unchanged below this line, as a record.

**Status:** proposal, waiting for approval. No product code has been written.
**Date:** 27 December 2026

## 1. In short

- Phase 0 builds the skeleton: shared contracts, Docker networks, automatic checks and the agent files. There is no boiler yet.
- **Demo at the end:** one command starts the stack, and a test proves the attack container cannot reach the PLC.
- The prompt and the reference docs disagree in several places. The prompt wins, except where section 3 says otherwise.
- I tested the reference docs' own numbers. The trip times are right, but the design has gaps. The biggest: a slightly smaller attack gets past the command check and trips the boiler.
- Docker must be installed first. One install serves all three projects on this laptop.
- One check is still open: the current Claude Code docs for agent files (section 2).

## 2. What I checked

| Checked on 27 December 2026 | Result |
|---|---|
| OpenPLC v3 | Its repository is archived, so v4 is the right choice |
| OpenPLC v4 address mapping, read in the v4.4.1 source | By default `%MW` still starts at holding register 1024, so our register map fits. Test it again on the version we pin in Phase 7 |
| MITRE ATT&CK for ICS IDs | Two have been replaced: T0855 is now T1692.001 and T0856 is now T1692.002. T0836 and T0846 are unchanged |
| `pymodbus` on PyPI | Latest is 3.17.0, four days old. 3.16.0 was withdrawn. Pick and pin one version in Phase 1 |
| Docker on this laptop | WSL 2 and Docker are not installed. Docker Desktop's list of supported Windows 11 editions leaves out Home, which this laptop runs. Docker Engine inside WSL 2 avoids that question |
| Timing numbers in the build guide | Rebuilt the guide's simple model in a throwaway script and ran it with 30 random seeds. See section 3.3 |

**Not checked: the Claude Code subagent docs.** The lookup was blocked by the session's auto mode safety check. The agent file format in section 6 comes from general knowledge and must be confirmed before the files are written.

## 3. Contradictions and gaps

### 3.1 Prompt and reference docs

| Topic | Reference docs | Prompt | Plan |
|---|---|---|---|
| Database | SQLite (guide), TimescaleDB (concept page) | PostgreSQL | PostgreSQL. The proxy also keeps a small local file, so it works while the database is down |
| PLC runtime | OpenPLC with v3 addresses | Runtime v4, check the mapping | v4, in Phase 7. Mapping checked, see section 2 |
| Proxy and API | One program | Proxy must work without the web app and database | Two separate services |
| Login | None in version 1 | Login, roles, approvals | Prompt wins |
| Policy file | Loaded once at start, read-only | Edited in the web app, with versions and rollback | Approved versions live in the database. The proxy checks each one, keeps the last good copy and logs its hash |
| Alerts | A flat list | Incidents, evidence chain, custody log | One event format that covers both |
| Reset | Starts a new demo run | Evidence is append-only | Reset restarts the simulated plant only. It never deletes events |
| Truth feed | On the same network as Faultline's API | Faultline must never be able to read it | Its own network |
| Heartbeat 1031 | Not in the guide, proposed in the cyber report | Required | Added, and protected like 1029–1030 |
| Way back to normal | Cyber report asks for an "operator confirms" call | Response logic exactly as in the cyber report | Added to the API contract |
| Packet captures | "Cut first" if time is short | Part of the signature module | Not cut |
| Machine learning | LSTM and the HAI dataset | Isolation Forest only | Isolation Forest only |
| Team | Five people, 12 weeks | One student with agents | Phases replace the weekly plan |
| Licence | Choose one | MIT | MIT. OpenPLC is GPLv3, so it runs as a separate container and we copy none of its code |
| Concept page | A3 comes from the attacker's laptop, replay is caught by a timer, and the page compares itself with commercial products | Concept only | Port nothing. Remove the product comparison |

### 3.2 Inside the prompt itself

| Problem | Plan |
|---|---|
| Phase 2 must show a screen that says "normal", but screens are built in Phase 4 | Phase 2 gets a small read-only operator page that uses real Modbus. Phase 4 replaces it |
| Truth view, Attack range, Analytics and Settings/audit log belong to no phase | Truth view, a basic Attack range and the audit log go in Phase 4. Analytics goes in Phase 7 |
| The parallel waves do not match the phases | Phases win. Waves only give the order inside a phase |
| One owner per folder, but two agents share `faultline/` | Split it into `faultline/proxy/` and `faultline/physics/` |
| Nobody owns `hmi/`, `config/`, `common/` or `experiments/` | Owners are assigned in section 6 |
| Every attack must cause harm with protection off, but A4 is only a scan | For A4, harm means the scan finishes unnoticed |
| Agents run their own stacks, but the guide's addresses are fixed and two stacks cannot share them | The address block becomes a setting, one per agent |
| A3 and A6 must run inside the HMI, but the web app must start them | The HMI gets a simulation-only control port, like the gateway has. No container ever gets control of Docker |

### 3.3 Design gaps found by testing

These come from a throwaway script using the guide's simple equations. They are **not** project results and must not go into `RESULTS.md`. The same cases become real tests in Phases 1 to 3.

| Gap | What I saw | Proposed fix | Phase |
|---|---|---|---|
| **The warning band lets attacks through** | The guide blocks a command only if the trip is under 60 s away. A 14.1 bar setpoint trips in 62 s, so it is forwarded with a warning. The boiler tripped in 30 of 30 runs. 35 % manual feed did the same, and 14.0 bar got no warning at all | Block if the boiler would trip at the current steam demand. Warn if it trips only when demand changes. Use limits slightly inside the real ones | 3 |
| **A hacked gateway can skip Faultline** | The PLC also sits on the field network, so the gateway could write to it directly | The PLC accepts connections only on the control network | 0 |
| **Overfilling is invisible** | 100 % manual feed overfills the drum in 36 s and no rule reacts | Add a high-water trip | 0 (contract), 1 |
| **A burner stop breaks the plant model** | Pressure falls below zero after 33 s, which a register cannot hold | Steam flow drops as pressure drops, and pressure stops at zero | 1 |
| **"Harm" is not defined** | With the burner already off, low water still counts as a trip | Harm means low water or high pressure while the burner is on, or an overfilled drum | 0 (contract) |
| **A1 gives itself away** | At 2 % per second the screen left the normal band about 4 s before the trip, in 28 of 30 runs | Use 1.5 % per second. It trips in about 27 s and the screen stayed normal in 30 of 30 runs | 2 |
| **The estimate can be dragged by the liar** | The guide does not say to stop correcting towards a sensor once it is untrusted | Freeze the correction at that moment | 3 |
| **False alarms can stop the plant** | A flow meter reading 2 % high set off the slow check in 5 of 5 one-hour runs. An unresolved alarm stops the burner after 2 minutes | Tune the threshold, and count false *shutdowns* separately from false alarms | 3 |
| **Two examples in the docs are wrong** | Closing the feed valve at 70 % level is called fine, but the guide's own rule blocks it (trip in 36 s). Manual feed equal to steam flow is called allowed, but gets a warning | Correct them in the cleaned docs | 0 |

## 4. Decisions

### 4.1 Needed now

Approving Phase 0 accepts these recommendations. Tell me which ones to change.

| # | Decision | Recommendation | Why |
|---|---|---|---|
| 1 | How to install Docker | Docker Engine inside WSL 2 (Ubuntu), installed once for all three projects. You run the install. It needs admin rights and probably a restart, which interrupts every open session | Phase 0 cannot run without it. The Slipway project recommends the same. Python 3.12 and Node run inside containers, so nothing else goes on Windows |
| 2 | Original reference files | Keep them out of git. Commit cleaned copies in `docs/design/` | They contain old text that should not be published. Agents should also not read docs we know are wrong |
| 3 | Network addresses | Use `198.18.x.x` instead of `10.10.x.x` | Many real networks use 10.x addresses. If an attack script ever ran outside Docker, it could hit a real machine. `198.18.0.0/15` is reserved for lab testing |
| 4 | Where the evidence chain starts | In the proxy, with one chain per writer | An event is protected from the moment it is written, even if the database is down |
| 5 | High-water trip | Add it to the contract | See section 3.3. Changing a contract later is costly |
| 6 | GitHub | Stay local for now | I will ask at the end of Phase 0. See section 7.4 |

### 4.2 Can wait

| Decision | Recommendation today | Decide in |
|---|---|---|
| New rule for blocking and warning | As in section 3.3 | Phase 3 |
| Who may stop the burner | The Operator role through the HMI, and Faultline itself. A person can hold more than one role | Phase 3 |
| Burner stop while the database is down | Still works for an operator who is already logged in | Phase 4 |
| Who may switch protection off | Admin only, logged, with a banner on every screen. Two people from Phase 6 | Phase 4 |
| How to capture packets without extra privileges | Compare two methods first | Phase 5 |
| HAI dataset | Leave out of v1.0 | Phase 7 |
| Hosted demo and its cost | Never expose Modbus or the attack range | Phase 8 |

## 5. Networks and ports

Each network allows one kind of conversation. All except `edge` are internal, so traffic on them cannot leave Docker.

| Network | Range | Members | Purpose |
|---|---|---|---|
| `edge` | 198.18.0.0/24 | web | The only published port |
| `ops` | 198.18.1.0/24 | HMI `.10`, Faultline `.20`, attack lab `.66` | Operator network |
| `control` | 198.18.2.0/24 | PLC `.10`, Faultline `.20` | The only way to the PLC |
| `field` | 198.18.3.0/24 | PLC `.10`, gateway `.20`, boiler `.30` | Sensors and valves |
| `data` | 198.18.4.0/24 | API, PostgreSQL | Only the API reaches the database |
| `app` | 198.18.5.0/24 | web, API | Web requests |
| `hmi` | 198.18.6.0/24 | web, HMI | Operator screen |
| `truth` | 198.18.7.0/24 | boiler, web | Real values, demo only |
| `mgmt` | 198.18.8.0/24 | Faultline, API | Events and policy |
| `attack` | 198.18.9.0/24 | attack lab `.66`, gateway `.20`, HMI | Stands in for "this device is hacked" |

Neither Faultline nor the API is on the `truth` network. The web container is on it, so it accepts requests only from `edge`. Otherwise the API could ask the web container for the real values.

**Sharing the laptop**

- Main stack: Compose project `faultline`, web page on `127.0.0.1:8410`.
- Agent number *n* (1 to 9): project `faultline-<agent>`, port `841n`, networks `198.18.n0` to `198.18.n9`, and its own database.
- Only one full stack runs at a time. Agents mostly run unit tests.

## 6. Agent team

Eleven files in `.claude/agents/`. The orchestrator (main session) owns `config/`, `contracts/`, `common/`, `CLAUDE.md` and `docs/design/`.

| # | Agent | Owns | Done when | First used |
|---|---|---|---|---|
| 1 | **ot-sim** | `plant/ gateway/ plc/` | The plant holds steady, and every gateway mode works live | Phase 1 |
| 2 | **proxy** | `faultline/proxy/` | Every rule has an allow and a block test, and bad messages never reach the PLC | Phase 2 |
| 3 | **physics** | `faultline/physics/` | Predicted trip times are compared with simulated ones | Phase 3 |
| 4 | **forensics** | `forensics/` | `faultline verify` finds the first broken record | Phase 5 |
| 5 | **backend** | `api/ hmi/` | Roles are enforced on the server, and each one is tested | Phase 2 (HMI) |
| 6 | **frontend** | `web/` | Loading, empty, error and disconnected states all work, by keyboard too | Phase 2 (small page) |
| 7 | **red-team** | `attacks/` | Each attack starts, stops, cleans up and refuses other targets | Phase 2 |
| 8 | **platform** | `infra/ .github/ compose.yaml .env.example .gitignore` | The stack starts from a fresh clone and all checks run | Phase 0 |
| 9 | **qa-breaker** | `tests/e2e/ experiments/` | Each test has been shown to fail when the feature is broken | Phase 0 |
| – | **docs** | `docs/` (except `design/`), `README.md SECURITY.md CONTRIBUTING.md LICENSE` | A reader can follow it without help, and every number has a source | Phase 0 |
| – | **reviewer** | nothing, read-only | Every merge has a written verdict | Phase 0 |

**Rules for all agents**

- All agents except the reviewer work in their own worktree. The reviewer can only read and search.
- Unit tests live in `tests/unit/<area>/` and belong to that area's agent.
- A script compares each branch with the folder-owner list and refuses the merge if an agent changed someone else's files.
- **physics may not read `plant/`.** Faultline's copy of the boiler numbers is in `config/plant.yaml`. The real plant differs by 5–10 %. If both sides matched, the results would mean nothing.
- No agent may push, publish, install software or change a contract.

**Example file** (format to be confirmed, see section 2)

```markdown
---
name: proxy
description: Builds the Modbus/TCP proxy, layer 1 rules and response logic. Use for work in faultline/proxy/.
tools: Read, Grep, Glob, Edit, Write, Bash
isolation: worktree
---

You build the Faultline proxy.

You own faultline/proxy/ and tests/unit/proxy/. Change nothing else.
If you need a change elsewhere, stop and ask the orchestrator.

Read first: CLAUDE.md, config/registers.yaml, contracts/, docs/design/.

Rules
- A burner stop from an approved HMI always goes through.
- In protect mode, if a check fails or takes over 200 ms, reads pass and writes are refused.
- Never read true plant values.

Done when
- Every rule has an allow test and a block test.
- Split, joined, oversized and random messages neither crash the proxy nor reach the PLC.
- All checks pass, and your report shows the real output.
```

The reviewer file looks the same, but with `tools: Read, Grep, Glob` and no `isolation` line.

## 7. Phase 0 plan

### 7.1 Steps

| Step | Who | Work | Files |
|---|---|---|---|
| 1 | You | Install WSL 2 and Docker Engine, if another project has not done it already. I will give you the commands | none |
| 2 | Orchestrator | Confirm the agent file format, including which commit a new worktree starts from. Write the agent files, shared rules and folder-owner list | `.claude/agents/`, `CLAUDE.md`, `config/owners.yaml` |
| 3 | Orchestrator | Write and commit the contracts and the cleaned design docs | `config/`, `contracts/`, `common/`, `docs/design/` |
| 4a | platform | Networks, base images, one command for all checks, CI file | `compose.yaml`, `infra/`, `.github/`, `.env.example`, `.gitignore` |
| 4b | qa-breaker | Network isolation tests and contract tests | `tests/e2e/` |
| 4c | docs | README, licence, SECURITY.md, first threat model, diagram, decision records | `docs/`, root docs |
| 5 | Orchestrator, reviewer | Review and merge one branch at a time (4a, 4b, 4c), with the full tests after each | none |
| 6 | Orchestrator | Run the demo, explain the key code, ask you five interview questions | none |

Steps 4a, 4b and 4c run at the same time. Everything else runs in order.

**Contracts in step 3**

- **Register map:** the guide's map plus 1031. It also states what the guide leaves out: all PLC registers are holding registers, read with function code 3.
- **Event format:** the guide's alert fields, the cyber report's extra fields, and the chain fields (writer, number, previous hash, hash). Values are stored as whole numbers, so a hash never depends on rounding.
- **API contract:** health, state, events, mode, operator confirm and reset. Login and incidents are added at the start of Phase 4.
- **Policy file format:** names devices, not addresses.

### 7.2 What `docker compose up` shows

PostgreSQL and one small skeleton for each service. Each skeleton loads the register map, listens on its port and answers a health check. The web page lists the services and their real health. It shows no plant data, because there is no plant yet. Later phases turn each skeleton into the real service.

### 7.3 Tests

| Test | Expected |
|---|---|
| Attack lab, HMI or gateway connects to the PLC | Refused |
| HMI connects to Faultline, and Faultline to the PLC | Works |
| Faultline or the API reaches the truth feed, directly or by asking the web container | Fails |
| Traffic is sent *through* Faultline, the gateway or the PLC into another network | Fails |
| Any container except web reaches the internet | Fails |
| Ports visible from Windows | Only the web page, on `127.0.0.1` |
| Containers | None runs as root |
| Register map | No duplicates, scaling works both ways, 1029–1031 are protected |
| Event format | Good samples pass, bad ones are refused |
| **Can the tests fail?** | Put the attack lab on the `control` network on purpose. The isolation test must catch it |

The checks also cover formatting, strict types, static analysis, dependency audit, secret scan, container scan and an SBOM.

### 7.4 Done when

- `docker compose up` works on this laptop, and every test above passes.
- **It also works on a clean machine.** This laptop does not count as one. The simplest proof is a GitHub Actions run, which needs a private GitHub repository. I will ask you before creating or pushing anything.
- Until that run passes, "works on a clean machine" stays unproven and I will not tag the release.

### 7.5 Downloads

These go into Docker, not onto Windows: official images for Python 3.12, PostgreSQL and a small web server, plus the test and scan tools. All are pinned to exact versions, and CI actions to exact commits. I will show you the list, versions and sizes before the first download.

## 8. Risks

| Risk | What we do |
|---|---|
| Docker inside WSL 2 gives trouble | Try Docker Desktop, and change all three projects together |
| Memory: 23 GB in total, about 9 GB free | One full stack at a time, across all three projects. The WSL memory limit is one setting for the whole laptop, so it is agreed once and not set by this project alone |
| A container on two networks passes traffic between them | Turn forwarding off in every container, and test it |
| A flood of connections blocks a burner stop | Keep a connection free for the HMI, and let a burner stop skip the write queue (Phase 3) |
| Modbus does not say which *person* sent a command | The HMI logs the user. The evidence is only as trustworthy as that log, and we say so |
| Someone with full control of the computer can rebuild the evidence chain | Call it tamper-evident, never tamper-proof, and document the limit |
| The reviewer agent has the same blind spots as the agents that wrote the code | Prove that tests can fail, and explain every merge to you |
| Measured runs happen in real time | 30 runs of all six attacks with protection off take about 5 hours. Plan overnight runs in Phase 7 |
| Ten screens are a lot of work | Phases 0–5 are the minimum release |

## 9. Before this repository is ever made public

- Check that no original reference file was committed, and that the cleaned copies hold no private text.
- Remove the Google Fonts link from the concept page.
- Commits show the author's email address. Decide before the first push whether to use GitHub's private address instead.
