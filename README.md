# Faultline

**Your HMI can lie. Physics can't.**

Maintainer: **Nethaniel**

![Attack A1 with and without protection: the operator screen looks normal while the real water level drops](docs/img/demo.gif)

Faultline is a checkpoint between the operator screen (HMI) and the controller (PLC) of a simulated boiler. It reads every Modbus message and asks three questions:

1. **Is it allowed?** Rules decide which device may write which register, with which values, and how often.
2. **Can the readings be true?** The reported water level must fit the flow meters.
3. **What would this command do?** Faultline simulates the next five minutes before it lets a command through.

It stops what is dangerous. Afterwards you can replay the incident, and check that nobody changed the evidence.

> **A study project with a simulated boiler.** It is not made for real equipment, and it is not a certified safety system.

## What was measured

<!-- begin short -->
- **Attacks.** Without protection the boiler tripped in 500 of 500 runs. With protection it tripped in 0 of 500. On the running system: 45 of 45 and 0 of 50.
- **An attacker without a plan.** 200 random commands to each boiler: without protection 91 of 100 boilers tripped, with protection 0 of 100.
- **Normal running.** 24 simulated hours with 791 operator commands: 0 commands refused, 0 false physics alarms.
- **Commands.** Of 1,200 commands, 0 of 520 that Faultline allowed tripped the boiler. 13 of 651 blocked ones would have been harmless.
- **Speed.** A reading takes 0.38 ms instead of 0.08 ms, a checked command 4.28 ms.
- **What gets through.** A lie that grows more slowly than about 0.025 % per second is not reliably noticed, and the boiler trips on low water. Section 3 of the results explains why no setting can fix that.
<!-- end short -->

Every number comes from a script in this repository. [All results, and what they do not say](docs/RESULTS.md)

## Start it

You need Windows 10 or 11 and Python. It was built and tested with Python 3.14. Version 3.12 or newer should work, but was not tried.

In the folder of this repository:

```
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.\start.cmd
```

The web page opens by itself at <http://127.0.0.1:8410>. The first start creates four demo accounts with random passwords and writes them to `data\demo-accounts.txt`.

There is no Docker, no database server and no build step. Everything stays on this computer.

## Try it in five minutes

1. Log in as **admin** and open **Range**. Under "Protection", press *Off* and type a reason.
2. Start **A1 Fake level sensor**, then open **Truth**. The operator sees a slowly rising level. The real level falls. After about half a minute the boiler trips.
3. Go back to **Range**. Press *Reset the simulation*, then *Protect*, and start A1 again. Now Faultline notices within a few seconds, and the real level stays where it was. Press *Stop*.
4. Log out, and log in as **operator**. In the red banner, press *Confirm the readings*. Then open **Operator** and set the pressure to 16 bar. Faultline refuses. Press *Open incidents* to read why, and when the boiler would have tripped.
5. Log in as **analyst**. Open the incident, write a note, close it. In **Forensics**, replay the attack second by second and download the report.
6. In a terminal, run `python -m faultline verify`. Then change one number in `data\evidence\proxy\events-000000001.jsonl` and run it again. It names the record that you changed. Undo the change afterwards, or the alarm stays.

## The screens

| | |
| --- | --- |
| ![Incidents](docs/img/incidents.png) **Incidents.** Every alert, decision and note as one conversation | ![Operator screen](docs/img/operator.png) **Operator screen.** Grey while all is well, colour only when something is wrong |
| ![Truth view](docs/img/truth.png) **Truth view.** Reported, estimated and real values side by side. For the demo only | ![Forensics](docs/img/forensics.png) **Forensics.** Replay an incident, check the evidence, export the report |
| ![Traffic](docs/img/traffic.png) **Traffic.** Every Modbus message, decoded, with the verdict | ![Policy](docs/img/policy.png) **Policy.** Change the rules. A second person has to approve |

There are four more: assets and network map, attack range, analytics, and settings with the audit log. Everything works with the keyboard (`Ctrl K`, or `?` for the list), in a light and a dark theme, and in a window as narrow as a phone.

## How it works

![The programs, their networks, and where the attacks begin](docs/img/architecture.svg)

- **Layer 1, rules.** Unknown devices, protected registers, scans, floods.
- **Layer 2, learned.** An Isolation Forest that knows only normal running. It may warn, never block.
- **Layer 3, physics.** Two estimates of the water level, one fast and one slow, and a check for recordings.
- **Layer 4, consequences.** A forecast for every command, from the present state of the boiler.

Three rules hold everywhere:

- **A burner stop always goes through.** No check, no queue and no approval can delay it.
- **When in doubt, commands are refused.** If a check crashes or takes more than 200 ms, readings pass and commands do not.
- **Only a person switches back to normal.** Otherwise an attacker could pause, wait and start again.

More: [how it is built](docs/ARCHITECTURE.md), [decisions and their price](docs/DECISIONS.md), [questions people ask](docs/QUESTIONS.md).

## What it cannot do

- A false level that rises by less than about 0.02 % per second is not noticed.
- If all readings lie and fit together, no check on these readings can tell.
- The network zones are simulated on one computer. They are no real isolation.
- Whoever controls the whole computer can also rewrite the evidence. It is tamper-evident, not tamper-proof.

The [threat model](docs/THREAT_MODEL.md) explains each of these, and what would help.

## Tests

```
python -m tests.run unit     # less than a minute
python -m tests.run e2e      # about 3 minutes, with complete copies of the running system
```

Every attack must do harm with protection off, and none with protection on. The simulated boiler decides that, not Faultline. Some tests click through the web app in a real browser. They need Chrome or Edge, and are skipped without one.

<!-- begin coverage -->
| Part of the code | Lines | run by the unit tests | by all tests |
| --- | ---: | ---: | ---: |
| Proxy: rules, decisions, response | 1,270 | 97 % | 99 % |
| Physics and forecast | 325 | 99 % | 100 % |
| Shared: Modbus, evidence chain, keys | 966 | 94 % | 99 % |
| Forensics | 513 | 94 % | 99 % |
| API | 1,728 | 95 % | 99 % |
| Operator screen | 169 | 85 % | 100 % |
| Boiler, gateway, PLC | 361 | 56 % | 99 % |
| Attacks | 257 | 59 % | 99 % |
| Start program and command line | 296 | 65 % | 96 % |
| **Together** | 5,885 | 90 % | 99 % |
<!-- end coverage -->

A line that runs is not a line that is checked, so read this only as "what was never tried".

## Commands

| Command | What it does |
| --- | --- |
| `python -m faultline up` | Start everything (the same as `start.cmd`) |
| `python -m faultline verify` | Check that no evidence was changed |
| `python -m faultline backup` | Save everything into one ZIP file, also while it runs |
| `python -m faultline restore FILE` | Put a backup back. The present data is kept beside it |
| `python -m faultline user NAME` | Give an account a new password, when nobody can log in |

If you use the virtual environment, write `.venv\Scripts\python` instead of `python`.

## Security and licence

See [SECURITY.md](SECURITY.md). It also lists known problems in the packages that Faultline uses. The licence is [MIT](LICENSE).
