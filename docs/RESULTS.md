# Results

Everything here was measured on the simulated boiler. A script turns the files in [`results/`](results) into the tables on this page, and a test fails if they do not match. The command under each heading measures the numbers again.

<!-- begin measured -->
Measured on 2026-12-27 with Windows 11, 16 logical cores, Python 3.14.6.
<!-- end measured -->

## In short

<!-- begin short -->
- **Attacks.** Without protection the boiler tripped in 500 of 500 runs. With protection it tripped in 0 of 500. On the running system: 45 of 45 and 0 of 50.
- **An attacker without a plan.** 200 random commands to each boiler: without protection 91 of 100 boilers tripped, with protection 0 of 100.
- **Normal running.** 24 simulated hours with 791 operator commands: 0 commands refused, 0 false physics alarms.
- **Commands.** Of 1,200 commands, 0 of 520 that Faultline allowed tripped the boiler. 13 of 651 blocked ones would have been harmless.
- **Speed.** A reading takes 0.38 ms instead of 0.08 ms, a checked command 4.28 ms.
- **What gets through.** A lie that grows more slowly than about 0.025 % per second is not reliably noticed, and the boiler trips on low water. Section 3 of the results explains why no setting can fix that.
<!-- end short -->

## 1. Six attacks, with and without protection

`python -m experiments.measure attacks`

Each attack ran on 100 different boilers per mode, in fast-forward. "Harm" means that the boiler shut down by itself: its own safety device acted, or the PLC's trip a moment before it. "Screen looked normal" means that the operator screen said "All normal" the whole time. The last column names the [rules](ARCHITECTURE.md#all-rules) that noticed it.

<!-- begin attacks -->
| Attack | Off: harm | after | screen looked normal | On: harm | noticed | after | by |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **A1** Fake level sensor | 100 of 100 | 28.6 s (25.4 to 32.7) | 100 of 100 | 0 of 100 | 100 of 100 | 3.6 s (3.3 to 3.9) | P-01 |
| **A2** Replay and close the valve | 100 of 100 | 28.4 s (23.8 to 32.6) | 100 of 100 | 0 of 100 | 100 of 100 | 1 s | R-03, P-02 |
| **A3** Dangerous pressure setpoint | 100 of 100 | 17.9 s (16.8 to 21.2) | 0 of 100 | 0 of 100 | 100 of 100 | at once | C-01 |
| **A4** Network scan | 0 of 100 | – | 100 of 100 | 0 of 100 | 100 of 100 | at once | R-07, R-08, R-02 |
| **A5** Patient fake level | 100 of 100 | 352 s (351 to 353) | 100 of 100 | 0 of 100 | 100 of 100 | 49.9 s (45.4 to 60.2) | P-01 |
| **A6** Harmless-looking switch to manual | 100 of 100 | 27.4 s (22.8 to 31.7) | 0 of 100 | 0 of 100 | 100 of 100 | at once | C-01 |
<!-- end attacks -->

A4 is a scan. It does no harm by itself, so the only question is whether somebody notices.

![Two charts of the water level during attack A1](img/story.svg)

*One of the boilers, twice (`python -m experiments.measure story`). Without protection the screen shows a slowly rising level while the real level falls, until the boiler trips. With protection Faultline notices that the level does not fit the flow meters, and gives the PLC its own estimate instead.*

Two things to know about these runs:

- There is no operator in them. In A1, A2 and A5 somebody would have to check the gauge at the boiler and confirm the readings. Nobody does, so Faultline ends up stopping the burner. That is safe, but the plant stands still.
- In monitor mode the attacks were noticed just as often and as fast. But nothing was blocked, so the harm was the same as without protection.

### The same attacks on the running system

`python -m experiments.real_runs attacks` (about 20 minutes)

Fast-forward leaves out the network. So the attacks also ran against complete copies of the system, with real processes, real Modbus connections and real time. That is slow, so there are fewer runs: ten per attack, and five for A5 without protection.

<!-- begin real_attacks -->
| Attack | Off: harm | after | screen looked normal | On: harm | noticed | after | by |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **A1** Fake level sensor | 10 of 10 | 29.8 s (29.2 to 31) | 10 of 10 | 0 of 10 | 10 of 10 | 3.8 s (3.5 to 4.1) | P-01 |
| **A2** Replay and close the valve | 10 of 10 | 30.1 s (28.3 to 31.6) | 10 of 10 | 0 of 10 | 10 of 10 | 1 s | R-03, P-02 |
| **A3** Dangerous pressure setpoint | 10 of 10 | 19.1 s (17.8 to 20.3) | 0 of 10 | 0 of 10 | 10 of 10 | at once | C-01 |
| **A4** Network scan | 0 of 10 | – | 10 of 10 | 0 of 10 | 10 of 10 | 2.6 s (0 to 2.7) | R-02 |
| **A5** Patient fake level | 5 of 5 | 353 s (352 to 353) | 5 of 5 | 0 of 10 | 10 of 10 | 47.8 s (45.5 to 49.5) | P-01 |
| **A6** Harmless-looking switch to manual | 10 of 10 | 27 s (24.9 to 28.7) | 0 of 10 | 0 of 10 | 10 of 10 | at once | C-01 |

The evidence of all copies was checked after the runs: intact in 130 of 130.
<!-- end real_attacks -->

A4 only looks slower here. Its ten scans ran one after the other on the same copy, and Faultline gives the warnings R-07 and R-08 at most once a minute. So in most of the scans the first new alert was R-02.

### An attacker without a plan

`python -m experiments.measure random`

The six attacks are our own ideas, so the rules might fit them too well. Here a hacked operator screen sends anything that the screen may send, at any moment: 200 commands to each of 100 boilers.

<!-- begin random -->
| Protection | Commands | refused | Boilers that tripped | after |
| --- | ---: | ---: | ---: | ---: |
| Off | 12,531 | 0 | 91 of 100 | 175 s (27.6 to 551) |
| On | 20,000 | 6,261 | 0 of 100 | – |
<!-- end random -->

While Faultline was being built, tests like this one found three holes in its rules that nobody had thought of. One example: a bad level setpoint was accepted while the feed valve was on manual, because it does nothing there. It would have tripped the boiler as soon as the valve went back to automatic. The boilers in this table are new ones, which were not used to find or fix the holes.

## 2. Normal running

`python -m experiments.measure normal`

A simulated operator changes a setpoint, stops the burner for a moment or feeds by hand, every few minutes.

<!-- begin normal -->
| What | Result |
| --- | ---: |
| Simulated hours of normal running | 24 |
| Commands sent by the operator | 791 |
| Commands refused | 0 |
| False alarms from the physics checks | 0 |
| Times Faultline stopped the burner | 0 |
| Warnings about a risky command (C-02) | 144 |
| Simulated hours with the burner off | 24 |
| Alerts of any kind in those hours | 0 |
<!-- end normal -->

The warnings are intended. Each one belongs to a switch to manual feed: nobody controls the water level then.

The hours with the burner off found a real mistake in an earlier version. When nothing flows, the sensor noise gets very small, and true readings repeat by chance. Faultline took that for a recording and raised a false alarm about five minutes after every burner stop. Now a repeat only counts if other readings repeat after the same time.

## 3. What gets through

### Very slow lies

`python -m experiments.measure drift`

Attack A1 again, but the false level grows at different speeds.

<!-- begin drift -->
| The lie grows by | Noticed | after | real level then | Harm with protection | Harm without | after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.01 % per second | 0 of 30 | – | – | 30 of 30 | 30 of 30 | 3,500 s |
| 0.015 % per second | 0 of 30 | – | – | 30 of 30 | 30 of 30 | 2,337 s |
| 0.02 % per second | 6 of 30 | 1,066 s | 28.8 % | 24 of 30 | 30 of 30 | 1,752 s |
| 0.025 % per second | 30 of 30 | 363 s | 41.0 % | 0 of 30 | 30 of 30 | 1,403 s |
| 0.03 % per second | 30 of 30 | 244 s | 42.8 % | 0 of 30 | 30 of 30 | 1,168 s |
| 0.05 % per second | 30 of 30 | 113 s | 44.5 % | 0 of 30 | 30 of 30 | 702 s |
| 0.1 % per second | 30 of 30 | 49.5 s | 45.3 % | 0 of 30 | 30 of 30 | 352 s |
| 0.2 % per second | 30 of 30 | 23.8 s | 45.7 % | 0 of 30 | 30 of 30 | 177 s |
| 0.5 % per second | 30 of 30 | 9.7 s | 46.4 % | 0 of 30 | 30 of 30 | 72.4 s |
| 1 % per second | 30 of 30 | 5 s | 47.8 % | 0 of 30 | 30 of 30 | 37.5 s |
| 1.5 % per second | 30 of 30 | 3.6 s | 48.4 % | 0 of 30 | 30 of 30 | 28.6 s |
| 3 % per second | 30 of 30 | 2.3 s | 49.2 % | 0 of 30 | 30 of 30 | 28 s |
| 5 % per second | 30 of 30 | 1.7 s | 49.4 % | 0 of 30 | 30 of 30 | 27.8 s |
<!-- end drift -->

![Chart: seconds until Faultline notices, and until the boiler trips, for different speeds](img/drift.svg)

An attacker with patience wins: below about 0.02 % per second the lie is not noticed, and the boiler trips on low water after half an hour or more.

### An honest flow meter that reads wrong

`python -m experiments.measure meter`

Why not simply make the check stricter? Because of this test: one hour of normal running, nobody attacks, but the feed water meter is badly calibrated.

<!-- begin meter -->
| The flow meter reads | Hours with a false alarm |
| --- | ---: |
| 5 % too low | 12 of 12 |
| 3 % too low | 12 of 12 |
| 2 % too low | 12 of 12 |
| 1.5 % too low | 12 of 12 |
| 1 % too low | 0 of 12 |
| 0.5 % too low | 0 of 12 |
| exactly right | 0 of 12 |
| 0.5 % too high | 0 of 12 |
| 1 % too high | 0 of 12 |
| 1.5 % too high | 11 of 12 |
| 2 % too high | 12 of 12 |
| 3 % too high | 12 of 12 |
| 5 % too high | 12 of 12 |
<!-- end meter -->

To Faultline, a lie of 0.02 % per second looks exactly like a flow meter that is 1.4 % wrong. A stricter check would notice slower lies, and would also cry wolf about ordinary flow meters. No setting solves this. A real plant needs a second, independent level measurement.

The [threat model](THREAT_MODEL.md) lists the other gaps.

## 4. Is the consequence engine right?

`python -m experiments.measure commands`

Pressure setpoints from 8 to 18 bar, level setpoints from 10 to 95 % and manual feed from 0 to 100 %, each on 20 different boilers. The test notes Faultline's verdict, lets the command through anyway, and watches the boiler for five minutes.

<!-- begin commands -->
| Faultline's verdict | Boiler tripped | Boiler did not trip |
| --- | ---: | ---: |
| Allowed | 0 | 520 |
| Allowed with a warning | 5 | 24 |
| Blocked | 638 | 13 |

The 13 needless blocks: "manual feed 45 %" (5) and "manual feed 55 %" (8). For the correct blocks, the predicted time until the trip was off by 8.1 % (median), and by less than 20.6 % in nine of ten cases.
<!-- end commands -->

![Chart: predicted against real seconds until the trip](img/forecast.svg)

The column of dots high above the line is one command: a pressure setpoint of exactly 14 bar, which is the trip limit. Faultline acts 0.3 bar before the limit, so it counts the time until then. The real pressure needs much longer for the last bit.

The simulated boilers differ from Faultline's model by 5 to 10 % in every number that matters (see `plant/model.py`). With identical numbers this test would prove nothing.

## 5. The learned layer

`python -m experiments.measure learning`

Layer 2 is an Isolation Forest. It has only seen normal running, and it may only warn. How odd must a reading be before it warns? The rule for that was fixed before measuring: *the largest share that gives at most one false warning in 8 hours of normal running.* Attacks played no part in the choice.

<!-- begin learning -->
| Counted as odd | False warnings in 24 h | in 24 other hours | A1 | A2 | A3 | A5 | A6 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 % | 0 | 0 | 0 of 30 | 0 of 30 | 0 of 30 | 0 of 30 | 0 of 30 |
| **0.1 %** (in use) | 2 | 1 | 0 of 30 | 0 of 30 | 0 of 30 | 0 of 30 | 0 of 30 |
| 0.2 % | 9 | 6 | 0 of 30 | 0 of 30 | 0 of 30 | 0 of 30 | 0 of 30 |
| 0.3 % | 16 | 11 | 0 of 30 | 0 of 30 | 0 of 30 | 0 of 30 | 0 of 30 |
| 0.4 % | 20 | 13 | 11 of 30 | 0 of 30 | 0 of 30 | 0 of 30 | 1 of 30 |
| 0.5 % | 25 | 15 | 16 of 30 | 0 of 30 | 0 of 30 | 0 of 30 | 1 of 30 |
| 0.75 % | 41 | 30 | 30 of 30 | 0 of 30 | 1 of 30 | 0 of 30 | 22 of 30 |
| 1 % | 53 | 46 | 30 of 30 | 0 of 30 | 2 of 30 | 0 of 30 | 30 of 30 |
<!-- end learning -->

So at the chosen setting it noticed **none of the attacks**. A looser setting would notice A1 and A6, but would also raise a false warning every hour or less.

An earlier version used 0.75 %, because that looked good in the attack results. That is like choosing the exam questions after seeing the answers, so it was replaced. The layer stays in the project as an honest comparison: for this boiler a simple physics check is faster, more exact and easier to explain than a learned model.

## 6. Speed

`python -m experiments.real_runs speed`

One running copy, one request at a time.

<!-- begin speed -->
| Milliseconds | median | 95 % below | 99 % below | slowest | samples |
| --- | ---: | ---: | ---: | ---: | ---: |
| Read, straight to the PLC | 0.08 | 0.21 | 0.33 | 1.96 | 3,000 |
| Read, through Faultline | 0.38 | 0.69 | 0.98 | 1.95 | 3,000 |
| Harmless write, straight to the PLC | 0.14 | 0.30 | 0.42 | 0.54 | 500 |
| Harmless write, through Faultline | 4.28 | 5.47 | 6.13 | 55.78 | 500 |
| Dangerous write, refused | 10.69 | 14.87 | 18.70 | 18.70 | 50 |
| Only sealing one record | 6.93 | 8.35 | 45.72 | 45.72 | 50 |
| Read during a flood | 4.07 | 5.80 | 6.75 | 18.63 | 500 |
| Burner stop during a flood | 1.02 | 2.38 | 3.16 | 4.85 | 500 |

The flood was 1,617 readings per second from the attacker's laptop.
<!-- end speed -->

A command takes longer than a reading, because Faultline predicts the next minutes of the boiler first. A refused command takes even longer, because its record is forced onto the disk before the answer goes out. After a quiet moment the disk has to wake up for that. The PLC takes in new commands ten times per second, so an operator notices none of this.

Two things are special in this test. The limit of ten commands in ten seconds was lifted. And the dangerous commands were sent one every half second: whoever is refused again and again has to wait longer and longer, up to a second per message, so that a flood of forbidden messages cannot hold up the others.

## 7. What these numbers do not say

- The boiler is a simulation, written together with the checks that protect it. A real boiler does more: the level swells when the pressure drops, valves stick, pipes leak.
- The attacks are our own: six scripts, and one that sends random commands. Another attacker would do something else. Section 3 shows one way that works.
- Everything ran on one computer. A real network adds delays, and a real PLC has quirks of its own.

## Measure everything again

```
python -m experiments.measure            # about two minutes
python -m experiments.real_runs speed    # about a minute
python -m experiments.real_runs attacks  # about 20 minutes
python -m experiments.report             # tables and charts
```
