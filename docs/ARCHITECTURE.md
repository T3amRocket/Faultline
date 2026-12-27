# How it is built

![The programs, their networks, and where the attacks begin](img/architecture.svg)

Faultline is seven programs. In a real plant each one would be its own machine. Here they all run on one computer, but each has its own address (`127.10.<zone>.<device>`), and they only talk over the network.

| Program | What it does | Folder |
| --- | --- | --- |
| Boiler | Simulates water, pressure and steam, ten times a second. Has its own safety device | `plant/` |
| Field gateway | Passes readings to the PLC. It can be "hacked" to change them | `gateway/` |
| PLC | Controls the valve and the burner. Believes everything it is told | `plc/` |
| **Faultline proxy** | Checks every message and every reading. This is the heart of the project | `faultline/` |
| Operator screen | Reads the PLC through Faultline and sends the operator's commands | `hmi/` |
| Attack lab | Runs the six attacks | `attacks/` |
| API and web app | Login, incidents, policy, reports. Everything you see in the browser | `api/`, `web/` |

Shared code (Modbus, register map, evidence chain) is in `common/`. The addresses and the allowed connections are in [`config/site.yaml`](../config/site.yaml), and the registers in [`config/registers.yaml`](../config/registers.yaml).

## The way of a command

Say an operator, or someone who has hacked the operator screen, sets the pressure to 16 bar. The boiler trips above 14.

1. The operator screen checks the login pass, and writes down who sent what.
2. It sends a normal Modbus message. It thinks it is talking to the PLC, but it reaches Faultline.
3. `common/modbus.py` reads the message strictly. Anything that does not add up closes the connection.
4. **Layer 1, rules** (`proxy/rules.py`): is this device allowed to write this register, with this value, this often? Here the answer is yes, because the screen is approved and 16 bar is a possible value.
5. **Layer 4, consequences** (`physics/consequence.py`): copy the state of the boiler, apply the command to the copy, and simulate five minutes. The copy trips after a few seconds, so the command is dangerous.
6. The event is sealed in the evidence chain. Then the screen gets a Modbus error, and the PLC never sees the command. A packet capture is saved, from two minutes before the alert to 30 seconds after it.

The forecast runs three times: with the steam demand as it is now, a bit higher and a bit lower. If the boiler trips at the present demand, the command is **blocked**. If it only trips when the demand changes, there is a **warning**.

Three cases need more than that:

- **Rescue.** When the boiler is heading for a trip anyway, Faultline must not stand in the way of someone who tries to help. So it compares two futures, one with the command and one without. The command may pass if it makes nothing worse. Every limit counts by itself: trouble with the water is no excuse for more pressure.
- **A forgotten valve.** With the feed valve on manual, every single command can be fine and the boiler still ends badly, because nobody watches the water. So Faultline also looks ahead when there is no command. If a trip is less than 90 seconds away, it puts the valve back on automatic (rule C-04).
- **Two commands.** Each can be safe alone, and dangerous together. So they are handled one at a time, from the check until the PLC has answered.

A burner stop skips all of this. It has its own connection to the PLC and waits for nobody. An older start that is still waiting is refused afterwards, so it cannot undo the stop.

## The way of a reading

1. The PLC gets readings from the gateway ten times a second. Faultline reads the PLC five times a second.
2. **Layer 3, physics** (`physics/estimator.py`): Faultline works out the water level from the flow meters. If more water goes in than steam comes out, the level must rise. If the sensor says something else for more than a second, the sensor is wrong.
3. **Recordings** (`physics/replay.py`): real readings are noisy, so the same four values rarely appear twice. In a recording they appear again and again, always after the same time.
4. **Layer 2, learned** (`physics/learning.py`): an Isolation Forest compares the last seconds with normal running. It only warns.

If no readings arrive for a while, for example while the PLC restarts, Faultline works out how far the level can have moved in that time. A level inside that range is believed, and one outside it still raises the alarm.

There are two estimators. The fast one catches sudden lies. The slow one catches patient ones, which would drag the fast one along.

## When readings cannot be trusted

```mermaid
stateDiagram-v2
    Normal --> LevelNotTrusted: sensor and flow meters disagree
    Normal --> NothingTrusted: recording or frozen readings
    LevelNotTrusted --> NothingTrusted: recording or frozen readings
    LevelNotTrusted --> SafeStop: nobody confirms for 2 minutes
    NothingTrusted --> SafeStop: at once
    LevelNotTrusted --> Normal: a person confirms
    SafeStop --> Normal: a person confirms
```

- **Level not trusted:** the PLC runs on Faultline's estimate. New commands are refused, because nobody can tell what they would do.
- **Safe stop:** Faultline stops the burner and closes the feed valve. Without fire no steam leaves the drum, so the water stays where it is. Then it reads back whether the PLC really did it, and otherwise tries again and raises an alarm.
- **The way back is always a person.** If Faultline went back by itself, an attacker could pause, wait and start again. And a "confirm" only works when the readings really agree again.

The estimate comes with a counter. If the counter stands still, Faultline is dead, and the PLC stops the burner by itself.

## All rules

An alert carries the number of the rule that noticed something. Other records have none, such as "Burner stopped for safety" or "The PLC does not answer".

"Refused" means that the sender gets a Modbus error and the PLC never sees the message. In monitor mode nothing is refused or changed, and the alert says what would have happened.

| Rule | When | What Faultline does |
| --- | --- | --- |
| R-01 | A message does not add up | Closes the connection, in every mode |
| R-02 | A function code that the policy does not allow | Refused |
| R-03 | A command from a device that is not approved | Refused |
| R-04 | A write to registers 1029 to 1031, which decide what the PLC believes | Refused |
| R-05 | A write to any other register that nobody may change | Refused |
| R-06 | A value outside the limits of the policy | Refused |
| R-07 | A device that is not approved reads the PLC | Warns |
| R-08 | Many addresses, function codes or refusals within ten seconds: a scan | Warns |
| R-09 | More than ten commands within ten seconds | Refused, but a burner stop still works |
| R-10 | A device connects for the first time | Makes a note, and warns if it is not approved |
| M-01 | The last seconds do not look like normal running | Warns |
| P-01 | The level does not fit the flow meters | Lets the PLC run on the estimate |
| P-02 | Readings are exact copies of older ones | Safe stop |
| P-03 | Readings do not change at all | Safe stop |
| C-01 | The command would trip the boiler | Refused |
| C-02 | The command would trip the boiler if the steam demand changed a little | Warns, and lets it pass |
| C-03 | A command like C-01, but one person asked for it and another one approved it | Lets it pass once |
| C-04 | The feed valve was left on manual, and the boiler would trip within 90 seconds | Puts the valve back on automatic |
| S-01 | A command while the readings are not trusted | Refused |
| S-02 | A command while the PLC gives no fresh readings | Refused |
| S-03 | A command that is older than a burner stop | Refused, in every mode |
| F-01 | The check of a command crashed or took more than 200 ms | Refused |

## When something breaks

| What breaks | What happens | Test |
| --- | --- | --- |
| Web app or database | Faultline goes on checking and writes events to its own files. An operator who is logged in can still stop the burner. Later the API reads what it missed | `test_failures.WithoutTheWebApp` |
| Faultline | The PLC stops the burner if it was running on the estimate. After a restart the incident is still open | `test_failures.WithoutFaultline` |
| A check crashes or takes more than 200 ms | The command is refused. Readings and the burner stop pass | `test_engine` |
| PLC | An alarm on every screen. After two seconds without a command, the valve and the burner close by themselves. The PLC comes back with the burner off | `test_failures.WithoutThePlc` |
| Gateway | The PLC stops the burner after one second without readings. That order cannot get through either, but again the valve and the burner close by themselves | `test_failures.WithoutTheGateway` |
| Power fails while a record is written | The half line is set aside, and the chain goes on after the last whole record | `test_chain` |
| The evidence cannot be written, because the disk is full or another program holds the file | Protection and the burner stop go on. The records wait in memory, and are written later with their real times. Every page says so | `test_failures.LockedEvidence` |

The start program restarts whatever crashes.

## Replaying an incident

Faultline saves the packets from two minutes before an alert until 30 seconds after the last one. In the web app, "Forensics" feeds them into a fresh copy of the engine (`forensics/replay.py`). It gets the packets, but not the alerts, and has to raise the same alarms by itself.

Some things are not in the packets:

- **What people decided.** Changes of the mode, resets and confirmations come from the sealed records.
- **How things stood when the capture began.** An earlier incident may still have been going on. This comes from the sealed records too: each one says in which state Faultline was.
- **Overrides, the learned layer, and a lie that began before the capture.** These are missing, so a replay can differ. The page then says so. An example is a lie so slow that it takes longer than two minutes to notice.

One thing is in the packets that should not be: Faultline's own reaction. When it switches the PLC to its estimate, that would give away the answer. So the replay does not look at that switch.

## Who is logged in

After a login, the API signs a small pass with the name and the roles. The operator screen and the truth view check the signature by themselves. So an operator can stop the burner even when the API and the database are down.

A pass is valid for ten minutes and is renewed while the page is open. If the API is down for longer, an open page goes on showing the plant, and the old pass can still stop the burner, for twelve hours. It can do nothing else. When a session ends early, by a logout, a new password or a changed account, it goes on a list that everyone who checks passes reads (`common/passes.py`). Open live connections end within a second.

## Who may know what

- **Faultline never sees the real boiler values.** The truth view gets them on a separate line, and only for the demo. A test checks that no Faultline code imports the simulation, and another one tries it over the network.
- **Faultline's boiler numbers are wrong on purpose.** The simulated boiler differs by 5 to 10 % in every number that matters. If both sides matched, the results would look great and prove nothing.
- **Faultline does not need the web app.** It works without the API and the database.

## Where things are kept

Everything the running system writes is in `data/`, which git ignores.

| Place | Content |
| --- | --- |
| `data/evidence/proxy`, `hmi`, `api` | One evidence chain per writer, as text files, plus the signed checkpoints |
| `data/evidence/captures` | Packet captures for Wireshark |
| `data/faultline.db` | SQLite: accounts, incidents, notes, policies, chart data. Events are copied here from the evidence files, never the other way round. The full check compares every copy with its original |
| `data/policy` | The policy, mode and device list that the proxy uses |
| `data/keys` | Signing keys and the token between the programs |
| `data/ended-sessions.json` | Sessions that ended early, only as fingerprints |
| `data/logs` | One log per program |

## Ways out to other systems

All of them only go out. There is no code that receives anything, so nobody can control the plant from a chat.

| Way | What it carries | Where to switch it on |
| --- | --- | --- |
| Telegram, webhook | New incidents, and those that became more serious or were escalated | Settings, admin only |
| Syslog | Every record, as JSON, for a SIEM | Settings, admin only |
| JSON lines | All records of the last 30 days, as a file | Button in Forensics, analyst only |
| `/api/v1/metrics` | Numbers for monitoring, in the format of Prometheus | Always there, for whoever may read the audit log. There are no access keys for programs yet |

## Engine and network are separate

`proxy/engine.py`, the PLC, the gateway and the boiler contain no network code and never look at the clock. Someone tells them the time. So the experiments can run the same code in fast-forward: a day of normal running takes a few seconds, and nothing had to be copied or simplified for it.

## The web app

Plain JavaScript modules, one file per screen in `web/js/screens/`. The browser gets no secrets, and what it hides is only a courtesy: every right is checked on the server.

- `live.js` keeps the three live connections (web app, operator screen, truth view) and notices when one goes silent.
- `dom.js` builds pages from text, never from HTML, so a message cannot smuggle in code. It redraws only what changed. Otherwise a list would jump while someone reads it.
- `chart.js` draws the charts. Where there was no reading there is a gap, never a straight line.
