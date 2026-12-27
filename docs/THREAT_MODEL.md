# Threat model

What Faultline protects, who attacks it, what stops them, and what still gets through.

The boiler, the network and the attacks are simulated. Faultline is a study project. It is not made for real equipment.

## What is worth protecting

1. **The boiler.** The burner must never run with too little water or too much pressure.
2. **The truth about what happened.** An investigator must be able to see whether the evidence was changed.
3. **The controls.** Who may send commands, change the policy, or switch protection off.

## Who attacks

| Attacker | What they can do | Attacks |
| --- | --- | --- |
| Someone on the operator network, for example with a laptop | Send any message to Faultline, from their own address | A2, A4 |
| Someone who controls the operator screen | Send valid commands from the approved address | A3, A6 |
| Someone who controls the field gateway | Show the PLC any reading they like | A1, A2, A5 |
| Someone with an account, careless or dishonest | Use the rights of their role | |
| A website that is open in the same browser | Send requests to this computer | |

**Not covered:** someone who controls the computer that Faultline runs on, someone who changes the program inside the PLC, and someone with a wrench at the boiler.

## What stops them

| Threat | What Faultline does | What is left |
| --- | --- | --- |
| Commands from an unknown device | Refuses them (R-03). Only the approved screen may write | Modbus has no login, so "approved" means "comes from this address" |
| Broken or strange messages | Reads them strictly, closes the connection (R-01), allows four function codes (R-02) | |
| A valid but dangerous command | Simulates the next five minutes and blocks it if the boiler would trip (C-01) | The simulation is not exact. See the [measured errors](RESULTS.md#4-is-the-consequence-engine-right) |
| Many small steps towards a limit, each of them harmless | Stops 2 % of water and 0.3 bar before the real limits. That close, nothing may get worse | |
| Leaving the feed valve on manual, and letting time do the rest | Looks ahead without any command too, and puts the valve back on automatic before a trip (C-04) | |
| A false level reading | Compares it with the flow meters. The PLC then runs on Faultline's estimate (P-01) | Very slow lies, see below |
| A recording instead of live readings | Looks for exact repeats with the same delay (P-02), and for readings that never change (P-03) | A recording with fresh noise added, see below |
| Tricking the PLC with a false estimate | Only Faultline may write registers 1029 to 1031 (R-04) | |
| Flooding Faultline with messages | Limits connections and commands. Whoever is refused again and again has to wait longer and longer, up to one second per message. Some connections are kept free for the approved screen. A burner stop has its own line and never waits | A flood still slows readings down a little, see [speed](RESULTS.md#6-speed) |
| Filling the disk | Captures stop when one gigabyte is left. Records wait in memory while the disk cannot be written. Repeated refusals on the web page are only counted | After 10,000 waiting records, new ones are lost. Faultline writes down how many |
| Making a check crash or hang | After 200 ms without an answer the command is refused (F-01). Readings and the burner stop pass | |
| Killing Faultline | If the PLC was running on the estimate, it notices within about two seconds and stops the burner. After a restart, Faultline still treats the incident as open | While Faultline is down, nobody reaches the PLC over the network, not even to stop the burner. The stop button at the boiler is needed then |
| Guessing passwords | Argon2id, a growing wait after five mistakes, optional two-factor codes | Someone who knows a username can make that person wait up to five minutes. Whoever is logged in already can go on working and can stop the burner |
| Using a stolen copy of a login | Sessions end at a logout, a new password or a changed account, at once and in every program | Until then, the copy works. Any program on this computer that the same browser visits at `127.0.0.1` gets the cookies too |
| Another website using your login | Checks the Origin and Host headers and a secret token, and uses strict cookies | |
| Hidden code in names or messages | The web app never turns text into HTML, and the browser may only run our own files | |
| One person changing the policy alone | A second person must approve it. The server and the database both check that | One person who holds two accounts. An admin can create one, or reset somebody's password. Both are in the audit log |
| Switching protection off | Only an admin can lower it. An engineer can only raise it. A reason is needed. Every page shows a warning for as long as it is off | One admin alone can do it |
| A quiet change to old records | Hash chain and signatures. `python -m faultline verify` names the first broken record | See "Evidence" below |
| A quiet change to the database | The full check compares every copied record with the evidence files | Incident titles, status and notes are grouped in the database for convenience. Only the records behind them are sealed |

## What gets through

These gaps are known. The first one is [measured](RESULTS.md#3-what-gets-through).

1. **A very slow lie.** If the false level grows by less than about 0.02 % per second, Faultline does not notice, and the boiler trips on low water after half an hour or more. A badly calibrated flow meter looks exactly the same, so a stricter check would raise false alarms all day.
2. **A consistent lie.** Whoever controls the gateway controls *all* readings. If the invented values fit together, no check that only looks at them can tell. The same is true for a recording with some noise added, or one that is longer than ten minutes and played once.
3. **A command from the approved screen that is safe by itself.** An attacker who controls the screen can move the setpoints within safe limits, and can stop the burner.
4. **Stopping the plant.** False readings make Faultline stop the burner after two minutes. That is on purpose: a boiler that stands still is better than one that runs dry. But it also means that an attacker can cause lost production.
5. **Orders that are changed on the way to the boiler.** The PLC's orders to the valve and the burner go through the gateway too. The attacker in this demo only changes readings. A real one could also keep the burner on after a stop, and show readings that fit. Only a safety device at the boiler itself helps then, one that needs no network.

**What would help in a real plant:** a second level measurement that does not go through the same gateway. Against consistent lies, small random valve movements would help too: the readings must answer to them, and a recording cannot.

## Evidence: tamper-evident, not tamper-proof

Every record contains the hash of the one before it. Every 50 records or 60 seconds, the newest hash is signed. So changing, removing or reordering old records shows.

Someone with **full control of this computer** can still:

- **Write a new history.** The signing keys are on the same disk. With them, a false chain can be built that looks correct.
- **Delete everything.** That is obvious, but the content is gone.
- **Cut off the newest records** (at most 50) before they are signed. The database remembers the newest record, so this only works if both are changed.
- **Put an old backup back.** Faultline seals a record about it, with the ends of the chains that were replaced. Someone with the keys could remove that as well.

What helps is a copy somewhere else. Syslog can send every record to another machine as soon as it is written, and an exported evidence package can be checked without Faultline.

**A forged package.** Anyone can build a package that adds up, with keys of their own. Then only the fingerprints of the keys are different. So the check prints them, and you have to compare them with a source that you trust. The same goes for the `verify.py` inside a package: whoever forges the package can also forge that program. If you do not trust the sender, run `forensics/verify_package.py` from this repository on the unpacked folder.

Two more limits:

- **Who gave a command?** Modbus does not carry names. The operator screen writes down who was logged in, in its own chain. A hacked screen can leave that out. An investigator sees exactly this: a command at the proxy without a person at the screen.
- **Packet captures** are written by Faultline from the bytes it passed on. They show what Faultline handled, not everything that was on the network.

## What is only simulated

- **Network zones.** Each device has its own address inside this computer (`127.10.x.x`), and each service refuses callers that the [site map](../config/site.yaml) does not allow. Tests try this on real sockets. But any other program on this computer could use the same addresses. In a real plant, firewalls and separate networks have to do this job.
- **Separate machines.** All services run as the same user. If one of them were really hacked, it could read the files of the others.
- **Encryption.** The web app uses plain HTTP, because its traffic never leaves this computer. On any other host it would need TLS.
