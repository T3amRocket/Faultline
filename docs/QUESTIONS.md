# Questions people ask

Short answers, with the place in the code where you can see it.

### What is this, in one sentence?

A checkpoint between the operator screen and the controller of a (simulated) boiler. It asks whether a message is allowed, whether the readings can be true, and what a command would do. It keeps evidence that shows later changes.

### Why does nobody notice the attack without it?

The controller (PLC) and the operator both see the same readings. If the gateway lies, both are wrong in the same way. In attack A1 the PLC sees a rising water level and closes the valve. The screen shows the same rising level, so everything looks fine until the boiler trips.

### How does Faultline know that a reading is false?

It works out the level from the flow meters: if more water goes in than steam comes out, the level must rise. If the sensor tells another story for more than a second, somebody is lying. See `physics/estimator.py`, one page of code.

### Can the attacker not fake the flow meters as well?

Yes, and then this check is blind. Whoever controls the gateway controls all readings. A plain recording is still noticed, because real noise never repeats. Well-made false values are not. The [threat model](THREAT_MODEL.md#what-gets-through) says what would help.

### Why not simply set a maximum pressure?

You should do that too. But "switch the feed to manual" is harmless when the valve is open, and trips the boiler when the stored valve position is 0 %. Only a prediction from the present state can tell the difference. That is attack A6, and `physics/consequence.py`.

### Why does the burner stop skip every check?

Because it is the safe direction. A safety system that can block an emergency stop is dangerous itself. An attacker can use this to stop the plant. That costs production, but not the boiler.

### Can the burner stop be abused?

Yes, by someone who controls the operator screen. They can stop the boiler, and that costs money. That was accepted on purpose. What they cannot do is undo a stop: if an older "start" is still on its way, it is refused.

### What if Faultline crashes or is too slow?

- A check that takes more than 200 ms counts as "no", so the command is refused. Readings and the burner stop pass.
- If the whole program dies while the PLC runs on its estimate, the PLC sees that the counter stands still and stops the burner.
- After a restart, an open incident is still open.

### What does the evidence chain prove, and what not?

Every record holds the hash of the one before, and the newest hash is signed now and then. If someone edits an old record, `python -m faultline verify` names it. But someone who controls the whole computer also has the signing keys and could write a new history. So it is tamper-evident, not tamper-proof.

### What does the replay of an incident prove?

That the alerts follow from the packets. A fresh copy of the engine gets the captured messages but not the alerts, and has to raise the same alarms. It does not prove that the packets are real, because Faultline writes them itself. Changes that were made later show up through the hash in the evidence chain.

At first this failed in two cases, while all tests were green:

- **The replay was a moment late.** Faultline's reaction is in the packets too: it switches the PLC to its estimate. The replay saw that switch first, took it for a restart, and never raised its own alarm. This happened in 3 of 22 random attacks. A picture for the README showed it.
- **The patient attack A5.** The capture began 30 seconds before the alert, in the middle of the lie. A replay that starts there takes the lie for the truth. Now a capture reaches two minutes back.

Since then, `tests/unit/test_replay.py` compares both on more than 40 random incidents.

### How do you know that the tests mean anything?

- Every attack must do harm with protection off. If it does not, the test fails.
- The simulated boiler decides about harm, not Faultline.
- The boiler's real numbers differ by 5 to 10 % from what Faultline believes.
- For the serious bugs that were fixed there is a test that fails on the old code.
- Besides our own six attacks, random commands are sent to 100 boilers. Nobody could tune the rules to those.

### Why is there machine learning in it if it notices nothing?

To compare. The rule for its setting was fixed before looking at any attack: at most one false warning in eight hours. At that setting it noticed none of the attacks, while the physics check noticed all of them. A looser setting would have looked better in the table, but it would raise a false warning every hour or less. See the [results](RESULTS.md#5-the-learned-layer).

### What is test coverage good for?

Not as a grade: a line that runs is not a line that is checked. But the list of lines that *no test had ever run* is worth reading. It led to these:

- **When the gateway died, the screen said "Burner stopped", and the real burner went on.** The order to stop goes through the gateway too. Now the valve and the burner close by themselves after two seconds without a command, as real ones do.
- **The replay of a network scan showed no alarm.** It only looked at commands.
- **With a full disk, a new policy could be half saved.** The web app said "not saved", and after a restart it was active anyway.

### Which bug taught you the most?

A false alarm about five minutes after every burner stop. When nothing flows, the noise in the readings gets very small, so true readings repeat by chance, and Faultline thought it was a recording. The unit tests never saw it, because they were too short. It only showed when a whole day with the burner off was measured. Now a repeat counts only if other readings repeat after the same time.

### What did the reviews find?

Three AI reviewers got the task to break it: one the engine, one the API and the evidence, one the web app. The most useful finds:

- **Close to the limit, everything was allowed.** See "Compare two futures" in the [decisions](DECISIONS.md#10-compare-two-futures-not-one).
- **After a safe stop, the drum could overfill.** The PLC went on filling, because it still believed the false level.
- **The first burner stop after a restart got lost.** The old connection was dead, and nobody had noticed. Now it is sent again at once.
- **A flood of refused messages delayed the burner stop.** Each refusal costs a sealed record. Now whoever is refused again and again has to wait.
- **A forged evidence package passed the check**, because nobody looked for files that were added.

For each of these there is a test now that fails on the old code. After that, a script that sent random commands found three more holes in the rules, see the [results](RESULTS.md#an-attacker-without-a-plan).

### What would you change for a real plant?

- A second level sensor that does not go through the same gateway.
- Real network separation and a signed way to say who sends a command. Modbus has neither.
- A model of that boiler, tuned with its own data.
- Monitor mode for months first. It only reports what it would have done.
