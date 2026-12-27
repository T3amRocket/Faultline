# Decisions

What was decided, why, and what it costs.

## 1. No Docker

**Decision.** All programs run directly on Windows. Each device gets its own address inside this computer, such as `127.10.2.10`, and each program refuses callers that the site map does not allow.

**Why.** Docker was not installed, and the project should start with one command and no large downloads. Addresses that begin with 127 never leave the computer, so an attack script cannot hit a real machine by mistake.

**Price.** The network zones are checked by our own code, not by the operating system. Docker networks would be stronger. The [threat model](THREAT_MODEL.md#what-is-only-simulated) says so too.

## 2. SQLite instead of PostgreSQL

**Decision.** One database file, and plain SQL.

**Why.** Nothing to install, and one program is the only one that writes. The important data does not depend on the database at all: events go to the evidence files first and are copied into the database afterwards.

**Price.** Only one API process can run. For several sites or many users, PostgreSQL would be the right choice.

## 3. Plain JavaScript instead of React

**Decision.** The web app is JavaScript modules, HTML and CSS, without a build step.

**Why.** Node was not installed. The browser loads exactly the files that are in the repository, so there is no hidden step between the code and the page. That also allows a strict security policy: no inline scripts, nothing from other servers.

**Price.** No type checks in the web app, and a small helper file (`dom.js`) does some of what React would do. Tests check that every import exists and that every request has a route.

## 4. Our own Modbus code

**Decision.** About 300 lines in `common/modbus.py` instead of the `pymodbus` library.

**Why.** Faultline must decide about every byte *before* it is passed on. A strict parser that rejects anything unusual is the first line of defence, and it is short enough to explain.

**Price.** It supports only what this project needs: Modbus/TCP and the common read and write functions. Tests feed it random bytes and compare known messages byte by byte.

## 5. The engine has no network code

**Decision.** Rules, estimators, forecast and response are plain objects. They get messages and the current time, and return what to do.

**Why.** The experiments run a day of plant time in a few seconds, with exactly the code that runs live. Tests need no waiting.

**Price.** A thin layer around it (`server.py`) must get the order right. Real mistakes were found there. A reading that was still on its way could bring back old values, and so undo a confirmation or hide the first of two commands. Now readings and commands take turns, and only a burner stop never waits.

## 6. Two estimators, and a limit that grows

**Decision.** One estimator follows the sensor quickly, one slowly. The allowed gap is 4 % plus a tenth of the movement that the flow meters report.

**Why.** A fast estimator is dragged along by a patient attacker. A slow one alone would be too slow for sudden lies. And if the level really moves a lot, small errors in our boiler numbers add up, which is not an attack.

**Price.** Very slow lies still get through. The [results](RESULTS.md#3-what-gets-through) show how slow.

## 7. One evidence chain per program

**Decision.** The proxy, the operator screen and the API each write their own chain, with their own signing key.

**Why.** An event is sealed at the moment it happens, even if the database is down. Nobody has to wait for anybody else. And if the operator screen is hacked, a command without a matching entry in its chain stands out.

**Price.** An investigator has to look at three chains. The incident view and the report put them together.

Every record is forced onto the disk before the answer goes out, so a power cut cannot lose it. That costs about a millisecond while the disk is busy, and more after a quiet moment, when the disk has to wake up first (see the [measurements](RESULTS.md#6-speed)). The whole proxy waits during that time.

## 8. The learned layer only warns

**Decision.** The Isolation Forest can raise a warning, but it cannot block a command or stop the burner.

**Why.** It cannot explain itself. Nobody should have to accept "the model said so" when a boiler stops.

**Price.** At the setting that was chosen it notices none of our attacks. It stays in as an honest comparison, see the [results](RESULTS.md#5-the-learned-layer).

## 9. The boiler decides about harm

**Decision.** An attack "did harm" when the simulated boiler's own safety device acted, or the PLC's trip a moment before it.

**Why.** Faultline must not grade its own work. It cannot see the real boiler values, and it does not know whether a test is running.

**Price.** A plant that stands still without need does not count as harm. So false alarms and needless stops are counted separately.

## 10. Compare two futures, not one

**Decision.** If the forecast with a command ends badly, Faultline also simulates the future without it. The command may pass if it makes nothing worse, at any limit.

**Why.** A boiler that is already in trouble needs commands. The first version let every command pass as soon as the boiler was in trouble. A reviewer went close to a limit with harmless commands, and the next dangerous one counted as a "rescue".

**Price.** The rule is harder to explain than "no trip allowed". So it is also tested with random commands on 100 boilers, see the [results](RESULTS.md#an-attacker-without-a-plan).

## 11. A safe stop closes the feed valve too

**Decision.** When Faultline has to stop the boiler by itself, it switches the burner off and closes the feed valve.

**Why.** The first version only stopped the burner. But the PLC still believed the false level and went on filling, until the drum was too full.

**Price.** Someone has to open the valve again. The "confirm" button does that.

## 12. Who may switch protection off

**Decision.** Only an admin can lower the protection. An engineer can raise it. It does not need a second person, but it needs a reason, and every page shows a warning until protection is back.

**Why.** Every demo begins with protection off, to show the harm. Two people for that would make the demo unusable.

**Price.** One admin alone can do it. In a real plant, this should need two people.

## 13. Browser tests without a test library

**Decision.** `tests/browser.py` starts Chrome or Edge without a window and steers it over its debugging connection. About 180 lines.

**Why.** Playwright was not installed, and the web app needed tests that really click. They found problems that no other test could see, such as a menu that was out of sight in a narrow window.

**Price.** It can do only what these tests need. Without Chrome or Edge they are skipped.

For the same reason, all tests use `unittest`, which comes with Python, and not pytest. `tests/run.py` runs them side by side, each with its own folder and its own addresses.

## 14. YAML without two of its tricks

**Decision.** The policy may not use aliases, and no setting may appear twice.

**Why.** People approve what they read, so the text must mean what it says. With aliases, a policy of a few hundred characters can grow to gigabytes. And when a setting appears twice, YAML silently takes the last one, while a person may have read only the first.

**Price.** Repeated settings have to be written out.
