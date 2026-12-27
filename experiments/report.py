"""Turn the files in docs/results/ into tables and charts:  python -m experiments.report

docs/RESULTS.md and README.md keep their text. Only what stands between
<!-- begin NAME --> and <!-- end NAME --> is replaced, so nobody types a number.

With --check nothing is written. It fails if a page does not match the results.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

DOCS = Path(__file__).resolve().parents[1] / "docs"
PAGES = (DOCS / "RESULTS.md", DOCS.parent / "README.md")
Row = dict[str, Any]


def load(name: str) -> Row:
    return json.loads((DOCS / "results" / f"{name}.json").read_text(encoding="utf-8"))  # type: ignore[no-any-return]


# -------------------------------------------------------------- writing

def table(head: str, rows: Iterable[Iterable[Any]]) -> str:
    """`head` holds the column titles, separated by |. Every column but the first is aligned right."""
    titles = [t.strip() for t in head.split("|")]
    lines = [titles, ["---"] + ["---:"] * (len(titles) - 1), *([str(c) for c in row] for row in rows)]
    return "\n".join("| " + " | ".join(line) + " |" for line in lines)


def number(value: float) -> str:
    return f"{value:,.0f}" if value >= 100 else f"{value:g}"


def after(value: float | None, span: list[float] | None = None) -> str:
    """A time such as "3.6 s (3.3 to 3.9)"."""
    if value is None:
        return "–"
    text = "at once" if value < 0.05 else f"{number(value)} s"
    return f"{text} ({number(span[0])} to {number(span[1])})" if span and span[0] != span[1] else text


def of(part: int, whole: int) -> str:
    return f"{part:,} of {whole:,}"


def first_rules(row: Row) -> str:
    """The rules that fired in most runs, the fastest one first."""
    usual = {rule: r for rule, r in row["rules"].items() if r["runs"] > row["runs"] / 2}
    return ", ".join(sorted(usual, key=lambda rule: usual[rule]["after_s"])) or "–"


# --------------------------------------------------------------- tables

def by_mode(rows: list[Row]) -> list[tuple[Row, Row]]:
    """The same attack with protection off and on, next to each other."""
    found = {(r["attack"], r["mode"]): r for r in rows}
    return [(off, found[name, "protect"]) for (name, mode), off in found.items() if mode == "off"]


def attack_table(rows: list[Row]) -> str:
    return table("Attack | Off: harm | after | screen looked normal | On: harm | noticed | after | by", (
        [f"**{off['attack']}** {off['title']}", of(off["harm"], off["runs"]), after(off["harm_after_s"], off["harm_span_s"]),
         of(off["screen_normal"], off["runs"]), of(on["harm"], on["runs"]), of(on["noticed"], on["runs"]),
         after(on["noticed_after_s"], on["noticed_span_s"]), first_rules(on)] for off, on in by_mode(rows)))


def harm(rows: list[Row], mode: str) -> tuple[int, int]:
    """Harm in all attacks that aim at the boiler. A4 only looks around."""
    chosen = [r for r in rows if r["mode"] == mode and r["attack"] != "A4"]
    return sum(r["harm"] for r in chosen), sum(r["runs"] for r in chosen)


def short() -> str:
    runs, real, day, cmd = load("attacks")["rows"], load("real_attacks"), load("normal"), load("commands")
    speed, drift, chance = load("real_speed")["rows"], load("drift")["rows"], load("random")
    t = cmd["table"]
    safe = min(r["rate"] for r in drift if r["noticed"] == r["runs"] and r["harm"] == 0)
    return "\n".join((
        f"- **Attacks.** Without protection the boiler tripped in {of(*harm(runs, 'off'))} runs. "
        f"With protection it tripped in {of(*harm(runs, 'protect'))}. On the running system: "
        f"{of(*harm(real['rows'], 'off'))} and {of(*harm(real['rows'], 'protect'))}.",
        f"- **An attacker without a plan.** {chance['commands_each']} random commands to each boiler: without protection "
        f"{of(chance['rows'][0]['harm'], chance['rows'][0]['runs'])} boilers tripped, with protection "
        f"{of(chance['rows'][1]['harm'], chance['rows'][1]['runs'])}.",
        f"- **Normal running.** {day['hours']} simulated hours with {day['commands']} operator commands: "
        f"{day['refused']} commands refused, {day['wrong_alarms']} false physics alarms.",
        f"- **Commands.** Of {cmd['commands']:,} commands, {of(t['allow']['tripped'], sum(t['allow'].values()))} that "
        f"Faultline allowed tripped the boiler. {t['block']['did not trip']} of {sum(t['block'].values())} blocked "
        "ones would have been harmless.",
        f"- **Speed.** A reading takes {speed['read, through Faultline']['median_ms']} ms instead of "
        f"{speed['read, straight to the PLC']['median_ms']} ms, a checked command "
        f"{speed['harmless write, through Faultline']['median_ms']} ms.",
        f"- **What gets through.** A lie that grows more slowly than about {safe:g} % per second is not reliably "
        "noticed, and the boiler trips on low water. Section 3 of the results explains why no setting can fix that."))


def attacks() -> str:
    return attack_table(load("attacks")["rows"])


def real_attacks() -> str:
    d = load("real_attacks")
    return attack_table(d["rows"]) + f"\n\nThe evidence of all copies was checked after the runs: intact in " \
        f"{of(d['evidence_intact'], d['runs'])}."


def random_commands() -> str:
    return table("Protection | Commands | refused | Boilers that tripped | after", (
        [{"off": "Off", "protect": "On"}[r["mode"]], f"{r['commands']:,}", f"{r['refused']:,}", of(r["harm"], r["runs"]),
         after(r["harm_after_s"], r["harm_span_s"])] for r in load("random")["rows"]))


def normal() -> str:
    d = load("normal")
    return table("What | Result", (
        ("Simulated hours of normal running", d["hours"]), ("Commands sent by the operator", d["commands"]),
        ("Commands refused", d["refused"]), ("False alarms from the physics checks", d["wrong_alarms"]),
        ("Times Faultline stopped the burner", d["burner_stops"]),
        ("Warnings about a risky command (C-02)", d["events"].get("C-02", 0)),
        ("Simulated hours with the burner off", d["hours_off"]),
        ("Alerts of any kind in those hours", sum(d["events_off"].values()))))


def drift() -> str:
    return table("The lie grows by | Noticed | after | real level then | Harm with protection | Harm without | after", (
        [f"{r['rate']:g} % per second", of(r["noticed"], r["runs"]), after(r["noticed_after_s"]),
         "–" if r["real_level_at_alarm"] is None else f"{r['real_level_at_alarm']} %", of(r["harm"], r["runs"]),
         of(r["harm_off"], r["runs"]), after(r["harm_off_after_s"])] for r in load("drift")["rows"]))


def meter() -> str:
    return table("The flow meter reads | Hours with a false alarm", (
        ["exactly right" if r["error"] == 0 else f"{abs(r['error']):g} % too {'high' if r['error'] > 0 else 'low'}",
         of(r["false_alarms"], r["runs"])] for r in load("meter")["rows"]))


def commands() -> str:
    d = load("commands")
    names = {"allow": "Allowed", "warn": "Allowed with a warning", "block": "Blocked"}
    rows = [[names[k], r["tripped"], r["did not trip"]] for k, r in d["table"].items()]
    wrong = " and ".join(f"\"{name} %\" ({n})" for name, n in d["false_blocks"].items())
    error = d["time_error_percent"]
    return table("Faultline's verdict | Boiler tripped | Boiler did not trip", rows) + (
        f"\n\nThe {sum(d['false_blocks'].values())} needless blocks: {wrong or 'none'}. For the correct blocks, the "
        f"predicted time until the trip was off by {error['median']:g} % (median), and by less than {error['p90']:g} % in "
        "nine of ten cases.")


def learning() -> str:
    d = load("learning")
    kinds = list(d["table"][0]["noticed"])
    rows = [[("**{:g} %** (in use)" if r["share"] == d["in_use"] else "{:g} %").format(r["share"] * 100),
             r["false_warnings"], r["fresh_false_warnings"], *(of(r["noticed"][k], d["runs_per_attack"]) for k in kinds)]
            for r in d["table"]]
    return table("Counted as odd | False warnings in 24 h | in 24 other hours | " + " | ".join(kinds), rows)


def speed() -> str:
    d = load("real_speed")
    rows = [[name[0].upper() + name[1:], *(f"{r[k]:.2f}" for k in ("median_ms", "p95_ms", "p99_ms", "max_ms")), f"{r['count']:,}"]
            for name, r in d["rows"].items()]
    return table("Milliseconds | median | 95 % below | 99 % below | slowest | samples", rows) \
        + f"\n\nThe flood was {d['flood_per_second']:,} readings per second from the attacker's laptop."


def coverage() -> str:
    rows = load("coverage")["rows"]
    together: dict[str, Any] = {"part": "**Together**", **{k: sum(r[k] for r in rows) for k in ("lines", "unit", "all")}}
    # Rounded down, so that 100 % really means every line.
    return table("Part of the code | Lines | run by the unit tests | by all tests", (
        [r["part"], f"{r['lines']:,}", *(f"{100 * r[k] // r['lines']} %" for k in ("unit", "all"))]
        for r in [*rows, together]))


def measured() -> str:
    d = load("attacks")
    return f"Measured on {d['date']} with {d['computer']}."


BLOCKS: dict[str, Callable[[], str]] = {
    "measured": measured, "short": short, "attacks": attacks, "real_attacks": real_attacks, "random": random_commands,
    "normal": normal, "drift": drift, "meter": meter, "commands": commands, "learning": learning, "speed": speed,
    "coverage": coverage}


def fill(text: str) -> str:
    """Put the current tables into a page."""
    def new(match: re.Match[str]) -> str:
        return f"<!-- begin {match[1]} -->\n{BLOCKS[match[1]]()}\n<!-- end {match[1]} -->"
    return re.sub(r"<!-- begin (\w+) -->\n.*?<!-- end \1 -->", new, text, flags=re.S)


# --------------------------------------------------------------- charts

INK, QUIET, GRID, AXIS = "#191919", "#5a5a57", "#e7e7e7", "#c2c2c2"
BLUE, ORANGE, GREEN = "#257de0", "#f47230", "#00b894"  # the same colours as in the web app


def style(plt: Any) -> None:
    plt.rcParams.update({
        "font.family": "sans-serif", "font.sans-serif": ["Segoe UI", "Helvetica", "Arial", "DejaVu Sans"], "font.size": 11,
        "svg.fonttype": "none", "svg.hashsalt": "faultline", "text.color": INK, "axes.labelcolor": QUIET,
        "axes.edgecolor": AXIS, "axes.spines.top": False, "axes.spines.right": False, "axes.spines.left": False,
        "xtick.color": QUIET, "ytick.color": QUIET, "ytick.major.size": 0, "xtick.major.size": 0, "axes.grid": True,
        "axes.axisbelow": True, "grid.color": GRID, "grid.linewidth": 1, "lines.linewidth": 2, "lines.solid_capstyle": "round",
        "lines.solid_joinstyle": "round", "axes.titlesize": 12, "axes.titleweight": "bold", "axes.titlelocation": "left",
        "legend.frameon": False, "figure.facecolor": "white"})


def story_chart(plt: Any) -> Any:
    figure, sides = plt.subplots(1, 2, figsize=(9.6, 4.1), sharey=True)
    for side, run, title in zip(sides, load("story")["runs"], ("Protection off", "Protection on"), strict=True):
        time, *levels = zip(*run["points"], strict=True)
        side.axhline(15, color=QUIET, linewidth=1.5, dashes=(6, 4))
        side.text(60, 9, "Low water, the boiler trips: 15 %", color=QUIET, ha="right", fontsize=10)
        side.plot(time, levels[0], color=BLUE, label="Shown to the operator")
        side.plot(time, levels[2], color=GREEN, label="Really in the drum", linewidth=6)  # wide, or the estimate hides it
        side.plot(time, levels[1], color=ORANGE, label="Faultline's estimate")
        side.set(title=title, xlim=(-10, 61), ylim=(0, 102), xlabel="Seconds since the attack began", xticks=range(0, 61, 10))
        side.grid(axis="x", visible=False)
    off, on = load("story")["runs"]
    mark(sides[0], (off["trip_s"], off["points"][-1][3]), (36, 34), f"Trips after {off['trip_s']:.0f} s")
    mark(sides[1], (on["noticed_s"], 50), (9, 28), f"Noticed after {on['noticed_s']:.1f} s.\nThe PLC now uses the estimate.")
    sides[0].set_ylabel("Water level, %")
    names, labels = sides[0].get_legend_handles_labels()
    figure.legend(names, labels, loc="upper left", ncols=3, bbox_to_anchor=(0.045, 1.0), fontsize=11, handlelength=1.4)
    figure.tight_layout(rect=(0, 0, 1, 0.92), w_pad=2.5)
    return figure


def mark(side: Any, point: tuple[float, float], text_at: tuple[float, float], text: str) -> None:
    side.plot(*point, "o", color=INK, markersize=9, markeredgecolor="white", markeredgewidth=2, zorder=5)
    side.annotate(text, point, text_at, fontsize=10, color=INK, va="center",
                  arrowprops={"arrowstyle": "-", "color": QUIET, "linewidth": 1, "shrinkB": 5})


def drift_chart(plt: Any) -> Any:
    rows = load("drift")["rows"]
    sure = [r for r in rows if r["noticed"] == r["runs"]]
    figure, side = plt.subplots(figsize=(8, 4.1))
    side.axvspan(rows[0]["rate"] * 0.9, (sure[0]["rate"] * rows[rows.index(sure[0]) - 1]["rate"]) ** 0.5, color="#f1f1ee")
    side.plot([r["rate"] for r in rows], [r["harm_off_after_s"] for r in rows], color=ORANGE, marker="o", markersize=8,
              markeredgecolor="white", markeredgewidth=2)
    side.plot([r["rate"] for r in sure], [r["noticed_after_s"] for r in sure], color=BLUE, marker="o", markersize=8,
              markeredgecolor="white", markeredgewidth=2)
    side.set(xscale="log", yscale="log", xlim=(rows[0]["rate"] * 0.9, 9), ylim=(1, 6000),
             xlabel="How fast the false level grows, % per second (both axes are logarithmic)",
             ylabel="Seconds since the attack began")
    side.set_xticks([0.01, 0.025, 0.1, 0.5, 1.5, 5], ["0.01", "0.025", "0.1", "0.5", "1.5", "5"])
    side.set_yticks([1, 10, 100, 1000], ["1", "10", "100", "1,000"])
    side.minorticks_off()
    side.text(1.05, 62, "Boiler trips without protection", fontsize=10.5)
    side.text(0.24, 7.5, "Faultline\nnotices", fontsize=10.5, ha="right")
    side.text(rows[0]["rate"], 1.5, "Too slow\nto notice\nreliably", fontsize=10, color=QUIET, va="bottom")
    figure.tight_layout()
    return figure


def forecast_chart(plt: Any) -> Any:
    points = load("commands")["points"]
    figure, side = plt.subplots(figsize=(5.6, 5.2))
    end = 10 * (int(max(max(p) for p in points)) // 10 + 2)
    side.plot((0, end), (0, end), color=QUIET, linewidth=1.5, dashes=(6, 4))
    side.text(205, 226, "exactly right", fontsize=10, color=QUIET, ha="right")
    side.scatter(*zip(*points, strict=True), s=22, color=BLUE, alpha=0.35, linewidths=0)
    side.set(xlim=(0, end), ylim=(0, end), xlabel="Predicted seconds until the trip",
             ylabel="Seconds until the simulated boiler tripped")
    figure.tight_layout()
    return figure


CHARTS: dict[str, Callable[[Any], Any]] = {"story": story_chart, "drift": drift_chart, "forecast": forecast_chart}


def draw() -> None:
    import matplotlib
    matplotlib.use("svg")
    import matplotlib.pyplot as plt
    style(plt)
    (DOCS / "img").mkdir(exist_ok=True)
    for name, chart in CHARTS.items():
        chart(plt).savefig(DOCS / "img" / f"{name}.svg", metadata={"Date": None})
        print(f"docs/img/{name}.svg")


def main() -> int:
    check, old = "--check" in sys.argv, []
    for page in PAGES:
        text = page.read_text(encoding="utf-8")
        new = fill(text)
        if new != text:
            old.append(page.name)
            if not check:
                page.write_text(new, encoding="utf-8", newline="\n")
    if check:
        print(f"Out of date: {', '.join(old)}. Run python -m experiments.report" if old else "The pages match the results.")
        return 1 if old else 0
    draw()
    return 0


if __name__ == "__main__":
    sys.exit(main())
