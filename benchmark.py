"""Run the project's TCP endpoints, forwarding relay and KDC on private loopback ports and collect one measured application message per fresh session after a warm-up. A designated measurement hop checks the readability of benchmark-owned records. Sender-authored integrity controls exercise the actual network receiver, and an optional observations CSV supplies independent MITM results. The report records raw samples, counts, timing boundaries and success-rate denominators, and generates three figures alongside the CSV. Run with --help for the observation format and measurement definitions."""

import argparse
import csv
import io
import logging
import math
import socket
import os
import tempfile
import sys
from contextlib import ExitStack, contextmanager
from functools import partial
from pathlib import Path
from queue import Empty, Queue
from secrets import token_bytes
from statistics import mean, median
from threading import Thread
from time import perf_counter_ns

from driver import background
from kdc import SecureChannel, issue_key, secure_client, secure_server
from mitm import MITM, Settings
from socket_app import Channel, receive_values

LOG = logging.getLogger("benchmark")
EXPERIMENTS = {
    "E1": ("plaintext", "forward"), "E2": ("plaintext", "intercept"),
    "E3": ("plaintext", "modify"), "E4": ("KDC + AES", "forward"),
    "E5": ("KDC + AES", "intercept"), "E6": ("KDC + AES", "modify"),
}
OBSERVATION = ("experiment", "session", "message", "latency_ms", "key_ms",
               "modified", "accepted_modified", "readable")
COLUMNS = ("table", "experiment", "security", "operation", "source", "status",
           "session", "message", "messages", "latency_samples", "key_sessions",
           "latency_ms", "key_ms", "modified", "accepted_modified", "success_pct",
           "readable", "readability_samples", "wrong_key_rejected", "median_latency_ms")
INPUT_HELP = """Observation CSV header:
  experiment,session,message,latency_ms,key_ms,modified,accepted_modified,readable

Supply one recorded message per row for E2, E3, E5 or E6. Identify the session
and message within its experiment. For E2/E5, readable is 1 if the original
value was recognizable at the intermediary, otherwise 0. For E3/E6, modified
is 1 only when the transmitted message was actually changed. accepted_modified
is 1 only when the server accepted that changed message. Use server evidence
for acceptance. Enter 0 for a known negative result. Leave unrelated fields
empty. Enter latency only for an acknowledged message and key_ms at most once
per encrypted session. Times are in milliseconds.

E1/E4 use normal forwarding. For E2/E5 the sender explicitly routes its fixed
test record through a separate measuring hop. The hop checks for the known
plaintext and forwards the record unchanged. E3/E6 control rows are TCP
receiver tests with alternate plaintext or a damaged tag prepared by the test
client. Network MITM observations supplied for E3/E6 appear separately.

latency_ms measures client send through verified echo, after one warm-up.
key_ms measures secure_client through READY, including distribution and key
confirmation. Rejected records have no acknowledgment latency. Summary times
are arithmetic means. success_pct = 100 * accepted_modified / modified, blank
for zero attempts. Each figure and the CSV share the --output filename stem.
"""


@contextmanager
def forwarding(upstream):
    """Start the project's normal-forwarding listener on a free loopback port for the supplied local server address. Stop and join the listener when the trial group ends."""
    settings = Settings("forward", b"", b"")
    with MITM(("127.0.0.1", 0), upstream, settings) as proxy:
        thread = Thread(target=proxy.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield proxy.server_address
        finally:
            proxy.shutdown()
            thread.join()


def connect(stack, address):
    """Open a TCP channel at the supplied loopback address with a five-second timeout. The caller's ExitStack closes both the buffered stream and socket."""
    sock = stack.enter_context(socket.create_connection(address, timeout=5))
    return Channel(stack.enter_context(sock.makefile("rwb")))


def encode_record(channel, value):
    """Serialize one sender-owned value using the current channel and its next counter. Restore the connected stream even if serialization fails and return only the frame payload."""
    with io.BytesIO() as buffer:
        original_stream = channel.stream
        try:
            channel.stream = buffer
            channel.send(value)
        finally:
            channel.stream = original_stream
        buffer.seek(0)
        return Channel(buffer).receive()


def observe_fixture(deliveries, incoming):
    """Measure one explicitly submitted fixture and deliver it unchanged to its designated receiver. The queue supplies the exact expected record and open destination for this trial only."""
    payload = incoming.receive()
    expected, destination = deliveries.get(timeout=5)
    if payload != expected:
        raise ValueError("measurement hop received an unexpected fixture")
    destination.send(payload)
    incoming.send(b"visible" if b"Value = 100" in payload else b"opaque")


def checked_server(rejections, master, channel):
    """Run the regular encrypted server with its own master key and report authentication failures to the benchmark. Other failures propagate and invalidate the trial."""
    try:
        secure_server(master, channel)
    except ValueError as error:
        if str(error) != "authentication failed":
            raise
        rejections.put(True)


def trial(exp, number, address, kdc, client_key, observer, deliveries, rejections, issued):
    """Measure one numbered connection for the given condition. Use the supplied loopback services, queues and master key, verify the warm-up, and distinguish server-confirmed rejection from transport errors."""
    marker = b"Value = 100"
    source = {"E2": "instrumented loopback hop", "E5": "instrumented loopback hop",
              "E3": "sender-authored TCP control", "E6": "sender-authored TCP control"}
    row = dict(experiment=exp, session=number, message=2, source=source.get(exp, "loopback"))
    with ExitStack() as stack:
        wire = connect(stack, address)
        channel = wire
        if exp in ("E4", "E5", "E6"):
            start = perf_counter_ns()
            channel = secure_client(client_key, kdc, wire)
            row["key_ms"] = (perf_counter_ns() - start) / 1_000_000
            if channel.key in issued:
                raise ValueError("KDC issued a duplicate session key")
            issued.add(channel.key)
        channel.send(b"Value = 0")
        channel.expect(b"Value = 0")
        channel.send(b"ACK 1")
        probe = connect(stack, observer) if exp in ("E2", "E5") else None
        expected = marker
        start = perf_counter_ns()
        if probe:
            payload = encode_record(channel, marker)
            deliveries.put((payload, wire))
            probe.send(payload)
            visibility = probe.receive()
            if visibility not in (b"visible", b"opaque"):
                raise ValueError("invalid measurement-hop receipt")
            row["readable"] = int(visibility == b"visible")
        elif exp == "E3":
            expected = b"Value = 900"
            row["modified"] = 1
            channel.send(expected)
        elif exp == "E6":
            payload = encode_record(channel, marker)
            row["modified"] = 1
            # Check an intact local copy with the wrong key at the correct record number.
            with io.BytesIO() as buffer:
                Channel(buffer).send(payload)
                buffer.seek(0)
                wrong = SecureChannel(Channel(buffer), token_bytes(16), channel.session_id, client=False)
                wrong.received = channel.sent - 1
                try:
                    wrong.receive()
                    row["wrong_key_rejected"] = 0
                except ValueError as error:
                    if str(error) != "authentication failed":
                        raise
                    row["wrong_key_rejected"] = 1
            # Submit a single known-invalid test vector from the originating endpoint.
            wire.send(payload[:-1] + bytes([payload[-1] ^ 1]))
        else:
            channel.send(marker)
        try:
            channel.expect(expected)
        except EOFError:
            if exp != "E6":
                raise
            try:
                rejections.get(timeout=5)
            except Empty as error:
                raise ValueError("disconnect without a server authentication verdict") from error
            row["accepted_modified"] = 0
            return row
        row["latency_ms"] = (perf_counter_ns() - start) / 1_000_000
        if exp in ("E3", "E6"):
            row["accepted_modified"] = 1
        channel.send(b"ACK 2")
        channel.send(b"END")
        channel.expect(b"BYE")
    return row


def measure(trials):
    """Run at least ten independent connections per condition using the same two master keys. Alternate condition order across rounds and log every observation without exposing keys."""
    client_key, server_key = token_bytes(16), token_bytes(16)
    deliveries, rejections = Queue(), Queue()
    issued = set()
    with ExitStack() as services:
        kdc = services.enter_context(background(partial(issue_key, client_key, server_key)))
        observer = services.enter_context(background(partial(observe_fixture, deliveries)))
        plain = services.enter_context(background(receive_values))
        secure = services.enter_context(background(partial(checked_server, rejections, server_key)))
        plain_relay = services.enter_context(forwarding(plain))
        secure_relay = services.enter_context(forwarding(secure))
        order = ("E1", "E4", "E2", "E5", "E3", "E6")
        for number in range(1, trials + 1):
            for exp in (order if number % 2 else reversed(order)):
                address = secure_relay if exp in ("E4", "E5", "E6") else plain_relay
                row = trial(exp, number, address, kdc, client_key, observer,
                            deliveries, rejections, issued)
                LOG.info("sample %s", row)
                yield row


def read_observations(path):
    """Read per-message observations from path and validate times, experiment-specific outcome flags and unique IDs. Report the CSV line number for incomplete or contradictory evidence."""
    seen = set()
    timed_sessions = set()
    with path.open(newline="", encoding="utf-8-sig") as stream:
        reader = csv.DictReader(stream)
        if tuple(reader.fieldnames or ()) != OBSERVATION:
            raise ValueError("observation header must be " + ",".join(OBSERVATION))
        for raw in reader:
            try:
                if None in raw or None in raw.values():
                    raise ValueError("unexpected field count")
                row = {k: v.strip() for k, v in raw.items() if v.strip()}
                exp, session, message = (row[k] for k in ("experiment", "session", "message"))
                if exp not in ("E2", "E3", "E5", "E6") or (exp, session, message) in seen:
                    raise ValueError("unexpected experiment or duplicate message ID")
                seen.add((exp, session, message))
                for field in ("latency_ms", "key_ms"):
                    if field in row:
                        row[field] = float(row[field])
                        if not math.isfinite(row[field]) or row[field] < 0:
                            raise ValueError(f"{field} must be finite and nonnegative")
                if "key_ms" in row:
                    if exp in ("E2", "E3") or (exp, session) in timed_sessions:
                        raise ValueError("key_ms requires a new encrypted session")
                    timed_sessions.add((exp, session))
                flags = ("readable",) if exp in ("E2", "E5") else ("modified", "accepted_modified")
                for field in ("readable", "modified", "accepted_modified"):
                    if field in flags:
                        if row.get(field) not in ("0", "1"):
                            raise ValueError(f"{field} must be 0 or 1")
                        row[field] = int(row[field])
                    elif field in row:
                        raise ValueError(f"{field} does not apply to {exp}")
                if row.get("accepted_modified", 0) > row.get("modified", 0):
                    raise ValueError("accepted modification requires an actual modification")
                yield dict(row, source="recorded")
            except (KeyError, ValueError) as error:
                raise ValueError(f"{path} line {reader.line_num}: {error}") from error


def summarize(exp, rows):
    """Combine one experiment's message rows into counts and means. Use the number of actual modifications for the success-rate denominator and leave missing or inapplicable metrics blank."""
    latency = [r["latency_ms"] for r in rows if "latency_ms" in r]
    keys = [r["key_ms"] for r in rows if "key_ms" in r]
    row = dict(experiment=exp, messages=len(rows), latency_samples=len(latency),
               key_sessions=len(keys), source=rows[0]["source"] if rows else "no observations")
    row["status"] = "sample target met" if len(rows) >= 10 else "below 10 messages" if rows else "awaiting observations"
    if latency:
        row["latency_ms"] = mean(latency)
        row["median_latency_ms"] = median(latency)
    if keys:
        row["key_ms"] = mean(keys)
    if rows and exp in ("E3", "E6"):
        row["modified"] = sum(r["modified"] for r in rows)
        row["accepted_modified"] = sum(r["accepted_modified"] for r in rows)
        if row["modified"]:
            row["success_pct"] = 100 * row["accepted_modified"] / row["modified"]
        else:
            row["status"] += ", no modifications attempted"
    if rows and exp in ("E2", "E5"):
        row["readability_samples"] = len(rows)
        row["readable"] = sum(r["readable"] for r in rows)
    if rows and "wrong_key_rejected" in rows[0]:
        row["wrong_key_rejected"] = sum(r["wrong_key_rejected"] for r in rows)
    return row


def write_report(path, tables):
    """Write a rectangular CSV at path with each summary and its underlying message rows. The table prefix identifies independent measurements and sender-authored controls."""
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, COLUMNS)
        writer.writeheader()
        for prefix, data in tables.items():
            for exp, (security, operation) in EXPERIMENTS.items():
                group = [r for r in data if r["experiment"] == exp]
                if prefix and not group:
                    continue
                summary = summarize(exp, group)
                writer.writerow(dict(summary, table=prefix + "summary", security=security, operation=operation))
                LOG.info("%s %s", prefix + "summary", summary)
            for sample in data:
                security, operation = EXPERIMENTS[sample["experiment"]]
                writer.writerow(dict(sample, table=prefix + "message", security=security, operation=operation))


def figures(base, tables):
    """Render three PNG figures beside the CSV stem from the same raw observations. Show actual sample counts and missing denominators explicitly so an unmeasured rate cannot appear as a zero."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import MaxNLocator

    colors = ["#29658b", "#ad5625"]
    groups = {exp: [r for r in tables[""] if r["experiment"] == exp] for exp in EXPERIMENTS}
    fig, ax = plt.subplots(figsize=(7, 4.2), constrained_layout=True)
    for x, exp in enumerate(("E1", "E4")):
        values = [r["latency_ms"] for r in groups[exp]]
        ax.bar(x, mean(values), width=0.54, color=colors[x], alpha=0.7)
        ax.scatter([x] * len(values), values, s=13, color="#212121", zorder=3)
        ax.text(x, max(values), f"  Mean {mean(values):.2f} ms", ha="center", va="bottom")
    ax.set(xticks=[0, 1], xticklabels=["E1 · Plaintext", "E4 · KDC + AES"],
           ylabel="Value to verified echo (ms)", title="Normal forwarding latency")
    ax.margins(y=0.15)
    fig.savefig(str(base) + "_latency.png", dpi=160)
    plt.close(fig)

    sessions = groups["E4"]
    fig, ax = plt.subplots(figsize=(7, 4.2), constrained_layout=True)
    times = [r["key_ms"] for r in sessions]
    ax.plot([r["session"] for r in sessions], times, "o-", color=colors[1])
    ax.axhline(mean(times), linestyle="--", color="#444444", label=f"Mean {mean(times):.2f} ms")
    ax.xaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set(xlabel="Independent E4 session", ylabel="Time through key confirmation (ms)",
           title=f"Key distribution across {len(times)} sessions", ylim=(0, max(times) * 1.15))
    ax.legend()
    fig.savefig(str(base) + "_key_distribution.png", dpi=160)
    plt.close(fig)

    fig, axes = plt.subplots(1, 2, figsize=(9, 4.5), sharey=True, constrained_layout=True)
    fig.suptitle("Acceptance of modified application records")
    for ax, prefix, title in zip(axes, ("", "control_"), ("Recorded MITM trials", "Sender-authored TCP controls")):
        for x, exp in enumerate(("E3", "E6")):
            data = [r for r in tables[prefix] if r["experiment"] == exp]
            summary = summarize(exp, data)
            pct = summary.get("success_pct")
            if pct is None:
                label = "No data" if not data else "No attempts"
                ax.text(x, 48, label, ha="center", color="#555555")
            else:
                ax.bar(x, pct, color=colors[x], width=0.52)
                ax.scatter(x, pct, color=colors[x], zorder=3, s=20)
                label = f"{pct:.0f}% ({summary['accepted_modified']}/{summary['modified']})"
                ax.text(x, pct + 3, label, ha="center")
        ax.set(xticks=[0, 1], xticklabels=["E3 · Plaintext", "E6 · AES"], xlim=(-0.6, 1.6),
               ylim=(-2, 115), yticks=[0, 25, 50, 75, 100], title=title)
    axes[0].set_ylabel("Accepted / attempted modifications (%)")
    fig.savefig(str(base) + "_integrity.png", dpi=160)
    plt.close(fig)


def main():
    """Parse trial count, optional recorded observations and report destination. Stage the CSV and figures together so a measurement or plotting failure preserves the previous run."""
    parser = argparse.ArgumentParser(description=__doc__, epilog=INPUT_HELP,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--trials", type=int, default=12, help="independent sessions per condition (default 12)")
    parser.add_argument("--observations", type=Path, help="optional independent E2/E3/E5/E6 observations CSV")
    parser.add_argument("--output", type=Path, default=Path("benchmark.csv"), help="CSV destination and plot stem")
    args = parser.parse_args()
    if args.trials < 10 or args.output.suffix.lower() != ".csv":
        parser.error("use at least 10 trials and a .csv output path")
    if args.observations and args.observations.resolve() == args.output.resolve():
        parser.error("use separate paths for observations and output")
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s", stream=sys.stdout)
    LOG.setLevel(logging.INFO)
    try:
        recorded = list(read_observations(args.observations)) if args.observations else []
        network, controls, extra = list(recorded), [], []
        recorded_exps = {r["experiment"] for r in recorded}
        for row in measure(args.trials):
            if row["experiment"] in ("E3", "E6"):
                controls.append(row)
            elif row["experiment"] in recorded_exps:
                extra.append(row)
            else:
                network.append(row)
        tables = {"": network, "control_": controls, "hop_": extra}
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=args.output.parent) as temp:
            stage = Path(temp)
            cache = stage / "plot-cache"
            os.environ.setdefault("MPLCONFIGDIR", str(cache))
            target = stage / args.output.name
            write_report(target, tables)
            figures(target.with_suffix(""), tables)
            for artifact in sorted(stage.iterdir()):
                if artifact.is_file():
                    destination = args.output.parent / artifact.name
                    os.replace(artifact, destination)
                    LOG.info("Wrote %s", destination)
    except (ImportError, OSError, ValueError, EOFError, Empty) as error:
        parser.exit(1, f"Benchmark failed: {error}\n")


if __name__ == "__main__":
    main()
