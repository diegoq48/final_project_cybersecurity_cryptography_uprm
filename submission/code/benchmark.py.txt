"""Run Task 5 on private TCP loopback ports and create one CSV and three graphs.
Each measured message uses its own connection. Live relay experiments and
sender-authored receiver checks are reported separately.
"""

import argparse
import csv
import io
import logging
import os
import socket
import tempfile
from contextlib import ExitStack, contextmanager
from functools import partial
from hashlib import sha256
from pathlib import Path
from queue import Empty, Queue
from secrets import token_bytes
from statistics import mean, median, stdev
from threading import Thread
from time import perf_counter_ns

from driver import background
from kdc import SecureChannel, issue_key, secure_client, secure_server
from mitm import LOG as RELAY_LOG, MITM, Settings
from socket_app import Channel, receive_values

VALUE = b"Value = 100"
EXPERIMENTS = {
    "E1": ("plaintext", "forward"), "E2": ("plaintext", "intercept"),
    "E3": ("plaintext", "modify"), "E4": ("KDC + AES", "forward"),
    "E5": ("KDC + AES", "intercept"), "E6": ("KDC + AES", "modify"),
}
COLUMNS = (
    "table", "experiment", "security", "operation", "messages", "success_pct", "latency_ms", "key_ms",
    "session", "message", "client_sent", "server_received", "client_echo", "server_verdict",
    "attempted", "modified", "accepted_modified", "server_accepted", "ack_confirmed",
    "readable", "readable_pct", "readability_samples", "wrong_key_rejected", "relay_display",
    "server_receive_ms", "server_verdict_ms", "server_ack_ms", "rejection_ms",
    "latency_samples", "median_latency_ms", "latency_sd_ms", "overhead_ms", "overhead_pct",
    "key_sessions", "fresh_key", "key_confirmed", "session_id",
    "sent_sha256", "forwarded_sha256", "intact_sha256", "source", "status", "notes",
)


@contextmanager
def relay_address(upstream, mode):
    """Start one stock relay on a temporary loopback port."""
    settings = Settings(mode, VALUE, b"Value = 900")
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


def wrong_key_receiver(contexts, wire):
    """Check one intact application record on a TCP receiver with a deliberately different session key. Use the original session ID and sequence number so the key is the only changed input."""
    session_id, sequence, wrong_key = contexts.get(timeout=5)
    receiver = SecureChannel(wire, wrong_key, session_id, client=False)
    receiver.received = sequence
    try:
        receiver.receive()
    except ValueError as error:
        if str(error) != "authentication failed":
            raise
        wire.send(b"wrong key rejected")
        return
    wire.send(b"wrong key accepted")


class EndpointStream:
    """Remember the most recent framed I/O at a benchmark endpoint.

    Channel writes header and payload together and reads the payload last.
    The server takes its snapshot at the application receipt or rejection,
    before a later ACK or END can replace the observation.
    """

    def __init__(self, stream):
        self.stream = stream

    def write(self, frame):
        self.sent = frame[4:]
        return self.stream.write(frame)

    def flush(self):
        self.stream.flush()

    def read(self, size):
        self.received = self.stream.read(size)
        self.received_at = perf_counter_ns()
        return self.received


class ClientChannel(Channel):
    """Time the challenge before secure_client makes its KDC request.

    The rest of the handshake reads via SecureChannel on the same stream.
    """

    def receive(self):
        payload = super().receive()
        self.challenge_at = perf_counter_ns()
        return payload


class SessionLog(logging.Handler):
    """Collect the stock endpoint and relay logs during one serial trial."""

    def __init__(self):
        super().__init__()
        self.events = []
        self.upstream = []

    def emit(self, record):
        if record.name == "socket_app":
            now = perf_counter_ns()
            event = record.getMessage()
            self.events.append(event)
            if event.startswith("received "):
                self.snapshot(now)
            elif event == "client confirmed message 1":
                self.confirmed_at = now
        elif record.args and record.args[0] == "client -> server":
            self.upstream.append(record.getMessage())

    def snapshot(self, when):
        self.verdict_at = when
        self.payload = self.server.received
        self.received_at = self.server.received_at

    @contextmanager
    def capture(self):
        with ExitStack() as stack:
            for logger in (logging.getLogger("socket_app"), RELAY_LOG):
                stack.callback(logger.setLevel, logger.level)
                stack.callback(setattr, logger, "propagate", logger.propagate)
                logger.setLevel(logging.INFO)
                logger.propagate = False
                logger.addHandler(self)
                stack.callback(logger.removeHandler, self)
            yield


def measured_server(sessions, handler, wire):
    """Report completion or an explicit server error to the waiting client."""
    log, result = sessions.get(timeout=5)
    log.server = EndpointStream(wire.stream)
    try:
        # Plaintext needs a readiness round trip to exclude thread startup.
        # Encrypted sessions already have a bidirectional handshake.
        if handler is receive_values:
            wire.expect(b"BENCH START")
            wire.send(b"BENCH READY")
        handler(Channel(log.server))
    except ValueError as error:
        if str(error) == "authentication failed":
            log.snapshot(perf_counter_ns())
        result.put(str(error))
    except (OSError, EOFError) as error:
        result.put(str(error))
    else:
        result.put("completed")


def check_wrong_key(channel, payload, diagnostic, contexts):
    """Reuse the intact encrypted record at the same counter with one key bit changed."""
    wrong_key = bytes([channel.key[0] ^ 1]) + channel.key[1:]
    contexts.put((channel.session_id, channel.sent - 1, wrong_key))
    with ExitStack() as stack:
        receiver = connect(stack, diagnostic)
        receiver.send(payload)
        receiver.expect(b"wrong key rejected")


def trial(exp, number, address, sessions, kdc, client_key, issued, key_check, control=False):
    """Measure one value per connection. The client and server share a monotonic clock."""
    security, mode = EXPERIMENTS[exp]
    encrypted = security != "plaintext"
    row = dict(experiment=exp, session=number, message=1, client_sent=VALUE.decode(),
               source="sender-authored TCP control" if control else "loopback MITM")
    log, result = SessionLog(), Queue()
    sessions.put((log, result))
    with log.capture(), ExitStack() as stack:
        wire = connect(stack, address)
        if not encrypted:
            wire.send(b"BENCH START")
            wire.expect(b"BENCH READY")
        client = EndpointStream(wire.stream)
        channel = ClientChannel(client)
        if encrypted:
            handshake = channel
            channel = secure_client(client_key, kdc, handshake)
            row["key_ms"] = (perf_counter_ns() - handshake.challenge_at) / 1e6
            if channel.key in issued:
                raise ValueError("KDC reused a session key")
            issued.add(channel.key)
            row.update(session_id=channel.session_id.hex(), fresh_key=1, key_confirmed=1)

        # All setup frames have passed the relay before READY reaches the client.
        log.upstream.clear()
        if control:
            intact = encode_record(channel, VALUE)
            check_wrong_key(channel, intact, *key_check)
            row.update(wrong_key_rejected=1, intact_sha256=sha256(intact).hexdigest())
            # Negative test vector from the existing benchmark. Change the tag
            # at the sender and keep this trial out of the relay success rate.
            damaged = intact[:-1] + bytes([intact[-1] ^ 1])
            start = perf_counter_ns()
            wire.send(damaged)
            sent = damaged
        else:
            start = perf_counter_ns()
            channel.send(VALUE)
            sent = client.sent

        try:
            echo = channel.receive()
        except EOFError:
            echo = None
        else:
            if echo != VALUE:
                raise ValueError(f"{exp} client received an unexpected echo")
            end = perf_counter_ns()
            row.update(client_echo=echo.decode(), latency_ms=(end - start) / 1e6)
            channel.send(b"ACK 1")
            channel.send(b"END")
            channel.expect(b"BYE")

        outcome = result.get(timeout=5)
        if echo is None:
            if not encrypted or outcome != "authentication failed" or log.events:
                raise ValueError(f"{exp} unverified disconnect: {outcome}")
            row.update(server_verdict=outcome, server_accepted=0, ack_confirmed=0,
                       rejection_ms=(log.verdict_at - start) / 1e6)
        else:
            if (outcome != "completed" or len(log.events) != 2
                    or not log.events[0].startswith("received ")
                    or log.events[1] != "client confirmed message 1"):
                raise ValueError(f"{exp} incomplete server exchange: {outcome}, {log.events}")
            value = log.events[0][len("received "):]
            row.update(server_received=value, server_verdict="accepted", server_accepted=1,
                       ack_confirmed=1, server_ack_ms=(log.confirmed_at - start) / 1e6)
            if not encrypted and value.encode() != log.payload:
                raise ValueError("plaintext server log disagrees with the received frame")
            if sent == log.payload and value != VALUE.decode():
                raise ValueError("unchanged application record yielded an unexpected value")

        row.update(sent_sha256=sha256(sent).hexdigest(),
                   forwarded_sha256=sha256(log.payload).hexdigest(),
                   server_receive_ms=(log.received_at - start) / 1e6,
                   server_verdict_ms=(log.verdict_at - start) / 1e6)
        changed = int(sent != log.payload)
        if (control or mode != "modify") and changed:
            raise ValueError("unexpected change in transit")
        if control:
            changed = int(damaged != intact)
        elif mode != "forward":
            if not log.upstream:
                raise ValueError(f"{exp} missing relay observation")
            display = log.upstream[0]
            row["relay_display"] = ascii(display)
            if mode == "intercept":
                row["readable"] = int(VALUE.decode() in display)
        if mode == "modify":
            row.update(attempted=1, modified=changed,
                       accepted_modified=changed * row["server_accepted"])
        return row


def measure(trials):
    """Run the six stock modes and separate integrity controls on private loopback ports."""
    client_key, server_key = token_bytes(16), token_bytes(16)
    sessions, contexts, issued = Queue(), Queue(), set()
    with ExitStack() as services:
        kdc = services.enter_context(background(partial(issue_key, client_key, server_key)))
        diagnostic = services.enter_context(background(partial(wrong_key_receiver, contexts)))
        plain = services.enter_context(background(partial(measured_server, sessions, receive_values)))
        encrypted_handler = partial(secure_server, server_key)
        secure = services.enter_context(background(partial(measured_server, sessions, encrypted_handler)))
        addresses = {}
        for exp, (security, mode) in EXPERIMENTS.items():
            upstream = plain if security == "plaintext" else secure
            addresses[exp] = services.enter_context(relay_address(upstream, mode))

        # Reverse the order on alternate rounds to balance timing drift.
        samples, controls = [], []
        order = ("E1", "E4", "E2", "E5", "E3", "E6")
        run = partial(trial, sessions=sessions, kdc=kdc, client_key=client_key,
                      issued=issued, key_check=(diagnostic, contexts))
        for number in range(1, trials + 1):
            for exp in (order if number % 2 else reversed(order)):
                samples.append(run(exp, number, addresses[exp]))
            # Damaged records travel via normal forwarding, outside E6 totals.
            controls.append(run("E6", number, addresses["E4"], control=True))
        return samples, controls


def summarize(exp, rows):
    """Compute Table 4 using only recorded attempts and acknowledged latencies."""
    if len(rows) < 10:
        raise ValueError(f"{exp} requires at least 10 messages")
    latency = [r["latency_ms"] for r in rows if "latency_ms" in r]
    keys = [r["key_ms"] for r in rows if "key_ms" in r]
    row = dict(experiment=exp, messages=len(rows), latency_samples=len(latency),
               key_sessions=len(keys), source=rows[0]["source"], status="sample target met")
    if latency:
        row["latency_ms"] = mean(latency)
        row["median_latency_ms"] = median(latency)
    if keys:
        row["key_ms"] = mean(keys)
    if exp in ("E3", "E6"):
        for field in ("attempted", "modified", "accepted_modified"):
            row[field] = sum(r[field] for r in rows)
        row["success_pct"] = 100 * row["accepted_modified"] / row["attempted"]
    if exp in ("E2", "E5"):
        row["readability_samples"] = len(rows)
        row["readable"] = sum(r["readable"] for r in rows)
        row["readable_pct"] = 100 * row["readable"] / len(rows)
    if len(latency) >= 2:
        row["latency_sd_ms"] = stdev(latency)
    for key in ("server_receive_ms", "server_verdict_ms", "server_ack_ms", "rejection_ms"):
        times = [r[key] for r in rows if key in r]
        if times:
            row[key] = mean(times)
    for key in ("server_accepted", "ack_confirmed", "fresh_key", "key_confirmed", "wrong_key_rejected"):
        if key in rows[0]:
            row[key] = sum(r[key] for r in rows)
    if row["source"] == "loopback MITM":
        row["notes"] = {
            "E1": "Client send to verified echo. Server ACK timing ends at confirmation.",
            "E2": "Readability counts relay displays containing the original value.",
            "E3": "Compare client_sent, server_received and client_echo. Success counts accepted changes per attempt.",
            "E4": "Overhead relative to E1. Key setup includes mutual confirmation through READY.",
            "E5": "Readability counts relay displays containing the original value.",
            "E6": "Each record evaluated in modify mode counts as an attempt. Unchanged records are not successes.",
        }[exp]
    else:
        row["notes"] = "Separate receiver check excluded from Table 4. Modified is relative to the intact fixture."
    return row


def summaries(samples):
    """Produce Table 4 and the E4 cost relative to E1 from one set of trials."""
    rows = {exp: summarize(exp, [r for r in samples if r["experiment"] == exp])
            for exp in EXPERIMENTS}
    baseline = rows["E1"]["latency_ms"]
    delta = rows["E4"]["latency_ms"] - baseline
    rows["E4"].update(overhead_ms=delta, overhead_pct=100 * delta / baseline)
    return rows


def write_report(path, rows, samples, controls):
    """Write Table 4 and the underlying trials, followed by the separate checks."""
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, COLUMNS, lineterminator="\n")
        writer.writeheader()
        for table, records in (("summary", rows.values()), ("message", samples),
                               ("control_summary", [summarize("E6", controls)]),
                               ("control_message", controls)):
            for record in records:
                security, operation = EXPERIMENTS[record["experiment"]]
                if table.startswith("control_"):
                    operation = "damaged tag"
                data = {k: round(v, 9) if isinstance(v, float) else v for k, v in record.items()}
                writer.writerow(dict(data, table=table, security=security, operation=operation))


def figures(base, rows, samples):
    """Graph only the six live conditions. Use the first ten E4 sessions for Task 5(c)."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    colors = ["#176678", "#ad5021"]

    def plot(title, ylabel):
        fig, ax = plt.subplots(figsize=(7, 4.3), constrained_layout=True)
        ax.set_title(title, loc="left", weight="bold", pad=14)
        ax.set_ylabel(ylabel)
        ax.spines["right"].set_visible(False)
        ax.spines["top"].set_visible(False)
        ax.grid(axis="y", alpha=0.2)
        ax.set_axisbelow(True)
        return fig, ax

    def save(fig, name):
        fig.savefig(f"{base}_{name}.png", dpi=180)
        plt.close(fig)

    fig, ax = plot("Modified messages accepted by the server", "Accepted / attempted (%)")
    for x, exp in enumerate(("E3", "E6")):
        row = rows[exp]
        pct = row["success_pct"]
        ax.bar(x, pct, width=0.5, color=colors[x])
        ax.scatter(x, pct, color=colors[x], zorder=3, s=30)
        ax.text(x, pct + 4, f"{pct:.1f}%  ({row['accepted_modified']}/{row['attempted']})",
                ha="center", weight="bold")
    ax.set(xticks=[0, 1], xlim=(-0.6, 1.6), ylim=(-2, 115), yticks=[0, 25, 50, 75, 100])
    ax.set_xticklabels(["E3 · Plaintext", "E6 · KDC + AES"])
    save(fig, "integrity")

    fig, ax = plot("Average communication latency under normal forwarding", "Send to verified echo (ms)")
    for x, exp in enumerate(("E1", "E4")):
        values = [r["latency_ms"] for r in samples if r["experiment"] == exp]
        ax.bar(x, mean(values), width=0.5, color=colors[x], alpha=0.85)
        ax.scatter([x] * len(values), values, s=15, color="#202930", zorder=3)
        ax.annotate(f"Mean {mean(values):.3f} ms", (x, max(values)), xytext=(0, 6),
                    textcoords="offset points", ha="center", weight="bold")
    ax.set_xticks([0, 1])
    ax.set_xticklabels(["E1 · Plaintext", "E4 · KDC + AES"])
    ax.margins(y=0.19)
    save(fig, "latency")

    fig, ax = plot("Key distribution over 10 independent sessions", "Setup through key confirmation (ms)")
    times = [r["key_ms"] for r in samples if r["experiment"] == "E4"][:10]
    ax.plot(range(1, 11), times, "o-", color=colors[1])
    ax.axhline(mean(times), linestyle="--", color=colors[0], label=f"Mean {mean(times):.3f} ms")
    ax.set(xticks=range(1, 11), xlabel="E4 session", ylim=(0, max(times) * 1.2))
    ax.legend()
    save(fig, "key_distribution")


def print_results(rows, samples, controls):
    """Show the three Table 4 metrics and the observed outcomes for the report."""
    # One actual exchange per mode for the Task 2 and Task 4 demonstrations.
    for r in samples:
        if r["session"] == 1 and "relay_display" in r:
            print(r["experiment"], "relay", r["relay_display"])
            print(f"   sent {r['client_sent']} | server {r['server_received']} | echo {r['client_echo']}")
    print("Task 5    Messages    Success (%)    Latency (ms)    Key setup (ms)")
    for exp, row in rows.items():
        fields = [f"{row[k]:.4f}" if k in row else "—"
                  for k in ("success_pct", "latency_ms", "key_ms")]
        print(f"{exp:<10}{row['messages']:>8}{fields[0]:>15}{fields[1]:>16}{fields[2]:>18}")
    for exp in ("E2", "E5"):
        row = rows[exp]
        print(f"{exp} readable at relay {row['readable']}/{row['messages']}")
    for exp in ("E3", "E6"):
        row = rows[exp]
        print(f"{exp} attempted {row['attempted']}, changed {row['modified']}, "
              f"accepted changes {row['accepted_modified']}")
    print(f"E4 minus E1 latency {rows['E4']['overhead_ms']:+.4f} ms ({rows['E4']['overhead_pct']:+.2f}%)")
    print(f"Separate checks on {len(controls)} sessions, "
          f"{sum(1 - r['server_accepted'] for r in controls)} damaged tags rejected, "
          f"{sum(r['wrong_key_rejected'] for r in controls)} wrong keys rejected.")


def main():
    """Publish the CSV and plots only after all measurements and rendering succeed."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trials", type=int, default=30, help="independent sessions per condition (default 30)")
    parser.add_argument("--output", type=Path, default=Path("benchmark.csv"), help="CSV destination and plot stem")
    args = parser.parse_args()
    if args.trials < 10 or args.output.suffix.lower() != ".csv":
        parser.error("use at least 10 trials and a .csv output path")
    try:
        samples, controls = measure(args.trials)
        rows = summaries(samples)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=args.output.parent) as temp:
            stage = Path(temp)
            cache = stage / "plot-cache"
            os.environ.setdefault("MPLCONFIGDIR", str(cache))
            target = stage / args.output.name
            write_report(target, rows, samples, controls)
            figures(target.with_suffix(""), rows, samples)
            for artifact in sorted(stage.iterdir()):
                if artifact.is_file():
                    destination = args.output.parent / artifact.name
                    os.replace(artifact, destination)
        print_results(rows, samples, controls)
        print(f"Wrote {args.output} and three graphs.")
    except Empty:
        parser.exit(1, "Timed out waiting for a server observation.\n")
    except (ImportError, OSError, ValueError, EOFError) as error:
        parser.exit(1, f"Benchmark failed: {error}\n")


if __name__ == "__main__":
    main()
