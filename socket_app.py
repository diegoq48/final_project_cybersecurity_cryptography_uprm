"""This module runs the numerical message service over TCP and supplies the framing used by the KDC. Each sender prefixes its bytes with a length so messages survive TCP fragmentation and can contain arbitrary binary data. The client sends one value at a time, checks the server's echo and confirms receipt before advancing. The server logs accepted values and keeps listening across sessions. The same conversation can run over an authenticated channel supplied by the KDC module."""

import logging
import re
import socketserver
from functools import partial

LOG = logging.getLogger("socket_app")
SERVER_ADDRESS = ("127.0.0.1", 8000)
MAX_FRAME = 1024 * 1024
NUMBER = re.compile(rb"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")


class Channel:
    """Exchange length-prefixed byte strings on a buffered, blocking TCP stream."""

    def __init__(self, stream):
        """Keep the caller-owned binary stream for this conversation. It must support buffered reads, writes and flushing in both directions."""
        self.stream = stream

    def send(self, data):
        """Write one bytes payload and flush it immediately. Empty frames are valid and frames over one MiB raise ValueError before any bytes are written."""
        if len(data) > MAX_FRAME:
            raise ValueError("frame exceeds one MiB")
        self.stream.write(len(data).to_bytes(4, "big") + data)
        self.stream.flush()

    def receive(self):
        """Read the four-byte length and exactly that many bytes. This takes no arguments and rejects oversized frames or a disconnect during either read."""
        header = self.stream.read(4)
        if len(header) != 4:
            raise EOFError("connection closed before frame header")
        size = int.from_bytes(header, "big")
        if size > MAX_FRAME:
            raise ValueError("frame exceeds one MiB")
        data = self.stream.read(size)
        if len(data) != size:
            raise EOFError("connection closed during frame")
        return data

    def expect(self, expected):
        """Read and compare the next payload with the expected bytes. A mismatch ends the exchange before the caller can advance to the next protocol step."""
        if self.receive() != expected:
            raise ValueError("unexpected response from peer")


def receive_values(channel):
    """Serve a connected channel until END. Accept decimal values, echo their original bytes and wait for a matching numbered client confirmation after each echo."""
    sequence = 1
    while True:
        message = channel.receive()
        if message == b"END":
            channel.send(b"BYE")
            return
        prefix = b"Value = "
        if not message.startswith(prefix) or not NUMBER.fullmatch(message[len(prefix):]):
            raise ValueError("expected a numerical value")
        LOG.info("received %s", message.decode("ascii"))
        channel.send(message)
        channel.expect(f"ACK {sequence}".encode())
        LOG.info("client confirmed message %d", sequence)
        sequence += 1


def send_values(channel, values):
    """Send an iterable of ASCII numerical strings on an open channel, preserving their spelling. Check every echo before acknowledging it and validate the closing reply even for an empty iterable."""
    for sequence, value in enumerate(values, start=1):
        message = f"Value = {value}".encode("ascii")
        channel.send(message)
        channel.expect(message)
        channel.send(f"ACK {sequence}".encode())
    channel.send(b"END")
    channel.expect(b"BYE")


class Listener(socketserver.ThreadingTCPServer):
    """Accept independent sessions while another client is waiting for confirmation."""

    allow_reuse_address = True
    daemon_threads = True


def handle(session, sock, address, server):
    """Adapt a session callable to the socketserver handler signature. Wrap the accepted socket in a buffered channel, log peer failures and let the listener accept further connections."""
    try:
        with sock.makefile("rwb") as stream:
            session(Channel(stream))
    except (EOFError, OSError, ValueError) as error:
        LOG.warning("session from %s ended: %s", address, error)


def listener(address, session):
    """Bind an IPv4 (host, port) tuple to a callable taking one Channel. Port zero selects a free port. The caller owns the returned server and controls its serving loop."""
    return Listener(address, partial(handle, session))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    with listener(SERVER_ADDRESS, receive_values) as server:
        LOG.info("listening on %s", server.server_address)
        server.serve_forever()
