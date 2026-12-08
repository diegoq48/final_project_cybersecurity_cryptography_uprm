"""This module adds a two-party AES-128 key distribution center to the TCP service. The client and server each share a different master key with the KDC. For each connection the server chooses a session identifier and the client authenticates a request for that session. The KDC creates one session key, wraps it separately for the two recipients and returns the server's sealed ticket through the client. Both endpoints prove possession before exchanging values. The KDC and the encrypted application server can run as separate processes using the listener from socket_app."""

import argparse
import logging
import os
import socket
from functools import partial
from hmac import compare_digest, digest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from socket_app import Channel, SERVER_ADDRESS, listener, receive_values

KDC_ADDRESS = ("127.0.0.1", 8001)
LOG = logging.getLogger("kdc")


def master_key(role):
    """Load the client or server's pre-shared key from its KDC_CLIENT_KEY or KDC_SERVER_KEY environment variable. Require hex encoding of exactly 16 bytes."""
    name = f"KDC_{role.upper()}_KEY"
    key = bytes.fromhex(os.environ.get(name, ""))
    if len(key) != 16:
        raise ValueError(f"{name} must contain a 128-bit hex key")
    return key


def seal(key, data, context):
    """Encrypt bytes under a 16-byte master key with AES-GCM, authenticating the supplied context bytes. Prefix a fresh random 96-bit nonce so the recipient can open the envelope."""
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, context)


def decrypt(key, nonce, ciphertext, context):
    """Verify and decrypt ciphertext including its tag under the supplied key, nonce and context bytes. A wrong key, changed record or malformed nonce raises ValueError."""
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, context)
    except InvalidTag as error:
        raise ValueError("authentication failed") from error


def unseal(key, envelope, context):
    """Recover a master-key envelope using its prefixed nonce and the expected context bytes. Truncated input and failed authentication terminate the handshake."""
    return decrypt(key, envelope[:12], envelope[12:], context)


def issue_key(client_key, server_key, channel):
    """Handle one authenticated request on a KDC channel using distinct 16-byte master keys. Bind both grants to the session and wait for proof that the client recovered the new key."""
    if len(client_key) != 16 or len(server_key) != 16 or client_key == server_key:
        raise ValueError("the KDC requires two distinct 128-bit master keys")
    request = channel.receive()
    session_id = unseal(client_key, request, b"request")
    if len(session_id) != 16:
        raise ValueError("invalid session identifier")
    key = AESGCM.generate_key(bit_length=128)
    ticket = seal(server_key, key, b"server" + session_id)
    grant = seal(client_key, key + ticket, b"client" + request)
    channel.send(grant)
    if not compare_digest(channel.receive(), digest(key, b"receipt" + grant, "sha256")):
        raise ValueError("invalid key receipt")
    channel.send(b"OK")
    LOG.info("issued key for session %s", session_id.hex())


class SecureChannel(Channel):
    """Authenticate the session ID, direction and record order of each application frame."""

    def __init__(self, channel, key, session_id, *, client):
        """Wrap a framed channel with its freshly issued key and 16-byte session ID. The client flag selects opposite nonce spaces for the two endpoints, each starting at record zero."""
        super().__init__(channel.stream)
        self.key = key
        self.session_id = session_id
        self.outgoing = b"CLNT" if client else b"SRVR"
        self.incoming = b"SRVR" if client else b"CLNT"
        self.sent = 0
        self.received = 0

    def send(self, data):
        """Seal one byte string with this direction's next 64-bit record counter and flush it to TCP. Each encrypted payload adds a 16-byte tag to the frame size."""
        nonce = self.outgoing + self.sent.to_bytes(8, "big")
        self.sent += 1
        super().send(AESGCM(self.key).encrypt(nonce, data, self.session_id))

    def receive(self):
        """Open the next framed ciphertext with the expected direction and counter. This takes no arguments and fails authentication if the record is changed, repeated or out of order."""
        nonce = self.incoming + self.received.to_bytes(8, "big")
        data = decrypt(self.key, nonce, super().receive(), self.session_id)
        self.received += 1
        return data


def secure_server(server_key, channel):
    """Start one server connection with its 16-byte master key and framed channel. Challenge the client with a fresh session ID, open its ticket and verify key possession before accepting values."""
    session_id = os.urandom(16)
    channel.send(session_id)
    key = unseal(server_key, channel.receive(), b"server" + session_id)
    secure = SecureChannel(channel, key, session_id, client=False)
    secure.expect(b"OPEN")
    secure.send(b"READY")
    receive_values(secure)


def secure_client(client_key, kdc_address, channel):
    """Upgrade a connected server channel using the client's 16-byte master key and a KDC (host, port) pair. Relay the opaque ticket and return the channel only after verifying the server's encrypted reply."""
    session_id = channel.receive()
    if len(session_id) != 16:
        raise ValueError("invalid server challenge")
    request = seal(client_key, session_id, b"request")
    with socket.create_connection(kdc_address, timeout=5) as sock, sock.makefile("rwb") as stream:
        kdc = Channel(stream)
        kdc.send(request)
        grant = kdc.receive()
        contents = unseal(client_key, grant, b"client" + request)
        key, ticket = contents[:16], contents[16:]
        kdc.send(digest(key, b"receipt" + grant, "sha256"))
        kdc.expect(b"OK")
    channel.send(ticket)
    secure = SecureChannel(channel, key, session_id, client=True)
    secure.send(b"OPEN")
    secure.expect(b"READY")
    return secure


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run a persistent encrypted project service.")
    parser.add_argument("role", choices=["kdc", "server"])
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    try:
        server_key = master_key("server")
        if args.role == "kdc":
            client_key = master_key("client")
            if client_key == server_key:
                parser.error("client and server master keys must differ")
            address, session = KDC_ADDRESS, partial(issue_key, client_key, server_key)
        else:
            address, session = SERVER_ADDRESS, partial(secure_server, server_key)
        with listener(address, session) as server:
            LOG.info("%s listening on %s", args.role, address)
            server.serve_forever()
    except ValueError as error:
        parser.error(str(error))
