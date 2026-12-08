"""This driver checks the numerical message exchange over real loopback TCP connections. It starts temporary listeners by default or connects to running services on their standard ports. Automatic mode sends a fixed set of values and, with the KDC enabled, opens a second connection to check that the same master keys yield a fresh session key. Manual mode sends numerical strings from the command line or terminal. A successful run verifies every echo and closing reply and reports the number of confirmed messages."""

import argparse
from contextlib import ExitStack, contextmanager
from functools import partial
import logging
import socket
from threading import Thread

from socket_app import Channel, NUMBER, SERVER_ADDRESS, listener, receive_values, send_values


@contextmanager
def background(session):
    """Start a loopback listener for the supplied channel handler and yield its assigned address. On exit stop the accept loop, join its thread and release the listening socket."""
    with listener(("127.0.0.1", 0), session) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield server.server_address
        finally:
            server.shutdown()
            thread.join()


def run(values, encrypted, external, automatic):
    """Exchange a list of numerical strings using the selected encryption and listener settings. An automatic encrypted run compares keys from two independent connections and fails if they match."""
    with ExitStack() as services:
        address = SERVER_ADDRESS
        session = receive_values
        if encrypted:
            from kdc import KDC_ADDRESS, issue_key, master_key, secure_client, secure_server
            from secrets import token_bytes

            kdc_address = KDC_ADDRESS
            if external:
                client_key = master_key("client")
            else:
                client_key, server_key = token_bytes(16), token_bytes(16)
                kdc_address = services.enter_context(background(partial(issue_key, client_key, server_key)))
                session = partial(secure_server, server_key)
        if not external:
            address = services.enter_context(background(session))

        previous_key = None
        sessions = 2 if automatic and encrypted else 1
        for number in range(1, sessions + 1):
            with socket.create_connection(address, timeout=5) as sock, sock.makefile("rwb") as stream:
                channel = Channel(stream)
                if encrypted:
                    channel = secure_client(client_key, kdc_address, channel)
                    if channel.key == previous_key:
                        raise ValueError("KDC reused the previous session key")
                    previous_key = channel.key
                send_values(channel, values)
            print(f"Session {number} passed. Confirmed {len(values)} value(s).")
        if sessions == 2:
            print("Verified two different session keys.")


def main():
    """Read mode flags and numeric values from the command line. With -manual and no values, read one value per line until a blank line or EOF. Invalid input and failed exchanges exit with an error."""
    parser = argparse.ArgumentParser(description=__doc__)
    protection = parser.add_mutually_exclusive_group()
    protection.add_argument("--kdc", dest="encrypted", action="store_true", help="use AES-128-GCM")
    protection.add_argument("--no-kdc", dest="encrypted", action="store_false", help="use plaintext (default)")
    parser.set_defaults(encrypted=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("-auto", "--auto", action="store_true", help="send preset values (default)")
    mode.add_argument("-manual", "--manual", action="store_true", help="send your own values")
    parser.add_argument("--connect", action="store_true", help="use existing loopback services")
    parser.add_argument("values", nargs="*", help="numbers to send in manual mode")
    args = parser.parse_args()
    values = args.values
    if args.manual and not values:
        print("Enter one number per line. A blank line finishes the list.")
        try:
            while value := input():
                values.append(value)
        except EOFError:
            pass
    if args.manual:
        if not values or any(not NUMBER.fullmatch(value.encode()) for value in values):
            parser.error("manual mode requires one or more numerical values")
    else:
        if values:
            parser.error("use -manual to send command-line values")
        values = ["100", "0", "-3.50"]
    logging.basicConfig(level=logging.INFO, format="%(name)s %(levelname)s %(message)s")
    try:
        run(values, args.encrypted, args.connect, not args.manual)
    except (OSError, ValueError, EOFError) as error:
        parser.exit(1, f"Exchange failed: {error}\n")


if __name__ == "__main__":
    main()
