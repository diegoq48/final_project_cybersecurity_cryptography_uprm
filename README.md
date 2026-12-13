#Contributors
Diego Quinones (802-22-4049)
Eric Rivera (802-20-5547)____________________________


# final_project_cybersecurity_cryptography_uprm
final project for cybersecuirty class uprm implementing a mitm attack and the attached infrastructure

## Run a loopback check

Use Python 3.8 or later. Plaintext mode uses the standard library. Install the AES-GCM dependency for encrypted runs in your Python environment.

```sh
python3 -m pip install -r requirements.txt
python3 driver.py --no-kdc -auto
python3 driver.py --kdc -auto
python3 driver.py --kdc -manual 100 0 -3.50
```

The driver starts temporary listeners and exits after verifying every echo and the final server reply. The encrypted auto run opens two connections with the same master keys and checks that their session keys differ. Use `-manual` alone to enter values one per line, ending with a blank line. Signs, decimals, and scientific notation are supported. For negative exponents or values that look like flags, use `-manual -- -1e3 2e-4`. The server preserves the spelling of each number.

## Run persistent services

For plaintext, run `python3 socket_app.py` in one terminal. Run `python3 driver.py --connect --no-kdc -manual 100 200` in another. The listener stays on 127.0.0.1 port 8000 until Ctrl-C.

For encryption, provision two different AES-128 master keys before starting the processes. Generate each with a separate invocation of the following command, then set the environment variables in the appropriate terminals. Keep the same pair across client sessions.

```sh
python3 -c 'import secrets; print(secrets.token_hex(16))'
```

## Message and key confirmation

For each value, the client sends a message such as `Value = 100`. The server logs and echoes it. The client checks the echo byte for byte and sends a numbered acknowledgment. The server waits for that acknowledgment before processing another value on the connection. A bad confirmation closes that connection. Other clients can continue.

In encrypted mode the server supplies a fresh session identifier. The client authenticates its request to the KDC, recovers its session key and forwards the KDC-issued encrypted ticket to the server. The server opens the ticket with its own master key. Both peers confirm possession by exchanging encrypted handshake messages, then use AES-GCM for values, echoes and acknowledgments. Each direction has its own nonce counter. The logs display the received values and confirmation numbers and omit all keys.
