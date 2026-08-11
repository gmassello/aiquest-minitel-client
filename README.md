<h1 align="center">MiniTel-Lite Client</h1>

<p align="center">
  <b>A TCP client for the MiniTel-Lite v3.0 protocol — records every session, and replays it in the terminal.</b><br>
  Built for the AI Quest Challenge: authenticate against JOSHUA, run <code>DUMP</code> twice, retrieve the override code.
</p>

<p align="center">
  <img alt="Python 3.8+" src="https://img.shields.io/badge/python-3.8%2B-3776AB?logo=python&logoColor=white">
  <img alt="Protocol MiniTel-Lite v3.0" src="https://img.shields.io/badge/protocol-MiniTel--Lite%20v3.0-6933FF">
  <img alt="Coverage gate 80%" src="https://img.shields.io/badge/coverage%20gate-80%25-black">
  <img alt="TUI: rich" src="https://img.shields.io/badge/TUI-rich-009688">
</p>

---

## What it does

The MiniTel-Lite server only hands over the override code on the **second**
`DUMP` — the first always fails, by design. Getting there means speaking the
binary protocol exactly right: SHA-256 per frame, a strict even/odd nonce
sequence, and a 2-second server-side timeout that drops you on any deviation.

This client does that, and does two more things around it:

- **Records** every request and response to a timestamped JSON file, so a run
  can be audited after the fact.
- **Replays** that file in an interactive terminal UI, step by step.

Any protocol violation — bad nonce, bad hash, malformed frame — is an immediate
disconnection on the server side, so the client validates before sending and on
every frame received rather than trusting the wire.

## Contents

[Quickstart](#quickstart) · [How it works](#how-it-works) ·
[Protocol](#protocol) · [Session recording](#session-recording) ·
[Replay TUI](#replay-tui) · [Tests](#tests) ·
[Design decisions](#design-decisions) · [Security](#security)

## Quickstart

**Requirements:** Python 3.8+. The only runtime dependency is
[`rich`](https://github.com/Textualize/rich) (the replay UI).

```bash
python3 -m venv venv && source venv/bin/activate
pip install -e ".[dev]"          # drop [dev] to skip pytest + pytest-cov
```

`--host` and `--port` are **required** — there are no baked-in server defaults.

```bash
# run the mission and record the session
python -m minitel.client --host "$JOSHUA_HOST" --port "$JOSHUA_PORT" --record

# over TLS, with verbose logs
python -m minitel.client --host "$JOSHUA_HOST" --port "$JOSHUA_PORT" \
  --ssl --timeout 10 --log-level DEBUG --record
```

Two console scripts are installed as well: `minitel-client` and `minitel-replay`.

| Flag | Default | Purpose |
|---|---|---|
| `--host` | *required* | Server hostname or IP (validated, no injection) |
| `--port` | *required* | Server port, 1–65535 |
| `--timeout` | `5.0` | Socket timeout in seconds (max 300) |
| `--record` | off | Write the session to `sessions/session_<ts>.json` |
| `--ssl` | off | Wrap the connection in TLS |
| `--no-ssl-verify` | off | Skip certificate verification — debugging only |
| `--log-level` | `INFO` | `DEBUG` · `INFO` · `WARNING` · `ERROR` |

## How it works

```mermaid
flowchart TD
    CLI["CLI — argparse<br/>host · port · ssl · record"] --> V["validation.py<br/>host · port · timeout · payload"]
    CLI --> C["client.py<br/>connect · retry · TLS · command flow"]
    C -->|"encode / decode"| P["protocol.py<br/>Frame · Encoder · Decoder · NonceManager"]
    P -->|"LEN + Base64(CMD · NONCE · PAYLOAD · SHA-256)"| S(["MiniTel-Lite server"])
    C -.->|"if --record"| R["session.py<br/>timestamped JSON"]
    R --> F[("sessions/*.json")]
    F --> T["replay.py<br/>rich TUI, N/P/R/H/Q"]
```

Six modules, one responsibility each:

| Module | Owns |
|---|---|
| `minitel/protocol.py` | The wire format. `Frame`, `ProtocolEncoder`, `ProtocolDecoder`, and `NonceManager` — the only code that knows about bytes. |
| `minitel/client.py` | The conversation. Connection, retries, TLS, `HELLO → DUMP → DUMP → STOP_CMD`, graceful teardown. |
| `minitel/session.py` | Recording. Interaction capture and atomic JSON serialisation; injected into the client, never reached into. |
| `minitel/replay.py` | Reading a recording back, as a `rich` TUI. Depends on the file format, not on the client. |
| `minitel/validation.py` | `InputValidator` — one place for every bound: hostnames, ports, timeouts, nonces, command codes, payloads. Called from the CLI *and* from `Frame.__post_init__`. |
| `minitel/constants.py` | Every magic number in the protocol (frame sizes, offsets, limits, patterns), named once. |

Recording is **dependency-injected** into the client, so the network path has no
idea whether it is being recorded — and the replay tool has no dependency on the
network path at all.

## Protocol

Full specification: [`docs/protocol.md`](docs/protocol.md).

**Wire format**

```
LEN (2 bytes, big-endian) | DATA_B64 (LEN bytes)
```

**Binary frame, after Base64 decoding**

```
CMD (1) | NONCE (4, big-endian) | PAYLOAD (0–65535) | HASH (32, SHA-256)
```

`HASH = SHA-256(CMD + NONCE + PAYLOAD)`, compared with `hmac.compare_digest`.
Minimum frame: **37 bytes**.

| Command | Code | Response |
|---|---|---|
| `HELLO` | `0x01` | `HELLO_ACK` `0x81` |
| `DUMP` | `0x02` | `DUMP_FAILED` `0x82` / `DUMP_OK` `0x83` |
| `STOP_CMD` | `0x04` | `STOP_OK` `0x84` |

**Nonces are the trap.** The client sends even numbers, the server answers with
the next odd one, and a single mismatch is an instant disconnection.
`NonceManager` steps by 2 and validates every response:

```
HELLO    n=0  →  HELLO_ACK    n=1
DUMP     n=2  →  DUMP_FAILED  n=3     ← expected: the first DUMP always fails
DUMP     n=4  →  DUMP_OK      n=5     ← override code in the payload
STOP_CMD n=6  →  STOP_OK      n=7
```

## Session recording

`--record` writes `sessions/session_YYYYMMDD_HHMMSS.json`: metadata plus one
entry per interaction, in order.

```json
{
  "session_metadata": {
    "session_id": "20250917_095542",
    "total_interactions": 8,
    "duration_seconds": 0.9046251773834229
  },
  "interactions": [
    { "step_number": 3, "interaction_type": "request",  "command": "DUMP",        "nonce": 2, "payload_size": 0 },
    { "step_number": 4, "interaction_type": "response", "command": "DUMP_FAILED", "nonce": 3, "payload_size": 0 }
  ]
}
```

Timestamps are Unix floats, so step-to-step latency is recoverable. A full
example run ships in [`sessions/`](sessions).

## Replay TUI

```bash
python -m minitel.replay --list                              # list recordings
python -m minitel.replay sessions/session_20250917_095542.json
python -m minitel.replay --sessions-dir ./other-sessions --list
```

| Key | Action |
|---|---|
| `N` | Next step |
| `P` | Previous step |
| `R` | Restart from the beginning |
| `H` | Help |
| `Q` | Quit |

Each step shows the step number out of the total, the command, its nonce, and
the payload — colour-coded request vs. response.

## Tests

```bash
pytest                              # coverage + 80% gate are in pyproject.toml
pytest tests/test_protocol.py -v    # one module
```

`pyproject.toml` pins `--cov=minitel --cov-fail-under=80`, so a run that drops
below the contest threshold fails rather than warning. The HTML report lands in
`htmlcov/`.

Six suites, all offline — sockets are mocked, no server required:

| Suite | Covers |
|---|---|
| `test_protocol.py` | Encode/decode round-trips, hash tampering, truncated frames, nonce sequencing |
| `test_client.py` / `test_client_extended.py` | Full command flow, retries, timeouts, mid-session disconnects, CLI parsing |
| `test_session.py` | Recording, serialisation, file naming, metadata |
| `test_replay.py` | Navigation, malformed recordings, rendering |
| `test_validation.py` | 26 tests on the validation framework — the injection and bounds surface |

## Design decisions

<details>
<summary><b>Why validation is a module and not scattered <code>if</code>s</b></summary>

Everything that crosses a boundary — CLI arguments, decoded frames, payloads —
goes through `InputValidator`. `Frame.__post_init__` calls it too, so a frame
object cannot exist in an invalid state, whether it was built by this client or
decoded off the wire. One place to read, one place to harden: hostnames match an
RFC-shaped pattern (and multicast/malformed addresses are rejected), ports and
timeouts are bounded, payloads are size- and null-byte-checked.

</details>

<details>
<summary><b>How disconnections and edge cases are handled</b></summary>

The brief warns the server locks itself down without notice, so:

- **Reconnection** with retries and a fixed delay between attempts
  (`DEFAULT_MAX_RETRIES = 3`, `DEFAULT_RETRY_DELAY`).
- **Timeouts** are explicit at the socket level; the server's own limit is 2s,
  and the client default of 5s covers a slow handshake without hanging.
- **Protocol violations** — hash mismatch, nonce mismatch, bad Base64, undersized
  frame — raise before any state changes, and the client tears the connection
  down deliberately instead of drifting out of sync.
- **Partial reads** are handled by reading the 2-byte length prefix first
  (`ProtocolDecoder.extract_length`) and then exactly that many bytes.
- **`STOP_CMD` on the way out** when the mission completes, so the server frees
  the slot instead of waiting for its own timeout. On failure paths the client
  goes straight to `disconnect()`, from a `finally`, so the socket is never left
  open either way.

</details>

<details>
<summary><b>Why the recorder is injected</b></summary>

The client takes a recorder or `None`. Recording therefore adds no branch to the
protocol path, the replay tool depends only on the JSON schema, and tests can
assert on recorded interactions without touching a socket.

</details>

## Security

- **No hardcoded servers, credentials or secrets.** `--host` and `--port` are
  required; prefer environment variables over shell history for real endpoints.
- **TLS** via `--ssl`, with certificate verification on by default;
  `--no-ssl-verify` exists for local debugging and says so.
- **Injection-resistant input** — every argument passes the validation framework
  before it reaches a socket call.
- **No secrets in logs.** Errors report the failure mode, not the payload.

Recorded sessions contain whatever the server returned, including the override
code. Treat `sessions/*.json` as sensitive before sharing a run.
