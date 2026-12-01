# SovaGrid SSH gateway

The gateway retains its existing public API and `node server.js` entry point.
`server.js` only re-exports that API and starts the HTTP listener when executed
directly. Importing it does not start a listener.

The source follows the request flow:

- `src/http/handler.js` dispatches requests after origin, rate, body-size and
  administrator checks. `body.js`, `rate-limit.js` and `authorization.js` keep
  those boundaries separate; `agent-proxy.js` handles the local Unix socket.
- `src/protocol/connection.js` validates SSH credentials, endpoints, host keys
  and jump routes. `agent.js`, `amnezia.js` and `restore.js` validate their
  respective request and response shapes. `common.js` holds shared pure
  validators, `constants.js` the protocol limits and allowed values, and
  `platform.js` the minimum Python and systemd versions.
- `src/ssh/transport.js` holds pinned SSH transport and bounded read-only
  execution. `inspection.js` performs host-key, inventory and route checks;
  `grants.js` obtains the fixed local Hub grant. `direct-terminal.js` owns PTY
  session lifecycle and buffers. `amnezia.js` runs the fixed VPN setup flows.
  `credentials.js` centralizes secret erasure and password challenge checks;
  `status-script.js` contains the fixed remote inventory scripts; `config.js`
  selects the SSH client, fixed host endpoint and allowed commands.

Protocol modules do not import SSH transport or HTTP handlers. SSH operations
consume protocol validators; the HTTP handler composes both layers. Existing
constructor/function injection points remain available through `server.js`.
The modules have no import cycles and introduce no additional dependencies.

## Ordered SSH routes

Use `POST /api/v1/browser-ssh/route-capabilities` with `{}` to discover route
support. The response gives `protocol: 1`, supported `operations`, `max_hops`
and `max_body_bytes`. It requires a current unrestricted Hub administrator
on the same origin over HTTPS or loopback HTTP, as do the route operations.

`target-host-key`, `target-status` and `direct-terminal/open` accept `hops` in
place of `jump`. Each hop takes the same SSH credential fields as the legacy
jump. Probe each node with the already confirmed prefix in `hops` and compare
the returned key before including that node in another prefix. A first probe
uses `hops: []`. Status and terminal opening recheck every hop and the target.
These responses carry a public `hops` summary with `host`, `port` and
`fingerprint` for each hop. A connection error may carry the one-based `hop`
number. The terminal continues to use its existing session operations after
opening. Agent enrollment, installation preview, restore and VPN use their
respective existing request formats.

`direct-terminal/events` keeps the same request and response shape. When no
output is buffered, it waits up to 20 seconds for SSH output or session closure.
Only one read can wait per session; four waiting HTTP reads have a separate
admission pool, leaving the eight ordinary operation slots available for input,
resize and other requests. Disconnecting the HTTP reader cancels its wait without
closing SSH. The current administrator is checked again before output is returned.
The Web client batches normal keystrokes for one frame (16 ms) and spaces output
requests by at least 200 ms to stay below the existing 360 reads/minute/IP limit.
Older immediately responding gateways retain an idle backoff that accepted input
can wake. Input is never repeated automatically after an uncertain result.

Run the existing regression suite from this directory:

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm test
```

Tests with real SSH handshakes bind disposable loopback TCP/Unix sockets.
Container packaging must include both `server.js` and the complete `src/`
directory. The frontend and its assets are packaged separately.

## Runtime update admission

Bundled deployments set `SOVAGRID_RUNTIME_ADMISSION_LOCK` to the host-owned,
read-only mounted regular lock file (root:root, mode 0444, one hard link). Health advertises
`runtime_admission: "flock-v1"` only after validating the configuration. Missing
configuration preserves standalone behavior; invalid configuration fails closed
with HTTP 503. The image verifies its existing util-linux `flock` and coreutils `cat` during the build.

Before a request can await authorization, receive a body or start SSH, a bounded
helper acquires a nonblocking shared flock. Requests encountering an updater's
exclusive lock return HTTP 503 BUSY. Each lease uses an independently opened file
description; terminal opening retains its request's lease before the first SSH
await and keeps it through the pending handshake and active shell. Remote close,
errors and disposal release it; retained closed output does not keep a lock.
Ordinary Hub login grants hold only their request lease. Passive terminal event
long polls do not take additional leases because the live shell already owns one.
There are at most eight request slots and four retained terminal slots. The
readiness handshake and helper cleanup are bounded; unexpected loss of a live
lock helper terminates the gateway process so SSH cannot continue unguarded.
