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

Run the existing regression suite from this directory:

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm test
```

Tests with real SSH handshakes bind disposable loopback TCP/Unix sockets.
Container packaging must include both `server.js` and the complete `src/`
directory. The frontend and its assets are packaged separately.
