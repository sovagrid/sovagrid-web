# Reviewed Agent enrollment through an SSH chain

This extends the existing unrestricted-admin, same-origin browser SSH workflow. Existing direct and single `jump` requests and responses keep their shape. A chain uses a separate mutually exclusive `hops` field and 2 to 16 ordered intermediate nodes. Each connection verifies the reviewed host key before using its own SSH credentials.

| POST under `/api/v1/browser-ssh/` | Request extension | Response extension |
| --- | --- | --- |
| `agent/capabilities` | Exact empty object | `{"protocol":1,"max_hops":16,"max_body_bytes":1228800}` only when the installed root broker confirms capability |
| `target-install-preview` | Optional `hops` array of the 8 existing SSH fields | For a chain, ordered `hops:[{host,port,fingerprint},…]`. This is read-only, including the reachability check from the target to Hub. |
| `agent/prepare`, `agent/resume` | For a chain, `hops` and the target's `host_key_blob`. Each hop has the 8 SSH fields plus its own `host_key_blob`. The existing prepare fields and resume request ID apply. | Existing plan/revision with optional `hop_count` (2–16) for chain records. |
| `agent/apply`, `agent/cleanup`, `agent/status`, `agent/list`, `agent/interrupt` | Existing shape | Existing shape with optional `hop_count` on chain job rows. |

The 8 SSH fields are `host,port,username,method,fingerprint,password,private_key,passphrase`. Exact fields apply at every level. Chain HTTP requests use a 1,228,800-byte aggregate cap and the root broker line including JSON serialization and its envelope uses a 1,310,720-byte cap. Existing non-chain broker requests remain limited to 160 KiB. The broker action for capability discovery is `capabilities`. Unsupported or unavailable broker means the new install workflow is unavailable. Terminal routing and its capability response remain independent.

The immutable logical target alias is `sg-rN-` plus lower-case unpadded Base32 of the SHA-256 digest of an ordered canonical identity. N is the hop count. The identity includes a version, the target address/port/username/key fingerprint and every hop's address/port/username/key fingerprint in order. The existing journal shape stores this alias in `target_connection.host_key_alias`. It contains no SSH secrets, temporary key locations, or raw chain topology. On resume the broker recomputes and compares the full identity before opening any connection. A mismatch yields `TARGET_CHANGED` or `HOST_KEY_MISMATCH`. The physical SSH configuration verifies pinned public keys independently of the journal alias. Each hop receives only its own credential through the private transport. The older broker cannot resume a chain but can still read its journal. SSH request fields and temporary files are cleared using the existing job lifecycle.

Prepare stages the checked bundle under the existing policy. Apply still requires deliberate confirmation and exact current revision. Generated reverse SSH enrollment traffic from the target to Hub keeps the existing target-to-Hub connectivity requirement.
