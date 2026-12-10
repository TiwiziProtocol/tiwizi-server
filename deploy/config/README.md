# Example reference server configurations (synthetic)

| File                    | Role       | Use                                                                                     |
| ----------------------- | ---------- | --------------------------------------------------------------------------------------- |
| `issuer.example.json`   | `issuer`   | Issuer-only deployment: HTTPS issuance API, public controller document and status list. |
| `verifier.example.json` | `verifier` | Verifier-only deployment. Must never mount issuer storage.                              |
| `combined.example.json` | `combined` | Single-host synthetic demonstration only.                                               |

Replace each `REPLACE_WITH_SHA256_HEX_OF_*` value with the SHA-256 hex digest of a random bearer
token you generate (for example `openssl rand -hex 32 > token; printf %s "$(cat token)" | sha256sum`).
The configuration stores only digests, never tokens. The server refuses to start until every
placeholder is replaced. `deploy/scripts/synthetic-init.sh` generates complete configurations for the
Compose quickstart. Files must be owned by the service user and mode 0600.
