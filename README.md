# Tiwizi Protocol — Reference Server and HTTP API

Open standards and infrastructure for verifiable volunteering and human contributions. ⵜⵉⵡⵉⵣⵉ — Founded in Morocco. Built for the world.

> **Status: v0.1.0-alpha.1 — Public Developer Preview (experimental).** Not suitable for production
> credentials, real personal data, regulated deployments or operational reliance. No independent security
> audit, legal production approval or independent interoperability verification has been completed. Use
> synthetic data and keys only.
>
> **Licence:** Apache-2.0. Copyright 2026 Jawad Benhammou. Path-level SPDX identifiers are in `REUSE.toml`;
> third-party material keeps its own licence (`THIRD_PARTY_NOTICES.md`). The licences grant no rights in
> the Tiwizi Protocol names or logos.

**Where this fits.** Installs the SDK from verified tarballs vendored from tiwizi-sdk-js. tiwizi-verifier talks to it over its HTTP API only; issuer and verifier run as separate processes with separate trust boundaries. Repository directory: [TiwiziProtocol](https://github.com/TiwiziProtocol).

| Path              | Contents                                                                                                             |
| ----------------- | -------------------------------------------------------------------------------------------------------------------- |
| `packages/api`    | `@volunteer-protocol/api`: HTTP API (issuer and verifier roles), reference server, backup and restore (`tiwizi-api`) |
| `deploy/`         | Docker Compose reference deployment, configuration examples, quickstart, image checks                                |
| `Dockerfile`      | Pinned reference image (`tiwizi-reference:0.1.0-synthetic`)                                                          |
| `tests/fixtures/` | Independent HTTPS issuer fixture and test-only crash wrapper for the online suites                                   |
| `consumer/`       | Isolated API consumer test (installed from packed tarballs)                                                          |
| [`docs/`](docs/)  | API reference, architecture, security model, operator guide, backup and recovery, deployment security                |

**Issuer and verifier trust boundaries stay separate**: separate processes, configurations, UIDs and
volumes; the verifier holds no issuer key or database (see [`docs/API_SECURITY_MODEL.md`](docs/API_SECURITY_MODEL.md)).

## Build and test

```bash
node scripts/verify-vendor.mjs   # vendored SDK tarballs match their PROVENANCE.json
npm ci --ignore-scripts
npm run build
npm run test:api                 # 92 HTTP API tests
npm run test:consumer            # 1 isolated API consumer test (packed tarballs, committed lockfile)
bash scripts/run-online-acceptance.sh   # Linux + sudo: real HTTPS in an isolated namespace
                                        # (verification 18, lifecycle 16, reference operations 12)
```

## Reference deployment quickstart (Docker)

```bash
docker build -t tiwizi-reference:0.1.0-synthetic .
bash deploy/scripts/image-check.sh tiwizi-reference:0.1.0-synthetic
bash deploy/quickstart.sh        # 24 checks: provision, approvals, issue, HTTPS verify, correct, revoke,
                                 # updated status, backup and restore into separate volumes
```

The optional web verifier profile (`WEB=1 bash deploy/quickstart.sh`, 31 checks) builds the web verifier
image from a checkout of `TiwiziProtocol/tiwizi-verifier`: by default a sibling directory
(`../tiwizi-verifier`), or the path in `TIWIZI_WEB_VERIFIER_CONTEXT`. That integrated run is part of the
`tiwizi-verifier` CI, so this repository never depends on the web verifier.

## Dependencies

The SDK packages come from `TiwiziProtocol/tiwizi-sdk-js` as **verified package artifacts** vendored in
[`vendor/tiwizi-sdk-js/`](vendor/tiwizi-sdk-js/) (pinned commit, SHA-256, npm integrity and content digest
in `PROVENANCE.json`, checked before installation and before the Docker build). The bundled JSON-LD
context and JSON Schema in `packages/api/src/resources` are checked against the frozen specification by
`npm run check:spec-assets`. Evidence and counts: [`EVIDENCE.md`](EVIDENCE.md).

## Provenance

Migrated as a clean snapshot (no development history) from the private Tiwizi development repository at
the accepted commit `d174bb56089ff102783b912cf54e697c0190cf6a`. Changes made for the split are listed in
[`EVIDENCE.md`](EVIDENCE.md).

## Known limitations

- Synthetic engineering reference: single writer, file-based signing key (no KMS or HSM), no high availability.
- The Docker quickstart generates a synthetic CA, TLS certificates and tokens on your machine; it is not a deployment recipe for real data.
- No container image is published.

The project-wide list is in [KNOWN_LIMITATIONS.md](https://github.com/TiwiziProtocol/governance/blob/main/KNOWN_LIMITATIONS.md).

## Contributing

Contributions to software are made under the Developer Certificate of Origin 1.1 (`git commit -s`). External
pull requests are not accepted yet, until a Code of Conduct contact is designated and the specification patent
commitment is approved; issues and discussions are welcome. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and the [governance repository](https://github.com/TiwiziProtocol/governance).

## Security

Report vulnerabilities privately through GitHub private vulnerability reporting (the repository's
**Security** tab), never in a public issue. See [`SECURITY.md`](SECURITY.md).

## Licence

Apache-2.0. Copyright 2026 Jawad Benhammou. See [`LICENSE`](LICENSE), [`NOTICE`](NOTICE)
and [`REUSE.toml`](REUSE.toml) for path-level SPDX identifiers. Third-party material keeps its own licence:
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). Names and logos are covered by the
[trademark policy](https://github.com/TiwiziProtocol/governance/blob/main/policies/TRADEMARK_POLICY.md), not by these licences.
