# Third-Party Notices

**Turnbuckle** binaries, web bundles, and Docker images include or depend on the following notable third-party open-source components:

## Rust Dependencies (`Cargo.lock`)
- Most crates are licensed under **MIT** or **Apache-2.0** (dual `MIT OR Apache-2.0`).
- `webauthn-rs` (and `webauthn-rs-core`, `webauthn-rs-proto`, `webauthn-attestation-ca`, `crypto-glue`): **MPL-2.0**.
- `ring`: **Apache-2.0 AND ISC**.
- `rustls`, `hyper-rustls`: **Apache-2.0 OR ISC OR MIT**; `rustls-webpki`: **ISC**.
- `webpki-roots`: **CDLA-Permissive-2.0**.
- `x25519-dalek`, `subtle`: **BSD-3-Clause**.
- `icu_*`, `yoke-derive`, `zerofrom-derive`, `zerovec-derive`, `unicode-*`: **Unicode-3.0**.
- `ksni`: **Unlicense**; `zlib-rs`: **Zlib**.

## Web Dependencies (`web/package-lock.json`)
- Predominantly **MIT**, **Apache-2.0**, **ISC**, and **BSD-3-Clause** (build-time `lightningcss` is **MPL-2.0**).

## Container System Binaries (`Dockerfile`)
- `wireguard-tools`: **GPL-2.0** (invoked as external CLI subprocess). Upstream source is distributed by Debian.
- `gosu`: **Apache-2.0**; `tini`: **MIT**; `postgresql-client`: **PostgreSQL License**; `curl`: **curl License**.
