# avl-verify — Offline Cryptographic Verifier & Daily Merkle Transparency Log

Zero-dependency open-source verification tooling for the **AI Vendor Ledger** ([aivendorledger.com](https://aivendorledger.com)) and **EU AI Ledger** ([euailedger.com](https://euailedger.com)), coordinated under [aivendorledger.org](https://aivendorledger.org).

Designed for enterprise TPRM auditors, Data Protection Officers (DPOs), legal counsel, and M&A due diligence teams to independently verify vendor policy observations **offline** without trusting the observatory's servers.

---

## What It Verifies

1. **Append-Only Hash-Chain Continuity (`prev_hash -> row_hash`):** Confirms every observation in a JSON Evidence Pack chains cleanly to the prior attestation with zero gaps or mutations.
2. **Deterministic Row Preimage Recomputation:** When `source_id` is available (via `--source-id <uuid>` or database export), independently recomputes:
   ```text
   row_hash = SHA-256(
     prev_hash | source_id | snapshot_ref | observed_utc_iso_us_z |
     http_status | fetch_outcome | sha256 | content_length_bytes
   )
   ```
3. **Dual-Hash Integrity (`norm_sha256` & `raw_sha256`):** Validates digest formatting across both deterministically normalized legal content hashes (`norm_sha256`) and raw archived HTTP byte hashes (`raw_sha256`).
4. **Offline RFC 3161 Timestamp Verification:** Invokes `openssl ts -verify` against DER-encoded `.tsr` tokens from independent Time Stamping Authorities (FreeTSA / DigiCert) and cross-checks `tsa_proof.token_sha256`.
5. **Daily Merkle Root Inclusion (`merkle-roots/YYYY-MM-DD.json`):** Recomputes the RFC 6962-style domain-separated SHA-256 binary Merkle tree (`0x00` leaf prefix, `0x01` internal node prefix) and confirms that the Evidence Pack's `row_hash` is anchored in the published daily transparency log.

---

## Quick Start

Requires **Python 3.8+** (standard library only; zero `pip install` needed) and optionally `openssl` for RFC 3161 `.tsr` verification.

### 1. Verify a Live Public Evidence Pack

```bash
# Global Edition (aivendorledger.com)
python3 avl_verify.py --url "https://aivendorledger.com/api/v1/evidence.json?key=xai:tos"

# European AI Act Edition (euailedger.com)
python3 avl_verify.py --url "https://euailedger.com/api/v1/evidence.json?key=eual:ec:ai-office"
```

### 2. Verify a Downloaded Evidence Pack Completely Offline

```bash
curl -sS "https://aivendorledger.com/api/v1/evidence.json?key=openai:dpa" -o openai-dpa-evidence.json
python3 avl_verify.py openai-dpa-evidence.json
```

### 3. Verify Against a Daily Merkle Root Transparency Log

```bash
python3 avl_verify.py openai-dpa-evidence.json --merkle-log merkle-roots/2026-12-31.json
```

### 4. Verify an RFC 3161 `.tsr` Proof Offline with OpenSSL

```bash
# Download FreeTSA CA certificate once:
curl -sS https://freetsa.org/files/cacert.pem -o freetsa-cacert.pem

python3 avl_verify.py openai-dpa-evidence.json \
  --tsr observation.tsr \
  --ca freetsa-cacert.pem
```

### 5. Machine-Readable JSON Output (CI / Compliance Pipelines)

```bash
python3 avl_verify.py openai-dpa-evidence.json --json
# Exit code 0 = PASS, 1 = Integrity Failure, 2 = Input Error
```

---

## Daily Merkle Root Transparency Log

Every day after the `06:25 UTC` self-healing audit completes, a deterministic SHA-256 Merkle root is computed over all attested `row_hash` values across both `avl` and `eual` and committed to `merkle-roots/YYYY-MM-DD.json`.

Run manually with Node.js 18+ or Windows PowerShell 5.1:

```bash
# Node.js (Linux / macOS / CI)
node daily-merkle-root.mjs --date 2026-12-31

# Windows PowerShell 5.1
powershell -ExecutionPolicy Bypass -File .\daily-merkle-root.ps1 -DateUtc 2026-12-31
```

---

## Digest-Only Legal Boundary

All Evidence Packs and Merkle root logs contain strictly **factual cryptographic digests, HTTP metadata, and observation timestamps**. No copyrighted vendor policy text is stored in or distributed by this repository.

## License

MIT — see [LICENSE](./LICENSE).
