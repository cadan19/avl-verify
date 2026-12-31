#!/usr/bin/env python3
"""
avl_verify.py — Zero-dependency offline cryptographic verifier for
AI Vendor Ledger (aivendorledger.com) & EU AI Ledger (euailedger.com)
JSON Evidence Packs, RFC 3161 timestamps, and daily Merkle roots.

License: MIT (Zero external Python packages required; uses Python 3.8+ stdlib + optional OpenSSL CLI).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
GENESIS_HASH = "0" * 64


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.match(value.strip()))


def normalize_utc_microseconds(iso_ts: str) -> str:
    """Format an ISO-8601 UTC timestamp to Postgres to_char 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'."""
    s = iso_ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(s)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    utc = parsed.astimezone(dt.timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def compute_row_hash(row: Dict[str, Any], source_id: str) -> str:
    """
    Recompute the exact append-only ledger row_hash formula:
      SHA256(UTF8(concat_ws('|',
        prev_hash, source_id, snapshot_ref, observed_utc_iso_us_z,
        http_status, fetch_outcome, sha256, coalesce(content_length_bytes, '')
      )))
    """
    prev_hash = str(row.get("prev_hash", "")).strip()
    snapshot_ref = str(row.get("snapshot_ref", "")).strip()
    observed_utc = normalize_utc_microseconds(str(row.get("observed_utc", "")))
    http_status = str(row.get("http_status", ""))
    fetch_outcome = str(row.get("fetch_outcome", ""))
    digest = str(row.get("sha256") or row.get("norm_sha256") or "").strip()
    clen = row.get("content_length_bytes")
    clen_str = "" if clen is None else str(clen)

    parts = [
        prev_hash,
        source_id.strip(),
        snapshot_ref,
        observed_utc,
        http_status,
        fetch_outcome,
        digest,
        clen_str,
    ]
    payload = "|".join(parts).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def merkle_leaf_hash(row_hash_hex: str) -> bytes:
    """RFC 6962 domain-separated leaf hash: SHA256(0x00 || UTF8(lowercase_row_hash))."""
    return hashlib.sha256(b"\x00" + row_hash_hex.strip().lower().encode("ascii")).digest()


def merkle_node_hash(left: bytes, right: bytes) -> bytes:
    """RFC 6962 domain-separated interior node hash: SHA256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def compute_merkle_root(row_hashes: List[str]) -> str:
    """Deterministic binary SHA-256 Merkle root over sorted unique row hashes."""
    cleaned = sorted({h.strip().lower() for h in row_hashes if is_hex64(h)})
    if not cleaned:
        return hashlib.sha256(b"").hexdigest()
    level = [merkle_leaf_hash(h) for h in cleaned]
    while len(level) > 1:
        nxt: List[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if (i + 1) < len(level) else left
            nxt.append(merkle_node_hash(left, right))
        level = nxt
    return level[0].hex()


def verify_rfc3161_token(
    tsr_path: Path,
    expected_digest_hex: str,
    ca_file: Optional[Path] = None,
    untrusted_certs: Optional[Path] = None,
    expected_token_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify a DER-encoded RFC 3161 TimeStampResp (.tsr/.der) using OpenSSL CLI."""
    result: Dict[str, Any] = {
        "tsr_file": str(tsr_path),
        "token_sha256_match": None,
        "openssl_verified": False,
        "openssl_output": "",
    }
    if not tsr_path.exists():
        result["error"] = f"TSR file not found: {tsr_path}"
        return result

    raw = tsr_path.read_bytes()
    actual_token_sha256 = hashlib.sha256(raw).hexdigest()
    result["actual_token_sha256"] = actual_token_sha256
    if expected_token_sha256:
        result["token_sha256_match"] = (
            actual_token_sha256.lower() == expected_token_sha256.strip().lower()
        )

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        result["error"] = "OpenSSL CLI not found on PATH; cannot run `openssl ts -verify`."
        return result

    cmd = [
        openssl_bin,
        "ts",
        "-verify",
        "-digest",
        expected_digest_hex.strip().lower(),
        "-in",
        str(tsr_path),
    ]
    if ca_file:
        cmd.extend(["-CAfile", str(ca_file)])
    if untrusted_certs:
        cmd.extend(["-untrusted", str(untrusted_certs)])

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    result["openssl_output"] = combined
    result["openssl_verified"] = (proc.returncode == 0) and ("Verification: OK" in combined)
    return result


def load_pack(path_or_url: str, is_url: bool) -> Dict[str, Any]:
    if is_url:
        req = urllib.request.Request(
            path_or_url,
            headers={"User-Agent": "avl-verify/1.0 (+https://aivendorledger.org)"},
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))
    return json.loads(Path(path_or_url).read_text(encoding="utf-8"))


def verify_evidence_pack(
    pack: Dict[str, Any],
    source_id: Optional[str] = None,
    tsr_path: Optional[Path] = None,
    ca_file: Optional[Path] = None,
    untrusted_certs: Optional[Path] = None,
    merkle_log_path: Optional[Path] = None,
) -> Tuple[bool, Dict[str, Any]]:
    history_raw = pack.get("attestation_history")
    if not isinstance(history_raw, list) or not history_raw:
        return False, {"error": "Missing or empty `attestation_history` array in Evidence Pack."}

    # Order chronologically (oldest -> newest)
    chrono = sorted(
        history_raw,
        key=lambda r: (str(r.get("observed_utc", "")), str(r.get("attestation_id", ""))),
    )

    errors: List[str] = []
    warnings: List[str] = []

    broken_links = 0
    invalid_hash_formats = 0
    recomputed_checked = 0
    recomputed_mismatches = 0
    verified_obs = 0
    tsa_verified_obs = 0
    vault_backed_obs = 0

    eff_source_id = source_id or (pack.get("source") or {}).get("id")

    for idx, row in enumerate(chrono):
        row_hash = str(row.get("row_hash") or "").strip()
        prev_hash = str(row.get("prev_hash") or "").strip()
        snap_ref = str(row.get("snapshot_ref") or f"index-{idx}")

        if not is_hex64(row_hash):
            invalid_hash_formats += 1
            errors.append(f"[{snap_ref}] Invalid row_hash format: {row_hash!r}")
        if not is_hex64(prev_hash):
            invalid_hash_formats += 1
            errors.append(f"[{snap_ref}] Invalid prev_hash format: {prev_hash!r}")

        if idx > 0:
            prior_row_hash = str(chrono[idx - 1].get("row_hash") or "").strip()
            if prev_hash.lower() != prior_row_hash.lower():
                broken_links += 1
                errors.append(
                    f"[{snap_ref}] Broken chain link: prev_hash={prev_hash} != prior row_hash={prior_row_hash}"
                )

        if row.get("fetch_outcome") == "verified":
            verified_obs += 1
            norm_h = row.get("norm_sha256") or row.get("sha256")
            if not is_hex64(norm_h):
                invalid_hash_formats += 1
                errors.append(f"[{snap_ref}] Verified row missing valid norm_sha256/sha256")
            raw_h = row.get("raw_sha256")
            if raw_h is not None and not is_hex64(raw_h):
                invalid_hash_formats += 1
                errors.append(f"[{snap_ref}] Invalid raw_sha256 format: {raw_h!r}")

        if row.get("has_vault_copy") is True:
            vault_backed_obs += 1

        tsa = row.get("tsa_proof") or {}
        if isinstance(tsa, dict) and tsa.get("verified") is True:
            tsa_verified_obs += 1

        row_src_id = row.get("source_id") or eff_source_id
        if row_src_id and row.get("fetch_outcome") == "verified" and row.get("sha256"):
            recomputed_checked += 1
            expected = compute_row_hash(row, str(row_src_id))
            if expected.lower() != row_hash.lower():
                recomputed_mismatches += 1
                errors.append(
                    f"[{snap_ref}] row_hash mismatch: expected={expected}, actual={row_hash}"
                )

    latest = chrono[-1]
    earliest = chrono[0]
    starts_at_genesis = str(earliest.get("prev_hash", "")).strip() == GENESIS_HASH

    # Verify reported integrity_summary matches independent recomputation
    summary_in_pack = pack.get("integrity_summary") or {}
    if summary_in_pack.get("latest_row_hash") and (
        str(summary_in_pack["latest_row_hash"]).strip().lower()
        != str(latest.get("row_hash", "")).strip().lower()
    ):
        errors.append("integrity_summary.latest_row_hash does not match newest attestation row.")

    if not eff_source_id:
        warnings.append(
            "source_id UUID not present in public Evidence Pack; verified prev_hash->row_hash chain continuity. "
            "Pass --source-id <uuid> for full SHA-256 row_hash preimage recomputation."
        )

    # Optional RFC 3161 .tsr verification
    rfc3161_report: Optional[Dict[str, Any]] = None
    if tsr_path:
        latest_tsa = latest.get("tsa_proof") or {}
        rfc3161_report = verify_rfc3161_token(
            tsr_path=tsr_path,
            expected_digest_hex=str(latest.get("row_hash", "")),
            ca_file=ca_file,
            untrusted_certs=untrusted_certs,
            expected_token_sha256=latest_tsa.get("token_sha256"),
        )
        if not rfc3161_report.get("openssl_verified"):
            errors.append(
                f"RFC 3161 verification failed: {rfc3161_report.get('error') or rfc3161_report.get('openssl_output')}"
            )
        if rfc3161_report.get("token_sha256_match") is False:
            errors.append("RFC 3161 token SHA-256 does not match Evidence Pack tsa_proof.token_sha256.")

    # Optional Daily Merkle Root Transparency Log inclusion check
    merkle_report: Optional[Dict[str, Any]] = None
    if merkle_log_path:
        mlog = json.loads(merkle_log_path.read_text(encoding="utf-8"))
        leaves = mlog.get("leaves") or []
        leaf_hashes = [str(x.get("row_hash", "")).strip().lower() for x in leaves if is_hex64(x.get("row_hash"))]
        recomputed_root = compute_merkle_root(leaf_hashes)
        declared_root = str(mlog.get("combined_merkle_root", "")).strip().lower()
        root_valid = (recomputed_root == declared_root)
        pack_hashes = {str(r.get("row_hash", "")).strip().lower() for r in chrono}
        matched_hashes = sorted(pack_hashes.intersection(set(leaf_hashes)))
        merkle_report = {
            "log_file": str(merkle_log_path),
            "date_utc": mlog.get("date_utc"),
            "leaf_count": len(leaf_hashes),
            "declared_merkle_root": declared_root,
            "recomputed_merkle_root": recomputed_root,
            "merkle_root_valid": root_valid,
            "matching_observations_in_root": len(matched_hashes),
        }
        if not root_valid:
            errors.append("Daily Merkle root log failed independent SHA-256 tree recomputation.")
        if not matched_hashes:
            errors.append("No observation row_hash from this Evidence Pack appears in the supplied Merkle log.")

    passed = len(errors) == 0
    src = pack.get("source") or {}
    report = {
        "verdict": "PASS" if passed else "FAIL",
        "site_code": pack.get("site_code"),
        "canonical_key": src.get("canonical_key"),
        "vendor": src.get("vendor"),
        "scope": src.get("scope"),
        "observations_checked": len(chrono),
        "verified_observations": verified_obs,
        "vault_backed_observations": vault_backed_obs,
        "tsa_verified_observations": tsa_verified_obs,
        "starts_at_genesis": starts_at_genesis,
        "broken_links": broken_links,
        "invalid_hash_formats": invalid_hash_formats,
        "row_hash_preimages_checked": recomputed_checked,
        "row_hash_mismatches": recomputed_mismatches,
        "latest_snapshot_ref": latest.get("snapshot_ref"),
        "latest_observed_utc": latest.get("observed_utc"),
        "latest_norm_sha256": latest.get("norm_sha256") or latest.get("sha256"),
        "latest_raw_sha256": latest.get("raw_sha256"),
        "latest_row_hash": latest.get("row_hash"),
        "rfc3161_verification": rfc3161_report,
        "merkle_log_verification": merkle_report,
        "warnings": warnings,
        "errors": errors,
    }
    return passed, report


def print_human_report(report: Dict[str, Any]) -> None:
    banner = "PASS (CRYPTOGRAPHICALLY VERIFIED)" if report.get("verdict") == "PASS" else "FAIL (INTEGRITY VIOLATION)"
    print(f"=== AI Vendor Ledger Offline Verification: {banner} ===")
    print(f"Edition / Key   : {report.get('site_code')} / {report.get('canonical_key')}")
    print(f"Vendor / Scope  : {report.get('vendor')} — {report.get('scope')}")
    print(f"Observations    : {report.get('observations_checked')} total | {report.get('verified_observations')} verified | {report.get('tsa_verified_observations')} RFC 3161 stamped | {report.get('vault_backed_observations')} vault-backed")
    print(f"Chain Continuity: broken_links={report.get('broken_links')} | starts_at_genesis={report.get('starts_at_genesis')}")
    print(f"Row Preimages   : checked={report.get('row_hash_preimages_checked')} | mismatches={report.get('row_hash_mismatches')}")
    print(f"Latest Snapshot : {report.get('latest_snapshot_ref')} @ {report.get('latest_observed_utc')}")
    print(f"Latest norm_256 : {report.get('latest_norm_sha256')}")
    print(f"Latest row_hash : {report.get('latest_row_hash')}")

    if report.get("rfc3161_verification"):
        r = report["rfc3161_verification"]
        print(f"RFC 3161 Check  : openssl_verified={r.get('openssl_verified')} | token_sha256_match={r.get('token_sha256_match')}")
    if report.get("merkle_log_verification"):
        m = report["merkle_log_verification"]
        print(f"Merkle Log Check: date={m.get('date_utc')} | root_valid={m.get('merkle_root_valid')} | matched_rows={m.get('matching_observations_in_root')}")
    for w in report.get("warnings") or []:
        print(f"[WARN] {w}")
    for e in report.get("errors") or []:
        print(f"[FAIL] {e}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Offline cryptographic verifier for AI Vendor Ledger & EU AI Ledger JSON Evidence Packs."
    )
    parser.add_argument("input", nargs="?", help="Path to a local Evidence Pack JSON file")
    parser.add_argument("--url", help="Live Evidence Pack URL (e.g. https://aivendorledger.com/api/v1/evidence.json?key=xai:tos)")
    parser.add_argument("--source-id", help="Optional source_id UUID to recompute SHA-256 row_hash preimages")
    parser.add_argument("--tsr", type=Path, help="Optional DER-encoded RFC 3161 TimeStampResp (.tsr/.der) for offline OpenSSL verification")
    parser.add_argument("--ca", type=Path, help="CA bundle PEM file for OpenSSL RFC 3161 verification (e.g., FreeTSA cacert.pem)")
    parser.add_argument("--untrusted", type=Path, help="Optional intermediate TSA certificate PEM file")
    parser.add_argument("--merkle-log", type=Path, help="Optional daily transparency log JSON (merkle-roots/YYYY-MM-DD.json)")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON report")
    args = parser.parse_args()

    if not args.input and not args.url:
        parser.error("Provide either a local JSON file path or --url <evidence.json URL>.")

    try:
        pack = load_pack(args.url if args.url else args.input, is_url=bool(args.url))
    except Exception as exc:
        print(f"ERROR: Could not load Evidence Pack: {exc}", file=sys.stderr)
        return 2

    passed, report = verify_evidence_pack(
        pack=pack,
        source_id=args.source_id,
        tsr_path=args.tsr,
        ca_file=args.ca,
        untrusted_certs=args.untrusted,
        merkle_log_path=args.merkle_log,
    )

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_human_report(report)

    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
