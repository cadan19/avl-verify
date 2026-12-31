#!/usr/bin/env node
/**
 * daily-merkle-root.mjs — Zero-dependency Node.js 18+ daily Merkle root generator
 * Computes RFC 6962-style domain-separated SHA-256 Merkle roots across all
 * AI Vendor Ledger (avl) and EU AI Ledger (eual) observations.
 *
 * Usage:
 *   node daily-merkle-root.mjs [--date YYYY-MM-DD] [--input snapshot.json] [--out-dir merkle-roots]
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const HEX64 = /^[0-9a-f]{64}$/;

function sha256Buf(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

function computeMerkleRoot(rowHashes) {
  const sorted = [...new Set(
    rowHashes
      .map((h) => String(h || '').trim().toLowerCase())
      .filter((h) => HEX64.test(h))
  )].sort();

  if (sorted.length === 0) {
    return sha256Buf(Buffer.alloc(0)).toString('hex');
  }

  let level = sorted.map((h) =>
    sha256Buf(Buffer.concat([Buffer.from([0x00]), Buffer.from(h, 'ascii')]))
  );

  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(sha256Buf(Buffer.concat([Buffer.from([0x01]), left, right])));
    }
    level = next;
  }
  return level[0].toString('hex');
}

function parseArgs(argv) {
  const args = {
    date: new Date().toISOString().slice(0, 10),
    input: '',
    outDir: path.join(process.cwd(), 'merkle-roots'),
  };
  for (let i = 2; i < argv.length; i++) {
    if (argv[i] === '--date' && argv[i + 1]) args.date = argv[++i];
    else if (argv[i] === '--input' && argv[i + 1]) args.input = argv[++i];
    else if (argv[i] === '--out-dir' && argv[i + 1]) args.outDir = argv[++i];
  }
  return args;
}

async function fetchJson(url) {
  const res = await fetch(url, {
    headers: { 'User-Agent': 'avl-merkle-transparency/1.0 (+https://aivendorledger.org)' },
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${url}`);
  return res.json();
}

async function main() {
  const args = parseArgs(process.argv);
  let rows = [];

  if (args.input) {
    const snap = JSON.parse(fs.readFileSync(args.input, 'utf8'));
    if (Array.isArray(snap)) rows = snap;
    else rows = [...(snap.avl || []), ...(snap.eual || [])];
  } else {
    const [avl, eual] = await Promise.all([
      fetchJson('https://aivendorledger.com/api/v1/latest.json'),
      fetchJson('https://euailedger.com/api/v1/latest.json'),
    ]);
    rows = [...(avl.rows || []), ...(eual.rows || [])];
  }

  const leaves = rows
    .map((r) => {
      const rh = String(r.row_hash || '').trim().toLowerCase();
      if (!HEX64.test(rh)) return null;
      const nh = String(r.norm_sha256 || r.sha256 || '').trim().toLowerCase();
      return {
        site_code: String(r.site_code || ''),
        canonical_key: String(r.canonical_key || ''),
        vendor: String(r.vendor || ''),
        snapshot_ref: String(r.snapshot_ref || ''),
        observed_utc: String(r.observed_utc || ''),
        fetch_outcome: String(r.fetch_outcome || ''),
        norm_sha256: HEX64.test(nh) ? nh : null,
        row_hash: rh,
        tsa_verified: Boolean(r.tsa_verified),
      };
    })
    .filter(Boolean)
    .sort((a, b) => a.row_hash.localeCompare(b.row_hash));

  const avlLeaves = leaves.filter((l) => l.site_code === 'avl');
  const eualLeaves = leaves.filter((l) => l.site_code === 'eual');

  const log = {
    schema_version: '1.0',
    log_type: 'daily_merkle_transparency_root',
    date_utc: args.date,
    generated_utc: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    hash_algorithm: 'SHA-256',
    tree_spec: 'RFC-6962-domain-separated-binary-merkle',
    leaf_domain_prefix: '0x00',
    node_domain_prefix: '0x01',
    combined_merkle_root: computeMerkleRoot(leaves.map((l) => l.row_hash)),
    total_leaves: leaves.length,
    editions: {
      avl: {
        merkle_root: computeMerkleRoot(avlLeaves.map((l) => l.row_hash)),
        leaf_count: avlLeaves.length,
        verified_count: avlLeaves.filter((l) => l.fetch_outcome === 'verified').length,
        blocked_waf_count: avlLeaves.filter((l) => l.fetch_outcome === 'blocked_waf').length,
        tsa_verified_count: avlLeaves.filter((l) => l.tsa_verified).length,
      },
      eual: {
        merkle_root: computeMerkleRoot(eualLeaves.map((l) => l.row_hash)),
        leaf_count: eualLeaves.length,
        verified_count: eualLeaves.filter((l) => l.fetch_outcome === 'verified').length,
        blocked_waf_count: eualLeaves.filter((l) => l.fetch_outcome === 'blocked_waf').length,
        tsa_verified_count: eualLeaves.filter((l) => l.tsa_verified).length,
      },
    },
    leaves,
  };

  fs.mkdirSync(args.outDir, { recursive: true });
  const outFile = path.join(args.outDir, `${args.date}.json`);
  fs.writeFileSync(outFile, JSON.stringify(log, null, 2) + '\n', 'utf8');
  console.log(`Wrote ${outFile} (${leaves.length} leaves, root=${log.combined_merkle_root})`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
