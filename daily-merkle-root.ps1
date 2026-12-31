# =============================================================================
# daily-merkle-root.ps1 — Compute RFC 6962-style SHA-256 Daily Merkle Root
# Reads observation rows (from a JSON export or live public feeds) and outputs
# a deterministic, digest-only transparency log: merkle-roots/YYYY-MM-DD.json
# Compatible with Windows PowerShell 5.1 (zero external dependencies).
# =============================================================================
param(
    [string]$DateUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd'),
    [string]$InputJson = '',
    [string]$OutDir = (Join-Path $PSScriptRoot 'merkle-roots')
)

$ErrorActionPreference = 'Stop'
$sha = [System.Security.Cryptography.SHA256]::Create()

function Get-Sha256Bytes([byte[]]$Data) {
    return $sha.ComputeHash($Data)
}

function Bytes-ToHex([byte[]]$Bytes) {
    return ([System.BitConverter]::ToString($Bytes) -replace '-', '').ToLowerInvariant()
}

function Compute-MerkleRoot([string[]]$RowHashes) {
    $sorted = @($RowHashes | Where-Object { $_ -match '^[0-9a-fA-F]{64}$' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Sort-Object -Unique)
    if ($sorted.Count -eq 0) {
        return Bytes-ToHex (Get-Sha256Bytes ([byte[]]@()))
    }
    $level = New-Object System.Collections.ArrayList
    foreach ($h in $sorted) {
        $ascii = [System.Text.Encoding]::ASCII.GetBytes($h)
        $buf = New-Object byte[] ($ascii.Length + 1)
        $buf[0] = 0x00
        [Array]::Copy($ascii, 0, $buf, 1, $ascii.Length)
        $null = $level.Add((Get-Sha256Bytes $buf))
    }
    while ($level.Count -gt 1) {
        $next = New-Object System.Collections.ArrayList
        for ($i = 0; $i -lt $level.Count; $i += 2) {
            $left = [byte[]]$level[$i]
            $right = if (($i + 1) -lt $level.Count) { [byte[]]$level[$i + 1] } else { $left }
            $buf = New-Object byte[] (1 + $left.Length + $right.Length)
            $buf[0] = 0x01
            [Array]::Copy($left, 0, $buf, 1, $left.Length)
            [Array]::Copy($right, 0, $buf, 1 + $left.Length, $right.Length)
            $null = $next.Add((Get-Sha256Bytes $buf))
        }
        $level = $next
    }
    return Bytes-ToHex ([byte[]]$level[0])
}

$rows = New-Object System.Collections.ArrayList
if ($InputJson -and (Test-Path $InputJson)) {
    $snap = Get-Content -Raw -Encoding UTF8 $InputJson | ConvertFrom-Json
    if ($snap.avl) { foreach ($r in $snap.avl) { $null = $rows.Add($r) } }
    if ($snap.eual) { foreach ($r in $snap.eual) { $null = $rows.Add($r) } }
    if ($snap -is [System.Array]) { foreach ($r in $snap) { $null = $rows.Add($r) } }
} else {
    Write-Output 'Fetching live public feeds from aivendorledger.com and euailedger.com...'
    $avl = Invoke-RestMethod -Uri 'https://aivendorledger.com/api/v1/latest.json' -Method Get
    $eual = Invoke-RestMethod -Uri 'https://euailedger.com/api/v1/latest.json' -Method Get
    foreach ($r in $avl.rows) { $null = $rows.Add($r) }
    foreach ($r in $eual.rows) { $null = $rows.Add($r) }
}

$leaves = New-Object System.Collections.ArrayList
foreach ($r in $rows) {
    $rh = if ($r.row_hash) { ([string]$r.row_hash).Trim().ToLowerInvariant() } else { '' }
    if ($rh -notmatch '^[0-9a-f]{64}$') { continue }
    $null = $leaves.Add([PSCustomObject]@{
        site_code     = [string]$r.site_code
        canonical_key = [string]$r.canonical_key
        vendor        = [string]$r.vendor
        snapshot_ref  = [string]$r.snapshot_ref
        observed_utc  = [string]$r.observed_utc
        fetch_outcome = [string]$r.fetch_outcome
        norm_sha256   = if ($r.norm_sha256) { ([string]$r.norm_sha256).Trim().ToLowerInvariant() } elseif ($r.sha256) { ([string]$r.sha256).Trim().ToLowerInvariant() } else { $null }
        row_hash      = $rh
        tsa_verified  = [bool]$r.tsa_verified
    })
}

$sortedLeaves = @($leaves | Sort-Object row_hash)
$avlLeaves = @($sortedLeaves | Where-Object { $_.site_code -eq 'avl' })
$eualLeaves = @($sortedLeaves | Where-Object { $_.site_code -eq 'eual' })

$combinedRoot = Compute-MerkleRoot (@($sortedLeaves | ForEach-Object { $_.row_hash }))
$avlRoot = Compute-MerkleRoot (@($avlLeaves | ForEach-Object { $_.row_hash }))
$eualRoot = Compute-MerkleRoot (@($eualLeaves | ForEach-Object { $_.row_hash }))

$logObj = [PSCustomObject]@{
    schema_version       = '1.0'
    log_type             = 'daily_merkle_transparency_root'
    date_utc             = $DateUtc
    generated_utc        = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    hash_algorithm       = 'SHA-256'
    tree_spec            = 'RFC-6962-domain-separated-binary-merkle'
    leaf_domain_prefix   = '0x00'
    node_domain_prefix   = '0x01'
    combined_merkle_root = $combinedRoot
    total_leaves         = $sortedLeaves.Count
    editions             = [PSCustomObject]@{
        avl  = [PSCustomObject]@{
            merkle_root       = $avlRoot
            leaf_count        = $avlLeaves.Count
            verified_count    = (@($avlLeaves | Where-Object { $_.fetch_outcome -eq 'verified' })).Count
            blocked_waf_count = (@($avlLeaves | Where-Object { $_.fetch_outcome -eq 'blocked_waf' })).Count
            tsa_verified_count= (@($avlLeaves | Where-Object { $_.tsa_verified })).Count
        }
        eual = [PSCustomObject]@{
            merkle_root       = $eualRoot
            leaf_count        = $eualLeaves.Count
            verified_count    = (@($eualLeaves | Where-Object { $_.fetch_outcome -eq 'verified' })).Count
            blocked_waf_count = (@($eualLeaves | Where-Object { $_.fetch_outcome -eq 'blocked_waf' })).Count
            tsa_verified_count= (@($eualLeaves | Where-Object { $_.tsa_verified })).Count
        }
    }
    leaves               = $sortedLeaves
}

if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Force -Path $OutDir | Out-Null }
$outFile = Join-Path $OutDir ($DateUtc + '.json')
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
[System.IO.File]::WriteAllText($outFile, ($logObj | ConvertTo-Json -Depth 8), $utf8NoBom)

Write-Output ("MERKLE ROOT GENERATED: {0}" -f $outFile)
Write-Output ("  Date UTC        : {0}" -f $DateUtc)
Write-Output ("  Total Leaves    : {0} (AVL={1}, EUAL={2})" -f $sortedLeaves.Count, $avlLeaves.Count, $eualLeaves.Count)
Write-Output ("  Combined Root   : {0}" -f $combinedRoot)
Write-Output ("  AVL Sub-Root    : {0}" -f $avlRoot)
Write-Output ("  EUAL Sub-Root   : {0}" -f $eualRoot)
