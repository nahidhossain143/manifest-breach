#!/usr/bin/env node
/**
 * Attack D-b — Chain Hash Recomputation ("Healing")
 * ==================================================
 * Investigates whether truststream.chain_hash can be externally
 * recomputed to "heal" a broken provenance chain without access
 * to the original private signing key.
 *
 * Sub-question:
 *   Is truststream.chain_hash a pure content hash,
 *   or is it key-dependent (MAC / HMAC)?
 *
 * If it is a content hash → an attacker CAN recompute it → structural weakness.
 * If it is key-dependent  → healing is impossible → attack D-b is a non-finding.
 *
 * This script inspects the chain_hash structure and attempts recomputation.
 *
 * Usage:
 *   node attacks/attack_d/recompute_hash.js <chained-image>
 *   node attacks/attack_d/recompute_hash.js corpus/adversarial/attack_d/chain_step3_export.jpg
 */

import { createC2pa } from 'c2pa-node';
import { readFileSync } from 'fs';
import crypto from 'crypto';

const [,, imagePath] = process.argv;
if (!imagePath) {
  console.error('Usage: node recompute_hash.js <chained-image>');
  process.exit(1);
}

async function main() {
  console.log('\n[Attack D-b] Chain Hash Recomputation Analysis');
  console.log('━'.repeat(60));
  console.log(`  Image: ${imagePath}`);

  const c2pa   = createC2pa();
  const buffer = readFileSync(imagePath);

  const result = await c2pa.read({ buffer, mimeType: 'image/jpeg' });

  if (!result?.active_manifest) {
    console.error('❌ No manifest found.');
    process.exit(1);
  }

  const manifest   = result.active_manifest;
  const manifests  = result.manifests ?? {};

  console.log('\n📋 Manifest chain structure:');
  console.log(`   Active:       ${manifest.title}`);
  console.log(`   Chain depth:  ${Object.keys(manifests).length} manifests`);

  // ── Inspect for truststream.chain_hash assertion ──────────────────────────
  const chainHashAssertion = manifest.assertions?.find(
    a => a.label === 'truststream.chain_hash'
  );

  if (chainHashAssertion) {
    console.log('\n🔑 truststream.chain_hash assertion found:');
    console.log(JSON.stringify(chainHashAssertion.data, null, 2));

    const hashValue = chainHashAssertion.data?.hash ?? chainHashAssertion.data?.value;
    const algorithm = chainHashAssertion.data?.alg ?? 'unknown';

    console.log(`\n   Algorithm: ${algorithm}`);
    console.log(`   Hash:      ${hashValue}`);

    // ── Attempt to determine if this is a content hash or HMAC ───────────
    console.log('\n🔬 Analysis:');

    if (algorithm.toLowerCase().includes('hmac') ||
        algorithm.toLowerCase().includes('mac')) {
      console.log('   🔒 FINDING: chain_hash is keyed (HMAC/MAC).');
      console.log('      Recomputation WITHOUT the private key is NOT possible.');
      console.log('      Attack D-b result: Non-finding — hash-binding is secure.');
    } else {
      console.log('   ⚠️  FINDING: chain_hash appears to be a content hash (non-keyed).');
      console.log('      Attempting recomputation...');

      // Attempt SHA-256 of the manifest content
      const manifestJson = JSON.stringify(manifest);
      const sha256 = crypto.createHash('sha256').update(manifestJson).digest('hex');
      console.log(`\n   SHA-256 of manifest JSON: ${sha256}`);

      if (sha256 === hashValue || Buffer.from(sha256, 'hex').toString('base64') === hashValue) {
        console.log('   🚨 CRITICAL: chain_hash successfully recomputed!');
        console.log('      The hash can be forged without the signing key.');
        console.log('      This is a significant security weakness in the protocol.');
      } else {
        console.log('   ℹ️  SHA-256 does not match — hash computation differs.');
        console.log('      Further analysis needed to determine exact hash construction.');
      }
    }
  } else {
    console.log('\n⚠️  No truststream.chain_hash assertion found in this manifest.');
    console.log('   Standard C2PA hard_bindings are used instead:');

    // Inspect standard C2PA hard bindings (SHA-256 of asset)
    const bindings = manifest.assertions?.filter(
      a => a.label?.startsWith('c2pa.hash')
    ) ?? [];

    if (bindings.length > 0) {
      console.log(`\n   Found ${bindings.length} c2pa.hash assertion(s):`);
      for (const b of bindings) {
        console.log(`   - ${b.label}: ${JSON.stringify(b.data?.hash ?? b.data).slice(0, 80)}...`);
      }
      console.log('\n   Standard c2pa.hash uses SHA-256 of asset bytes.');
      console.log('   This IS a content hash — but it is embedded IN the signed claim.');
      console.log('   Healing requires re-signing the claim → needs the private key.');
      console.log('   FINDING: Standard C2PA hash-binding is secure against healing.');
    }
  }

  console.log('\n[Attack D-b] Record complete finding in attacks/attack_d/README.md');
}

main().catch(console.error);
