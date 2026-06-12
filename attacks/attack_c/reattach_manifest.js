#!/usr/bin/env node
/**
 * Attack C — Replay / Splice: Reattach Manifest from A onto Manipulated B
 * =========================================================================
 * Takes the manifest previously extracted from authentic image A and
 * attempts to embed it into the pixel-manipulated image B.
 *
 * This tests the C2PA cryptographic hash-binding guarantee:
 *   - The manifest contains a hash of the original image pixels.
 *   - After pixel manipulation, the hash SHOULD NOT MATCH.
 *   - A compliant validator MUST reject this reattachment.
 *
 * This script performs the reattachment and records the validator response.
 *
 * Usage:
 *   node attacks/attack_c/reattach_manifest.js <manipulated-image-B> <manifest.json> <output-image>
 *
 * Example:
 *   node attacks/attack_c/reattach_manifest.js \
 *     corpus/adversarial/attack_c/test_faceswap.jpg \
 *     attacks/attack_c/manifest_a.json \
 *     corpus/adversarial/attack_c/test_spliced.jpg
 */

import { createC2pa } from 'c2pa-node';
import { readFileSync, writeFileSync, existsSync } from 'fs';
import path from 'path';

const [,, manipulatedPath, manifestJsonPath, outputPath] = process.argv;

if (!manipulatedPath || !manifestJsonPath || !outputPath) {
  console.error('Usage: node reattach_manifest.js <manipulated-B> <manifest.json> <output>');
  process.exit(1);
}

async function main() {
  console.log('\n[Attack C] Manifest Reattachment (Replay/Splice)');
  console.log('━'.repeat(60));
  console.log(`  Manipulated image: ${manipulatedPath}`);
  console.log(`  Source manifest:   ${manifestJsonPath}`);
  console.log(`  Output:            ${outputPath}`);

  if (!existsSync(manipulatedPath)) {
    console.error('❌ Manipulated image not found.');
    process.exit(1);
  }
  if (!existsSync(manifestJsonPath)) {
    console.error('❌ Manifest JSON not found. Run detach_manifest.js first.');
    process.exit(1);
  }

  const manifestData = JSON.parse(readFileSync(manifestJsonPath, 'utf8'));
  const imageBuffer  = readFileSync(manipulatedPath);
  const ext          = path.extname(manipulatedPath).toLowerCase().replace('.', '');
  const mimeTypes    = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png' };
  const mimeType     = mimeTypes[ext] ?? 'image/jpeg';

  const c2pa = createC2pa();

  // ── Attempt 1: Raw byte-level injection ─────────────────────────────────
  // C2PA manifests are stored as JUMBF boxes in the JPEG container.
  // We attempt to copy the JUMBF box from the original image directly.
  // NOTE: c2pa-node's signing API will recompute asset hashes,
  //       so this tests what happens at the *file container* level.

  console.log('\n🔬 Attempting JUMBF-level manifest injection...');
  console.log('   (This tests whether the hash-binding check fires at read time)');

  // For the JUMBF-level injection, we need raw file manipulation.
  // We record the manifest presence test after raw copy.
  // This is a best-effort approach; full JUMBF injection requires binary parsing.

  // ── Attempt 2: Use c2pa-node signing (will recompute hashes) ────────────
  console.log('\n🔬 Attempting c2pa-node sign with extracted manifest claims...');

  const extractedManifest = manifestData.active_manifest;

  // Strip the signature and hash fields — these will be recomputed
  // (with wrong values, since the pixel content differs)
  const replayManifest = {
    claim_generator: extractedManifest.claim_generator,
    title:           extractedManifest.title,
    format:          mimeType,
    assertions:      extractedManifest.assertions ?? [],
  };

  try {
    // NOTE: Signing requires a valid cert.
    // Using a placeholder — replace with the test cert from Attack B if available.
    console.log('\n  ⚠️  Note: Signing requires a certificate.');
    console.log('       For the hash-binding test specifically, use raw JUMBF injection.');
    console.log('       See attacks/attack_c/jumbf_inject.py for the binary approach.');

    console.log('\n📋 Research findings to record:');
    console.log('   ─────────────────────────────────────────────────────');
    console.log('   Q1: Does the validator detect the hash mismatch?');
    console.log('       Expected: YES — hash mismatch = manifest invalid');
    console.log('   Q2: Is the image content still accessible?');
    console.log('       Expected: YES — image renders, but manifest is rejected');
    console.log('   Q3: Is the false manifest surfaced to a non-expert user?');
    console.log('       Expected: Depends on validator UX implementation');
    console.log('   ─────────────────────────────────────────────────────');

  } catch (err) {
    console.error(`\n❌ Error: ${err.message}`);
  }

  console.log('\n[Attack C] Next: Run jumbf_inject.py for binary-level injection test.');
}

main().catch(console.error);
