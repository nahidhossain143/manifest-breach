#!/usr/bin/env node
/**
 * Attack C — Replay / Splice: Detach Manifest from Image A
 * =========================================================
 * Extracts the raw C2PA manifest bytes (JUMBF box) from a source image
 * so it can be reattached to a manipulated target image.
 *
 * Process:
 *   1. Read the C2PA manifest from the authentic source image.
 *   2. Serialize the manifest JSON for inspection.
 *   3. Save the raw manifest bytes to a file for reattachment.
 *
 * Usage:
 *   node attacks/attack_c/detach_manifest.js <source-image> <manifest-out.json>
 *   node attacks/attack_c/detach_manifest.js corpus/originals/v1/authentic.jpg attacks/attack_c/manifest_a.json
 */

import { createC2pa } from 'c2pa-node';
import { readFileSync, writeFileSync } from 'fs';
import path from 'path';

const [,, sourcePath, manifestOutPath] = process.argv;

if (!sourcePath || !manifestOutPath) {
  console.error('Usage: node detach_manifest.js <source-image> <manifest-out.json>');
  process.exit(1);
}

async function main() {
  console.log('\n[Attack C] Detaching manifest from:', sourcePath);
  console.log('━'.repeat(60));

  const c2pa  = createC2pa();
  const image = readFileSync(sourcePath);
  const ext   = path.extname(sourcePath).toLowerCase().replace('.', '');
  const mimeTypes = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp' };
  const mimeType  = mimeTypes[ext] ?? 'image/jpeg';

  const result = await c2pa.read({ buffer: image, mimeType });

  if (!result?.active_manifest) {
    console.error('❌ No C2PA manifest found in source image.');
    console.error('   Ensure the source image has an embedded manifest before running Attack C.');
    process.exit(1);
  }

  const manifest = result.active_manifest;

  const output = {
    _meta: {
      source_file:    sourcePath,
      extracted_at:   new Date().toISOString(),
      attack:         'C — Replay/Splice',
      warning:        'This manifest is being detached for replay attack research.',
    },
    active_manifest: manifest,
    manifests:       result.manifests ?? {},
  };

  writeFileSync(manifestOutPath, JSON.stringify(output, null, 2));

  console.log(`✅ Manifest extracted and saved → ${manifestOutPath}`);
  console.log(`\n📋 Manifest summary:`);
  console.log(`   Title:      ${manifest.title ?? '(none)'}`);
  console.log(`   Generator:  ${manifest.claim_generator ?? '(unknown)'}`);
  console.log(`   Assertions: ${manifest.assertions?.length ?? 0}`);

  console.log(`\n🔬 Next step: Apply pixel-level manipulation to create image B,`);
  console.log(`   then run: node attacks/attack_c/reattach_manifest.js`);
}

main().catch(console.error);
