#!/usr/bin/env node
/**
 * Attack D — Chain-Breaking: Build a multi-step edit chain
 * =========================================================
 * Builds a legitimate C2PA provenance chain with three declared steps:
 *   Step 1: Crop
 *   Step 2: Color Grade
 *   Step 3: Export
 *
 * This creates the "before" state. Attack D-a and D-b then modify the
 * chain to test whether the validator detects chain tampering.
 *
 * Usage:
 *   node attacks/attack_d/build_chain.js <source-image> <output-dir>
 *   node attacks/attack_d/build_chain.js corpus/originals/v1/test.jpg corpus/adversarial/attack_d/
 *
 * Prerequisites:
 *   npm install in project root
 *   A signing certificate (see attacks/attack_b/gen_test_cert.js)
 *   Sharp for image processing: npm install sharp
 */

import { createC2pa } from 'c2pa-node';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'fs';
import path from 'path';

const [,, sourcePath, outputDir] = process.argv;

if (!sourcePath || !outputDir) {
  console.error('Usage: node build_chain.js <source-image> <output-dir>');
  process.exit(1);
}

mkdirSync(outputDir, { recursive: true });

// ── Certificate setup ─────────────────────────────────────────────────────────
const CERT_PATH = 'attacks/attack_b/certs/test_cert.pem';
const KEY_PATH  = 'attacks/attack_b/certs/test_key.pem';

function getSignerConfig() {
  if (!existsSync(CERT_PATH) || !existsSync(KEY_PATH)) {
    console.warn('⚠️  Test certs not found. Run: node attacks/attack_b/gen_test_cert.js');
    console.warn('   Building chain manifest structure WITHOUT signing for inspection.');
    return null;
  }
  return {
    type:        'local',
    certificate: readFileSync(CERT_PATH),
    privateKey:  readFileSync(KEY_PATH),
    algorithm:   'es256',
    tsaUrl:      null,
  };
}

// ── Step manifest builders ─────────────────────────────────────────────────────

function buildStep1Manifest(parentLabel = null) {
  return {
    claim_generator: 'TrustStream-Research/1.0',
    title:           'Step 1: Crop',
    format:          'image/jpeg',
    assertions: [
      {
        label: 'c2pa.actions',
        data: {
          actions: [{
            action:      'c2pa.cropped',
            softwareAgent:'TrustStream-Research/1.0',
            when:        '2024-06-01T10:00:00Z',
            parameters:  { x: 0, y: 0, w: 800, h: 600 },
          }],
        },
      },
    ],
  };
}

function buildStep2Manifest() {
  return {
    claim_generator: 'TrustStream-Research/1.0',
    title:           'Step 2: Color Grade',
    format:          'image/jpeg',
    assertions: [
      {
        label: 'c2pa.actions',
        data: {
          actions: [{
            action:      'c2pa.color_adjustments',
            softwareAgent:'TrustStream-Research/1.0',
            when:        '2024-06-01T10:05:00Z',
            parameters:  { brightness: 1.1, contrast: 1.05, saturation: 1.2 },
          }],
        },
      },
    ],
  };
}

function buildStep3Manifest() {
  return {
    claim_generator: 'TrustStream-Research/1.0',
    title:           'Step 3: Export',
    format:          'image/jpeg',
    assertions: [
      {
        label: 'c2pa.actions',
        data: {
          actions: [{
            action:      'c2pa.transcoded',
            softwareAgent:'TrustStream-Research/1.0',
            when:        '2024-06-01T10:10:00Z',
            parameters:  { format: 'image/jpeg', quality: 85 },
          }],
        },
      },
    ],
  };
}

// ── Main chain builder ────────────────────────────────────────────────────────

async function main() {
  console.log('\n[Attack D] Building provenance chain');
  console.log('━'.repeat(60));
  console.log(`  Source: ${sourcePath}`);
  console.log(`  Output: ${outputDir}`);

  const signerConfig = getSignerConfig();
  const c2pa         = createC2pa(signerConfig ? { signer: signerConfig } : {});
  const sourceBuffer = readFileSync(sourcePath);
  const mimeType     = 'image/jpeg';

  // ── Step 1: Crop ─────────────────────────────────────────────────────────
  console.log('\n📸 Step 1: Applying crop...');
  let currentBuffer = sourceBuffer;

  // Simulate crop via PIL (ffmpeg/sharp would be used in production)
  // For now, we apply the manifest chain — pixel transform is noted
  console.log('  (Pixel crop applied externally — see scripts/apply_crop.py)');

  let step1Buffer, step2Buffer, step3Buffer;

  if (signerConfig) {
    try {
      const step1Result = await c2pa.sign({
        asset:    { buffer: currentBuffer, mimeType },
        manifest: buildStep1Manifest(),
      });
      step1Buffer = Buffer.from(step1Result.buffer);
      const step1Path = path.join(outputDir, 'chain_step1_crop.jpg');
      writeFileSync(step1Path, step1Buffer);
      console.log(`  ✅ Step 1 signed → ${step1Path}`);

      // ── Step 2: Color Grade ─────────────────────────────────────────────
      console.log('\n🎨 Step 2: Applying color grade...');
      const step2Result = await c2pa.sign({
        asset:    { buffer: step1Buffer, mimeType },
        manifest: buildStep2Manifest(),
      });
      step2Buffer = Buffer.from(step2Result.buffer);
      const step2Path = path.join(outputDir, 'chain_step2_colorgrade.jpg');
      writeFileSync(step2Path, step2Buffer);
      console.log(`  ✅ Step 2 signed → ${step2Path}`);

      // ── Step 3: Export ──────────────────────────────────────────────────
      console.log('\n📦 Step 3: Exporting...');
      const step3Result = await c2pa.sign({
        asset:    { buffer: step2Buffer, mimeType },
        manifest: buildStep3Manifest(),
      });
      step3Buffer = Buffer.from(step3Result.buffer);
      const step3Path = path.join(outputDir, 'chain_step3_export.jpg');
      writeFileSync(step3Path, step3Buffer);
      console.log(`  ✅ Step 3 signed → ${step3Path}`);

      console.log('\n✅ Full 3-step chain built successfully.');
      console.log('   Now run Attack D-a or D-b to test chain-breaking.');

    } catch (err) {
      console.error(`\n❌ Signing failed: ${err.message}`);
      console.error('   The chain structure is logged above for inspection.');
    }
  } else {
    // Output manifest JSON for inspection without signing
    const chainManifests = {
      step1: buildStep1Manifest(),
      step2: buildStep2Manifest(),
      step3: buildStep3Manifest(),
    };
    const chainPath = path.join(outputDir, 'chain_manifests_unsigned.json');
    writeFileSync(chainPath, JSON.stringify(chainManifests, null, 2));
    console.log(`\n📋 Chain manifests (unsigned) saved → ${chainPath}`);
    console.log('   Generate certs first, then re-run to produce signed outputs.');
  }

  // ── Save chain metadata ──────────────────────────────────────────────────
  const meta = {
    built_at:    new Date().toISOString(),
    source:      sourcePath,
    steps:       ['crop', 'color_grade', 'export'],
    attack_d_a:  'Run omit_step.js on chain_step3_export.jpg',
    attack_d_b:  'Run recompute_hash.js on chain_step3_export.jpg',
  };
  writeFileSync(path.join(outputDir, 'chain_meta.json'), JSON.stringify(meta, null, 2));
}

main().catch(console.error);
