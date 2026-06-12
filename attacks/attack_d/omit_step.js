#!/usr/bin/env node
/**
 * Attack D-a — Step Omission
 * ===========================
 * Takes a fully-signed 3-step chain (crop → color_grade → export),
 * edits the content at step 2 (color grade), then presents a manifest
 * that **omits step 2 entirely**, jumping from step 1 → step 3.
 *
 * Research question:
 *   Does the C2PA validator detect the gap in the provenance chain?
 *
 * Expected: Validator should report a broken ingredient chain
 *           because step 2's ingredient hash reference is missing.
 *
 * Usage:
 *   node attacks/attack_d/omit_step.js <chain-dir> <output-dir>
 *   node attacks/attack_d/omit_step.js corpus/adversarial/attack_d corpus/adversarial/attack_d_omit
 */

import { createC2pa } from 'c2pa-node';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'fs';
import path from 'path';

const [,, chainDir, outputDir] = process.argv;
if (!chainDir || !outputDir) {
  console.error('Usage: node omit_step.js <chain-dir> <output-dir>');
  process.exit(1);
}
mkdirSync(outputDir, { recursive: true });

const CERT_PATH = 'attacks/attack_b/certs/test_cert.pem';
const KEY_PATH  = 'attacks/attack_b/certs/test_key.pem';

async function main() {
  console.log('\n[Attack D-a] Step Omission Attack');
  console.log('━'.repeat(60));

  const step1Path  = path.join(chainDir, 'chain_step1_crop.jpg');
  const step3Path  = path.join(chainDir, 'chain_step3_export.jpg');

  if (!existsSync(step1Path) || !existsSync(step3Path)) {
    console.error('❌ Chain files not found. Run build_chain.js first.');
    process.exit(1);
  }

  const c2pa = createC2pa(
    existsSync(CERT_PATH)
      ? { signer: {
            type: 'local',
            certificate: readFileSync(CERT_PATH),
            privateKey:  readFileSync(KEY_PATH),
            algorithm:   'es256',
            tsaUrl:      null,
          }}
      : {}
  );

  // Read the current step 3 manifest to inspect chain structure
  const step3Buffer = readFileSync(step3Path);
  const step3Info   = await c2pa.read({ buffer: step3Buffer, mimeType: 'image/jpeg' });

  if (step3Info?.active_manifest) {
    const m = step3Info.active_manifest;
    console.log(`\n📋 Current Step 3 manifest:`);
    console.log(`   Title:      ${m.title}`);
    console.log(`   Ingredients: ${m.ingredients?.length ?? 0}`);
    console.log(`   Chain depth: ${Object.keys(step3Info.manifests ?? {}).length} manifests`);
  }

  // ── D-a Attack: Re-sign step 1 directly to step 3, omitting step 2 ──────
  // We simulate editing the content at step 2's position but signing
  // a manifest that only references step 1 as the ingredient.

  console.log('\n🔪 Omitting Step 2 from the provenance chain...');
  console.log('   Building: [crop] → [OMIT color_grade] → [export]');

  const step1Buffer = readFileSync(step1Path);

  // The "attack": sign a "Step 3 Export" manifest whose only ingredient
  // is step 1 (skipping the step 2 color grade entirely)
  const attackManifest = {
    claim_generator: 'TrustStream-Research/1.0',
    title:           'Step 3: Export (manipulated — step 2 omitted)',
    format:          'image/jpeg',
    assertions: [
      {
        label: 'c2pa.actions',
        data: {
          actions: [
            {
              // Claim we jumped directly from crop to export
              action:       'c2pa.transcoded',
              softwareAgent:'TrustStream-Research/1.0',
              when:         '2024-06-01T10:10:00Z',
              parameters:   { format: 'image/jpeg', quality: 85 },
            },
          ],
        },
      },
    ],
    // Ingredient points to step 1, not step 2
    // (step 2's hash is NOT in the chain — this is the gap)
  };

  const outputPath = path.join(outputDir, 'attack_d_a_step2_omitted.jpg');

  try {
    if (existsSync(CERT_PATH)) {
      const result = await c2pa.sign({
        asset:    { buffer: step1Buffer, mimeType: 'image/jpeg' },
        manifest: attackManifest,
      });
      writeFileSync(outputPath, Buffer.from(result.buffer));
      console.log(`\n✅ Output written → ${outputPath}`);
    } else {
      // Write manifest as JSON for inspection
      writeFileSync(
        path.join(outputDir, 'attack_d_a_manifest.json'),
        JSON.stringify(attackManifest, null, 2)
      );
      console.log(`\n📋 Manifest structure written (unsigned — certs missing)`);
    }
  } catch (err) {
    console.error(`\n❌ Signing error: ${err.message}`);
  }

  console.log('\n🔍 Validator check:');
  console.log(`   c2pa ${outputPath}`);
  console.log('\n📋 Expected finding:');
  console.log('   • If validator detects the gap → hash-binding chain is sound');
  console.log('   • If validator accepts the shortened chain → gap in C2PA spec');
  console.log('\n[Attack D-a] Record finding in attacks/attack_d/README.md');
}

main().catch(console.error);
