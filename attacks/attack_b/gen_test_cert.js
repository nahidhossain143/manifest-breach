#!/usr/bin/env node
/**
 * Attack B — Generate Self-Signed Test Certificate
 * ==================================================
 * Creates a self-signed ES256 certificate and private key for use
 * in the manifest forgery attack. These are NOT trusted by any
 * C2PA validator root store.
 *
 * Usage:
 *   node attacks/attack_b/gen_test_cert.js
 *
 * Output:
 *   attacks/attack_b/certs/test_cert.pem
 *   attacks/attack_b/certs/test_key.pem
 *
 * Requires: OpenSSL in PATH
 */

import { execSync } from 'child_process';
import { mkdirSync, existsSync } from 'fs';

const CERT_DIR = 'attacks/attack_b/certs';
mkdirSync(CERT_DIR, { recursive: true });

console.log('[Attack B] Generating self-signed ES256 test certificate...');

try {
  // Generate EC private key (P-256)
  execSync(
    `openssl ecparam -name prime256v1 -genkey -noout -out ${CERT_DIR}/test_key.pem`,
    { stdio: 'inherit' }
  );

  // Generate self-signed certificate (valid 365 days)
  execSync(
    `openssl req -new -x509 -key ${CERT_DIR}/test_key.pem ` +
    `-out ${CERT_DIR}/test_cert.pem -days 365 ` +
    `-subj "/C=US/ST=Research/L=Lab/O=TrustStream-AttackB/CN=fake-c2pa-signer"`,
    { stdio: 'inherit' }
  );

  console.log('\n✅ Certificate generated:');
  console.log(`   Key:  ${CERT_DIR}/test_key.pem`);
  console.log(`   Cert: ${CERT_DIR}/test_cert.pem`);
  console.log('\n⚠️  This certificate is NOT trusted by any C2PA validator.');
  console.log('   It is for Attack B research only.');

} catch (err) {
  console.error('❌ OpenSSL not found or failed. Install OpenSSL and retry.');
  console.error(err.message);
  process.exit(1);
}
