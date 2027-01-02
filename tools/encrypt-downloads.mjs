#!/usr/bin/env node
// Encrypts paid Fieldnote downloads at rest for static GitHub Pages delivery.
//
// Usage:
//   node tools/encrypt-downloads.mjs --keys <stripe-keys.json> [--zip-dir <dir>] [--downloads <dir>]
//   node tools/encrypt-downloads.mjs --keys <stripe-keys.json> --verify [--zip-dir <dir>] [--downloads <dir>]
//
// Format (v1):
//   token      32 lowercase hex chars from the buyer's thanks.html?key=<token> URL
//   file id    SHA-256(UTF-8(token)) as lowercase hex; public blob path downloads/<file id>.bin
//   AES key    SHA-256(UTF-8("fieldnote-delivery-v1:" + token)), 32 bytes, AES-256-GCM
//              (domain-separated: the public file id must not equal the decryption key)
//   IV         12 random bytes per file
//   blob       IV (12 bytes) || ciphertext || GCM tag (16 bytes), the WebCrypto AES-GCM layout
//   manifest   downloads/manifest.json: { "<file id>": { "filename": "<slug>.zip" } }
//
// stripe-keys.json maps product slug -> { key, filename, url } and is read only;
// it is never copied into the public site. The source zip for a product is
// <zip-dir>/<slug>.zip (entry.filename) and the buyer-facing filename is <slug>.zip.

import { createHash, createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";

const KEY_PATTERN = /^[0-9a-f]{32}$/;
const KEY_DOMAIN = "fieldnote-delivery-v1:";
const IV_LENGTH = 12;
const TAG_LENGTH = 16;

const { values } = parseArgs({
  options: {
    keys: { type: "string" },
    "zip-dir": { type: "string" },
    downloads: { type: "string", default: "downloads" },
    verify: { type: "boolean", default: false },
  },
});

if (!values.keys) {
  console.error("Usage: node tools/encrypt-downloads.mjs --keys <stripe-keys.json> [--zip-dir <dir>] [--downloads <dir>] [--verify]");
  process.exit(1);
}

const downloadsDir = resolve(values.downloads);
const zipDir = resolve(values["zip-dir"] || values.downloads);
const manifestPath = join(downloadsDir, "manifest.json");
const keyMap = JSON.parse(readFileSync(resolve(values.keys), "utf8"));
const entries = Object.entries(keyMap).map(([slug, info]) => ({
  slug,
  token: info && info.key,
  sourceZip: info && info.filename,
}));

const seenTokens = new Set();
for (const entry of entries) {
  if (typeof entry.slug !== "string" || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(entry.slug)) {
    throw new Error(`Invalid product slug: ${JSON.stringify(entry.slug)}`);
  }
  if (typeof entry.token !== "string" || !KEY_PATTERN.test(entry.token)) {
    throw new Error(`Invalid key for ${entry.slug}`);
  }
  if (seenTokens.has(entry.token)) throw new Error(`Duplicate key for ${entry.slug}`);
  seenTokens.add(entry.token);
  if (entry.sourceZip !== `${entry.slug}.zip`) {
    throw new Error(`Unexpected filename for ${entry.slug}: ${JSON.stringify(entry.sourceZip)}`);
  }
}

function fileIdFor(token) {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

function aesKeyFor(token) {
  return createHash("sha256").update(KEY_DOMAIN + token, "utf8").digest();
}

function sha256Hex(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

function encryptZip(plain, token) {
  const iv = randomBytes(IV_LENGTH);
  const cipher = createCipheriv("aes-256-gcm", aesKeyFor(token), iv);
  const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
  return Buffer.concat([iv, ciphertext, cipher.getAuthTag()]);
}

function decryptBlob(blob, token) {
  if (blob.length < IV_LENGTH + TAG_LENGTH) throw new Error("blob too short");
  const iv = blob.subarray(0, IV_LENGTH);
  const ciphertext = blob.subarray(IV_LENGTH, blob.length - TAG_LENGTH);
  const tag = blob.subarray(blob.length - TAG_LENGTH);
  const decipher = createDecipheriv("aes-256-gcm", aesKeyFor(token), iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function writeAtomic(path, data) {
  const tempPath = `${path}.tmp-${process.pid}`;
  writeFileSync(tempPath, data);
  renameSync(tempPath, path);
}

function readSourceZip(entry) {
  const zipPath = join(zipDir, entry.sourceZip);
  if (!existsSync(zipPath)) throw new Error(`Missing source zip for ${entry.slug}: ${zipPath}`);
  return readFileSync(zipPath);
}

if (values.verify) {
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const manifestIds = Object.keys(manifest).sort();
  if (manifestIds.length !== entries.length) {
    throw new Error(`Manifest has ${manifestIds.length} entries, expected ${entries.length}`);
  }
  let verified = 0;
  for (const entry of entries) {
    const fileId = fileIdFor(entry.token);
    const record = manifest[fileId];
    if (!record || record.filename !== entry.sourceZip) {
      throw new Error(`Manifest mismatch for ${entry.slug}`);
    }
    const blobPath = join(downloadsDir, `${fileId}.bin`);
    if (!existsSync(blobPath)) throw new Error(`Missing blob for ${entry.slug}: ${blobPath}`);
    const blob = readFileSync(blobPath);
    const plain = readSourceZip(entry);
    if (blob.length !== plain.length + IV_LENGTH + TAG_LENGTH) {
      throw new Error(`Blob length mismatch for ${entry.slug}`);
    }
    const decrypted = decryptBlob(blob, entry.token);
    if (sha256Hex(decrypted) !== sha256Hex(plain)) {
      throw new Error(`Decrypted bytes mismatch for ${entry.slug}`);
    }
    verified += 1;
  }
  console.log(`Verified ${verified}/${entries.length} encrypted blobs against source zips.`);
  process.exit(0);
}

mkdirSync(downloadsDir, { recursive: true });
const manifest = {};
let totalPlainBytes = 0;
for (const entry of entries) {
  const fileId = fileIdFor(entry.token);
  const plain = readSourceZip(entry);
  const blob = encryptZip(plain, entry.token);
  const decrypted = decryptBlob(blob, entry.token);
  if (sha256Hex(decrypted) !== sha256Hex(plain)) {
    throw new Error(`Self-check failed for ${entry.slug}`);
  }
  writeAtomic(join(downloadsDir, `${fileId}.bin`), blob);
  manifest[fileId] = { filename: entry.sourceZip };
  totalPlainBytes += plain.length;
}

const sortedManifest = {};
for (const fileId of Object.keys(manifest).sort()) sortedManifest[fileId] = manifest[fileId];
writeAtomic(manifestPath, JSON.stringify(sortedManifest, null, 2) + "\n");

console.log(`Encrypted ${entries.length} zips (${totalPlainBytes} bytes plaintext) into ${entries.length} blobs + manifest.json.`);
