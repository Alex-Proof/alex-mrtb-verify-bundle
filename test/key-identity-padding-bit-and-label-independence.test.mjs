import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { verifyAgentPassportHistoryV1 } from "../dist/verify.js";

// 15.12.2026 (A-052/A-075/A-076/A-077/A-078-Mirror-Nachtrag, docs/ASSUMPTIONS.md A-097/A-098 in
// alex-core): bis zu diesem Commit kannte dieser Mirror weder sameKeyMaterial()/pemKeyBody()
// (A-052: Label-Unabhaengigkeit) noch canonicalKeyBodyForHash() (A-075/076/077: Base64-Padding-
// Bit-Robustheit vor dem key_id()-Hash). Jede dieser beiden Varianten eines Keys wurde vorher
// hart als untrusted_signer abgelehnt, obwohl es derselbe Ed25519-Schluessel ist -- siehe
// alex-core's identisches Fundmuster in tests/claimVerification/epistemicGate-*.test.ts (A-075)
// und packages/langchain-alex/tests/test_verifier_parity_gaps.py (A-052/A-077). Dieser Test
// portiert exakt dieses Fundmuster hierher, gegen den jetzt gepatchten Mirror.

const verifierDir = fileURLToPath(new URL("..", import.meta.url));
const canonical = value => Array.isArray(value) ? `[${value.map(canonical).join(",")}]`
  : value && typeof value === "object"
    ? `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`
    : JSON.stringify(value);

function freshEd25519() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return { publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(), privateKey };
}

// Findet eine zweite Base64-Kodierung desselben Schluessel-Koerpers, die sich nur in den
// ungenutzten Padding-Bits des letzten bedeutungstragenden Zeichens unterscheidet (A-075/076/077:
// genau diese Bits ignoriert ein Decoder, zwei Base64-Strings koennen sich darin unterscheiden
// und trotzdem denselben Schluessel dekodieren).
function paddingBitVariant(pem) {
  const match = /-----BEGIN PUBLIC KEY-----\n([^-]+)\n-----END PUBLIC KEY-----/.exec(pem);
  const body = match[1];
  const original = Buffer.from(body, "base64");
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const lastCharIndex = body.indexOf("=") - 1;
  assert.ok(lastCharIndex > 0, "expected a padded base64 body");
  for (const ch of alphabet) {
    if (ch === body[lastCharIndex]) continue;
    const candidate = body.slice(0, lastCharIndex) + ch + body.slice(lastCharIndex + 1);
    const decoded = Buffer.from(candidate, "base64");
    if (decoded.equals(original)) {
      return pem.replace(body, candidate);
    }
  }
  throw new Error("no padding-bit variant found -- unexpected for a 44-byte Ed25519 SPKI key");
}

function labelVariant(pem) {
  return pem.replace("-----BEGIN PUBLIC KEY-----", "-----BEGIN RSA PUBLIC KEY-----")
            .replace("-----END PUBLIC KEY-----", "-----END RSA PUBLIC KEY-----");
}

function buildHistoryArtifact(publicKeyForBundle, privateKey, trustedPublicKeyPem) {
  const identityLineId = "agent-x";
  const entries = [];
  const signedBytes = Buffer.from(canonical({ identity_line_id: identityLineId, entries }), "utf8");
  const signature = sign(null, signedBytes, privateKey).toString("base64");
  return {
    schema_version: "agent-passport-history@1.0",
    identity_line_id: identityLineId,
    public_key: publicKeyForBundle,
    entries,
    signature,
  };
}

function pythonVerifyHistory(artifact, trustedKey) {
  const dir = mkdtempSync(join(tmpdir(), "key-identity-"));
  const inputPath = join(dir, "input.json");
  writeFileSync(inputPath, JSON.stringify({ artifact, trusted_key: trustedKey }), "utf8");
  const script = [
    "import importlib.util,json,sys",
    "s=importlib.util.spec_from_file_location('verify_py',sys.argv[1])",
    "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)",
    "d=json.load(open(sys.argv[2],encoding='utf-8'))",
    "ok,reason=m.verify_agent_passport_history_v1(d['artifact'],d['trusted_key'])",
    "print(('ok' if ok else reason))",
  ].join(";");
  const result = spawnSync(process.env.PYTHON ?? "python", ["-c", script, `${verifierDir}/verify.py`, inputPath], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  return result.stdout.trim();
}

test("key_id/signer identity: a padding-bit-variant encoding of the embedded public_key is accepted as the same signer (TS)", () => {
  const { publicKeyPem, privateKey } = freshEd25519();
  const variant = paddingBitVariant(publicKeyPem);
  assert.notEqual(variant, publicKeyPem, "variant must be textually different from the original");
  const artifact = buildHistoryArtifact(variant, privateKey, publicKeyPem);
  const result = verifyAgentPassportHistoryV1(artifact, publicKeyPem);
  assert.equal(result.ok, true, JSON.stringify(result));
});

test("key_id/signer identity: a padding-bit-variant encoding of the embedded public_key is accepted as the same signer (Python)", () => {
  const { publicKeyPem, privateKey } = freshEd25519();
  const variant = paddingBitVariant(publicKeyPem);
  const artifact = buildHistoryArtifact(variant, privateKey, publicKeyPem);
  const result = pythonVerifyHistory(artifact, publicKeyPem);
  assert.equal(result, "ok", result);
});

test("key_id/signer identity: a different-PEM-label encoding of the same DER body is accepted as the same signer (TS)", () => {
  const { publicKeyPem, privateKey } = freshEd25519();
  const relabeled = labelVariant(publicKeyPem);
  const artifact = buildHistoryArtifact(relabeled, privateKey, publicKeyPem);
  const result = verifyAgentPassportHistoryV1(artifact, publicKeyPem);
  assert.equal(result.ok, true, JSON.stringify(result));
});

test("key_id/signer identity: a different-PEM-label encoding of the same DER body is accepted as the same signer (Python)", () => {
  const { publicKeyPem, privateKey } = freshEd25519();
  const relabeled = labelVariant(publicKeyPem);
  const artifact = buildHistoryArtifact(relabeled, privateKey, publicKeyPem);
  const result = pythonVerifyHistory(artifact, publicKeyPem);
  assert.equal(result, "ok", result);
});

test("negative control: a genuinely different key is still rejected as untrusted_signer (TS)", () => {
  const { publicKeyPem, privateKey } = freshEd25519();
  const other = freshEd25519();
  const artifact = buildHistoryArtifact(other.publicKeyPem, privateKey, publicKeyPem);
  const result = verifyAgentPassportHistoryV1(artifact, publicKeyPem);
  assert.equal(result.ok, false);
  assert.equal(result.reason, "untrusted_signer");
});

test("negative control: a genuinely different key is still rejected as untrusted_signer (Python)", () => {
  const { publicKeyPem, privateKey } = freshEd25519();
  const other = freshEd25519();
  const artifact = buildHistoryArtifact(other.publicKeyPem, privateKey, publicKeyPem);
  const result = pythonVerifyHistory(artifact, publicKeyPem);
  assert.equal(result, "untrusted_signer");
});
