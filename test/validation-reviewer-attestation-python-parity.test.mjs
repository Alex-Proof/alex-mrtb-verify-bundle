import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { verifyValidationAttestation, verifyReviewerAttestation } from "../dist/verify.js";

// 15.12.2026 (externer Kritiker -- echter Fund): verify_validation_attestation()/
// verify_reviewer_attestation() hatten in verify.py bis hier KEINE Entsprechung, obwohl
// verifyValidationAttestation()/verifyReviewerAttestation() in verify.ts (diese Datei) sie schon
// lange definieren -- wer sich auf den Python-Pfad verliess, bekam fuer diese beiden Felder
// ueberhaupt keine Pruefung. Gleiches Pruefmuster wie test/python-helpers.test.mjs: TS-Funktion
// und Python-Funktion bekommen dieselben Objekte, Verdikt muss byte-/wertgleich sein.
const verifierDir = fileURLToPath(new URL("..", import.meta.url));
const sha256 = (v) => createHash("sha256").update(v).digest("hex");

// 16.12.2026 (externer Kritiker, Nachtrag): rewrapped denselben PEM-Koerper auf eine andere
// Zeilenumbruch-Breite -- derselbe DER-Byteinhalt, nur anders exportiert (z.B. von einem anderen
// Tool/einer anderen OpenSSL-Version). Reproduziert exakt den Fall aus dem Fund: 48 statt 64
// Spalten.
function rewrapPem(pem, width) {
  const match = /^-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/.exec(pem.trim());
  const [, label, body] = match;
  const compact = body.replace(/\s+/g, "");
  const lines = [];
  for (let i = 0; i < compact.length; i += width) lines.push(compact.slice(i, i + width));
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

// 17.12.2026 (externer Kritiker, zweiter Nachtrag): derselbe DER-Inhalt, nur mit abweichendem
// PEM-Label re-exportiert (z.B. von einem Tool, das SPKI-Keys als "RSA PUBLIC KEY" statt
// "PUBLIC KEY" ausgibt). normalize_pem() allein liess das bisher textuell abweichen.
function relabelPem(pem, newLabel) {
  const match = /^-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/.exec(pem.trim());
  const [, , body] = match;
  const compact = body.replace(/\s+/g, "");
  return `-----BEGIN ${newLabel}-----\n${compact}\n-----END ${newLabel}-----\n`;
}

// 17.12.2026 (externer Kritiker, zweiter Nachtrag): flippt ein ungenutztes Bit im letzten
// Base64-Zeichen vor dem Padding -- der Spec nach muss dieses Bit 0 sein, decodiert aber bei
// jedem Decoder (Python b64decode, Node Buffer.from) identisch zu denselben DER-Bytes. Sucht per
// Brute-Force ueber das Base64-Alphabet nach einem abweichenden letzten Zeichen, das auf dieselben
// Bytes decodiert.
function paddingBitVariantPem(pem) {
  const match = /^-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/.exec(pem.trim());
  const [, label, body] = match;
  const compact = body.replace(/\s+/g, "");
  const original = Buffer.from(compact, "base64");
  const withoutPad = compact.replace(/=+$/, "");
  const padLen = compact.length - withoutPad.length;
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const lastIdx = withoutPad.length - 1;
  for (const ch of alphabet) {
    if (ch === withoutPad[lastIdx]) continue;
    const candidate = withoutPad.slice(0, lastIdx) + ch + "=".repeat(padLen);
    const decoded = Buffer.from(candidate, "base64");
    if (decoded.equals(original)) {
      return `-----BEGIN ${label}-----\n${candidate}\n-----END ${label}-----\n`;
    }
  }
  throw new Error("no padding-bit variant found for this key (unexpected DER length)");
}
const canonical = (value) => Array.isArray(value) ? `[${value.map(canonical).join(",")}]`
  : value && typeof value === "object"
    ? `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`
    : JSON.stringify(value);

function pythonValidation(attestation, trustedKey, expectedCommit) {
  const dir = mkdtempSync(join(tmpdir(), "val-attestation-"));
  const inputPath = join(dir, "input.json");
  writeFileSync(inputPath, JSON.stringify({ attestation, trusted_key: trustedKey, expected_commit: expectedCommit }), "utf8");
  const script = [
    "import importlib.util,json,sys",
    "s=importlib.util.spec_from_file_location('verify_py',sys.argv[1])",
    "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)",
    "d=json.load(open(sys.argv[2],encoding='utf-8'))",
    "ok,reason=m.verify_validation_attestation(d['attestation'],d['trusted_key'],d['expected_commit'])",
    "print(json.dumps({'ok':ok,'reason':reason}))",
  ].join(";");
  const result = spawnSync(process.env.PYTHON ?? "python", ["-c", script, `${verifierDir}/verify.py`, inputPath], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout.trim());
}

// 17.12.2026 (externer Kritiker, dritter Nachtrag): validationPublicKey ist der bereits gegen seinen
// eigenen Trust-Anchor verifizierte public_key der Validation-Attestation -- Default "" (kein
// Validation-Signer bekannt) darf NIE zufaellig mit einem echten Reviewer-Key matchen.
function pythonReviewer(attestation, trustedKey, bundleText, validationText, validationPublicKey = "") {
  const dir = mkdtempSync(join(tmpdir(), "rev-attestation-"));
  const inputPath = join(dir, "input.json");
  writeFileSync(inputPath, JSON.stringify({
    attestation, trusted_key: trustedKey,
    bundle_b64: Buffer.from(bundleText).toString("base64"),
    validation_b64: Buffer.from(validationText).toString("base64"),
    validation_public_key: validationPublicKey,
  }), "utf8");
  const script = [
    "import importlib.util,json,sys,base64",
    "s=importlib.util.spec_from_file_location('verify_py',sys.argv[1])",
    "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)",
    "d=json.load(open(sys.argv[2],encoding='utf-8'))",
    "bundle_bytes=base64.b64decode(d['bundle_b64'])",
    "validation_bytes=base64.b64decode(d['validation_b64'])",
    "ok,reason=m.verify_reviewer_attestation(d['attestation'],d['trusted_key'],bundle_bytes,validation_bytes,d['validation_public_key'])",
    "print(json.dumps({'ok':ok,'reason':reason}))",
  ].join(";");
  const result = spawnSync(process.env.PYTHON ?? "python", ["-c", script, `${verifierDir}/verify.py`, inputPath], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout.trim());
}

test("validation attestation: TS und Python akzeptieren denselben echten Nachweis und lehnen denselben Scope-Mismatch ab", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const environment = { image_digest: `node@sha256:${"a".repeat(64)}`, network: "none" };
  const payload = {
    schema_version: "validation-attestation@1.0", producer: "independent_evidence_runner", repository_commit: "commit-a",
    environment, environment_sha256: sha256(canonical(environment)), started_at: "2026-08-27T00:00:00Z", completed_at: "2026-08-27T00:01:00Z",
    duration_ms: 60000, exit_code: 0, passed: true, stdout_sha256: "b".repeat(64), stderr_sha256: "c".repeat(64), report_sha256: "d".repeat(64),
  };
  const attestation = {
    ...payload, signer_key_id: `ed25519:${sha256(pem)}`, public_key: pem,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64"),
  };

  assert.deepEqual(verifyValidationAttestation(attestation, pem, "commit-a"), { ok: true });
  assert.deepEqual(pythonValidation(attestation, pem, "commit-a"), { ok: true, reason: null });

  assert.equal(verifyValidationAttestation(attestation, pem, "commit-b").reason, "validation_scope_mismatch");
  assert.equal(pythonValidation(attestation, pem, "commit-b").reason, "validation_scope_mismatch");
});

test("validation attestation: ein nicht gepinnter Schluessel wird in TS UND Python abgelehnt (untrusted_evidence_runner)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const { publicKey: otherPublicKey } = generateKeyPairSync("ed25519");
  const otherPem = otherPublicKey.export({ type: "spki", format: "pem" }).toString();
  const environment = { image_digest: `node@sha256:${"a".repeat(64)}`, network: "none" };
  const payload = {
    schema_version: "validation-attestation@1.0", producer: "independent_evidence_runner", repository_commit: "commit-a",
    environment, environment_sha256: sha256(canonical(environment)), started_at: "2026-08-27T00:00:00Z", completed_at: "2026-08-27T00:01:00Z",
    duration_ms: 60000, exit_code: 0, passed: true, stdout_sha256: "b".repeat(64), stderr_sha256: "c".repeat(64), report_sha256: "d".repeat(64),
  };
  const attestation = {
    ...payload, signer_key_id: `ed25519:${sha256(pem)}`, public_key: pem,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64"),
  };

  assert.equal(verifyValidationAttestation(attestation, otherPem, "commit-a").reason, "untrusted_evidence_runner");
  assert.equal(pythonValidation(attestation, otherPem, "commit-a").reason, "untrusted_evidence_runner");
});

test("reviewer attestation: TS und Python akzeptieren denselben echten Nachweis (ANDERER Validation-Key) und lehnen denselben Scope-Mismatch ab", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  // 17.12.2026 (externer Kritiker, dritter Nachtrag, c1): eigener Validation-Signer-Key, DISTINKT
  // vom Reviewer-Key -- reproduziert den echten Zwei-Personen-Fall, nicht nur denselben Schluessel
  // fuer beide Rollen.
  const { publicKey: validationPublicKeyObj } = generateKeyPairSync("ed25519");
  const validationPem = validationPublicKeyObj.export({ type: "spki", format: "pem" }).toString();
  const bundle = Buffer.from("bundle"); const validation = Buffer.from("validation");
  const payload = {
    schema_version: "reviewer-attestation@1.0", reviewer_id: "reviewer-server-1", decision: "approved",
    reviewed_at: "2026-08-27T00:02:00Z", bundle_sha256: sha256(bundle), validation_attestation_sha256: sha256(validation),
  };
  const attestation = {
    ...payload, reviewer_key_id: `ed25519:${sha256(pem)}`, public_key: pem,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64"),
  };

  assert.deepEqual(verifyReviewerAttestation(attestation, pem, bundle, validation, validationPem), { ok: true });
  assert.deepEqual(pythonReviewer(attestation, pem, "bundle", "validation", validationPem), { ok: true, reason: null });

  assert.equal(verifyReviewerAttestation(attestation, pem, Buffer.from("changed"), validation, validationPem).reason, "review_scope_mismatch");
  assert.equal(pythonReviewer(attestation, pem, "changed", "validation", validationPem).reason, "review_scope_mismatch");
});

// 17.12.2026 (externer Kritiker, dritter Nachtrag -- echter Fund, c2): verifyReviewerAttestation()
// hatte bisher keinen Vergleich gegen den Validation-Signer-Key -- derselbe Schluessel konnte Lauf
// UND Review signieren, Claim-Ladder=L3 wurde trotzdem gedruckt (main() in verify.ts/verify.py).
// Mutationscheck s. ACCEPTANCE-reviewer-independence.json c5 -- Check vorrueubergehend entfernt,
// dieser Test rot, zurueckgesetzt, wieder gruen.
test("reviewer attestation: Selbst-Review (gleicher Schluessel wie Validation) wird in TS UND Python abgelehnt (reviewer_not_independent)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const bundle = Buffer.from("bundle"); const validation = Buffer.from("validation");
  const payload = {
    schema_version: "reviewer-attestation@1.0", reviewer_id: "reviewer-server-1", decision: "approved",
    reviewed_at: "2026-08-27T00:02:00Z", bundle_sha256: sha256(bundle), validation_attestation_sha256: sha256(validation),
  };
  const attestation = {
    ...payload, reviewer_key_id: `ed25519:${sha256(pem)}`, public_key: pem,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64"),
  };

  // validationPublicKey === pem: derselbe Schluessel hat (fiktiv) Lauf UND Review signiert.
  assert.equal(verifyReviewerAttestation(attestation, pem, bundle, validation, pem).reason, "reviewer_not_independent");
  assert.equal(pythonReviewer(attestation, pem, "bundle", "validation", pem).reason, "reviewer_not_independent");
});

// 17.12.2026 (externer Kritiker, dritter Nachtrag -- echter Fund, c3): schema_version war bisher
// ungeprueft, anders als in verify_validation_attestation(). Parity-Fix: dieselbe Pruefung wie dort.
test("reviewer attestation: falsche/fehlende schema_version wird in TS UND Python abgelehnt (review_scope_mismatch)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const { publicKey: validationPublicKeyObj } = generateKeyPairSync("ed25519");
  const validationPem = validationPublicKeyObj.export({ type: "spki", format: "pem" }).toString();
  const bundle = Buffer.from("bundle"); const validation = Buffer.from("validation");
  const payload = {
    schema_version: "reviewer-attestation@2.0", reviewer_id: "reviewer-server-1", decision: "approved",
    reviewed_at: "2026-08-27T00:02:00Z", bundle_sha256: sha256(bundle), validation_attestation_sha256: sha256(validation),
  };
  const attestation = {
    ...payload, reviewer_key_id: `ed25519:${sha256(pem)}`, public_key: pem,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64"),
  };

  assert.equal(verifyReviewerAttestation(attestation, pem, bundle, validation, validationPem).reason, "review_scope_mismatch");
  assert.equal(pythonReviewer(attestation, pem, "bundle", "validation", validationPem).reason, "review_scope_mismatch");
});

test("reviewer attestation: ein nicht gepinnter Schluessel wird in TS UND Python abgelehnt (untrusted_reviewer)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const { publicKey: otherPublicKey } = generateKeyPairSync("ed25519");
  const otherPem = otherPublicKey.export({ type: "spki", format: "pem" }).toString();
  const bundle = Buffer.from("bundle"); const validation = Buffer.from("validation");
  const payload = {
    schema_version: "reviewer-attestation@1.0", reviewer_id: "reviewer-server-1", decision: "approved",
    reviewed_at: "2026-08-27T00:02:00Z", bundle_sha256: sha256(bundle), validation_attestation_sha256: sha256(validation),
  };
  const attestation = {
    ...payload, reviewer_key_id: `ed25519:${sha256(pem)}`, public_key: pem,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64"),
  };

  assert.equal(verifyReviewerAttestation(attestation, otherPem, bundle, validation).reason, "untrusted_reviewer");
  assert.equal(pythonReviewer(attestation, otherPem, "bundle", "validation").reason, "untrusted_reviewer");
});

// 16.12.2026 (externer Kritiker, Nachtrag): reproduziert den gemeldeten Parity-Gap -- derselbe
// Ankerschluessel, nur mit 48 statt 64 Spalten Zeilenumbruch re-exportiert. Nur Python wird hier
// direkt geprueft (nicht gegen dist/verify.js verglichen): dieser Branch (PR #61) enthaelt noch
// nicht PR #56s normalizePem()-Fix in verifyValidationAttestation()/verifyReviewerAttestation()
// selbst (Commit 90451d6 lebt auf dem anderen Branch) -- das lokale dist/verify.js wuerde hier
// also faelschlich ablehnen und keine echte TS-Erwartung liefern. Der Test beweist nur, was er
// beweisen muss: Python akzeptiert den rewrapped Anchor jetzt, nicht mehr nur den byte-exakten.
test("validation attestation: Python akzeptiert denselben Ankerschluessel nach 48-Spalten-Rewrap (Parity zu verify.ts PR #56 Commit 90451d6)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const rewrappedPem = rewrapPem(pem, 48);
  assert.notEqual(pem, rewrappedPem);
  const environment = { image_digest: `node@sha256:${"a".repeat(64)}`, network: "none" };
  const payload = {
    schema_version: "validation-attestation@1.0", producer: "independent_evidence_runner", repository_commit: "commit-a",
    environment, environment_sha256: sha256(canonical(environment)), started_at: "2026-08-27T00:00:00Z", completed_at: "2026-08-27T00:01:00Z",
    duration_ms: 60000, exit_code: 0, passed: true, stdout_sha256: "b".repeat(64), stderr_sha256: "c".repeat(64), report_sha256: "d".repeat(64),
  };
  const attestation = {
    ...payload, signer_key_id: `ed25519:${sha256(pem)}`, public_key: pem,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64"),
  };

  assert.deepEqual(pythonValidation(attestation, rewrappedPem, "commit-a"), { ok: true, reason: null });
});

test("reviewer attestation: Python akzeptiert denselben Ankerschluessel nach 48-Spalten-Rewrap (Parity zu verify.ts PR #56 Commit 90451d6)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const rewrappedPem = rewrapPem(pem, 48);
  assert.notEqual(pem, rewrappedPem);
  const bundle = Buffer.from("bundle"); const validation = Buffer.from("validation");
  const payload = {
    schema_version: "reviewer-attestation@1.0", reviewer_id: "reviewer-server-1", decision: "approved",
    reviewed_at: "2026-08-27T00:02:00Z", bundle_sha256: sha256(bundle), validation_attestation_sha256: sha256(validation),
  };
  const attestation = {
    ...payload, reviewer_key_id: `ed25519:${sha256(pem)}`, public_key: pem,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64"),
  };

  assert.deepEqual(pythonReviewer(attestation, rewrappedPem, "bundle", "validation"), { ok: true, reason: null });
});

// 17.12.2026 (externer Kritiker, zweiter Nachtrag -- echter Fund): der 48-Spalten-Rewrap-Fix
// (normalize_pem()) deckte weder Label- noch Padding-Bit-Varianten ab. Dieser Branch (PR #61)
// enthaelt jetzt die same_key_material()-Parity zu verify.ts (sameKeyMaterial() seit Commit
// b7c153c), deshalb hier echte TS-UND-Python-Pruefung, nicht nur Python-only wie beim Rewrap-Test
// oben (der extra dokumentierte, warum dist/verify.js dort nicht herangezogen werden konnte).
test("validation attestation: TS und Python akzeptieren einen anders gelabelten Anchor-Schluessel (identisches DER)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const relabeledTrustedKey = relabelPem(pem, "RSA PUBLIC KEY");
  assert.notEqual(pem, relabeledTrustedKey);
  const environment = { image_digest: `node@sha256:${"a".repeat(64)}`, network: "none" };
  const payload = {
    schema_version: "validation-attestation@1.0", producer: "independent_evidence_runner", repository_commit: "commit-a",
    environment, environment_sha256: sha256(canonical(environment)), started_at: "2026-08-27T00:00:00Z", completed_at: "2026-08-27T00:01:00Z",
    duration_ms: 60000, exit_code: 0, passed: true, stdout_sha256: "b".repeat(64), stderr_sha256: "c".repeat(64), report_sha256: "d".repeat(64),
  };
  const attestation = {
    ...payload, signer_key_id: `ed25519:${sha256(pem)}`, public_key: pem,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64"),
  };

  assert.deepEqual(verifyValidationAttestation(attestation, relabeledTrustedKey, "commit-a"), { ok: true });
  assert.deepEqual(pythonValidation(attestation, relabeledTrustedKey, "commit-a"), { ok: true, reason: null });
});

test("validation attestation: TS und Python akzeptieren einen Anchor-Schluessel mit anderem Padding-Bit (identisches DER)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const paddingVariantTrustedKey = paddingBitVariantPem(pem);
  assert.notEqual(pem, paddingVariantTrustedKey);
  const environment = { image_digest: `node@sha256:${"a".repeat(64)}`, network: "none" };
  const payload = {
    schema_version: "validation-attestation@1.0", producer: "independent_evidence_runner", repository_commit: "commit-a",
    environment, environment_sha256: sha256(canonical(environment)), started_at: "2026-08-27T00:00:00Z", completed_at: "2026-08-27T00:01:00Z",
    duration_ms: 60000, exit_code: 0, passed: true, stdout_sha256: "b".repeat(64), stderr_sha256: "c".repeat(64), report_sha256: "d".repeat(64),
  };
  const attestation = {
    ...payload, signer_key_id: `ed25519:${sha256(pem)}`, public_key: pem,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64"),
  };

  assert.deepEqual(verifyValidationAttestation(attestation, paddingVariantTrustedKey, "commit-a"), { ok: true });
  assert.deepEqual(pythonValidation(attestation, paddingVariantTrustedKey, "commit-a"), { ok: true, reason: null });
});

test("reviewer attestation: TS und Python akzeptieren einen anders gelabelten Anchor-Schluessel (identisches DER)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const relabeledTrustedKey = relabelPem(pem, "RSA PUBLIC KEY");
  assert.notEqual(pem, relabeledTrustedKey);
  const bundle = Buffer.from("bundle"); const validation = Buffer.from("validation");
  const payload = {
    schema_version: "reviewer-attestation@1.0", reviewer_id: "reviewer-server-1", decision: "approved",
    reviewed_at: "2026-08-27T00:02:00Z", bundle_sha256: sha256(bundle), validation_attestation_sha256: sha256(validation),
  };
  const attestation = {
    ...payload, reviewer_key_id: `ed25519:${sha256(pem)}`, public_key: pem,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64"),
  };

  assert.deepEqual(verifyReviewerAttestation(attestation, relabeledTrustedKey, bundle, validation), { ok: true });
  assert.deepEqual(pythonReviewer(attestation, relabeledTrustedKey, "bundle", "validation"), { ok: true, reason: null });
});

test("reviewer attestation: TS und Python akzeptieren einen Anchor-Schluessel mit anderem Padding-Bit (identisches DER)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const paddingVariantTrustedKey = paddingBitVariantPem(pem);
  assert.notEqual(pem, paddingVariantTrustedKey);
  const bundle = Buffer.from("bundle"); const validation = Buffer.from("validation");
  const payload = {
    schema_version: "reviewer-attestation@1.0", reviewer_id: "reviewer-server-1", decision: "approved",
    reviewed_at: "2026-08-27T00:02:00Z", bundle_sha256: sha256(bundle), validation_attestation_sha256: sha256(validation),
  };
  const attestation = {
    ...payload, reviewer_key_id: `ed25519:${sha256(pem)}`, public_key: pem,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64"),
  };

  assert.deepEqual(verifyReviewerAttestation(attestation, paddingVariantTrustedKey, bundle, validation), { ok: true });
  assert.deepEqual(pythonReviewer(attestation, paddingVariantTrustedKey, "bundle", "validation"), { ok: true, reason: null });
});
