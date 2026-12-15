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

function pythonReviewer(attestation, trustedKey, bundleText, validationText) {
  const dir = mkdtempSync(join(tmpdir(), "rev-attestation-"));
  const inputPath = join(dir, "input.json");
  writeFileSync(inputPath, JSON.stringify({
    attestation, trusted_key: trustedKey,
    bundle_b64: Buffer.from(bundleText).toString("base64"),
    validation_b64: Buffer.from(validationText).toString("base64"),
  }), "utf8");
  const script = [
    "import importlib.util,json,sys,base64",
    "s=importlib.util.spec_from_file_location('verify_py',sys.argv[1])",
    "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)",
    "d=json.load(open(sys.argv[2],encoding='utf-8'))",
    "bundle_bytes=base64.b64decode(d['bundle_b64'])",
    "validation_bytes=base64.b64decode(d['validation_b64'])",
    "ok,reason=m.verify_reviewer_attestation(d['attestation'],d['trusted_key'],bundle_bytes,validation_bytes)",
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

test("reviewer attestation: TS und Python akzeptieren denselben echten Nachweis und lehnen denselben Scope-Mismatch ab", () => {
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

  assert.deepEqual(verifyReviewerAttestation(attestation, pem, bundle, validation), { ok: true });
  assert.deepEqual(pythonReviewer(attestation, pem, "bundle", "validation"), { ok: true, reason: null });

  assert.equal(verifyReviewerAttestation(attestation, pem, Buffer.from("changed"), validation).reason, "review_scope_mismatch");
  assert.equal(pythonReviewer(attestation, pem, "changed", "validation").reason, "review_scope_mismatch");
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
