import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { verifyBundleObject } from "../dist/verify.js";

// 21.12.2026 (eigener Fund, Anschlussfrage des externen Kritikers an a8f451e): verifyBundleObject()
// / verify() gated die GESAMTE approval_attestation-Pruefung bisher mit
// "if (bundle.approval_attestation_required)" -- bei required:false/fehlend lief ein trotzdem
// angehaengtes approval_attestation durch KEINE Pruefung, auch nicht gegen den eigenen Bundle-
// Signer (approval_signer_not_independent). verifyVerifierBindingManifestV1() prueft dieselbe
// Attestation bereits unconditional -- derselbe Bundle-Inhalt wurde am Bundle-Pfad "verified" und
// am Manifest-Pfad abgelehnt. Diese Datei isoliert genau diese Luecke.
const verifierDir = fileURLToPath(new URL("..", import.meta.url));
const sha256 = v => createHash("sha256").update(v).digest("hex");
const evidenceSignerKeyId = pem => `ed25519:${sha256(pem)}`;

function pythonExec(script, ...args) {
  const result = spawnSync(process.env.PYTHON ?? "python", ["-c", script, `${verifierDir}/verify.py`, ...args], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  return result.stdout.trim();
}

// alex.core.self_test@1.0: siehe approval-signer-independence.test.mjs -- isoliert die
// approval_attestation-Pruefung ohne weitere Trace-/Outcome-Pfade zu beruehren.
function selfTestBundle(privateKey, publicKey, approvalAttestationRequired) {
  const payload = {
    bundle_id: "approval-attestation-required-flag-bypass", capability: "alex.core.self_test@1.0",
    run_id: "approval-attestation-required-flag-bypass:1", claim_ladder: "L0", executed_at: "2026-12-21T00:00:00.000Z",
    trace_events: [], trace_hash_chain: [], outcome: "verified", approval_attestation_required: approvalAttestationRequired,
  };
  const signature = sign(null, Buffer.from(JSON.stringify(payload)), privateKey).toString("base64");
  return { ...payload, signature, public_key: publicKey };
}

function attachApproval(bundleWithoutApproval, approverPrivateKey, approverPublicKey) {
  const approvalPayload = {
    schema_version: "approval-attestation@1.0", actor_id: "tester", approved_at: "2026-12-21T00:00:30Z",
    bundle_sha256: sha256(JSON.stringify(bundleWithoutApproval)),
  };
  const approvalSignature = sign(null, Buffer.from(JSON.stringify(approvalPayload)), approverPrivateKey).toString("base64");
  return {
    ...bundleWithoutApproval,
    approval_attestation: { ...approvalPayload, signer_key_id: evidenceSignerKeyId(approverPublicKey), public_key: approverPublicKey, signature: approvalSignature },
  };
}

test("verifyBundleObject: required=false + selbst-signierte approval_attestation (== Bundle-Key) wird trotzdem abgelehnt (approval_signer_not_independent)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const bundle = attachApproval(selfTestBundle(privateKey, pem, false), privateKey, pem);

  assert.deepEqual(verifyBundleObject(bundle, pem, pem), { ok: false, reason: "approval_signer_not_independent" });
});

test("Python verify(): required=false + selbst-signierte approval_attestation wird abgelehnt (Parity zu TS)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const bundle = attachApproval(selfTestBundle(privateKey, pem, false), privateKey, pem);

  const dir = mkdtempSync(join(tmpdir(), "approval-required-flag-bypass-py-"));
  const inPath = join(dir, "bundle.json");
  writeFileSync(inPath, JSON.stringify(bundle), "utf8");
  const script = [
    "import importlib.util,json,sys",
    "s=importlib.util.spec_from_file_location('verify_py',sys.argv[1])",
    "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)",
    "b=json.load(open(sys.argv[2],encoding='utf-8'))",
    "ok,reason=m.verify(dict(b),sys.argv[3],sys.argv[3])",
    "print(json.dumps({'ok':ok,'reason':reason}))",
  ].join(";");
  assert.deepEqual(JSON.parse(pythonExec(script, inPath, pem)), { ok: false, reason: "approval_signer_not_independent" });
});

test("verifyBundleObject: required=false + ungueltige Signatur einer unabhaengigen Attestation wird abgelehnt (invalid_approval_signature), nicht uebersprungen", () => {
  const signer = generateKeyPairSync("ed25519");
  const signerPem = signer.publicKey.export({ type: "spki", format: "pem" }).toString();
  const approver = generateKeyPairSync("ed25519");
  const approverPem = approver.publicKey.export({ type: "spki", format: "pem" }).toString();
  const bundleWithoutApproval = selfTestBundle(signer.privateKey, signerPem, false);
  const bundle = attachApproval(bundleWithoutApproval, approver.privateKey, approverPem);
  // Signatur nach dem Signieren verfaelschen -- bundle_sha256-Bindung bleibt gueltig, nur die
  // kryptographische Signatur selbst ist jetzt falsch.
  bundle.approval_attestation.signature = Buffer.from("not-a-real-signature").toString("base64");

  assert.deepEqual(verifyBundleObject(bundle, signerPem, approverPem), { ok: false, reason: "invalid_approval_signature" });
});

test("verifyBundleObject: required=false OHNE approval_attestation bleibt unveraendert (keine Regression)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const bundle = selfTestBundle(privateKey, pem, false);

  assert.deepEqual(verifyBundleObject(bundle, pem), { ok: true });
});

test("Python verify(): required=false OHNE approval_attestation bleibt unveraendert (Parity, keine Regression)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const bundle = selfTestBundle(privateKey, pem, false);

  const dir = mkdtempSync(join(tmpdir(), "approval-required-flag-bypass-noattestation-py-"));
  const inPath = join(dir, "bundle.json");
  writeFileSync(inPath, JSON.stringify(bundle), "utf8");
  const script = [
    "import importlib.util,json,sys",
    "s=importlib.util.spec_from_file_location('verify_py',sys.argv[1])",
    "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)",
    "b=json.load(open(sys.argv[2],encoding='utf-8'))",
    "ok,reason=m.verify(dict(b),sys.argv[3])",
    "print(json.dumps({'ok':ok,'reason':reason}))",
  ].join(";");
  assert.deepEqual(JSON.parse(pythonExec(script, inPath, pem)), { ok: true, reason: "verified" });
});
