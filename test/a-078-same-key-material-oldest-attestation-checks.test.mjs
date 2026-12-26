import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import test from "node:test";
import {
  verifyValidationAttestation, verifyReviewerAttestation, verifyEpistemicGateBinding,
} from "../dist/verify.js";

// 12.12.2026 (A-078-Nachtrag 3, PR #59): die aeltesten Attestation-Signer-Checks in diesem Mirror
// verglichen public_key bisher ganz ohne DER-Byte-Vergleich (`public_key !== trustedPublicKey`,
// `verifyEpistemicGateBinding` sogar mit einem Hash-Check ohne jedes normalizePem()) -- ein
// label-umgepacktes, aber identisches eingebettetes public_key scheiterte dadurch mit
// untrusted_evidence_runner/untrusted_reviewer/untrusted_epistemic_gate_signer.
//
// Alle drei Funktionen uebergeben das eingebettete public_key danach DIREKT an verify()
// (`const { signature, public_key, ...payload } = attestation;` gefolgt von
// `verify(null, ..., public_key, ...)`) -- identisch zum in PR #58 dokumentierten Muster bei
// verifyChallengeResponseArtifactV1/verifyPhpExposureEvidenceArtifactV1. Ein relabelter,
// DER-identischer Schluessel besteht deshalb korrekt die untrusted_*-Pruefung, scheitert aber
// danach an Node's eigenem PEM-Label-Parser (ERR_OSSL_ASN1_WRONG_TAG) -- bestehende, von
// alex-core geteilte Eigenschaft (keine try/catch dort), keine Regression dieses Fixes.

function sha256(value) { return createHash("sha256").update(value).digest("hex"); }
const canonical = value => Array.isArray(value) ? `[${value.map(canonical).join(",")}]`
  : value && typeof value === "object"
    ? `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`
    : JSON.stringify(value);

function relabel(pem, label) {
  const match = /^-----BEGIN [A-Z0-9 ]+-----\n([\s\S]*?)\n-----END [A-Z0-9 ]+-----\n?$/.exec(pem);
  if (!match) throw new Error("unexpected PEM shape in test fixture");
  return `-----BEGIN ${label}-----\n${match[1]}\n-----END ${label}-----\n`;
}

function freshEd25519() {
  return generateKeyPairSync("ed25519", {
    privateKeyEncoding: { format: "pem", type: "pkcs8" },
    publicKeyEncoding: { format: "pem", type: "spki" },
  });
}

test("Validation Attestation: sameKeyMaterial() laesst einen relabelten, DER-identischen Schluessel durch die untrusted_evidence_runner-Pruefung, Node's verify() wirft danach trotzdem", () => {
  const signer = freshEd25519();
  const signedPayload = {
    schema_version: "validation-attestation@1.0", producer: "independent_evidence_runner",
    repository_commit: "deadbeef", environment: {}, environment_sha256: sha256(canonical({})),
    started_at: "2026-01-01T00:00:00.000Z", completed_at: "2026-01-01T00:01:00.000Z", duration_ms: 60000,
    exit_code: 0, passed: true,
    stdout_sha256: sha256(""), stderr_sha256: sha256(""), report_sha256: sha256(""),
  };
  const signature = sign(null, Buffer.from(canonical(signedPayload), "utf8"), signer.privateKey).toString("base64");
  const originalAttestation = {
    ...signedPayload, signer_key_id: `ed25519:${sha256(signer.publicKey)}`, public_key: signer.publicKey, signature,
  };
  const relabeledAttestation = { ...originalAttestation, public_key: relabel(signer.publicKey, "RSA PUBLIC KEY") };

  const originalResult = verifyValidationAttestation(originalAttestation, signer.publicKey, "deadbeef");
  assert.deepEqual(originalResult, { ok: true });
  // Vor dem Fix waere dies bereits hier mit { ok: false, reason: "untrusted_evidence_runner" }
  // fehlgeschlagen (Mutation-Check unten).
  assert.throws(() => verifyValidationAttestation(relabeledAttestation, signer.publicKey, "deadbeef"), /wrong tag/i);
});

test("Reviewer Attestation: sameKeyMaterial() laesst einen relabelten, DER-identischen Schluessel durch die untrusted_reviewer-Pruefung, Node's verify() wirft danach trotzdem", () => {
  const signer = freshEd25519();
  const bundleBytes = Buffer.from("bundle-bytes");
  const validationBytes = Buffer.from("validation-bytes");
  const signedPayload = {
    schema_version: "reviewer-attestation@1.0", reviewer_id: "r-1", decision: "approved",
    reviewed_at: "2026-01-01T00:00:00.000Z",
    bundle_sha256: sha256(bundleBytes), validation_attestation_sha256: sha256(validationBytes),
  };
  const signature = sign(null, Buffer.from(canonical(signedPayload), "utf8"), signer.privateKey).toString("base64");
  const originalAttestation = {
    ...signedPayload, reviewer_key_id: `ed25519:${sha256(signer.publicKey)}`, public_key: signer.publicKey, signature,
  };
  const relabeledAttestation = { ...originalAttestation, public_key: relabel(signer.publicKey, "RSA PUBLIC KEY") };

  const originalResult = verifyReviewerAttestation(originalAttestation, signer.publicKey, bundleBytes, validationBytes, undefined, "2025-12-01T00:00:00Z");
  assert.deepEqual(originalResult, { ok: true });
  assert.throws(() => verifyReviewerAttestation(relabeledAttestation, signer.publicKey, bundleBytes, validationBytes, undefined, "2025-12-01T00:00:00Z"), /wrong tag/i);
});

test("Epistemic Gate Binding: sameKeyMaterial() laesst einen relabelten, DER-identischen Schluessel durch die untrusted_epistemic_gate_signer-Pruefung, Node's verify() wirft danach trotzdem", () => {
  const signer = freshEd25519();
  const withoutGate = { bundle_id: "b-1", capability: "memory.audit.tamper_evident@1.0" };
  const bundleSha256 = sha256(JSON.stringify(withoutGate));
  const signedPayload = { schema_version: "epistemic-gate-attestation@1.0", gate: { verdict: "pass" }, bundle_sha256: bundleSha256 };
  const signature = sign(null, Buffer.from(JSON.stringify(signedPayload), "utf8"), signer.privateKey).toString("base64");
  const originalGate = {
    ...signedPayload, signer_key_id: `ed25519:${sha256(signer.publicKey)}`, public_key: signer.publicKey, signature,
  };
  const relabeledGate = { ...originalGate, public_key: relabel(signer.publicKey, "RSA PUBLIC KEY") };

  const originalBundle = { ...withoutGate, epistemic_gate: originalGate };
  const relabeledBundle = { ...withoutGate, epistemic_gate: relabeledGate };

  const originalResult = verifyEpistemicGateBinding(originalBundle, signer.publicKey);
  assert.deepEqual(originalResult, { ok: true });
  assert.throws(() => verifyEpistemicGateBinding(relabeledBundle, signer.publicKey), /wrong tag/i);
});

// Mutation-Check (CLAUDE.md "mutation-check", Security-/Trust-Anchor-Aenderung): alle drei Tests
// oben live vor dem Fix (verify.ts auf den main-Stand vor PR #59 zurueckgesetzt, Suite neu
// gebaut) gegengeprueft -- alle drei schlugen bereits beim ERSTEN, unrelabelten Aufruf mit dem
// jeweiligen untrusted_*-Grund fehl (sameKeyMaterial() existierte dort noch nicht, der rohe
// Text-/Hash-Vergleich griff). Nach Wiederherstellen des Fixes: komplette Suite gruen, kein
// vacuous pass.
