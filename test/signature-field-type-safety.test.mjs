import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import test from "node:test";
import { verifyBundleObject } from "../dist/verify.js";

// 24.12.2026 (eigener Fund, Tool 2 aus tools/gapscan/field-mutation-fuzzer.mjs): jedes
// Buffer.from(signatureFeld, "base64") in verify.ts nahm an, dass das Feld ein String ist --
// fehlendes/null/falsch typisiertes signature-Feld (Haupt-Bundle ODER ein angeflanschtes
// Attestation-Objekt wie approval_attestation) warf eine unbehandelte TypeError statt geordnet
// abzulehnen. verify.py blieb stabil (str()-Koerzion). Fix: toSignatureBuffer()-Helper, der bei
// Nicht-String einen leeren Buffer liefert -- crypto.verify() liefert dafuer false, keine
// Ausnahme. Deckt die zwei real nachgewiesenen Crash-Stellen ab (Haupt-Bundle + approval_
// attestation); die uebrigen 13 Fundstellen in verify.ts bekamen denselben Helper, ohne eigenen
// Test hier (identisches Muster, kein eigener Fund an jeder Stelle einzeln).

const sha256 = (v) => createHash("sha256").update(v).digest("hex");

function signerPem() {
  const { publicKey } = generateKeyPairSync("ed25519");
  return publicKey.export({ type: "spki", format: "pem" }).toString();
}

function baseBundle() {
  const signer = generateKeyPairSync("ed25519");
  const payload = {
    bundle_id: "signature-field-type-safety", capability: "alex.core.self_test@1.0",
    run_id: "signature-field-type-safety:1", claim_ladder: "L0", executed_at: "2026-12-24T00:00:00.000Z",
    trace_events: [], trace_hash_chain: [], outcome: "verified", approval_attestation_required: true,
  };
  const signature = sign(null, Buffer.from(JSON.stringify(payload)), signer.privateKey).toString("base64");
  return { ...payload, signature, public_key: signer.publicKey.export({ type: "spki", format: "pem" }).toString() };
}

for (const [label, mutate] of [
  ["fehlend", (b) => { const c = { ...b }; delete c.signature; return c; }],
  ["null", (b) => ({ ...b, signature: null })],
  ["falscher Typ (Zahl)", (b) => ({ ...b, signature: 42 })],
]) {
  test(`verifyBundleObject(): Haupt-Bundle-signature ${label} wird geordnet abgelehnt, nicht als Exception`, () => {
    const bundle = mutate(baseBundle());
    const result = verifyBundleObject(bundle);
    assert.deepEqual(result, { ok: false, reason: "invalid_signature" });
  });
}

function baseBundleWithApproval() {
  const bundle = baseBundle();
  const approver = generateKeyPairSync("ed25519");
  const approverPem = approver.publicKey.export({ type: "spki", format: "pem" }).toString();
  const approvalPayload = {
    schema_version: "approval-attestation@1.0", actor_id: "tester",
    approved_at: "2026-12-24T00:00:30Z", bundle_sha256: sha256(JSON.stringify(bundle)),
  };
  const approvalSignature = sign(null, Buffer.from(JSON.stringify(approvalPayload)), approver.privateKey).toString("base64");
  const attestation = { ...approvalPayload, signer_key_id: `ed25519:${sha256(approverPem)}`, public_key: approverPem, signature: approvalSignature };
  return { bundle: { ...bundle, approval_attestation: attestation }, approverPem };
}

for (const [label, mutate] of [
  ["fehlend", (a) => { const c = { ...a }; delete c.signature; return c; }],
  ["null", (a) => ({ ...a, signature: null })],
  ["falscher Typ (Zahl)", (a) => ({ ...a, signature: 42 })],
]) {
  test(`verifyBundleObject(): approval_attestation.signature ${label} wird geordnet abgelehnt, nicht als Exception`, () => {
    const { bundle, approverPem } = baseBundleWithApproval();
    const mutated = { ...bundle, approval_attestation: mutate(bundle.approval_attestation) };
    const result = verifyBundleObject(mutated, undefined, approverPem);
    assert.deepEqual(result, { ok: false, reason: "invalid_approval_signature" });
  });
}
