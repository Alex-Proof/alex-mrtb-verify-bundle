import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import test from "node:test";
import { verifyBundleObject } from "../dist/verify.js";

// 12.12.2026 (A-078-Nachtrag 2, Folgefund zu PR #56): dieser Mirror hatte nur evidenceSignerKeyId()
// (den Hash) auf Label-Unabhaengigkeit gehaertet (PR #56), nicht aber den DIREKTEN
// public_key-Vergleich in verifyBundleObject() selbst -- der lief dort noch ueber normalizePem()
// (Text, Label als Teil des Vergleichswerts), waehrend alex-core diesen Vergleich schon seit A-075/
// A-052 per sameKeyMaterial() (DER-Bytes, Label-unabhaengig) macht.
//
// Scope-Hinweis (wie schon bei PR #56): der DevTask-V2-Pfad und der approval_attestation_required-
// Pfad binden sameKeyMaterial() IMMER zusaetzlich an einen signer_key_id/evidenceSignerKeyId()-Hash
// -- der ist in DIESEM Mirror noch label-ABHAENGIG (PR #56, separat, noch nicht gemergt). Ein
// relabeltes trustedPublicKey/trustedApprovalPublicKey bricht deshalb dort weiterhin am Hash-Check,
// unabhaengig von diesem Fix -- end-to-end label-unabhaengig werden diese beiden Pfade erst, wenn
// PR #56 UND dieser PR zusammen gemergt sind. Isoliert, ohne diese Kopplung, testbar sind: der
// Legacy-Pfad (kein Hash-Check) und die classification-Herleitung (exampleEvidencePublicKey, kein
// Hash-Check) -- beide unten abgedeckt.

function freshEd25519() {
  return generateKeyPairSync("ed25519", {
    privateKeyEncoding: { format: "pem", type: "pkcs8" },
    publicKeyEncoding: { format: "pem", type: "spki" },
  });
}

function buildHashChain(events) {
  const chain = [];
  let prev = "genesis";
  for (const event of events) {
    const hash = createHash("sha256").update(prev + event).digest("hex");
    chain.push(hash);
    prev = hash;
  }
  return chain;
}

function relabel(pem, label) {
  const match = /^-----BEGIN [A-Z0-9 ]+-----\n([\s\S]*?)\n-----END [A-Z0-9 ]+-----\n?$/.exec(pem);
  if (!match) throw new Error("unexpected PEM shape in test fixture");
  return `-----BEGIN ${label}-----\n${match[1]}\n-----END ${label}-----\n`;
}

const TAMPER_EVIDENT_TRACE_EVENTS = [`audit_chain_check:${JSON.stringify({ source: "audit_chain_probe", chain_valid: true })}`];

function selfSignedLegacyBundle(privateKey, publicKey, extra = {}) {
  const payload = {
    bundle_id: "test-bundle", capability: "memory.audit.tamper_evident@1.0", run_id: "run-1", claim_ladder: "L0",
    executed_at: new Date().toISOString(), trace_events: TAMPER_EVIDENT_TRACE_EVENTS, trace_hash_chain: buildHashChain(TAMPER_EVIDENT_TRACE_EVENTS),
    outcome: "verified", ...extra,
  };
  const signature = sign(null, Buffer.from(JSON.stringify(payload)), privateKey).toString("base64");
  return { ...payload, public_key: publicKey, signature };
}

test("relabeled trustedPublicKey (same DER bytes, different PEM label) yields the same result (legacy non-V2 path)", () => {
  const signer = freshEd25519();
  const bundle = selfSignedLegacyBundle(signer.privateKey, signer.publicKey);
  const relabeledKey = relabel(signer.publicKey, "RSA PUBLIC KEY");
  assert.notEqual(relabeledKey, signer.publicKey);

  const originalResult = verifyBundleObject(bundle, signer.publicKey);
  const relabeledResult = verifyBundleObject(bundle, relabeledKey);
  assert.notEqual(originalResult.reason, "untrusted_signer");
  assert.deepEqual(relabeledResult, originalResult);
});

test("relabeled exampleEvidencePublicKey (same DER bytes) still classifies as example_evidence_only", () => {
  // Kein trustedPublicKey/signer_key_id-Hash involviert -- classification laeuft ausschliesslich
  // ueber sameKeyMaterial(public_key, exampleEvidencePublicKey), genau der dritte der drei
  // sameKeyMaterial()-Aufrufe in verifyBundleObject().
  const exampleSigner = freshEd25519();
  const bundle = selfSignedLegacyBundle(exampleSigner.privateKey, exampleSigner.publicKey);
  const relabeledExampleKey = relabel(exampleSigner.publicKey, "RSA PUBLIC KEY");

  const result = verifyBundleObject(bundle, undefined, undefined, relabeledExampleKey);
  assert.equal(result.classification, "example_evidence_only");
});

// Mutation-Check (CLAUDE.md "mutation-check", Security-/Trust-Anchor-Aenderung): beide Tests oben
// live vor dem Fix (verify.ts auf den main-Stand vor diesem PR zurueckgesetzt, `git checkout --
// verify.ts`, Suite neu gebaut) gegengeprueft -- beide schlugen fehl (untrusted_signer bzw.
// classification: undefined statt "example_evidence_only"). Nach Wiederherstellen des Fixes (git
// apply des gesicherten Patches): komplette Suite inkl. dieser beiden Tests gruen. Kein vacuous
// pass.
