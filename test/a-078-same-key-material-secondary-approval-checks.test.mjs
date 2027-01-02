import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import test from "node:test";
import { buildVerifierBindingManifestV1, verifyVerifierBindingManifestV1 } from "../dist/verify.js";

// 12.12.2026 (A-078-Nachtrag 4, PR #60): verifyVerifierBindingManifestV1() hat eine EIGENE,
// zweite Kopie der approval_attestation-Pruefung (nicht die in verifyBundleObject(), die bereits
// PR #57 fixte) -- verglich public_key dort bisher ganz ohne DER-Byte-Vergleich
// (`normalizePem(approvalPublicKey) !== normalizedTrustedApprovalPublicKey`, reiner PEM-Text).
//
// Wie bei verifyChallengeResponseArtifactV1/verifyPhpExposureEvidenceArtifactV1 (PR #58) und den
// Attestation-Checks (PR #59) wird das eingebettete public_key danach DIREKT an verify()
// uebergeben -- ein relabelter, DER-identischer Schluessel besteht deshalb korrekt die
// untrusted_approval_signer-Pruefung, scheitert aber danach an Node's eigenem PEM-Label-Parser
// (ERR_OSSL_ASN1_WRONG_TAG). Bestehende, von alex-core geteilte Eigenschaft, keine Regression.
//
// checkPreCutoffGrandfatheredAllowlist() (die zweite in PR #60 geplante Funktion) hat denselben
// Bug an derselben Stelle (ebenfalls gefixt), ist aber NICHT isoliert testbar: sie ist privat
// (nicht exportiert), haengt an einem bereits unveraenderlich im oeffentlichen Rekor-Log
// verankerten historischen Artefakt UND an der echten, nur Andre vorliegenden
// Human-Approval-Produktionssignatur -- ein neues, relabeltes Test-Fixture kann damit nicht
// erzeugt werden, ohne den bestehenden Rekor-Eintrag zu invalidieren. Der Fix selbst ist
// textuell identisch zu der hier getesteten sameKeyMaterial()-Aenderung (dieselbe neu
// hinzugefuegte Helferfunktion, derselbe Code-Schnipsel) -- die bestehenden Live-Netzwerk-Tests
// in test/rekor-stapling.test.mjs (checkSignerNotRevokedAfterEvidenceTime -> ... ->
// checkPreCutoffGrandfatheredAllowlist mit dem echten historischen Eintrag) bleiben gruen und
// beweisen, dass der Fix den echten Produktionspfad nicht bricht.

const sha256 = v => createHash("sha256").update(v).digest("hex");

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.keys(value).sort().filter(k => value[k] !== undefined).map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`;
  return JSON.stringify(value);
}

function relabel(pem, label) {
  const match = /^-----BEGIN [A-Z0-9 ]+-----\n([\s\S]*?)\n-----END [A-Z0-9 ]+-----\n?$/.exec(pem);
  if (!match) throw new Error("unexpected PEM shape in test fixture");
  return `-----BEGIN ${label}-----\n${match[1]}\n-----END ${label}-----\n`;
}

// 1:1 aus test/verifier-binding-manifest.test.mjs uebernommen (kein Shared Import zwischen
// Testdateien in diesem Repo) -- erzeugt ein gueltiges devtask.execution@1.0-Bundle mit
// approval_attestation, das verifyVerifierBindingManifestV1() end-to-end mit { ok: true } annimmt.
function sourceBundle() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const run = { task_id: "manifest-src", attempt_number: 1 };
  const contract_snapshot = { rawText: "Testauftrag fuer verifier-binding-manifest.", acceptanceCriteria: ["ok"], protectExistingTests: false };
  const contractHash = sha256(JSON.stringify(contract_snapshot));
  const repositoryState = {
    schema_version: "repository-state@1.0", base_commit: "a".repeat(40), result_commit: "b".repeat(40),
    tree_before_sha256: sha256("before"), tree_after_sha256: sha256("after"), changed_files: [],
  };
  const run2 = run;
  const traceEvents = [
    `devtask_contract_bound:${JSON.stringify({ ...run2, contract_hash: contractHash, risk_class: "R1" })}`,
    `devtask_attempt_started:${JSON.stringify({ ...run2, started_at: "2026-10-31T00:00:00Z" })}`,
    `devtask_execution_context:${JSON.stringify({ ...run2, execution_reference: "attempt:1", sandbox_reference: null })}`,
    `devtask_validation:${JSON.stringify({ ...run2, validation_status: "passed", validation_reference: "validation:1" })}`,
    `devtask_diff_evidence:${JSON.stringify({ ...run2, diff_stat_sha256: sha256("stat"), diff_full_sha256: sha256("diff"), scope: "diff_stat_and_full" })}`,
    `devtask_outcome:${JSON.stringify({ ...run2, outcome: "ABORTED", completed_at: "2026-10-31T00:01:00Z" })}`,
  ];
  let prev = "genesis";
  const trace_hash_chain = traceEvents.map(e => (prev = sha256(prev + e)));
  const controller_evidence = {
    producer: "privileged_controller", ...run2, base_commit: repositoryState.base_commit, result_reference: null,
    policy_snapshot_sha256: sha256("policy-snapshot"), diff_stat_sha256: sha256("stat"), diff_full: "diff",
    diff_full_sha256: sha256("diff"), execution_reference: "attempt:1", validation_reference: "validation:1",
    approval_reference: null, sandbox_reference: null, sandbox_attestation: null, agent_run_id: null,
    contract_snapshot, repository_state: repositoryState,
  };
  const payload = {
    schema_version: "evidence-package@2.2", spec_version: "devtask.execution@1.0", bundle_id: "manifest-src", capability: "devtask.execution@1.0",
    run_id: "manifest-src:1", claim_ladder: "L0", executed_at: "2026-10-31T00:01:00Z",
    trace_events: traceEvents, trace_hash_chain, outcome: "failed",
    signer_key_id: `ed25519:${sha256(pem)}`, controller_evidence,
    required_evidence: ["contract", "attempt", "execution_context", "validation", "outcome", "base_commit", "diff_full", "repository_state"],
    approval_attestation_required: false,
  };
  const signature = sign(null, Buffer.from(canonical(payload), "utf8"), privateKey).toString("base64");
  let bundle = { ...payload, signature, public_key: pem };

  const approvalKeys = generateKeyPairSync("ed25519");
  const approvalPem = approvalKeys.publicKey.export({ type: "spki", format: "pem" }).toString();
  const approvalPayload = { schema_version: "approval-attestation@1.0", actor_id: "andre", approved_at: "2026-10-31T00:00:30Z", bundle_sha256: sha256(JSON.stringify(bundle)), decision: "approved" };
  const approvalSignature = sign(null, Buffer.from(JSON.stringify(approvalPayload), "utf8"), approvalKeys.privateKey).toString("base64");
  bundle = { ...bundle, approval_attestation: { ...approvalPayload, signer_key_id: `ed25519:${sha256(approvalPem)}`, public_key: approvalPem, signature: approvalSignature } };
  return { bundle, pem, approvalPem };
}

test("Verifier Binding Manifest (eigene approval_attestation-Pruefung): sameKeyMaterial() laesst einen relabelten, DER-identischen Freigabe-Schluessel durch die untrusted_approval_signer-Pruefung, Node's verify() wirft danach trotzdem", () => {
  const { bundle, pem, approvalPem } = sourceBundle();
  const manifest = buildVerifierBindingManifestV1(bundle);

  const originalResult = verifyVerifierBindingManifestV1(manifest, bundle, pem, approvalPem);
  assert.deepEqual(originalResult, { ok: true });

  // approval_event_hash/evidence_package_sha256 im Manifest haengen am GESAMTEN
  // approval_attestation-Objekt inkl. public_key -- das relabelte Manifest muss deshalb neu aus
  // dem relabelten Bundle hergeleitet werden, sonst schlaegt schon manifest_derivation_mismatch
  // (ein anderer, hier nicht relevanter Gate) VOR der untrusted_approval_signer-Pruefung an.
  const relabeledBundle = { ...bundle, approval_attestation: { ...bundle.approval_attestation, public_key: relabel(approvalPem, "RSA PUBLIC KEY") } };
  const relabeledManifest = buildVerifierBindingManifestV1(relabeledBundle);
  // Vor dem Fix waere dies bereits hier mit { ok: false, reason: "untrusted_approval_signer" }
  // fehlgeschlagen (Mutation-Check unten).
  assert.throws(() => verifyVerifierBindingManifestV1(relabeledManifest, relabeledBundle, pem, approvalPem), /wrong tag/i);
});

// Mutation-Check (CLAUDE.md "mutation-check", Security-/Trust-Anchor-Aenderung): der Test oben
// live vor dem Fix (verify.ts auf den main-Stand vor PR #60 zurueckgesetzt, Suite neu gebaut)
// gegengeprueft -- schlug beim relabelten Aufruf fehl (kein Wurf, stattdessen { ok: false,
// reason: "untrusted_approval_signer" } -- der rohe Text-Vergleich griff bereits, bevor
// sameKeyMaterial() existierte). Nach Wiederherstellen des Fixes: komplette Suite gruen, kein
// vacuous pass.
