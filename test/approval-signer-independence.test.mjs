import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { verifyBundleObject, buildVerifierBindingManifestV1, verifyVerifierBindingManifestV1 } from "../dist/verify.js";

// 21.12.2026 (eigener Fund, Rundumschlag ueber alle Principal-Paare im Anschluss an A-078
// Nachtrag 4/5, externer Kritiker): verifyBundleObject()/verify() pruefte approval_attestation
// (approval_attestation_required-Pfad) bisher nur gegen den PASSENDEN Trust-Anchor
// (trustedApprovalPublicKey) -- nie gegen den Bundle-Signer selbst. verifyVerifierBindingManifestV1()/
// verify_verifier_binding_manifest_v1() hat eine EIGENE zweite Kopie derselben Pruefung
// (unconditional, nicht nur bei approval_attestation_required), dieselbe Luecke dort separat.
// Traegt ein Operator denselben Key fuer trustedPublicKey UND trustedApprovalPublicKey ein (oder
// signiert derselbe Akteur beides), signiert derselbe Akteur sowohl das Bundle als auch dessen
// eigene Freigabe dafuer -- strukturell identisch zu reviewer_not_independent/
// validation_runner_not_independent, nur eine Ebene hoeher (Bundle-Erzeuger vs. Freigebender statt
// Freigebender/Validator vs. Reviewer).
const verifierDir = fileURLToPath(new URL("..", import.meta.url));
const sha256 = v => createHash("sha256").update(v).digest("hex");
const evidenceSignerKeyId = pem => `ed25519:${sha256(pem)}`;

function pythonExec(script, ...args) {
  const result = spawnSync(process.env.PYTHON ?? "python", ["-c", script, `${verifierDir}/verify.py`, ...args], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  return result.stdout.trim();
}

// --- verifyBundleObject()/verify() (approval_attestation_required-Pfad) ---

// alex.core.self_test@1.0 ist absichtlich gewaehlt: diese capability ist von jeder Trace-/
// Outcome-Ableitung ausgenommen (siehe test/mirror-sync-approval-type-and-surrogate-pair.test.mjs),
// isoliert also exakt die approval_attestation-Pruefung ohne weitere Pfade zu beruehren.
function selfTestBundle(privateKey, publicKey) {
  const payload = {
    bundle_id: "approval-signer-independence", capability: "alex.core.self_test@1.0",
    run_id: "approval-signer-independence:1", claim_ladder: "L0", executed_at: "2026-12-21T00:00:00.000Z",
    trace_events: [], trace_hash_chain: [], outcome: "verified", approval_attestation_required: true,
  };
  const signature = sign(null, Buffer.from(JSON.stringify(payload)), privateKey).toString("base64");
  return { ...payload, signature, public_key: publicKey };
}

function attachApproval(bundleWithoutApproval, approverPrivateKey, approverPublicKey) {
  const approvalPayload = {
    schema_version: "approval-attestation@1.0", actor_id: "tester", approved_at: "2026-12-21T00:00:30Z",
    bundle_sha256: sha256(JSON.stringify(bundleWithoutApproval)), decision: "approved",
  };
  const approvalSignature = sign(null, Buffer.from(JSON.stringify(approvalPayload)), approverPrivateKey).toString("base64");
  return {
    ...bundleWithoutApproval,
    approval_attestation: { ...approvalPayload, signer_key_id: evidenceSignerKeyId(approverPublicKey), public_key: approverPublicKey, signature: approvalSignature },
  };
}

test("verifyBundleObject: Approval-Signer == Bundle-Signer wird in TS abgelehnt (approval_signer_not_independent)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const bundle = attachApproval(selfTestBundle(privateKey, pem), privateKey, pem);

  assert.deepEqual(verifyBundleObject(bundle, pem, pem), { ok: false, reason: "approval_signer_not_independent" });
});

test("Python verify(): Approval-Signer == Bundle-Signer wird abgelehnt (Parity zu TS)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const bundle = attachApproval(selfTestBundle(privateKey, pem), privateKey, pem);

  const dir = mkdtempSync(join(tmpdir(), "approval-signer-independence-py-"));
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

test("verifyBundleObject: zwei verschiedene Schluessel (echte Unabhaengigkeit) bleiben in TS UND Python gueltig (keine Regression)", () => {
  const signer = generateKeyPairSync("ed25519");
  const signerPem = signer.publicKey.export({ type: "spki", format: "pem" }).toString();
  const approver = generateKeyPairSync("ed25519");
  const approverPem = approver.publicKey.export({ type: "spki", format: "pem" }).toString();
  const bundle = attachApproval(selfTestBundle(signer.privateKey, signerPem), approver.privateKey, approverPem);

  assert.deepEqual(verifyBundleObject(bundle, signerPem, approverPem), { ok: true });

  const dir = mkdtempSync(join(tmpdir(), "approval-signer-independence-ok-py-"));
  const inPath = join(dir, "bundle.json");
  writeFileSync(inPath, JSON.stringify(bundle), "utf8");
  const script = [
    "import importlib.util,json,sys",
    "s=importlib.util.spec_from_file_location('verify_py',sys.argv[1])",
    "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)",
    "b=json.load(open(sys.argv[2],encoding='utf-8'))",
    "ok,reason=m.verify(dict(b),sys.argv[3],sys.argv[4])",
    "print(json.dumps({'ok':ok,'reason':reason}))",
  ].join(";");
  assert.deepEqual(JSON.parse(pythonExec(script, inPath, signerPem, approverPem)), { ok: true, reason: "verified" });
});

// --- verifyVerifierBindingManifestV1()/verify_verifier_binding_manifest_v1() (eigene,
// unconditionale zweite Kopie derselben Pruefung) ---

function manifestSourceBundle() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const run = { task_id: "manifest-approval-independence", attempt_number: 1 };
  const contract_snapshot = { rawText: "Testauftrag fuer approval-signer-independence.", acceptanceCriteria: ["ok"], protectExistingTests: false };
  const contractHash = sha256(JSON.stringify(contract_snapshot));
  const repositoryState = {
    schema_version: "repository-state@1.0", base_commit: "a".repeat(40), result_commit: "b".repeat(40),
    tree_before_sha256: sha256("before"), tree_after_sha256: sha256("after"), changed_files: [],
  };
  const traceEvents = [
    `devtask_contract_bound:${JSON.stringify({ ...run, contract_hash: contractHash, risk_class: "R1" })}`,
    `devtask_attempt_started:${JSON.stringify({ ...run, started_at: "2026-12-21T00:00:00Z" })}`,
    `devtask_execution_context:${JSON.stringify({ ...run, execution_reference: "attempt:1", sandbox_reference: null })}`,
    `devtask_validation:${JSON.stringify({ ...run, validation_status: "passed", validation_reference: "validation:1" })}`,
    `devtask_diff_evidence:${JSON.stringify({ ...run, diff_stat_sha256: sha256("stat"), diff_full_sha256: sha256("diff"), scope: "diff_stat_and_full" })}`,
    `devtask_outcome:${JSON.stringify({ ...run, outcome: "ABORTED", completed_at: "2026-12-21T00:01:00Z" })}`,
  ];
  let prev = "genesis";
  const trace_hash_chain = traceEvents.map(e => (prev = sha256(prev + e)));
  const controller_evidence = {
    producer: "privileged_controller", ...run, base_commit: repositoryState.base_commit, result_reference: null,
    policy_snapshot_sha256: sha256("policy-snapshot"), diff_stat_sha256: sha256("stat"), diff_full: "diff",
    diff_full_sha256: sha256("diff"), execution_reference: "attempt:1", validation_reference: "validation:1",
    approval_reference: null, sandbox_reference: null, sandbox_attestation: null, agent_run_id: null,
    contract_snapshot, repository_state: repositoryState,
  };
  const payload = {
    schema_version: "evidence-package@2.2", spec_version: "devtask.execution@1.0", bundle_id: "manifest-approval-independence",
    capability: "devtask.execution@1.0", run_id: "manifest-approval-independence:1", claim_ladder: "L0", executed_at: "2026-12-21T00:01:00Z",
    trace_events: traceEvents, trace_hash_chain, outcome: "failed",
    signer_key_id: evidenceSignerKeyId(pem), controller_evidence,
    required_evidence: ["contract", "attempt", "execution_context", "validation", "outcome", "base_commit", "diff_full", "repository_state"],
    approval_attestation_required: false,
  };
  const canonical = value => Array.isArray(value) ? `[${value.map(canonical).join(",")}]`
    : value && typeof value === "object" ? `{${Object.keys(value).sort().filter(k => value[k] !== undefined).map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`
      : JSON.stringify(value);
  const signature = sign(null, Buffer.from(canonical(payload), "utf8"), privateKey).toString("base64");
  const bundleWithoutApproval = { ...payload, signature, public_key: pem };
  return { bundleWithoutApproval, pem, privateKey };
}

test("verifyVerifierBindingManifestV1: Approval-Signer == Bundle-Signer wird in TS abgelehnt (approval_signer_not_independent)", () => {
  const { bundleWithoutApproval, pem, privateKey } = manifestSourceBundle();
  const bundle = attachApproval(bundleWithoutApproval, privateKey, pem);
  const manifest = buildVerifierBindingManifestV1(bundle);

  // 21.12.2026 (Anschlussfrage des externen Kritikers an a8f451e): manifestSourceBundle() hat
  // approval_attestation_required=false, dennoch ein angehaengtes approval_attestation --
  // verifyBundleObject() prueft eine vorhandene Attestation seitdem IMMER, unabhaengig von der
  // Flag. Der Fehler wird dadurch bereits im verifyBundleObject()-Vorlauf von
  // verifyVerifierBindingManifestV1() gefangen (source_bundle_-Praefix), bevor die separate,
  // weiter unten liegende Manifest-eigene Pruefung ueberhaupt erreicht wird.
  assert.deepEqual(verifyVerifierBindingManifestV1(manifest, bundle, pem, pem), { ok: false, reason: "source_bundle_approval_signer_not_independent" });
});

test("Python verify_verifier_binding_manifest_v1(): Approval-Signer == Bundle-Signer wird abgelehnt (Parity zu TS)", () => {
  const { bundleWithoutApproval, pem, privateKey } = manifestSourceBundle();
  const bundle = attachApproval(bundleWithoutApproval, privateKey, pem);
  const manifest = buildVerifierBindingManifestV1(bundle);

  const dir = mkdtempSync(join(tmpdir(), "manifest-approval-independence-py-"));
  const inputPath = join(dir, "input.json");
  writeFileSync(inputPath, JSON.stringify({ manifest, bundle, trustedKey: pem, approvalKey: pem }), "utf8");
  const script = [
    "import importlib.util,json,sys",
    "s=importlib.util.spec_from_file_location('verify_py',sys.argv[1])",
    "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)",
    "d=json.load(open(sys.argv[2],encoding='utf-8'))",
    "ok,reason=m.verify_verifier_binding_manifest_v1(d['manifest'],d['bundle'],d['trustedKey'],d.get('approvalKey'))",
    "print(json.dumps({'ok':ok,'reason':reason}))",
  ].join(";");
  assert.deepEqual(JSON.parse(pythonExec(script, inputPath)), { ok: false, reason: "source_bundle_approval_signer_not_independent" });
});
