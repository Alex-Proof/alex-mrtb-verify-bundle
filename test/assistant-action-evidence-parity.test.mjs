import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { canonicalEvidenceJson, verifyBundleObject } from "../dist/verify.js";

// 24.12.2026 (eigener Fund, nach dem Reason-Code-Paritaetscheck in tools/gapscan/): verify.ts
// erzwingt fuer capability "assistant.action.request@1.0" (A-054, generischer
// Assistenten-Connector) strukturell assistant_action_evidence + einen passenden action_digest +
// approval_attestation_required=true, BEVOR irgendeine andere Pruefung greift. verify.py kannte
// diese capability bisher an KEINER Stelle -- ein gefaelschtes oder nicht freigabepflichtiges
// assistant.action.request@1.0-Bundle lief hier wie jedes andere durch. Als "Groß" eingestuft
// (Freigabe-Logik) und von Andre vor dem Fix bestaetigt.
//
// Die ersten vier Tests unten sind bewusst unpinned (verifyBundleObject(bundle) ohne
// trustedPublicKey, verify(dict) ohne trusted_key): sie isolieren exakt die neue strukturelle
// Pruefung von der separaten Luecke, dass ASSISTANT_ACTION_CAPABILITY bisher nicht in Python's
// known-capability-Liste fuer den Trace-Outcome-Abgleich stand. Diese zweite Luecke (plus die
// A-097-Erweiterung um assistant_action_outcome-Events, die im Monorepo bereits existierte, in
// diesem Mirror-Repo aber noch fehlte) wurde im selben Zug nachgezogen (known_capability-Eintrag +
// derive_outcome_from_trace()-Zweig in Python, deriveOutcomeFromTrace()-Zweig + outcome-Typ in TS)
// -- die Tests ab "gepinnt" unten decken genau das ab.

const verifierDir = fileURLToPath(new URL("..", import.meta.url));
const sha256 = v => createHash("sha256").update(v).digest("hex");
const sha256Canonical = value => "sha256:" + sha256(canonicalEvidenceJson(value));

function pythonVerify(bundle, approvalKey, trustedKey) {
  const dir = mkdtempSync(join(tmpdir(), "assistant-action-parity-py-"));
  const inPath = join(dir, "bundle.json");
  writeFileSync(inPath, JSON.stringify(bundle), "utf8");
  const script = [
    "import importlib.util,json,sys",
    "s=importlib.util.spec_from_file_location('verify_py',sys.argv[1])",
    "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)",
    "b=json.load(open(sys.argv[2],encoding='utf-8'))",
    "approval_key=sys.argv[3] if len(sys.argv)>3 else None",
    "trusted_key=sys.argv[4] if len(sys.argv)>4 else None",
    "ok,reason=m.verify(dict(b),trusted_key,approval_key)",
    "print(json.dumps({'ok':ok,'reason':reason}))",
  ].join(";");
  const args = [script, `${verifierDir}/verify.py`, inPath];
  if (approvalKey || trustedKey) args.push(approvalKey ?? "");
  if (trustedKey) args.push(trustedKey);
  const result = spawnSync(process.env.PYTHON ?? "python", ["-c", ...args], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout.trim());
}

function assistantActionBundle({ omitEvidence = false, tamperDigest = false, approvalRequired = true, declaredOutcome = "verified", outcomeEvent = undefined } = {}) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const actionPayload = { tool: "send_email", to: "someone@example.com", subject: "Testauftrag" };
  const assistantActionEvidence = omitEvidence ? undefined : {
    schema_version: "assistant-action-evidence@1.0",
    requesting_assistant_id: "lucy",
    action_description: "Testweise eine E-Mail senden",
    action_digest: tamperDigest ? "sha256:" + "0".repeat(64) : sha256Canonical(actionPayload),
    action_payload: actionPayload,
    requested_at: "2026-12-24T00:00:00.000Z",
  };
  const traceEvents = ["assistant_action_requested:{}"];
  if (outcomeEvent) traceEvents.push(`assistant_action_outcome:${outcomeEvent}`);
  const traceHashChain = [];
  let prev = "genesis";
  for (const e of traceEvents) { prev = sha256(prev + e); traceHashChain.push(prev); }
  const payload = {
    bundle_id: "assistant-action-evidence-parity", capability: "assistant.action.request@1.0",
    run_id: "assistant-action-evidence-parity:1", claim_ladder: "L0", executed_at: "2026-12-24T00:00:00.000Z",
    trace_events: traceEvents, trace_hash_chain: traceHashChain,
    outcome: declaredOutcome, approval_attestation_required: approvalRequired,
    assistant_action_evidence: assistantActionEvidence,
  };
  const signature = sign(null, Buffer.from(JSON.stringify(payload)), privateKey).toString("base64");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const bundle = { ...payload, signature, public_key: publicKeyPem };
  // approval_attestation_required=true (der Default hier) wird VOR dem assistant_action-Check
  // bereits auf ein tatsaechlich angehaengtes approval_attestation geprueft (Zeile ~1300) -- ohne
  // dieses Attestation wuerde jeder Test ausser approvalRequired:false an "missing_approval_attestation"
  // scheitern, bevor der hier zu testende Check ueberhaupt erreicht wird.
  if (!approvalRequired) return { bundle, approverPem: undefined, publicKeyPem };
  const approver = generateKeyPairSync("ed25519");
  const approverPem = approver.publicKey.export({ type: "spki", format: "pem" }).toString();
  const approvalPayload = { schema_version: "approval-attestation@1.0", actor_id: "tester", approved_at: "2026-12-24T00:00:30Z", bundle_sha256: sha256(JSON.stringify(bundle)), decision: "approved" };
  const approvalSignature = sign(null, Buffer.from(JSON.stringify(approvalPayload)), approver.privateKey).toString("base64");
  const withApproval = { ...bundle, approval_attestation: { ...approvalPayload, signer_key_id: `ed25519:${sha256(approverPem)}`, public_key: approverPem, signature: approvalSignature } };
  return { bundle: withApproval, approverPem, publicKeyPem };
}

test("verifyBundleObject + Python verify(): fehlendes assistant_action_evidence wird abgelehnt", () => {
  const { bundle, approverPem } = assistantActionBundle({ omitEvidence: true });
  assert.deepEqual(verifyBundleObject(bundle, undefined, approverPem), { ok: false, reason: "missing_assistant_action_evidence" });
  assert.deepEqual(pythonVerify(bundle, approverPem), { ok: false, reason: "missing_assistant_action_evidence" });
});

test("verifyBundleObject + Python verify(): action_digest, der nicht zu action_payload passt, wird abgelehnt", () => {
  const { bundle, approverPem } = assistantActionBundle({ tamperDigest: true });
  assert.deepEqual(verifyBundleObject(bundle, undefined, approverPem), { ok: false, reason: "assistant_action_digest_mismatch" });
  assert.deepEqual(pythonVerify(bundle, approverPem), { ok: false, reason: "assistant_action_digest_mismatch" });
});

test("verifyBundleObject + Python verify(): approval_attestation_required=false wird abgelehnt, obwohl Evidence/Digest korrekt sind", () => {
  const { bundle, approverPem } = assistantActionBundle({ approvalRequired: false });
  assert.deepEqual(verifyBundleObject(bundle, undefined, approverPem), { ok: false, reason: "missing_assistant_action_approval_required_flag" });
  assert.deepEqual(pythonVerify(bundle, approverPem), { ok: false, reason: "missing_assistant_action_approval_required_flag" });
});

test("verifyBundleObject + Python verify(): korrektes assistant_action_evidence bleibt gueltig (keine Regression)", () => {
  const { bundle, approverPem } = assistantActionBundle();
  assert.deepEqual(verifyBundleObject(bundle, undefined, approverPem), { ok: true });
  assert.deepEqual(pythonVerify(bundle, approverPem), { ok: true, reason: "verified" });
});

test("verifyBundleObject + Python verify(): gepinnt, requested ohne Outcome-Event -> verified (known_capability greift jetzt)", () => {
  const { bundle, approverPem, publicKeyPem } = assistantActionBundle();
  assert.deepEqual(verifyBundleObject(bundle, publicKeyPem, approverPem), { ok: true });
  assert.deepEqual(pythonVerify(bundle, approverPem, publicKeyPem), { ok: true, reason: "verified" });
});

test("verifyBundleObject + Python verify(): gepinnt, assistant_action_outcome:rejected_by_user stimmt mit dem deklarierten Outcome ueberein, wird aber als non_verified_outcome abgelehnt (separates, bestehendes Gate -- outcome muss 'verified' sein)", () => {
  const { bundle, approverPem, publicKeyPem } = assistantActionBundle({ declaredOutcome: "rejected_by_user", outcomeEvent: "rejected_by_user" });
  const expected = { ok: false, reason: "non_verified_outcome:rejected_by_user" };
  assert.deepEqual(verifyBundleObject(bundle, publicKeyPem, approverPem), expected);
  assert.deepEqual(pythonVerify(bundle, approverPem, publicKeyPem), expected);
});

test("verifyBundleObject + Python verify(): gepinnt, outcome:verified trotz assistant_action_outcome:failed im Trace wird als trace_outcome_mismatch abgelehnt", () => {
  const { bundle, approverPem, publicKeyPem } = assistantActionBundle({ declaredOutcome: "verified", outcomeEvent: "failed" });
  const expected = { ok: false, reason: "trace_outcome_mismatch:declared=verified:derived=failed" };
  assert.deepEqual(verifyBundleObject(bundle, publicKeyPem, approverPem), expected);
  assert.deepEqual(pythonVerify(bundle, approverPem, publicKeyPem), expected);
});
