import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { verifyBundleObject } from "../dist/verify.js";

// 22.12.2026 (externer Kritiker, Anschlussfrage zum A-078-Strang, nach #68/#96): approved_at war
// komplett ungeprueft (1999-01-01, 2026-99-99T99:99:99Z oder fehlend druckten VERIFIED). Anders als
// reviewed_at wird approved_at NICHT gegen bundle.executed_at in eine Reihenfolge gezwungen -- s.
// Kommentar bei isValidApprovedAtFormat() in verify.ts fuer die Begruendung (attachApprovalAttestation()
// bildet eine externe Freigabe-Entscheidung ab, die legitim vor der fertigen Bundle-Huelle liegen
// kann; ein erster Entwurf mit Reihenfolgenpruefung haette das echte, oeffentlich gehostete
// independence/demo-pr-38.json faelschlich abgelehnt). Nur Format + Kalenderwert werden geprueft;
// die drei Tests hier decken genau die vom Kritiker genannten Faelle ab, plus eine Regression gegen
// die verworfene Reihenfolgenpruefung.
const verifierDir = fileURLToPath(new URL("..", import.meta.url));
const sha256 = v => createHash("sha256").update(v).digest("hex");
const evidenceSignerKeyId = pem => `ed25519:${sha256(pem)}`;

function pythonVerify(bundle, trustedKey, approvalKey) {
  const dir = mkdtempSync(join(tmpdir(), "approval-timestamp-format-py-"));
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
  const result = spawnSync(process.env.PYTHON ?? "python", ["-c", script, `${verifierDir}/verify.py`, inPath, trustedKey, approvalKey], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout.trim());
}

// alex.core.self_test@1.0 ist von jeder Trace-/Outcome-Ableitung ausgenommen (siehe
// approval-signer-independence.test.mjs), isoliert also exakt die approval_attestation-Pruefung.
function selfTestBundle(privateKey, publicKey, executedAt) {
  const payload = {
    bundle_id: "approval-timestamp-format", capability: "alex.core.self_test@1.0",
    run_id: "approval-timestamp-format:1", claim_ladder: "L0", executed_at: executedAt,
    trace_events: [], trace_hash_chain: [], outcome: "verified", approval_attestation_required: true,
  };
  const signature = sign(null, Buffer.from(JSON.stringify(payload)), privateKey).toString("base64");
  return { ...payload, signature, public_key: publicKey };
}

function attachApproval(bundleWithoutApproval, approverPrivateKey, approverPublicKey, approvedAt, decision, schemaVersion = "approval-attestation@1.0") {
  const approvalPayload = {
    schema_version: schemaVersion, actor_id: "tester", approved_at: approvedAt,
    bundle_sha256: sha256(JSON.stringify(bundleWithoutApproval)),
    ...(decision !== undefined ? { decision } : {}),
  };
  const approvalSignature = sign(null, Buffer.from(JSON.stringify(approvalPayload)), approverPrivateKey).toString("base64");
  return {
    ...bundleWithoutApproval,
    approval_attestation: { ...approvalPayload, signer_key_id: evidenceSignerKeyId(approverPublicKey), public_key: approverPublicKey, signature: approvalSignature },
  };
}

function buildBundle(approvedAt, executedAt = "2026-12-21T00:00:00.000Z", decision = undefined, schemaVersion = undefined) {
  const signer = generateKeyPairSync("ed25519");
  const signerPem = signer.publicKey.export({ type: "spki", format: "pem" }).toString();
  const approver = generateKeyPairSync("ed25519");
  const approverPem = approver.publicKey.export({ type: "spki", format: "pem" }).toString();
  const bundle = attachApproval(selfTestBundle(signer.privateKey, signerPem, executedAt), approver.privateKey, approverPem, approvedAt, decision, schemaVersion);
  return { bundle, signerPem, approverPem };
}

test("verifyBundleObject + Python verify(): approved_at ohne Zeitanteil (1999-01-01) wird abgelehnt", () => {
  const { bundle, signerPem, approverPem } = buildBundle("1999-01-01", undefined, "approved");
  assert.deepEqual(verifyBundleObject(bundle, signerPem, approverPem), { ok: false, reason: "approval_timestamp_implausible" });
  assert.deepEqual(pythonVerify(bundle, signerPem, approverPem), { ok: false, reason: "approval_timestamp_implausible" });
});

test("verifyBundleObject + Python verify(): kalendarisch unmoegliches approved_at (2026-99-99T99:99:99Z) wird abgelehnt", () => {
  const { bundle, signerPem, approverPem } = buildBundle("2026-99-99T99:99:99Z", undefined, "approved");
  assert.deepEqual(verifyBundleObject(bundle, signerPem, approverPem), { ok: false, reason: "approval_timestamp_implausible" });
  assert.deepEqual(pythonVerify(bundle, signerPem, approverPem), { ok: false, reason: "approval_timestamp_implausible" });
});

test("verifyBundleObject + Python verify(): kalendervalides approved_at VOR executed_at bleibt gueltig (keine Reihenfolgenpruefung, Regression gegen den verworfenen ersten Entwurf)", () => {
  const { bundle, signerPem, approverPem } = buildBundle("2026-12-20T23:50:00Z", "2026-12-21T00:00:00.000Z", "approved");
  assert.deepEqual(verifyBundleObject(bundle, signerPem, approverPem), { ok: true });
  assert.deepEqual(pythonVerify(bundle, signerPem, approverPem), { ok: true, reason: "verified" });
});

test("verifyBundleObject + Python verify(): Alt-Format (Leerzeichen statt T, kein Z) bleibt gueltig -- Parity zu independence/demo-pr-38.json", () => {
  const { bundle, signerPem, approverPem } = buildBundle("2026-12-20 23:59:30", "2026-12-21T00:00:00.000Z", "approved");
  assert.deepEqual(verifyBundleObject(bundle, signerPem, approverPem), { ok: true });
  assert.deepEqual(pythonVerify(bundle, signerPem, approverPem), { ok: true, reason: "verified" });
});

// 22.12.2026 (externer Kritiker, Anschlussfrage zum A-078-Strang -- echter Fund): decision war
// komplett ungeprueft, obwohl attachApprovalAttestation() im Kern-Monorepo explizit "denied"/
// "expired" tragen kann (buildNonSuccessEvidenceBundle()). Ein signiertes, aber ABGELEHNTES
// approval_attestation lief bisher wie ein zustimmendes durch.

test("verifyBundleObject + Python verify(): decision='denied' wird abgelehnt, obwohl Signatur/Hash gueltig sind", () => {
  const { bundle, signerPem, approverPem } = buildBundle("2026-12-21T00:00:30Z", "2026-12-21T00:00:00.000Z", "denied");
  assert.deepEqual(verifyBundleObject(bundle, signerPem, approverPem), { ok: false, reason: "approval_rejected" });
  assert.deepEqual(pythonVerify(bundle, signerPem, approverPem), { ok: false, reason: "approval_rejected" });
});

test("verifyBundleObject + Python verify(): decision='expired' wird abgelehnt", () => {
  const { bundle, signerPem, approverPem } = buildBundle("2026-12-21T00:00:30Z", "2026-12-21T00:00:00.000Z", "expired");
  assert.deepEqual(verifyBundleObject(bundle, signerPem, approverPem), { ok: false, reason: "approval_rejected" });
  assert.deepEqual(pythonVerify(bundle, signerPem, approverPem), { ok: false, reason: "approval_rejected" });
});

// 24.12.2026 (externer Kritiker, Anschlussfrage -- echter Fund, Parity-Luecke statt reinem
// TS-Fund): explizites decision=null ist im JSON ein VORHANDENES Feld mit Wert null, nicht ein
// fehlendes Feld. In Python kollabierten approval_payload.get("decision") fuer "fehlt" und fuer
// "ist null" beide auf None -- approval_decision is not None war dann False, das Attestation lief
// wie approved durch. TS unterschied das schon vorher korrekt (null !== undefined). Dieser Test
// waere VOR dem Fix in Python rot gewesen (ok:true statt approval_rejected), obwohl TS schon
// korrekt ablehnte -- die Parity-Assertion allein haette das nicht gezeigt, wenn man sie nur gegen
// TS statt gegen den erwarteten Reason-String geprueft haette.
test("verifyBundleObject + Python verify(): decision=null wird abgelehnt wie ein expliziter Negativwert, nicht wie ein fehlendes Feld behandelt", () => {
  const { bundle, signerPem, approverPem } = buildBundle("2026-12-21T00:00:30Z", "2026-12-21T00:00:00.000Z", null);
  assert.ok("decision" in bundle.approval_attestation, "Testfixture muss das Feld vorhanden, aber null tragen");
  assert.equal(bundle.approval_attestation.decision, null);
  assert.deepEqual(verifyBundleObject(bundle, signerPem, approverPem), { ok: false, reason: "approval_rejected" });
  assert.deepEqual(pythonVerify(bundle, signerPem, approverPem), { ok: false, reason: "approval_rejected" });
});

test("verifyBundleObject + Python verify(): explizites decision='approved' bleibt gueltig (keine Regression)", () => {
  const { bundle, signerPem, approverPem } = buildBundle("2026-12-21T00:00:30Z", "2026-12-21T00:00:00.000Z", "approved");
  assert.deepEqual(verifyBundleObject(bundle, signerPem, approverPem), { ok: true });
  assert.deepEqual(pythonVerify(bundle, signerPem, approverPem), { ok: true, reason: "verified" });
});

test("verifyBundleObject + Python verify(): fehlendes decision-Feld wird abgelehnt, AUSSER es ist exakt das eingefrorene demo-pr-38-Bundle (26.12.2026, externer Kritiker)", () => {
  const { bundle, signerPem, approverPem } = buildBundle("2026-12-21T00:00:30Z", "2026-12-21T00:00:00.000Z", undefined);
  assert.ok(!("decision" in bundle.approval_attestation), "Testfixture darf hier wirklich kein decision-Feld tragen");
  // Dieses synthetische Testbundle ist NICHT demo-pr-38 (andere signature/bundle_sha256) -- die
  // Ausnahme darf sich nicht auf beliebige Bundles mit fehlendem decision-Feld erstrecken, nur
  // auf das eine, bekannte, eingefrorene Bundle (gepinnt per signature UND bundle_sha256).
  assert.deepEqual(verifyBundleObject(bundle, signerPem, approverPem), { ok: false, reason: "approval_decision_missing" });
  assert.deepEqual(pythonVerify(bundle, signerPem, approverPem), { ok: false, reason: "approval_decision_missing" });
});

test("verifyBundleObject: das echte, eingefrorene independence/demo-pr-38.json (fehlendes decision-Feld, exakte signature+bundle_sha256) bleibt gueltig", () => {
  const demoBundle = JSON.parse(readFileSync(new URL("../independence/demo-pr-38.json", import.meta.url), "utf8"));
  assert.ok(!("decision" in demoBundle.approval_attestation), "demo-pr-38.json muss weiterhin ohne decision-Feld vorliegen");
  const result = verifyBundleObject(demoBundle, readFileSync(new URL("../independence/trusted-evidence.pem", import.meta.url), "utf8"), readFileSync(new URL("../independence/trusted-approval.pem", import.meta.url), "utf8"));
  assert.equal(result.ok, true, JSON.stringify(result));
});

// 22.12.2026 (eigener Fund, proaktiv nach der approved_at/decision-Runde: schema_version war im
// approval_attestation NIE geprueft, anders als bei validation_attestation/reviewer_attestation,
// die beide einen expliziten Vergleich gegen ihre Konstante haben.

test("verifyBundleObject + Python verify(): falsches approval_attestation.schema_version wird abgelehnt", () => {
  const { bundle, signerPem, approverPem } = buildBundle("2026-12-21T00:00:30Z", "2026-12-21T00:00:00.000Z", undefined, "approval-attestation@2.0");
  assert.deepEqual(verifyBundleObject(bundle, signerPem, approverPem), { ok: false, reason: "approval_schema_mismatch" });
  assert.deepEqual(pythonVerify(bundle, signerPem, approverPem), { ok: false, reason: "approval_schema_mismatch" });
});
