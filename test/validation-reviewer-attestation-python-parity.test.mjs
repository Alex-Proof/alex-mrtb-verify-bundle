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

// 20.12.2026 (externer Kritiker, fuenfter Nachtrag): bundleAnchorPublicKey/approvalAnchorPublicKey
// ergaenzt (Parity zu pythonReviewer() unten). Default null/null haelt bestehende Aufrufe, die den
// neuen Unabhaengigkeits-Check gar nicht testen wollen, unveraendert lauffaehig.
function pythonValidation(attestation, trustedKey, expectedCommit, bundleAnchorPublicKey = null, approvalAnchorPublicKey = null) {
  const dir = mkdtempSync(join(tmpdir(), "val-attestation-"));
  const inputPath = join(dir, "input.json");
  writeFileSync(inputPath, JSON.stringify({
    attestation, trusted_key: trustedKey, expected_commit: expectedCommit,
    bundle_anchor_public_key: bundleAnchorPublicKey, approval_anchor_public_key: approvalAnchorPublicKey,
  }), "utf8");
  const script = [
    "import importlib.util,json,sys",
    "s=importlib.util.spec_from_file_location('verify_py',sys.argv[1])",
    "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)",
    "d=json.load(open(sys.argv[2],encoding='utf-8'))",
    "ok,reason=m.verify_validation_attestation(d['attestation'],d['trusted_key'],d['expected_commit'],d['bundle_anchor_public_key'],d['approval_anchor_public_key'])",
    "print(json.dumps({'ok':ok,'reason':reason}))",
  ].join(";");
  const result = spawnSync(process.env.PYTHON ?? "python", ["-c", script, `${verifierDir}/verify.py`, inputPath], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout.trim());
}

// 17.12.2026 (externer Kritiker, dritter Nachtrag): validationPublicKey ist der bereits gegen seinen
// eigenen Trust-Anchor verifizierte public_key der Validation-Attestation -- Default "" (kein
// Validation-Signer bekannt) darf NIE zufaellig mit einem echten Reviewer-Key matchen.
//
// 19.12.2026 (externer Kritiker, vierter Nachtrag): validationCompletedAt/bundleAnchorPublicKey/
// approvalAnchorPublicKey ergaenzt (Parity zu verifyReviewerAttestation() in verify.ts). Default
// "1970-01-01T00:00:00Z" fuer validationCompletedAt haelt bestehende Aufrufe, die die Review-
// Zeitpruefung gar nicht testen wollen, lauffaehig (jedes reviewed_at in diesen Tests liegt nach
// 1970). Die beiden Anchor-Keys bleiben null/None, wenn nicht uebergeben -- identisch zu
// main()s optionalen argv[3]/argv[4].
function pythonReviewer(
  attestation, trustedKey, bundleText, validationText, validationPublicKey = "",
  validationCompletedAt = "1970-01-01T00:00:00Z", bundleAnchorPublicKey = null, approvalAnchorPublicKey = null,
) {
  const dir = mkdtempSync(join(tmpdir(), "rev-attestation-"));
  const inputPath = join(dir, "input.json");
  writeFileSync(inputPath, JSON.stringify({
    attestation, trusted_key: trustedKey,
    bundle_b64: Buffer.from(bundleText).toString("base64"),
    validation_b64: Buffer.from(validationText).toString("base64"),
    validation_public_key: validationPublicKey,
    validation_completed_at: validationCompletedAt,
    bundle_anchor_public_key: bundleAnchorPublicKey,
    approval_anchor_public_key: approvalAnchorPublicKey,
  }), "utf8");
  const script = [
    "import importlib.util,json,sys,base64",
    "s=importlib.util.spec_from_file_location('verify_py',sys.argv[1])",
    "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)",
    "d=json.load(open(sys.argv[2],encoding='utf-8'))",
    "bundle_bytes=base64.b64decode(d['bundle_b64'])",
    "validation_bytes=base64.b64decode(d['validation_b64'])",
    "ok,reason=m.verify_reviewer_attestation(d['attestation'],d['trusted_key'],bundle_bytes,validation_bytes,d['validation_public_key'],d['validation_completed_at'],d['bundle_anchor_public_key'],d['approval_anchor_public_key'])",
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

// 20.12.2026 (externer Kritiker, fuenfter Nachtrag -- echter Fund, c1): verifyValidationAttestation()
// verglich den Validation-Signer-Key bisher gegen GAR KEINEN anderen Anchor -- nur
// verifyReviewerAttestation() prüfte Unabhaengigkeit. Ein Akteur, der Bundle UND Validation mit
// demselben Schluessel signiert, lief unentdeckt durch, solange nur ein echt unabhaengiger
// Reviewer approvte. ACCEPTANCE-a078-fifth-nachtrag.json c1.
test("validation attestation: Validation-Signer == Bundle-Anchor wird in TS UND Python abgelehnt (validation_runner_not_independent)", () => {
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

  // bundleAnchorPublicKey === pem: der Validation-Signer ist derselbe wie der Bundle-eigene Anchor.
  assert.equal(verifyValidationAttestation(attestation, pem, "commit-a", pem).reason, "validation_runner_not_independent");
  assert.equal(pythonValidation(attestation, pem, "commit-a", pem).reason, "validation_runner_not_independent");
});

// 20.12.2026 (externer Kritiker, fuenfter Nachtrag -- echter Fund, c2): dieselbe Luecke fuer den
// Approval-Anchor -- der Freigebende haette sich sonst ebenso selbst als Validation-Runner
// eintragen koennen. ACCEPTANCE-a078-fifth-nachtrag.json c2.
test("validation attestation: Validation-Signer == Approval-Anchor wird in TS UND Python abgelehnt (validation_runner_not_independent)", () => {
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

  assert.equal(verifyValidationAttestation(attestation, pem, "commit-a", undefined, pem).reason, "validation_runner_not_independent");
  assert.equal(pythonValidation(attestation, pem, "commit-a", null, pem).reason, "validation_runner_not_independent");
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
  const completedAt = "2026-08-27T00:01:00Z";

  assert.deepEqual(verifyReviewerAttestation(attestation, pem, bundle, validation, validationPem, completedAt), { ok: true });
  assert.deepEqual(pythonReviewer(attestation, pem, "bundle", "validation", validationPem, completedAt), { ok: true, reason: null });

  assert.equal(verifyReviewerAttestation(attestation, pem, Buffer.from("changed"), validation, validationPem, completedAt).reason, "review_scope_mismatch");
  assert.equal(pythonReviewer(attestation, pem, "changed", "validation", validationPem, completedAt).reason, "review_scope_mismatch");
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

// 19.12.2026 (externer Kritiker, vierter Nachtrag -- echter Fund): "Still keys, not a principal" --
// der obige Vergleich deckte nur den Validation-Signer ab. Reviewer-Key == Bundle-/Evidence-Anchor
// (main()s trustedPublicKey/argv[3]) lief bisher unentdeckt durch: derselbe Akteur, der das gesamte
// Bundle signiert, haette sich selbst als "unabhaengigen" Reviewer eintragen koennen.
test("reviewer attestation: Reviewer-Key == Bundle-/Evidence-Anchor-Key wird in TS UND Python abgelehnt (reviewer_not_independent)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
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

  // bundleAnchorPublicKey === pem: der Reviewer-Key ist derselbe wie der Bundle-eigene Signier-Anchor.
  assert.equal(
    verifyReviewerAttestation(attestation, pem, bundle, validation, validationPem, "2026-08-27T00:01:00Z", pem).reason,
    "reviewer_not_independent",
  );
  assert.equal(
    pythonReviewer(attestation, pem, "bundle", "validation", validationPem, "2026-08-27T00:01:00Z", pem).reason,
    "reviewer_not_independent",
  );
});

// 19.12.2026 (externer Kritiker, vierter Nachtrag -- echter Fund): dieselbe Luecke fuer den
// Approval-Anchor (trustedApprovalPublicKey/argv[4]) -- der Freigebende haette sich sonst ebenso
// selbst als Reviewer eintragen koennen.
test("reviewer attestation: Reviewer-Key == Approval-Anchor-Key wird in TS UND Python abgelehnt (reviewer_not_independent)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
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

  assert.equal(
    verifyReviewerAttestation(attestation, pem, bundle, validation, validationPem, "2026-08-27T00:01:00Z", undefined, pem).reason,
    "reviewer_not_independent",
  );
  assert.equal(
    pythonReviewer(attestation, pem, "bundle", "validation", validationPem, "2026-08-27T00:01:00Z", null, pem).reason,
    "reviewer_not_independent",
  );
});

// 19.12.2026 (externer Kritiker, vierter Nachtrag -- echter Fund): reviewed_at vor completed_at der
// Validation ist unmoeglich (Review kann nicht vor dem Lauf stattgefunden haben, den es bewertet).
// bundle_sha256/validation_attestation_sha256 verhindern Replay auf ein anderes Bundle bereits --
// dieser Check faengt eine kaputte/skriptgesteuerte "Review" ab, die blind einen fixen/alten
// Zeitstempel mitsigniert, nicht eine Signaturfaelschung.
test("reviewer attestation: reviewed_at vor completed_at der Validation wird in TS UND Python abgelehnt (review_timestamp_implausible)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const { publicKey: validationPublicKeyObj } = generateKeyPairSync("ed25519");
  const validationPem = validationPublicKeyObj.export({ type: "spki", format: "pem" }).toString();
  const bundle = Buffer.from("bundle"); const validation = Buffer.from("validation");
  const payload = {
    schema_version: "reviewer-attestation@1.0", reviewer_id: "reviewer-server-1", decision: "approved",
    reviewed_at: "1999-01-01T00:00:00Z", bundle_sha256: sha256(bundle), validation_attestation_sha256: sha256(validation),
  };
  const attestation = {
    ...payload, reviewer_key_id: `ed25519:${sha256(pem)}`, public_key: pem,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64"),
  };
  const completedAt = "2026-08-27T00:01:00Z"; // liegt NACH dem 1999er reviewed_at oben.

  assert.equal(
    verifyReviewerAttestation(attestation, pem, bundle, validation, validationPem, completedAt).reason,
    "review_timestamp_implausible",
  );
  assert.equal(
    pythonReviewer(attestation, pem, "bundle", "validation", validationPem, completedAt).reason,
    "review_timestamp_implausible",
  );
});

// 19.12.2026 (externer Kritiker, vierter Nachtrag, c5): reviewed_at ohne strenges ISO8601-UTC-Z-
// Format (hier: ohne 'Z', vom lockeren Date.parse akzeptiert, vom strikten Sortierschluessel nicht)
// muss fail-closed abgelehnt werden statt stillschweigend durchzulaufen.
test("reviewer attestation: reviewed_at ohne striktes ISO8601-Z-Format wird in TS UND Python abgelehnt (review_timestamp_implausible)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const { publicKey: validationPublicKeyObj } = generateKeyPairSync("ed25519");
  const validationPem = validationPublicKeyObj.export({ type: "spki", format: "pem" }).toString();
  const bundle = Buffer.from("bundle"); const validation = Buffer.from("validation");
  const payload = {
    schema_version: "reviewer-attestation@1.0", reviewer_id: "reviewer-server-1", decision: "approved",
    reviewed_at: "2026-08-27T00:02:00", bundle_sha256: sha256(bundle), validation_attestation_sha256: sha256(validation),
  };
  const attestation = {
    ...payload, reviewer_key_id: `ed25519:${sha256(pem)}`, public_key: pem,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64"),
  };

  assert.equal(
    verifyReviewerAttestation(attestation, pem, bundle, validation, validationPem, "2026-08-27T00:01:00Z").reason,
    "review_timestamp_implausible",
  );
  assert.equal(
    pythonReviewer(attestation, pem, "bundle", "validation", validationPem, "2026-08-27T00:01:00Z").reason,
    "review_timestamp_implausible",
  );
});

// 20.12.2026 (externer Kritiker, fuenfter Nachtrag -- echter Fund, c5): die ISO8601-Regex pruefte
// bisher nur die ZIFFERNFORM, nie den Wertebereich -- "2026-99-99T99:99:99Z" bestand die Regex und
// lieferte einen Sortierschluessel GROESSER als jedes reale completed_at, womit die
// Implausibilitaets-Pruefung fuer jeden kalendarisch unmoeglichen Wert trivial erfuellt war (statt
// abzulehnen). ACCEPTANCE-a078-fifth-nachtrag.json c5.
test("reviewer attestation: reviewed_at mit kalendarisch ungueltigen Ziffern (Monat/Tag/Stunde/Minute 99) wird in TS UND Python abgelehnt (review_timestamp_implausible)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const { publicKey: validationPublicKeyObj } = generateKeyPairSync("ed25519");
  const validationPem = validationPublicKeyObj.export({ type: "spki", format: "pem" }).toString();
  const bundle = Buffer.from("bundle"); const validation = Buffer.from("validation");
  const payload = {
    schema_version: "reviewer-attestation@1.0", reviewer_id: "reviewer-server-1", decision: "approved",
    reviewed_at: "2026-99-99T99:99:99Z", bundle_sha256: sha256(bundle), validation_attestation_sha256: sha256(validation),
  };
  const attestation = {
    ...payload, reviewer_key_id: `ed25519:${sha256(pem)}`, public_key: pem,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64"),
  };
  const completedAt = "2026-08-27T00:01:00Z"; // real, plausibles Datum.

  assert.equal(
    verifyReviewerAttestation(attestation, pem, bundle, validation, validationPem, completedAt).reason,
    "review_timestamp_implausible",
  );
  assert.equal(
    pythonReviewer(attestation, pem, "bundle", "validation", validationPem, completedAt).reason,
    "review_timestamp_implausible",
  );
});

// 20.12.2026 (externer Kritiker, fuenfter Nachtrag, c6 -- Gegenprobe zu c5): ein echter Schalttag
// (29.02. in einem Schaltjahr) darf von der neuen Bereichspruefung NICHT faelschlich abgelehnt
// werden -- sonst waere die Haertung aus c5 selbst eine neue Regression. ACCEPTANCE c6.
test("reviewer attestation: reviewed_at an einem echten Schalttag (29.02. Schaltjahr) bleibt in TS UND Python gueltig", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const { publicKey: validationPublicKeyObj } = generateKeyPairSync("ed25519");
  const validationPem = validationPublicKeyObj.export({ type: "spki", format: "pem" }).toString();
  const bundle = Buffer.from("bundle"); const validation = Buffer.from("validation");
  const payload = {
    schema_version: "reviewer-attestation@1.0", reviewer_id: "reviewer-server-1", decision: "approved",
    reviewed_at: "2024-02-29T00:01:00Z", bundle_sha256: sha256(bundle), validation_attestation_sha256: sha256(validation),
  };
  const attestation = {
    ...payload, reviewer_key_id: `ed25519:${sha256(pem)}`, public_key: pem,
    signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64"),
  };
  const completedAt = "2024-02-29T00:00:00Z"; // 2024 ist ein Schaltjahr -- 29.02. existiert wirklich.

  assert.deepEqual(verifyReviewerAttestation(attestation, pem, bundle, validation, validationPem, completedAt), { ok: true });
  assert.deepEqual(pythonReviewer(attestation, pem, "bundle", "validation", validationPem, completedAt), { ok: true, reason: null });

  // Gegenprobe: 29.02. in einem NICHT-Schaltjahr existiert nicht und muss weiterhin ablehnen.
  const nonLeapPayload = { ...payload, reviewed_at: "2026-02-29T00:01:00Z" };
  const nonLeapAttestation = {
    ...nonLeapPayload, reviewer_key_id: `ed25519:${sha256(pem)}`, public_key: pem,
    signature: sign(null, Buffer.from(canonical(nonLeapPayload)), privateKey).toString("base64"),
  };
  assert.equal(
    verifyReviewerAttestation(nonLeapAttestation, pem, bundle, validation, validationPem, "2026-02-28T00:00:00Z").reason,
    "review_timestamp_implausible",
  );
  assert.equal(
    pythonReviewer(nonLeapAttestation, pem, "bundle", "validation", validationPem, "2026-02-28T00:00:00Z").reason,
    "review_timestamp_implausible",
  );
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

  assert.deepEqual(pythonReviewer(attestation, rewrappedPem, "bundle", "validation", "", "2026-08-27T00:01:00Z"), { ok: true, reason: null });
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

  assert.deepEqual(verifyReviewerAttestation(attestation, relabeledTrustedKey, bundle, validation, "", "2026-08-27T00:01:00Z"), { ok: true });
  assert.deepEqual(pythonReviewer(attestation, relabeledTrustedKey, "bundle", "validation", "", "2026-08-27T00:01:00Z"), { ok: true, reason: null });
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

  assert.deepEqual(verifyReviewerAttestation(attestation, paddingVariantTrustedKey, bundle, validation, "", "2026-08-27T00:01:00Z"), { ok: true });
  assert.deepEqual(pythonReviewer(attestation, paddingVariantTrustedKey, "bundle", "validation", "", "2026-08-27T00:01:00Z"), { ok: true, reason: null });
});

// 17.12.2026 (externer Kritiker, dritter Nachtrag, c4 -- echte End-to-End-Lücke geschlossen):
// alle Tests oben rufen verifyReviewerAttestation()/verify_reviewer_attestation() DIREKT auf --
// main() selbst (die Verdrahtung in verify.ts argv[5..8] bzw. verify.py --validation-attestation/
// --reviewer-attestation) war bisher in KEINEM Test im gesamten Repo ueber einen echten
// gespawnten Prozess erreicht worden (per grep bestaetigt: kein Test spawnt dist/verify.js oder
// verify.py mit einem Trust-Anchor UND Validation-/Reviewer-Flags zusammen). Dieser Test schliesst
// genau diese Luecke: echter Bundle-Datei, echter Trust-Anchor-Key, echte Validation-/
// Reviewer-Attestation-Dateien, ECHTER Kindprozess (node dist/verify.js bzw. python verify.py),
// kein direkter Funktionsaufruf.
function ev(prefix, obj) { return prefix + JSON.stringify(obj); }
function buildHashChain(events) {
  const chain = [];
  let prev = "genesis";
  for (const e of events) {
    const hash = sha256(prev + e);
    chain.push(hash);
    prev = hash;
  }
  return chain;
}

test("E2E (echter Kindprozess, TS UND Python): main() lehnt Selbst-Review ueber die echten CLI-Argumente ab (exit 4, reviewer_not_independent), kein 'Claim-Ladder=L3'", () => {
  const dir = mkdtempSync(join(tmpdir(), "e2e-reviewer-independence-"));
  const bundleSigner = generateKeyPairSync("ed25519", { privateKeyEncoding: { format: "pem", type: "pkcs8" }, publicKeyEncoding: { format: "pem", type: "spki" } });
  const sameKey = generateKeyPairSync("ed25519", { privateKeyEncoding: { format: "pem", type: "pkcs8" }, publicKeyEncoding: { format: "pem", type: "spki" } });

  // Minimaler, echter, legacy-signierter Bundle (kein controller_evidence -> GitHub-Diff-
  // Gegenpruefung ist "not_applicable", kein Netzwerkaufruf noetig; kein approval_attestation ->
  // Approval-Pruefung entfaellt). Trust-Anchor MUSS dem eingebetteten Key entsprechen (Legacy-Pfad
  // pinnt, sobald ein trustedPublicKey uebergeben wird, s. verifyBundleObject()).
  const events = [ev("memory_write:", { entry_id: "e1", actual_agent_id: "a1", provenance_agent_id: "a1", actual_source_hash: "h1", provenance_source_hash: "h1" })];
  const bundlePayload = {
    bundle_id: "e2e-reviewer-independence-bundle", capability: "memory.provenance.attached@1.0", run_id: "run-1",
    claim_ladder: "L0", executed_at: "2026-08-27T00:00:00Z", trace_events: events, trace_hash_chain: buildHashChain(events),
    outcome: "verified",
  };
  const bundleSignature = sign(null, Buffer.from(JSON.stringify(bundlePayload)), bundleSigner.privateKey).toString("base64");
  const bundle = { ...bundlePayload, public_key: bundleSigner.publicKey, signature: bundleSignature };

  // expected_commit in verify_validation_attestation()/verifyValidationAttestation() kommt aus
  // bundle.controller_evidence?.repository_state?.result_commit -- hier nicht vorhanden, also "".
  const environment = { image_digest: `node@sha256:${"a".repeat(64)}`, network: "none" };
  const validationPayload = {
    schema_version: "validation-attestation@1.0", producer: "independent_evidence_runner", repository_commit: "",
    environment, environment_sha256: sha256(canonical(environment)), started_at: "2026-08-27T00:00:00Z", completed_at: "2026-08-27T00:01:00Z",
    duration_ms: 60000, exit_code: 0, passed: true, stdout_sha256: "b".repeat(64), stderr_sha256: "c".repeat(64), report_sha256: "d".repeat(64),
  };
  const validation = {
    ...validationPayload, signer_key_id: `ed25519:${sha256(sameKey.publicKey)}`, public_key: sameKey.publicKey,
    signature: sign(null, Buffer.from(canonical(validationPayload)), sameKey.privateKey).toString("base64"),
  };

  const bundlePath = join(dir, "bundle.json"); writeFileSync(bundlePath, JSON.stringify(bundle), "utf8");
  const trustedKeyPath = join(dir, "trusted-key.pem"); writeFileSync(trustedKeyPath, bundleSigner.publicKey, "utf8");
  const validationPath = join(dir, "validation.json"); writeFileSync(validationPath, JSON.stringify(validation), "utf8");
  const sameKeyPath = join(dir, "same-key.pem"); writeFileSync(sameKeyPath, sameKey.publicKey, "utf8");

  // Reviewer-Attestation: bundle_sha256/validation_attestation_sha256 muessen gegen die ROHEN,
  // tatsaechlich auf Platte stehenden Bytes gebildet werden (main() liest bundlePath/validationPath
  // per readFileSync, nicht per Neu-Serialisierung).
  const bundleBytesOnDisk = Buffer.from(JSON.stringify(bundle), "utf8");
  const validationBytesOnDisk = Buffer.from(JSON.stringify(validation), "utf8");
  const reviewPayload = {
    schema_version: "reviewer-attestation@1.0", reviewer_id: "reviewer-server-1", decision: "approved",
    reviewed_at: "2026-08-27T00:02:00Z", bundle_sha256: sha256(bundleBytesOnDisk), validation_attestation_sha256: sha256(validationBytesOnDisk),
  };
  // SELBE sameKey signiert auch die Review -- fiktiver Selbst-Review-Fall.
  const review = {
    ...reviewPayload, reviewer_key_id: `ed25519:${sha256(sameKey.publicKey)}`, public_key: sameKey.publicKey,
    signature: sign(null, Buffer.from(canonical(reviewPayload)), sameKey.privateKey).toString("base64"),
  };
  const reviewPath = join(dir, "review.json"); writeFileSync(reviewPath, JSON.stringify(review), "utf8");

  const node = spawnSync("node", [
    "dist/verify.js", bundlePath, trustedKeyPath, trustedKeyPath, validationPath, sameKeyPath, reviewPath, sameKeyPath,
  ], { cwd: verifierDir, encoding: "utf8" });
  assert.equal(node.status, 4, `TS exit code, stderr=${node.stderr}`);
  assert.match(node.stderr, /Reviewer verification failed: reviewer_not_independent/);
  assert.doesNotMatch(node.stdout, /Claim-Ladder=L3/);

  const python = spawnSync(process.env.PYTHON ?? "python", [
    "verify.py", bundlePath, trustedKeyPath, trustedKeyPath,
    "--validation-attestation", validationPath, "--validation-evidence-key", sameKeyPath,
    "--reviewer-attestation", reviewPath, "--reviewer-key", sameKeyPath,
  ], { cwd: verifierDir, encoding: "utf8" });
  assert.equal(python.status, 4, `Python exit code, stderr=${python.stderr}`);
  assert.match(python.stderr, /Reviewer verification failed: reviewer_not_independent/);
  assert.doesNotMatch(python.stdout, /Claim-Ladder=L3/);
});

test("E2E (echter Kindprozess, TS UND Python): main() akzeptiert ZWEI Personen (verschiedene Keys) ueber die echten CLI-Argumente und druckt Claim-Ladder=L3", () => {
  const dir = mkdtempSync(join(tmpdir(), "e2e-reviewer-independent-ok-"));
  const bundleSigner = generateKeyPairSync("ed25519", { privateKeyEncoding: { format: "pem", type: "pkcs8" }, publicKeyEncoding: { format: "pem", type: "spki" } });
  const validationSigner = generateKeyPairSync("ed25519", { privateKeyEncoding: { format: "pem", type: "pkcs8" }, publicKeyEncoding: { format: "pem", type: "spki" } });
  const reviewerSigner = generateKeyPairSync("ed25519", { privateKeyEncoding: { format: "pem", type: "pkcs8" }, publicKeyEncoding: { format: "pem", type: "spki" } });

  const events = [ev("memory_write:", { entry_id: "e1", actual_agent_id: "a1", provenance_agent_id: "a1", actual_source_hash: "h1", provenance_source_hash: "h1" })];
  const bundlePayload = {
    bundle_id: "e2e-reviewer-independent-ok-bundle", capability: "memory.provenance.attached@1.0", run_id: "run-1",
    claim_ladder: "L0", executed_at: "2026-08-27T00:00:00Z", trace_events: events, trace_hash_chain: buildHashChain(events),
    outcome: "verified",
  };
  const bundleSignature = sign(null, Buffer.from(JSON.stringify(bundlePayload)), bundleSigner.privateKey).toString("base64");
  const bundle = { ...bundlePayload, public_key: bundleSigner.publicKey, signature: bundleSignature };

  const environment = { image_digest: `node@sha256:${"a".repeat(64)}`, network: "none" };
  const validationPayload = {
    schema_version: "validation-attestation@1.0", producer: "independent_evidence_runner", repository_commit: "",
    environment, environment_sha256: sha256(canonical(environment)), started_at: "2026-08-27T00:00:00Z", completed_at: "2026-08-27T00:01:00Z",
    duration_ms: 60000, exit_code: 0, passed: true, stdout_sha256: "b".repeat(64), stderr_sha256: "c".repeat(64), report_sha256: "d".repeat(64),
  };
  const validation = {
    ...validationPayload, signer_key_id: `ed25519:${sha256(validationSigner.publicKey)}`, public_key: validationSigner.publicKey,
    signature: sign(null, Buffer.from(canonical(validationPayload)), validationSigner.privateKey).toString("base64"),
  };

  const bundlePath = join(dir, "bundle.json"); writeFileSync(bundlePath, JSON.stringify(bundle), "utf8");
  const trustedKeyPath = join(dir, "trusted-key.pem"); writeFileSync(trustedKeyPath, bundleSigner.publicKey, "utf8");
  const validationPath = join(dir, "validation.json"); writeFileSync(validationPath, JSON.stringify(validation), "utf8");
  const validationKeyPath = join(dir, "validation-key.pem"); writeFileSync(validationKeyPath, validationSigner.publicKey, "utf8");
  const reviewerKeyPath = join(dir, "reviewer-key.pem"); writeFileSync(reviewerKeyPath, reviewerSigner.publicKey, "utf8");

  const bundleBytesOnDisk = Buffer.from(JSON.stringify(bundle), "utf8");
  const validationBytesOnDisk = Buffer.from(JSON.stringify(validation), "utf8");
  const reviewPayload = {
    schema_version: "reviewer-attestation@1.0", reviewer_id: "reviewer-server-1", decision: "approved",
    reviewed_at: "2026-08-27T00:02:00Z", bundle_sha256: sha256(bundleBytesOnDisk), validation_attestation_sha256: sha256(validationBytesOnDisk),
  };
  const review = {
    ...reviewPayload, reviewer_key_id: `ed25519:${sha256(reviewerSigner.publicKey)}`, public_key: reviewerSigner.publicKey,
    signature: sign(null, Buffer.from(canonical(reviewPayload)), reviewerSigner.privateKey).toString("base64"),
  };
  const reviewPath = join(dir, "review.json"); writeFileSync(reviewPath, JSON.stringify(review), "utf8");

  const node = spawnSync("node", [
    "dist/verify.js", bundlePath, trustedKeyPath, trustedKeyPath, validationPath, validationKeyPath, reviewPath, reviewerKeyPath,
  ], { cwd: verifierDir, encoding: "utf8" });
  assert.equal(node.status, 0, `TS exit code, stderr=${node.stderr}`);
  assert.match(node.stdout, /Claim-Ladder=L3/);

  const python = spawnSync(process.env.PYTHON ?? "python", [
    "verify.py", bundlePath, trustedKeyPath, trustedKeyPath,
    "--validation-attestation", validationPath, "--validation-evidence-key", validationKeyPath,
    "--reviewer-attestation", reviewPath, "--reviewer-key", reviewerKeyPath,
  ], { cwd: verifierDir, encoding: "utf8" });
  assert.equal(python.status, 0, `Python exit code, stderr=${python.stderr}`);
  assert.match(python.stdout, /Claim-Ladder=L3/);
});

// 19.12.2026 (externer Kritiker, vierter Nachtrag -- echter Fund): identischer E2E-Beweis wie beim
// Selbst-Review-Test oben, aber fuer die neue Luecke -- hier signiert NICHT der Validation-Runner,
// sondern der Bundle-/Evidence-Anchor selbst auch die Review (ueber die echten CLI-Argumente, kein
// direkter Funktionsaufruf).
test("E2E (echter Kindprozess, TS UND Python): main() lehnt Reviewer == Bundle-Anchor ueber die echten CLI-Argumente ab (exit 4, reviewer_not_independent), kein 'Claim-Ladder=L3'", () => {
  const dir = mkdtempSync(join(tmpdir(), "e2e-reviewer-bundle-anchor-collision-"));
  const bundleSigner = generateKeyPairSync("ed25519", { privateKeyEncoding: { format: "pem", type: "pkcs8" }, publicKeyEncoding: { format: "pem", type: "spki" } });
  const validationSigner = generateKeyPairSync("ed25519", { privateKeyEncoding: { format: "pem", type: "pkcs8" }, publicKeyEncoding: { format: "pem", type: "spki" } });

  const events = [ev("memory_write:", { entry_id: "e1", actual_agent_id: "a1", provenance_agent_id: "a1", actual_source_hash: "h1", provenance_source_hash: "h1" })];
  const bundlePayload = {
    bundle_id: "e2e-reviewer-bundle-anchor-collision-bundle", capability: "memory.provenance.attached@1.0", run_id: "run-1",
    claim_ladder: "L0", executed_at: "2026-08-27T00:00:00Z", trace_events: events, trace_hash_chain: buildHashChain(events),
    outcome: "verified",
  };
  const bundleSignature = sign(null, Buffer.from(JSON.stringify(bundlePayload)), bundleSigner.privateKey).toString("base64");
  const bundle = { ...bundlePayload, public_key: bundleSigner.publicKey, signature: bundleSignature };

  const environment = { image_digest: `node@sha256:${"a".repeat(64)}`, network: "none" };
  const validationPayload = {
    schema_version: "validation-attestation@1.0", producer: "independent_evidence_runner", repository_commit: "",
    environment, environment_sha256: sha256(canonical(environment)), started_at: "2026-08-27T00:00:00Z", completed_at: "2026-08-27T00:01:00Z",
    duration_ms: 60000, exit_code: 0, passed: true, stdout_sha256: "b".repeat(64), stderr_sha256: "c".repeat(64), report_sha256: "d".repeat(64),
  };
  const validation = {
    ...validationPayload, signer_key_id: `ed25519:${sha256(validationSigner.publicKey)}`, public_key: validationSigner.publicKey,
    signature: sign(null, Buffer.from(canonical(validationPayload)), validationSigner.privateKey).toString("base64"),
  };

  const bundlePath = join(dir, "bundle.json"); writeFileSync(bundlePath, JSON.stringify(bundle), "utf8");
  const trustedKeyPath = join(dir, "trusted-key.pem"); writeFileSync(trustedKeyPath, bundleSigner.publicKey, "utf8");
  const validationPath = join(dir, "validation.json"); writeFileSync(validationPath, JSON.stringify(validation), "utf8");
  const validationKeyPath = join(dir, "validation-key.pem"); writeFileSync(validationKeyPath, validationSigner.publicKey, "utf8");

  const bundleBytesOnDisk = Buffer.from(JSON.stringify(bundle), "utf8");
  const validationBytesOnDisk = Buffer.from(JSON.stringify(validation), "utf8");
  const reviewPayload = {
    schema_version: "reviewer-attestation@1.0", reviewer_id: "reviewer-server-1", decision: "approved",
    reviewed_at: "2026-08-27T00:02:00Z", bundle_sha256: sha256(bundleBytesOnDisk), validation_attestation_sha256: sha256(validationBytesOnDisk),
  };
  // DER BUNDLE-SIGNER (trustedKeyPath, argv[3]) signiert hier auch die Review -- fiktive Selbst-
  // Freigabe des Bundle-Erzeugers, nicht des Validation-Runners.
  const review = {
    ...reviewPayload, reviewer_key_id: `ed25519:${sha256(bundleSigner.publicKey)}`, public_key: bundleSigner.publicKey,
    signature: sign(null, Buffer.from(canonical(reviewPayload)), bundleSigner.privateKey).toString("base64"),
  };
  const reviewPath = join(dir, "review.json"); writeFileSync(reviewPath, JSON.stringify(review), "utf8");

  const node = spawnSync("node", [
    "dist/verify.js", bundlePath, trustedKeyPath, trustedKeyPath, validationPath, validationKeyPath, reviewPath, trustedKeyPath,
  ], { cwd: verifierDir, encoding: "utf8" });
  assert.equal(node.status, 4, `TS exit code, stderr=${node.stderr}`);
  assert.match(node.stderr, /Reviewer verification failed: reviewer_not_independent/);
  assert.doesNotMatch(node.stdout, /Claim-Ladder=L3/);

  const python = spawnSync(process.env.PYTHON ?? "python", [
    "verify.py", bundlePath, trustedKeyPath, trustedKeyPath,
    "--validation-attestation", validationPath, "--validation-evidence-key", validationKeyPath,
    "--reviewer-attestation", reviewPath, "--reviewer-key", trustedKeyPath,
  ], { cwd: verifierDir, encoding: "utf8" });
  assert.equal(python.status, 4, `Python exit code, stderr=${python.stderr}`);
  assert.match(python.stderr, /Reviewer verification failed: reviewer_not_independent/);
  assert.doesNotMatch(python.stdout, /Claim-Ladder=L3/);
});

// 20.12.2026 (externer Kritiker, fuenfter Nachtrag -- echter Fund, c4): identischer E2E-Beweis wie
// bei den Reviewer-Kollisionstests oben, aber fuer die neue Luecke -- hier signiert der
// Bundle-Anchor selbst auch die Validation-Attestation (ueber die echten CLI-Argumente, kein
// direkter Funktionsaufruf). ACCEPTANCE-a078-fifth-nachtrag.json c4.
test("E2E (echter Kindprozess, TS UND Python): main() lehnt Validation-Runner == Bundle-Anchor ueber die echten CLI-Argumente ab (exit 3, validation_runner_not_independent), kein 'Claim-Ladder'", () => {
  const dir = mkdtempSync(join(tmpdir(), "e2e-validation-bundle-anchor-collision-"));
  const bundleSigner = generateKeyPairSync("ed25519", { privateKeyEncoding: { format: "pem", type: "pkcs8" }, publicKeyEncoding: { format: "pem", type: "spki" } });

  const events = [ev("memory_write:", { entry_id: "e1", actual_agent_id: "a1", provenance_agent_id: "a1", actual_source_hash: "h1", provenance_source_hash: "h1" })];
  const bundlePayload = {
    bundle_id: "e2e-validation-bundle-anchor-collision-bundle", capability: "memory.provenance.attached@1.0", run_id: "run-1",
    claim_ladder: "L0", executed_at: "2026-08-27T00:00:00Z", trace_events: events, trace_hash_chain: buildHashChain(events),
    outcome: "verified",
  };
  const bundleSignature = sign(null, Buffer.from(JSON.stringify(bundlePayload)), bundleSigner.privateKey).toString("base64");
  const bundle = { ...bundlePayload, public_key: bundleSigner.publicKey, signature: bundleSignature };

  // DER BUNDLE-SIGNER (trustedKeyPath, argv[3]) signiert hier auch die Validation-Attestation --
  // fiktive Selbst-Validierung des Bundle-Erzeugers.
  const environment = { image_digest: `node@sha256:${"a".repeat(64)}`, network: "none" };
  const validationPayload = {
    schema_version: "validation-attestation@1.0", producer: "independent_evidence_runner", repository_commit: "",
    environment, environment_sha256: sha256(canonical(environment)), started_at: "2026-08-27T00:00:00Z", completed_at: "2026-08-27T00:01:00Z",
    duration_ms: 60000, exit_code: 0, passed: true, stdout_sha256: "b".repeat(64), stderr_sha256: "c".repeat(64), report_sha256: "d".repeat(64),
  };
  const validation = {
    ...validationPayload, signer_key_id: `ed25519:${sha256(bundleSigner.publicKey)}`, public_key: bundleSigner.publicKey,
    signature: sign(null, Buffer.from(canonical(validationPayload)), bundleSigner.privateKey).toString("base64"),
  };

  const bundlePath = join(dir, "bundle.json"); writeFileSync(bundlePath, JSON.stringify(bundle), "utf8");
  const trustedKeyPath = join(dir, "trusted-key.pem"); writeFileSync(trustedKeyPath, bundleSigner.publicKey, "utf8");
  const validationPath = join(dir, "validation.json"); writeFileSync(validationPath, JSON.stringify(validation), "utf8");

  const node = spawnSync("node", [
    "dist/verify.js", bundlePath, trustedKeyPath, trustedKeyPath, validationPath, trustedKeyPath,
  ], { cwd: verifierDir, encoding: "utf8" });
  assert.equal(node.status, 3, `TS exit code, stderr=${node.stderr}`);
  assert.match(node.stderr, /Validation verification failed: validation_runner_not_independent/);
  assert.doesNotMatch(node.stdout, /Claim-Ladder=L/);

  const python = spawnSync(process.env.PYTHON ?? "python", [
    "verify.py", bundlePath, trustedKeyPath, trustedKeyPath,
    "--validation-attestation", validationPath, "--validation-evidence-key", trustedKeyPath,
  ], { cwd: verifierDir, encoding: "utf8" });
  assert.equal(python.status, 3, `Python exit code, stderr=${python.stderr}`);
  assert.match(python.stderr, /Validation verification failed: validation_runner_not_independent/);
  assert.doesNotMatch(python.stdout, /Claim-Ladder=L/);
});
