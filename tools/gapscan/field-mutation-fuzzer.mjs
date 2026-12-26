#!/usr/bin/env node
// Field-Mutation-Fuzzer fuer das approval_attestation-Objekt in verify.ts/verify.py.
//
// Hintergrund: der externe Kritiker fand decision:null, weil approval_attestation NICHT Teil des
// signierten Haupt-Payloads ist (s. Kommentar bei `payload = {...}` in verify.py / die
// entsprechende Auslassliste in verify.ts) -- es traegt seine eigene, unabhaengige Signatur und
// wird feldweise interpretiert. Genau in solchen "angeflanschten" Objekten (approval_attestation,
// validation_attestation, reviewer_attestation, observer_receipt, rfc3161_timestamp -- alle aus
// derselben Auslassliste) ist null-vs-missing-vs-falscher-Typ am leichtesten asymmetrisch zu
// behandeln, weil jede Sprache ihre eigene Pruefkette dafuer schreibt. Dieses Skript automatisiert
// genau diese Fundklasse fuer approval_attestation, statt sie Feld fuer Feld von aussen gemeldet zu
// bekommen (Fortsetzung von tools/gapscan/reason-code-parity.mjs).
//
// Vorgehen:
// 1. Ein gueltiges Basis-Bundle mit capability=alex.core.self_test@1.0 (kein capability-
//    spezifisches trace_events-Format noetig, s. Kommentar bei CORE_SELF_TEST_CAPABILITY) und
//    einem gueltigen, unabhaengig signierten approval_attestation aufbauen.
// 2. Jedes der 7 Felder von approval_attestation einzeln mutieren: loeschen, auf null setzen,
//    auf einen falschen Typ (Zahl) setzen -- approved_at zusaetzlich auf einen leeren String,
//    weil das Format dort separat geprueft wird (A-078-Strang).
// 3. Jede Mutation gegen verifyBundleObject() (TS) und verify() (Python) laufen lassen, jeweils mit
//    approval_key gepinnt auf den echten Approval-Signer (sonst wird schon vor jeder
//    Feldpruefung einheitlich mit missing_approval_trust_anchor abgelehnt -- das waere kein
//    Fund, nur ein anderes, bereits bekanntes Gate).
// 4. Jede Mutation melden, bei der TS und Python zu unterschiedlichem ok/reason kommen.
//
// Bewusste Grenzen:
// - Nur approval_attestation wird gefuzzt, nicht die anderen angeflanschten Objekte -- die
//   haben eigene Feldmengen und -semantiken und waeren ein eigener Lauf. approval_attestation
//   zuerst, weil hier der reale, bereits ausgenutzte Fund lag.
// - "wrong_type" ist immer eine Zahl (42) als generischer Nicht-String/Nicht-Objekt-Wert, kein
//   erschoepfender Typraum -- genug, um asymmetrische isinstance()/typeof-Pruefungen zu finden,
//   nicht um jede denkbare Typverwechslung abzudecken.
// - Eine gemeldete Abweichung ist ein Kandidat, kein automatischer Beweis einer Luecke -- manche
//   Abweichungen koennen legitime, bereits bekannte Asymmetrien sein (wie bei
//   reason-code-parity.mjs). Triage bleibt menschlich/KI, nicht automatisch.
//
// Nutzung: node tools/gapscan/field-mutation-fuzzer.mjs

import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const sha256 = (v) => createHash("sha256").update(v).digest("hex");
const { verifyBundleObject } = await import(pathToFileURL(join(repoRoot, "dist", "verify.js")).href);

function buildBaseBundle() {
  const signer = generateKeyPairSync("ed25519");
  const approver = generateKeyPairSync("ed25519");
  const payload = {
    bundle_id: "field-mutation-fuzzer", capability: "alex.core.self_test@1.0",
    run_id: "field-mutation-fuzzer:1", claim_ladder: "L0", executed_at: "2026-12-24T00:00:00.000Z",
    trace_events: [], trace_hash_chain: [], outcome: "verified", approval_attestation_required: true,
  };
  const signature = sign(null, Buffer.from(JSON.stringify(payload)), signer.privateKey).toString("base64");
  const bundle = { ...payload, signature, public_key: signer.publicKey.export({ type: "spki", format: "pem" }).toString() };
  const approverPem = approver.publicKey.export({ type: "spki", format: "pem" }).toString();
  const approvalPayload = {
    schema_version: "approval-attestation@1.0", actor_id: "tester",
    approved_at: "2026-12-24T00:00:30Z", bundle_sha256: sha256(JSON.stringify(bundle)),
  };
  const approvalSignature = sign(null, Buffer.from(JSON.stringify(approvalPayload)), approver.privateKey).toString("base64");
  const attestation = { ...approvalPayload, signer_key_id: `ed25519:${sha256(approverPem)}`, public_key: approverPem, signature: approvalSignature };
  return { bundle: { ...bundle, approval_attestation: attestation }, approverPem };
}

function mutate(attestation, field, kind) {
  const copy = { ...attestation };
  if (kind === "delete") delete copy[field];
  else if (kind === "null") copy[field] = null;
  else if (kind === "wrong_type") copy[field] = 42;
  else if (kind === "empty_string") copy[field] = "";
  return copy;
}

function tsVerify(bundle, approverPem) {
  try {
    return verifyBundleObject(bundle, undefined, approverPem);
  } catch (error) {
    return { ok: null, reason: `ts_exception:${error.message}` };
  }
}

function pyVerify(bundle, approverPem) {
  const dir = mkdtempSync(join(tmpdir(), "field-mutation-fuzzer-"));
  const inPath = join(dir, "bundle.json");
  writeFileSync(inPath, JSON.stringify(bundle), "utf8");
  const script = [
    "import importlib.util,json,sys",
    "s=importlib.util.spec_from_file_location('verify_py',sys.argv[1])",
    "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)",
    "b=json.load(open(sys.argv[2],encoding='utf-8'))",
    "ok,reason=m.verify(dict(b),None,sys.argv[3])",
    "print(json.dumps({'ok':ok,'reason':reason}))",
  ].join(";");
  const result = spawnSync(process.env.PYTHON ?? "python", ["-c", script, join(repoRoot, "verify.py"), inPath, approverPem], { encoding: "utf8" });
  if (result.status !== 0) return { ok: null, reason: `python_error:${result.stderr.trim().split("\n").pop()}` };
  return JSON.parse(result.stdout.trim());
}

const FIELDS = ["schema_version", "actor_id", "approved_at", "bundle_sha256", "signer_key_id", "public_key", "signature"];
const MUTATIONS = ["delete", "null", "wrong_type"];

async function main() {
  const { bundle, approverPem } = buildBaseBundle();
  const baselineTs = await tsVerify(bundle, approverPem);
  const baselinePy = pyVerify(bundle, approverPem);
  console.log(`Baseline (unmutiertes Bundle): TS=${JSON.stringify(baselineTs)} PY=${JSON.stringify(baselinePy)}`);
  if (!baselineTs.ok || !baselinePy.ok) {
    console.error("Baseline-Bundle selbst nicht gueltig -- Fuzzer-Setup fehlerhaft, breche ab.");
    process.exit(1);
  }

  const divergences = [];
  let total = 0;
  for (const field of FIELDS) {
    const mutations = field === "approved_at" ? [...MUTATIONS, "empty_string"] : MUTATIONS;
    for (const kind of mutations) {
      total++;
      const mutatedAttestation = mutate(bundle.approval_attestation, field, kind);
      const mutatedBundle = { ...bundle, approval_attestation: mutatedAttestation };
      const tsResult = await tsVerify(mutatedBundle, approverPem);
      const pyResult = pyVerify(mutatedBundle, approverPem);
      const same = tsResult.ok === pyResult.ok && (tsResult.reason ?? null) === (pyResult.reason ?? null);
      if (!same) {
        divergences.push({ field, kind, ts: tsResult, py: pyResult });
      }
    }
  }

  console.log(`\n${total} Mutationen geprueft, ${divergences.length} Abweichung(en) zwischen TS und Python:\n`);
  for (const d of divergences) {
    console.log(`  approval_attestation.${d.field} (${d.kind}):`);
    console.log(`    TS: ${JSON.stringify(d.ts)}`);
    console.log(`    PY: ${JSON.stringify(d.py)}`);
  }
  if (divergences.length === 0) console.log("  (keine)");
  process.exit(divergences.length > 0 ? 1 : 0);
}

main();
