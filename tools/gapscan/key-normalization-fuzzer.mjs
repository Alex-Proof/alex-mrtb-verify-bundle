#!/usr/bin/env node
// Key-Normalisierungs-Fuzzer fuer sameKeyMaterial()/same_key_material() (verify.ts/verify.py).
//
// Hintergrund: mehrere reale Funde im A-075/A-078-Strang waren PEM-Formatvarianten desselben
// Schluessels (andere Zeilenumbruch-Breite, fehlender/zusaetzlicher Trailing-Newline), die in
// einer Sprache als "derselbe Schluessel" erkannt wurden und in der anderen nicht -- der Grund,
// warum same_key_material()/sameKeyMaterial() ueberhaupt auf DER-Byte-Vergleich statt Text-
// Vergleich umgestellt wurden (s. Kommentare dort). Dieses Skript automatisiert genau diese
// Fundklasse, statt jede PEM-Formatvariante einzeln von aussen gemeldet zu bekommen.
//
// Vorgehen: beide Vergleichsfunktionen sind intern (nicht exportiert) -- getestet wird daher
// ueber den oeffentlichen Pfad, der sie tatsaechlich benutzt: verifyBundleObject(bundle,
// trustedPublicKey) / verify(bundle, trusted_key) mit einem gueltigen, selbstsignierten Bundle
// (capability=alex.core.self_test@1.0, kein Pinning-Anspruch ausser dem hier getesteten). Jede
// PEM-Formatvariante DESSELBEN Schluessels muss als Pinning-Treffer durchgehen (ok:true); eine
// echt ANDERE Schluesseldatei muss weiterhin als untrusted_signer abgelehnt werden (negative
// Kontrolle -- ohne sie waere eine zu permissive Vergleichsfunktion kein Fund, sondern Rauschen).
//
// Bewusste Grenzen:
// - Nur PEM-Formatvarianten (Zeilenumbruch-Breite, CRLF/LF, Trailing-Whitespace/-Newline) --
//   keine strukturell unterschiedlichen Kodierungen (z.B. PKCS#1 statt SPKI).
// - Eine Abweichung ist ein Kandidat, kein automatischer Beweis -- Triage bleibt menschlich/KI.
//
// Nutzung: node tools/gapscan/key-normalization-fuzzer.mjs

import { generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const { verifyBundleObject } = await import(pathToFileURL(join(repoRoot, "dist", "verify.js")).href);

function rewrapBase64Body(pem, width) {
  const lines = pem.trim().split("\n");
  const header = lines[0];
  const footer = lines[lines.length - 1];
  const body = lines.slice(1, -1).join("");
  const rewrapped = width === Infinity ? [body] : body.match(new RegExp(`.{1,${width}}`, "g")) ?? [body];
  return [header, ...rewrapped, footer].join("\n");
}

function buildBundle() {
  const signer = generateKeyPairSync("ed25519");
  const canonicalPem = signer.publicKey.export({ type: "spki", format: "pem" }).toString();
  const payload = {
    bundle_id: "key-normalization-fuzzer", capability: "alex.core.self_test@1.0",
    run_id: "key-normalization-fuzzer:1", claim_ladder: "L0", executed_at: "2026-12-24T00:00:00.000Z",
    trace_events: [], trace_hash_chain: [], outcome: "verified",
  };
  const signature = sign(null, Buffer.from(JSON.stringify(payload)), signer.privateKey).toString("base64");
  return { bundle: { ...payload, signature, public_key: canonicalPem }, canonicalPem };
}

function tsVerify(bundle, trustedPem) {
  try {
    return verifyBundleObject(bundle, trustedPem);
  } catch (error) {
    return { ok: null, reason: `ts_exception:${error.message}` };
  }
}

function pyVerify(bundle, trustedPem) {
  const dir = mkdtempSync(join(tmpdir(), "key-normalization-fuzzer-"));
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
  const result = spawnSync(process.env.PYTHON ?? "python", ["-c", script, join(repoRoot, "verify.py"), inPath, trustedPem], { encoding: "utf8" });
  if (result.status !== 0) return { ok: null, reason: `python_error:${result.stderr.trim().split("\n").pop()}` };
  return JSON.parse(result.stdout.trim());
}

const { bundle, canonicalPem } = buildBundle();
const { canonicalPem: otherPem } = buildBundle();

const variants = {
  "kanonisch (unveraendert)": canonicalPem,
  "64er Zeilenumbruch": rewrapBase64Body(canonicalPem, 64),
  "76er Zeilenumbruch": rewrapBase64Body(canonicalPem, 76),
  "48er Zeilenumbruch": rewrapBase64Body(canonicalPem, 48),
  "eine Zeile (kein Umbruch)": rewrapBase64Body(canonicalPem, Infinity),
  "zusaetzlicher Trailing-Newline": canonicalPem + "\n",
  "ohne Trailing-Newline": canonicalPem.replace(/\n$/, ""),
  "CRLF statt LF": canonicalPem.replace(/\n/g, "\r\n"),
  "fuehrende/folgende Leerzeichen": `  ${canonicalPem}  `,
};

// TS laesst "reason" bei ok:true ganz weg, Python liefert dafuer literal "verified" -- bekannter,
// bereits dokumentierter kosmetischer Unterschied (s. reason-code-parity.mjs), kein Fund fuer
// sich; nur bei ok:false zaehlt der Reason-Code als Vergleichsmerkmal.
function sameOutcome(ts, py) {
  if (ts.ok !== py.ok) return false;
  if (ts.ok === true) return true;
  return (ts.reason ?? null) === (py.reason ?? null);
}

console.log("Positiv-Varianten (muessen als Pinning-Treffer durchgehen, ok:true in beiden):\n");
let divergences = 0;
for (const [label, variantPem] of Object.entries(variants)) {
  const ts = tsVerify(bundle, variantPem);
  const py = pyVerify(bundle, variantPem);
  const same = sameOutcome(ts, py);
  const bothAccepted = ts.ok === true && py.ok === true;
  const flag = !same ? " <<< TS/PY-ABWEICHUNG" : !bothAccepted ? " <<< FUND: Formatvariante nicht erkannt" : "";
  console.log(`  ${label}: TS=${JSON.stringify(ts)} PY=${JSON.stringify(py)}${flag}`);
  if (!same || !bothAccepted) divergences++;
}

console.log("\nNegativ-Kontrolle (ein ANDERER Schluessel muss weiterhin untrusted_signer sein):\n");
const tsOther = tsVerify(bundle, otherPem);
const pyOther = pyVerify(bundle, otherPem);
const otherSame = sameOutcome(tsOther, pyOther);
const otherCorrectlyRejected = tsOther.ok === false && pyOther.ok === false;
const otherFlag = !otherSame ? " <<< TS/PY-ABWEICHUNG" : !otherCorrectlyRejected ? " <<< FUND: zu permissiv, anderer Schluessel akzeptiert" : "";
console.log(`  anderer Schluessel: TS=${JSON.stringify(tsOther)} PY=${JSON.stringify(pyOther)}${otherFlag}`);
if (!otherSame || !otherCorrectlyRejected) divergences++;

console.log(`\n${divergences} Fund/Abweichung(en) insgesamt.`);
process.exit(divergences > 0 ? 1 : 0);
