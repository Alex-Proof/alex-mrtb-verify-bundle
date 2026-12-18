import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { evidenceSignerKeyId } from "../dist/verify.js";

// A-078-Nachtrag (12.12.2026, Parity-Port aus alex-core, siehe docs/ASSUMPTIONS.md A-078 dort):
// evidenceSignerKeyId()/key_id() hashten bisher den rohen PEM-Text direkt -- label-ABHAENGIG.
// Derselbe Ed25519-Schluessel, nur mit einem geaenderten oder sogar zueinander nicht passenden
// BEGIN/END-Label re-exportiert, ergab einen ANDEREN Hash. Dieser Test deckt genau diesen Fall
// fuer die Hash-FUNKTION selbst ab -- bewusst NICHT ueber verifyBundleObject()/den vollen
// Trust-Gate-Pfad: der nutzt an mehreren Stellen noch einen rohen String-Vergleich
// (public_key !== trustedPublicKey) statt sameKeyMaterial() (DER-Bytes, label-unabhaengig) --
// das ist der separate, bereits offene PR #54 (fix/a043-refuse-gate-pem-normalize), hier nicht
// mitgeloest. Dieser Test beweist nur, dass die Hash-IDENTITAET selbst (z.B. relevant in
// crossCheckTrustAnchor(), das evidenceSignerKeyId(pem) direkt gegen eine gemeldete key_id
// prueft, ohne den String-Vergleich-Gate) jetzt label-unabhaengig ist.

function freshEd25519() {
  return generateKeyPairSync("ed25519", {
    privateKeyEncoding: { format: "pem", type: "pkcs8" },
    publicKeyEncoding: { format: "pem", type: "spki" },
  });
}

// Ersetzt NUR das END-Label -- Base64-Koerper (die eigentliche Schluessel-Identitaet) bleibt
// byte-identisch. Ein echter Loader (OpenSSL/Node) lehnt so ein PEM zwar formal ab, aber
// _canonical_key_body_for_hash()/canonicalKeyBodyForHash() arbeiten bewusst auf dem Textkoerper,
// nicht ueber einen PEM-Parser -- das ist der exakte Fall, den der externe Kritiker fand.
function mismatchEndLabel(pem) {
  return pem.replace("-----END PUBLIC KEY-----", "-----END RSA PUBLIC KEY-----");
}

test("A-078 (TS): evidenceSignerKeyId() mit BEGIN/END-Label-Mismatch (gleicher Base64-Koerper) ergibt denselben Hash", () => {
  const { publicKey } = freshEd25519();
  const mismatchedKey = mismatchEndLabel(publicKey);
  assert.notEqual(mismatchedKey, publicKey);
  assert.equal(evidenceSignerKeyId(mismatchedKey), evidenceSignerKeyId(publicKey));
});

// Python-Seite: key_id() direkt aufrufen (kein Bundle-Umweg noetig, key_id() ist pur).
function pythonKeyId(pem) {
  const verifierPath = fileURLToPath(new URL("../verify.py", import.meta.url));
  const script = [
    "import importlib.util,sys",
    "s=importlib.util.spec_from_file_location('verify_py',sys.argv[1])",
    "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)",
    "print(m.key_id(sys.stdin.read()))",
  ].join(";");
  const result = spawnSync(process.env.PYTHON ?? "python", ["-c", script, verifierPath], { encoding: "utf8", input: pem });
  assert.equal(result.status, 0, result.stderr);
  return result.stdout.trim();
}

test("A-078 (Python): key_id() mit BEGIN/END-Label-Mismatch (gleicher Base64-Koerper) ergibt denselben Hash", () => {
  const { publicKey } = freshEd25519();
  const mismatchedKey = mismatchEndLabel(publicKey);
  assert.notEqual(mismatchedKey, publicKey);
  assert.equal(pythonKeyId(mismatchedKey), pythonKeyId(publicKey));
});

test("A-078 (TS/Python-Parity): evidenceSignerKeyId() und key_id() ergeben denselben Hash fuer denselben Schluessel", () => {
  const { publicKey } = freshEd25519();
  assert.equal(evidenceSignerKeyId(publicKey), pythonKeyId(publicKey));
});
