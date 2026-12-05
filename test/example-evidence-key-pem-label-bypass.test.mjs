import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

// 05.12.2026 (A-043-Nachtrag 4, externer Kritiker -- echter Fund): refuseIfExampleEvidenceKeyPinnedAsTrustAnchor()
// verglich bisher per normalizePem(), die das PEM-Label (BEGIN/END-Zeile) mit in den Vergleichswert
// nimmt. Derselbe Base64-Koerper (identische DER-Bytes) des bekannten example_evidence-Keys, nur
// unter einem anderen Label neu verpackt, matchte deshalb NICHT -- die Hart-Ablehnung liess sich
// allein durch Umlabeln umgehen. pemKeyBody() vergleicht nur noch den Base64-Koerper, unabhaengig
// vom Label.
const PKG_ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const VERIFY_JS = path.join(PKG_ROOT, "dist", "verify.js");
const VERIFY_PY = path.join(PKG_ROOT, "verify.py");

const KNOWN_EXAMPLE_EVIDENCE_PUBLIC_KEY_BODY = "MCowBQYDK2VwAyEATqY8KmBhobaGG59HQXIYWa29WKcaedX+5sjgxsgXu4M=";

function runCli(bundleFile, trustedKeyFile) {
  return spawnSync(process.execPath, [VERIFY_JS, bundleFile, trustedKeyFile], { encoding: "utf8" });
}

function runPythonCli(bundleFile, trustedKeyFile) {
  return spawnSync(process.env.PYTHON ?? "python3", [VERIFY_PY, bundleFile, trustedKeyFile], { encoding: "utf8" });
}

test("CLI: example_evidence-Key als Trust-Anchor gepinnt, Standard-Label -- weiterhin exit 9", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "example-evidence-label-bypass-"));
  try {
    const bundleFile = path.join(dir, "bundle.json");
    writeFileSync(bundleFile, "{}");
    const keyFile = path.join(dir, "trusted-key.pem");
    writeFileSync(keyFile, `-----BEGIN PUBLIC KEY-----\n${KNOWN_EXAMPLE_EVIDENCE_PUBLIC_KEY_BODY}\n-----END PUBLIC KEY-----\n`);
    const result = runCli(bundleFile, keyFile);
    assert.equal(result.status, 9, result.stderr);
    assert.match(result.stderr, /refusing: the pinned trust anchor is the published example_evidence key/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI: example_evidence-Key mit abweichendem PEM-Label (bytegleicher Koerper) -- darf NICHT durchrutschen", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "example-evidence-label-bypass-"));
  try {
    const bundleFile = path.join(dir, "bundle.json");
    writeFileSync(bundleFile, "{}");
    const keyFile = path.join(dir, "trusted-key.pem");
    writeFileSync(keyFile, `-----BEGIN RSA PUBLIC KEY-----\n${KNOWN_EXAMPLE_EVIDENCE_PUBLIC_KEY_BODY}\n-----END RSA PUBLIC KEY-----\n`);
    const result = runCli(bundleFile, keyFile);
    assert.equal(result.status, 9, result.stderr);
    assert.match(result.stderr, /refusing: the pinned trust anchor is the published example_evidence key/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Python-CLI: example_evidence-Key mit abweichendem PEM-Label -- Parity zu TS, darf ebenfalls nicht durchrutschen", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "example-evidence-label-bypass-py-"));
  try {
    const bundleFile = path.join(dir, "bundle.json");
    writeFileSync(bundleFile, "{}");
    const keyFile = path.join(dir, "trusted-key.pem");
    writeFileSync(keyFile, `-----BEGIN RSA PUBLIC KEY-----\n${KNOWN_EXAMPLE_EVIDENCE_PUBLIC_KEY_BODY}\n-----END RSA PUBLIC KEY-----\n`);
    const result = runPythonCli(bundleFile, keyFile);
    assert.equal(result.status, 9, result.stderr);
    assert.match(result.stderr, /refusing: the pinned trust anchor is the published example_evidence key/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
