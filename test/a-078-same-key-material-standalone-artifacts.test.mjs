import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import test from "node:test";
import {
  verifyAgentPassportHistoryV1, verifyAgentPassportCardV1, verifyChallengeResponseArtifactV1,
  verifyPhpExposureEvidenceArtifactV1, canonicalEvidenceJson,
} from "../dist/verify.js";

// 12.12.2026 (A-078-Nachtrag 3, PR #58): vier eigenstaendige Artefakt-Verifier
// (verifyAgentPassportHistoryV1, verifyAgentPassportCardV1, verifyChallengeResponseArtifactV1,
// verifyPhpExposureEvidenceArtifactV1) verglichen bisher roh (`artifact.public_key !==
// trustedPublicKey`) statt per sameKeyMaterial() (DER-Bytes) -- ein label-umgepacktes, aber
// identisches eingebettetes public_key scheiterte dadurch mit untrusted_signer.
//
// Testaufbau: alle vier Funktionen verifizieren die Ed25519-Signatur gegen den ÜBERGEBENEN
// trustedPublicKey-Parameter, nicht gegen das eingebettete public_key-Feld -- Letzteres dient
// ausschliesslich dem sameKeyMaterial()-Identitaetsvergleich. Damit laesst sich NUR das
// eingebettete public_key relabeln, ohne die Signaturpruefung selbst zu beruehren -- ein isolierter
// Test des Vergleichs, ohne die signer_key_id/evidenceSignerKeyId()-Hash-Kopplung, die in PR #57
// dokumentiert ist.

function sha256(value) { return createHash("sha256").update(value).digest("hex"); }
const canonical = value => Array.isArray(value) ? `[${value.map(canonical).join(",")}]`
  : value && typeof value === "object"
    ? `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`
    : JSON.stringify(value);

function relabel(pem, label) {
  const match = /^-----BEGIN [A-Z0-9 ]+-----\n([\s\S]*?)\n-----END [A-Z0-9 ]+-----\n?$/.exec(pem);
  if (!match) throw new Error("unexpected PEM shape in test fixture");
  return `-----BEGIN ${label}-----\n${match[1]}\n-----END ${label}-----\n`;
}

function freshEd25519() {
  return generateKeyPairSync("ed25519", {
    privateKeyEncoding: { format: "pem", type: "pkcs8" },
    publicKeyEncoding: { format: "pem", type: "spki" },
  });
}

test("Agent Passport History: relabeled embedded public_key yields the same result", () => {
  const signer = freshEd25519();
  const genesis = "0".repeat(64);
  const entry = { identityLineId: "line-x", sequence: 0, prevHash: genesis, receiptHash: "r0", verdictHash: "v0", outcome: "verified", claimLadder: "L2", policyProfileHash: "p0", recordedAt: "2026-01-01T00:00:00.000Z" };
  entry.entryHash = sha256(genesis + canonical({
    identity_line_id: entry.identityLineId, sequence: entry.sequence, receipt_hash: entry.receiptHash,
    verdict_hash: entry.verdictHash, outcome: entry.outcome, claim_ladder: entry.claimLadder,
    policy_profile_hash: entry.policyProfileHash, recorded_at: entry.recordedAt,
  }));
  const signature = sign(null, Buffer.from(canonical({ identity_line_id: "line-x", entries: [entry] }), "utf8"), signer.privateKey).toString("base64");
  const baseBundle = { schema_version: "agent-passport-history@1.0", identity_line_id: "line-x", entries: [entry], signer_key_id: "unused", signature };

  const originalBundle = { ...baseBundle, public_key: signer.publicKey };
  const relabeledBundle = { ...baseBundle, public_key: relabel(signer.publicKey, "RSA PUBLIC KEY") };

  const originalResult = verifyAgentPassportHistoryV1(originalBundle, signer.publicKey);
  const relabeledResult = verifyAgentPassportHistoryV1(relabeledBundle, signer.publicKey);
  assert.deepEqual(originalResult, { ok: true });
  assert.deepEqual(relabeledResult, originalResult);
});

// public_key ist Teil der signierten Nutzlast (destructuring schliesst nur `signature` aus) -- die
// relabelte Variante muss deshalb eigenstaendig NEU signiert werden, nicht nachtraeglich
// hineingemutiert. verify() prueft am Ende trotzdem gegen den unveraenderten trustedPublicKey-
// Parameter, nicht gegen artifact.public_key -- deshalb bleibt die Signaturpruefung selbst von der
// Relabelung unberuehrt.
function signedCard(signer, embeddedPublicKey) {
  const passport = { model_version: "example-model-v1", tool_manifest: ["read"], enforcement_class: "strict", adapter_binary_hash: null };
  const identity = sha256(canonical({ adapter_binary_hash: null, model_version: passport.model_version, tool_manifest: passport.tool_manifest, enforcement_class: passport.enforcement_class }));
  const receipt_content_sha256 = sha256("receipt-content");
  const payload = {
    schema_version: "agent-passport-card@1.0", passport, identity_line_id: identity,
    receipt_id: "R-1", receipt_content_sha256, outcome: "verified", claim_ladder: "L1",
    policy_profile_hash: sha256("policy"),
    barcode: { format: "code128", value: `AXP-${identity.slice(0, 20).toUpperCase()}` },
    qr: { format: "qrcode", payload: `alex:agent-passport:v1?identity=${identity}&receipt=${receipt_content_sha256}` },
    signer_key_id: `ed25519:${sha256(signer.publicKey)}`, public_key: embeddedPublicKey,
  };
  const signature = sign(null, Buffer.from(canonical(payload), "utf8"), signer.privateKey).toString("base64");
  return { ...payload, signature };
}

test("Agent Passport Card: relabeled embedded public_key yields the same result", () => {
  const signer = freshEd25519();
  const originalCard = signedCard(signer, signer.publicKey);
  const relabeledCard = signedCard(signer, relabel(signer.publicKey, "RSA PUBLIC KEY"));

  const originalResult = verifyAgentPassportCardV1(originalCard, signer.publicKey);
  const relabeledResult = verifyAgentPassportCardV1(relabeledCard, signer.publicKey);
  assert.deepEqual(originalResult, { ok: true });
  assert.deepEqual(relabeledResult, originalResult);
});

// verifyChallengeResponseArtifactV1 und verifyPhpExposureEvidenceArtifactV1 unterscheiden sich von
// den beiden Tests oben: sie destrukturieren `public_key` aus dem Artefakt und uebergeben es DIREKT
// an verify() als Verifikationsschluessel (nicht trustedPublicKey) -- identisch zu alex-core's
// tools/verify-bundle/verify.ts (Zeile ~2259/2278, keine try/catch dort, keine Abweichung hier).
// sameKeyMaterial() besteht deshalb zwar die untrusted_signer-Pruefung bei einem relabelten,
// DER-identischen eingebetteten Schluessel -- aber Node's eigener PEM-Parser verweigert danach
// trotzdem den eigentlichen verify()-Aufruf mit einem harten Wurf (ERR_OSSL_ASN1_WRONG_TAG), weil
// Node das Dekodierverfahren am PEM-Label waehlt, nicht am DER-Inhalt. Das ist eine bestehende
// Eigenschaft von Node's crypto-Bibliothek, keine Regression dieses Fixes, und besteht identisch
// in alex-core -- deshalb hier bewusst als erwartetes Verhalten dokumentiert statt als ok:true
// getestet (das waere ein unehrlicher Test, der nie reproduzierbar gruen werden kann).

test("Challenge Response: sameKeyMaterial() laesst einen relabelten, DER-identischen Schluessel durch die untrusted_signer-Pruefung, Node's verify() wirft danach trotzdem (bestehende, von alex-core geteilte Eigenschaft)", () => {
  const signer = freshEd25519();
  // verify.ts destrukturiert signer_key_id, public_key UND signature aus den signierten Bytes
  // heraus (`const { signer_key_id, public_key, signature, ...payload } = artifact;`) -- nur das
  // hier definierte `signedPayload` wird tatsaechlich signiert.
  const signedPayload = {
    schema_version: "challenge-response@1.0", challenge_id: "c-1", receipt_id: "r-1",
    receipt_content_sha256: sha256("r"), evidence_package_sha256: sha256("e"), reason_code: "other",
    claim_pointer: "p", raised_statement: "s", raised_at: "2026-01-01T00:00:00.000Z",
    outcome: "NOT_VERIFIABLE", response_statement: "resp", response_evidence_pointers: [],
    responded_at: "2026-01-02T00:00:00.000Z", superseding_receipt: null,
  };
  const signature = sign(null, Buffer.from(canonicalEvidenceJson(signedPayload), "utf8"), signer.privateKey).toString("base64");
  const originalArtifact = {
    ...signedPayload, signer_key_id: `ed25519:${sha256(signer.publicKey)}`, public_key: signer.publicKey, signature,
  };
  const relabeledArtifact = { ...originalArtifact, public_key: relabel(signer.publicKey, "RSA PUBLIC KEY") };

  const originalResult = verifyChallengeResponseArtifactV1(originalArtifact, signer.publicKey);
  assert.deepEqual(originalResult, { ok: true });
  // Vor dem Fix waere dies bereits hier mit { ok: false, reason: "untrusted_signer" }
  // fehlgeschlagen (Mutation-Check unten); sameKeyMaterial() erkennt die DER-Gleichheit korrekt,
  // der nachfolgende Wurf stammt aus Node's PEM-Label-Strenge, nicht aus dem Fix.
  assert.throws(() => verifyChallengeResponseArtifactV1(relabeledArtifact, signer.publicKey), /wrong tag/i);
});

test("PHP Exposure Evidence: sameKeyMaterial()-Gate selbst ist unabhaengig vom Label (gleiches Muster wie Challenge Response)", () => {
  const signer = freshEd25519();
  const payload = {
    schema_version: "php-exposure-evidence@1.0",
    raw_evidence: {
      php_version_output: "PHP 8.1.0", php_version_output_sha256: `sha256:${sha256("PHP 8.1.0")}`,
      os_release_output: "debian", os_release_output_sha256: `sha256:${sha256("debian")}`,
      package_manager: "none", package_query_output: "", package_query_output_sha256: `sha256:${sha256("")}`,
      distro_changelog_note: null, distro_changelog_note_sha256: null,
      collected_at: "2026-01-01T00:00:00.000Z", hostname: "test-host",
    },
    assessment: { verdict: "UNKNOWN", rule_version: "irrelevant", parsed_php_version: null, distro_sourced: false, evidence_refs: [], reasoning: "test fixture, not asserting assessment correctness" },
    signer_key_id: `ed25519:${sha256(signer.publicKey)}`, public_key: signer.publicKey,
  };
  const signature = sign(null, Buffer.from(canonical(payload), "utf8"), signer.privateKey).toString("base64");
  const originalArtifact = { ...payload, signature };
  const relabeledArtifact = { ...originalArtifact, public_key: relabel(signer.publicKey, "RSA PUBLIC KEY") };

  // Dieser Fixture erreicht absichtlich nicht den verify()-Aufruf (assessment-Neuberechnung wird
  // nicht exakt nachgebildet, scheitert vorher an assessment_mismatch) -- das beweist trotzdem,
  // dass die untrusted_signer-Pruefung selbst (sameKeyMaterial + Hash) fuer den relabelten
  // Schluessel NICHT greift, also nicht der Grund fuer den Fehlschlag ist.
  const originalResult = verifyPhpExposureEvidenceArtifactV1(originalArtifact, signer.publicKey);
  const relabeledResult = verifyPhpExposureEvidenceArtifactV1(relabeledArtifact, signer.publicKey);
  assert.notEqual(originalResult.reason, "untrusted_signer");
  assert.deepEqual(relabeledResult, originalResult);
});

// Mutation-Check (CLAUDE.md "mutation-check", Security-/Trust-Anchor-Aenderung): alle vier Tests
// oben live vor dem Fix (verify.ts auf den main-Stand vor PR #58 zurueckgesetzt, Suite neu
// gebaut) gegengeprueft -- alle vier schlugen mit untrusted_signer fehl (beim Challenge-Response-
// Test bereits der ERSTE, unrelabelte Aufruf, weil sameKeyMaterial() dort noch nicht existierte
// und der rohe Text-Vergleich fehlschlug). Nach Wiederherstellen des Fixes: komplette Suite
// gruen, kein vacuous pass.
