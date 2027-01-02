import { createHash, createPublicKey, verify, X509Certificate } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { AsnSerializer, AsnParser, OctetString } from "@peculiar/asn1-schema";
import { ContentInfo, SignedData, SignerInfo, id_messageDigest } from "@peculiar/asn1-cms";
import { TSTInfo } from "@peculiar/asn1-tsp";
import { z } from "zod";

const RFC3161_SHA256_OID = "2.16.840.1.101.3.4.2.1";

// 24.12.2026 (eigener Fund, Tool 2 aus tools/gapscan/field-mutation-fuzzer.mjs): jedes
// Buffer.from(irgendeinSignaturfeld, "base64") in dieser Datei nahm bisher an, dass das Feld ein
// String ist -- bei fehlendem/null/falsch typisiertem signature-Feld (egal ob Haupt-Bundle oder
// ein angeflanschtes Attestation-Objekt wie approval_attestation) wirft Buffer.from() eine
// unbehandelte TypeError statt geordnet abzulehnen, waehrend verify.py denselben Fall per
// str()-Koerzion sauber zu invalid_signature/invalid_approval_signature macht. Ein leerer Buffer
// laesst crypto.verify() selbst korrekt false liefern (keine Ausnahme), s. Test dazu --
// funktional identisch zu einer ungueltigen Signatur.
function toSignatureBuffer(value: unknown, encoding: "base64" | "base64url" = "base64"): Buffer {
  return typeof value === "string" ? Buffer.from(value, encoding) : Buffer.alloc(0);
}

type ClaimLadder = "L0" | "L1" | "L2" | "L3" | "L4";

export interface ValidationAttestationV1 {
  schema_version: "validation-attestation@1.0"; producer: "independent_evidence_runner"; repository_commit: string;
  environment: Record<string, unknown>; environment_sha256: string; started_at: string; completed_at: string; duration_ms: number;
  exit_code: number; passed: boolean; stdout_sha256: string; stderr_sha256: string; report_sha256: string;
  signer_key_id: string; public_key: string; signature: string;
}

export interface ReviewerAttestationV1 {
  schema_version: "reviewer-attestation@1.0"; reviewer_id: string; decision: "approved" | "rejected"; reviewed_at: string;
  bundle_sha256: string; validation_attestation_sha256: string; reviewer_key_id: string; public_key: string; signature: string;
}

// 01.09.2026: identischer Fix wie server/services/mrtb/evidenceBundle.server.ts (kein Shared
// Import zwischen Server und diesem eigenstaendigen Verifier, siehe Datei-Header) -- ein
// schema_version-Wert ausserhalb dieser Menge liess die Trust-Anchor-Pruefung komplett
// uebersprungen werden, die Signaturpruefung darunter verifizierte dann nur noch gegen den im
// Bundle selbst mitgelieferten public_key. Bei jeder Aenderung hier: identische Aenderung auch in
// evidenceBundle.server.ts, sonst laeuft dieser oeffentliche Verifier wieder auseinander.
// 27.09.2026 (Iman/EMILIA-Feedback, SCITT-Mailingliste): "evidence-package@2.3" ergaenzt -- neue
// Verifikations-Stufe mit PFLICHT-epistemic_gate, siehe EPISTEMIC_GATE_REQUIRED_SCHEMA_VERSIONS und
// identischer Kommentar in evidenceBundle.server.ts fuer die vollstaendige Liste der bewusst NICHT
// mitgezogenen Stellen (Evidence-Graph-Schreibpfad, JSON-Schema, verify.py).
const DEVTASK_V2_SCHEMA_VERSIONS = new Set(["evidence-package@2.0", "evidence-package@2.1", "evidence-package@2.2", "evidence-package@2.3"]);
const EPISTEMIC_GATE_REQUIRED_SCHEMA_VERSIONS = new Set(["evidence-package@2.3"]);
const DEVTASK_EVIDENCE_SPEC_VERSION = "devtask.execution@1.0" as const;
function isDevTaskV2Schema(v: string | undefined): boolean {
  return v !== undefined && DEVTASK_V2_SCHEMA_VERSIONS.has(v);
}

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical((value as Record<string, unknown>)[k])}`).join(",")}}`;
  return JSON.stringify(value);
}

export function canonicalEvidenceJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalEvidenceJson).join(",")}]`;
  if (value && typeof value === "object") {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record).sort().filter(key => record[key] !== undefined)
      .map(key => `${JSON.stringify(key)}:${canonicalEvidenceJson(record[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function sha256(value: string | Buffer): string { return createHash("sha256").update(value).digest("hex"); }

// 20.12.2026 (externer Kritiker, fuenfter Nachtrag -- echter Fund): bundleAnchorPublicKey/
// approvalAnchorPublicKey ergaenzt. Bisher verglich NUR verifyReviewerAttestation() den
// jeweiligen Signer-Key gegen die Bundle-/Approval-Anchors -- der Validation-Runner-Key selbst
// war nie gegen diese Anchors geprueft. Ein Akteur C, der Bundle UND Freigabe signiert, konnte
// denselben Schluessel unentdeckt auch als "unabhaengigen" independent_evidence_runner einsetzen:
// B (ein echt unabhaengiger Reviewer) prueft nur, dass SEIN Key von Bundle/Approval/Validation
// abweicht -- nicht, dass die Validation selbst unabhaengig von C war. Claim-Ladder=L3 wurde
// trotzdem gedruckt. Gleiches optionales Verhalten wie beim Reviewer-Gate: ein fehlender Anchor
// wird nicht automatisch bestanden, sondern schlicht nicht verglichen.
export function verifyValidationAttestation(
  attestation: ValidationAttestationV1, trustedPublicKey: string, expectedCommit: string,
  bundleAnchorPublicKey?: string, approvalAnchorPublicKey?: string,
): { ok: boolean; reason?: string } {
  const { signature, public_key, signer_key_id, ...payload } = attestation;
  // 09.12.2026 (A-075/A-078-Nachtrag, externer Kritiker): DER-Byte-Vergleich statt PEM-Text/Hash-
  // Text-Vergleich, s. Kommentar bei sameKeyMaterial()/canonicalKeyBodyForHash() unten.
  if (!sameKeyMaterial(public_key, trustedPublicKey) || signer_key_id !== evidenceSignerKeyId(trustedPublicKey)) return { ok: false, reason: "untrusted_evidence_runner" };
  if (attestation.schema_version !== "validation-attestation@1.0" || attestation.repository_commit !== expectedCommit) return { ok: false, reason: "validation_scope_mismatch" };
  if ((bundleAnchorPublicKey !== undefined && sameKeyMaterial(public_key, bundleAnchorPublicKey))
    || (approvalAnchorPublicKey !== undefined && sameKeyMaterial(public_key, approvalAnchorPublicKey))) {
    return { ok: false, reason: "validation_runner_not_independent" };
  }
  if (attestation.environment_sha256 !== sha256(canonical(attestation.environment))) return { ok: false, reason: "environment_hash_mismatch" };
  if (![attestation.stdout_sha256, attestation.stderr_sha256, attestation.report_sha256].every(h => /^[a-f0-9]{64}$/.test(h))) return { ok: false, reason: "invalid_report_hash" };
  if (!verify(null, Buffer.from(canonical(payload)), public_key, toSignatureBuffer(signature))) return { ok: false, reason: "invalid_validation_signature" };
  if (!attestation.passed || attestation.exit_code !== 0) return { ok: false, reason: "validation_failed" };
  return { ok: true };
}

// 17.12.2026 (externer Kritiker, dritter Nachtrag -- echter Fund): schema_version war hier bisher
// ungeprueft (anders als in verifyValidationAttestation() direkt darueber), und nichts verglich den
// Reviewer-Key gegen den Validation-Signer-Key -- derselbe Schluessel konnte Lauf UND Review
// signieren, Claim-Ladder=L3 wurde trotzdem gedruckt. validationPublicKey ist der bereits gegen
// seinen eigenen Trust-Anchor verifizierte public_key aus verifyValidationAttestation() (vom Caller
// durchgereicht, s. main() unten) -- Vergleich auf das tatsaechlich signierte Material, nicht auf die
// CLI-Argumentpfade, sonst waere die Pruefung durch zwei identische Key-Dateien mit unterschiedlichem
// Pfadnamen umgehbar.
//
// 19.12.2026 (externer Kritiker, vierter Nachtrag -- echter Fund): "Still keys, not a principal" --
// der obige Vergleich deckte nur den Validation-Signer ab. Ein Reviewer-Key, der mit dem
// Bundle-/Evidence-Anchor (bundleAnchorPublicKey, main()s trustedPublicKey) oder dem
// Approval-Anchor (approvalAnchorPublicKey) identisch ist, lief unentdeckt als "unabhaengig"
// durch -- derselbe Akteur haette Bundle signieren/freigeben UND review-approven koennen.
// Beide sind optional (nicht jedes Bundle hat eine Freigabe/einen separaten Anchor), ein
// fehlender Anchor wird NICHT als automatischer Pass gewertet, sondern schlicht nicht verglichen.
//
// Zusaetzlich: reviewed_at war bisher komplett ungeprueft (ein Datum vor completed_at der
// Validation ist unmoeglich und deutet auf kaputte Automatisierung/Clock-Skew hin, nicht auf
// Faelschung -- bundle_sha256/validation_attestation_sha256 verhindern Replay auf ein anderes
// Bundle bereits). parseStrictIso8601UtcSortKey() nutzt bewusst KEIN Date.parse()/Date-Objekt
// (siehe Kommentar bei CLAIM_REVIEWED_AT_ISO8601 unten -- Date.parse ist fuer Grenzfaelle
// implementierungsdefiniert und im Python-Verifier nicht bit-identisch nachbaubar); stattdessen
// ein fester 23-stelliger Ziffern-Sortierschluessel aus den Regex-Gruppen, in TS und Python
// identisch konstruierbar.
const ISO8601_UTC_COMPONENTS = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$/;
// 20.12.2026 (externer Kritiker, fuenfter Nachtrag -- echter Fund): die Regex oben pruefte nur die
// ZIFFERNFORM (zwei Ziffern je Feld), nie den WERTEBEREICH -- "2026-99-99T99:99:99Z" bestand die
// Regex und lieferte einen Sortierschluessel, der groesser als jedes reale completed_at ist, womit
// die reviewed_at>=completed_at-Plausibilitaetspruefung fuer jeden kalendarisch unmoeglichen Wert
// trivial erfuellt war. isValidIso8601UtcComponents() validiert zusaetzlich Monat (01-12), Tag
// (abhaengig von Monat/Schaltjahr), Stunde (00-23) und Minute (00-59); Sekunde bleibt bis 60
// zugelassen (Schaltsekunde, wie zuvor unbeschraenkt). Bewusst kein Date.parse()/Date-Objekt (s.
// Kommentar bei CLAIM_REVIEWED_AT_ISO8601 unten) -- reine Ganzzahl-Arithmetik, in Python
// bit-identisch nachbaubar.
function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}
function daysInMonth(year: number, month: number): number {
  const days = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return month === 2 && isLeapYear(year) ? 29 : days[month - 1];
}
function isValidIso8601UtcComponents(year: number, month: number, day: number, hour: number, minute: number, second: number): boolean {
  if (month < 1 || month > 12) return false;
  if (day < 1 || day > daysInMonth(year, month)) return false;
  if (hour > 23) return false;
  if (minute > 59) return false;
  if (second > 60) return false;
  return true;
}
function parseStrictIso8601UtcSortKey(value: string): string | null {
  // Bindestriche/Doppelpunkte sind an fixen Positionen, also vor dem Regex-Match entfernbar --
  // vereinfacht die Gruppen auf reine Ziffernbloecke statt sie beim Zusammenbauen wieder rauszufiltern.
  const m = ISO8601_UTC_COMPONENTS.exec(value.replace(/[-:]/g, ""));
  if (!m) return null;
  const [, y, mo, d, h, mi, s, frac] = m;
  if (!isValidIso8601UtcComponents(Number(y), Number(mo), Number(d), Number(h), Number(mi), Number(s))) return null;
  return `${y}${mo}${d}${h}${mi}${s}${(frac ?? "").padEnd(9, "0").slice(0, 9)}`;
}
// 22.12.2026 (externer Kritiker, Anschlussfrage zum A-078-Strang): approved_at war komplett
// ungeprueft. ANDERS als reviewed_at wird approved_at bewusst NICHT gegen bundle.executed_at (oder
// irgendein anderes Feld) in eine Reihenfolge gezwungen -- attachApprovalAttestation() (Kern-Monorepo,
// evidence/mrtb/evidenceBundle.server.ts) nimmt approvedAt als externen Parameter entgegen, der eine
// EXTERNE Freigabe-Entscheidung abbildet (Telegram-Klick, Geraete-Signatur, siehe docs/ASSUMPTIONS.md
// Achse-3-Eintrag), nicht den Signierzeitpunkt der Bundle-Huelle selbst -- eine echte Freigabe kann
// das fertige Bundle also legitim zeitlich VOR dessen executed_at auslösen. Ein erster Entwurf dieses
// Fixes erzwang trotzdem approved_at >= executed_at; das haette ein echtes, oeffentlich gehostetes
// Belegpaket (independence/demo-pr-38.json, siehe prove-pr-38.sh) faelschlich abgelehnt, dessen
// approved_at real ca. 3,5 Minuten vor executed_at liegt -- kein Fund, sondern die erwartete Semantik.
// Geprueft wird deshalb nur noch FORMAT + KALENDERWERT, keine Reihenfolge. Zusaetzlich (anders als
// CLAIM_REVIEWED_AT_ISO8601) wird ein Leerzeichen statt "T" als Trenner akzeptiert und "Z" ist
// optional: RFC 3339 Abschnitt 5.6 erlaubt das Leerzeichen explizit als Alternative zu "T", und
// `demo-pr-38.json` (eingefroren am 06.09.2026, lange vor dieser Haertung) nutzt genau dieses
// Alt-Format ohne "Z" -- die Spec selbst verbietet eine rueckwirkende Neudeutung alter Pakete
// (spec/devtask.execution@1.0.md, Abschnitt "Aenderungsregel"). Eine fehlende Zeitzone wird als UTC
// gelesen; das schwaecht nichts, weil kein Vergleichswert mehr von approved_at abhaengt.
const APPROVED_AT_COMPONENTS = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?Z?$/;
// 26.12.2026 (externer Kritiker, Bluesky-DM): fehlendes decision-Feld lief bisher IMMER als
// "approved" durch -- die Rueckwaertskompatibilitaet war fuer genau EIN eingefrorenes Bundle
// (independence/demo-pr-38.json, signiert vor Einfuehrung des Feldes) gedacht, aber nie an dieses
// Bundle gebunden. Jedes signierte approval_attestation ohne decision-Feld erbte die Ausnahme,
// nicht nur das eine Demo-Bundle. Jetzt hart auf dessen bekannte signature UND bundle_sha256
// gepinnt -- beide muessen uebereinstimmen (gleiches Muster wie in core/evidenceBundle.server.ts).
const FROZEN_DEMO_PR_38_APPROVAL_ATTESTATION_SIGNATURE =
  "dOhoFT69s1njoYBrBmkvvLrawPkjKY1iLQaRkrTM+AcIjlzYi6/UW0rvir/YGeV9QBnmJ7mj/6hMZA4MzEYUBQ==";
const FROZEN_DEMO_PR_38_APPROVAL_ATTESTATION_BUNDLE_SHA256 =
  "1d4bcc6bbfd7dded5d8ef0fe5cbe2febf00cbd07bd9e2b1b1456fa509cd3ab03";
function isFrozenDemoPr38ApprovalAttestation(signature: string, bundleSha256: unknown): boolean {
  return signature === FROZEN_DEMO_PR_38_APPROVAL_ATTESTATION_SIGNATURE
    && bundleSha256 === FROZEN_DEMO_PR_38_APPROVAL_ATTESTATION_BUNDLE_SHA256;
}
function isValidApprovedAtFormat(value: string): boolean {
  const m = APPROVED_AT_COMPONENTS.exec(value);
  if (!m) return false;
  const [, y, mo, d, h, mi, s] = m;
  return isValidIso8601UtcComponents(Number(y), Number(mo), Number(d), Number(h), Number(mi), Number(s));
}
export function verifyReviewerAttestation(
  attestation: ReviewerAttestationV1, trustedPublicKey: string, bundleBytes: Buffer, validationBytes: Buffer,
  validationPublicKey: string, validationCompletedAt: string,
  bundleAnchorPublicKey?: string, approvalAnchorPublicKey?: string,
): { ok: boolean; reason?: string } {
  const { signature, public_key, reviewer_key_id, ...payload } = attestation;
  // 09.12.2026 (A-075/A-078-Nachtrag, externer Kritiker): DER-Byte-Vergleich statt PEM-Text/Hash-
  // Text-Vergleich, s. Kommentar bei sameKeyMaterial()/canonicalKeyBodyForHash() unten.
  if (!sameKeyMaterial(public_key, trustedPublicKey) || reviewer_key_id !== evidenceSignerKeyId(trustedPublicKey)) return { ok: false, reason: "untrusted_reviewer" };
  if (attestation.schema_version !== "reviewer-attestation@1.0" || attestation.bundle_sha256 !== sha256(bundleBytes) || attestation.validation_attestation_sha256 !== sha256(validationBytes)) return { ok: false, reason: "review_scope_mismatch" };
  if (sameKeyMaterial(public_key, validationPublicKey)
    || (bundleAnchorPublicKey !== undefined && sameKeyMaterial(public_key, bundleAnchorPublicKey))
    || (approvalAnchorPublicKey !== undefined && sameKeyMaterial(public_key, approvalAnchorPublicKey))) {
    return { ok: false, reason: "reviewer_not_independent" };
  }
  const reviewedAtKey = parseStrictIso8601UtcSortKey(attestation.reviewed_at);
  const completedAtKey = parseStrictIso8601UtcSortKey(validationCompletedAt);
  if (reviewedAtKey === null || completedAtKey === null || reviewedAtKey < completedAtKey) return { ok: false, reason: "review_timestamp_implausible" };
  if (!verify(null, Buffer.from(canonical(payload)), public_key, toSignatureBuffer(signature))) return { ok: false, reason: "invalid_reviewer_signature" };
  if (attestation.decision !== "approved") return { ok: false, reason: "review_rejected" };
  return { ok: true };
}

/** 29.08.2026: RFC-3161-Zeitstempel ueber den kompletten signierten Bundle-Inhalt, best-effort
 *  von einer oeffentlichen TSA angehaengt (siehe rfc3161Timestamp.server.ts im Alex-Monorepo,
 *  identische Definition hier). Seit 05.09.2026 prueft dieser Verifier sowohl die Hash-Bindung
 *  (verifyRfc3161Binding()) als auch die CMS-Signatur der TSA und deren Zertifikatskette gegen
 *  die gepinnte FreeTSA-Root-CA (verifyRfc3161TsaChain()). Das rohe `token_der_base64` bleibt
 *  zusaetzlich Standard-RFC-3161-DER, unabhaengig mit externen Werkzeugen pruefbar. */
export interface Rfc3161Timestamp {
  schema_version: "rfc3161-timestamp@1.0";
  tsa_url: string;
  timestamped_sha256: string;
  gen_time: string;
  token_der_base64: string;
}

export interface EvidenceBundle {
  schema_version?: "evidence-package@2.0" | "evidence-package@2.1" | "evidence-package@2.2" | "evidence-package@2.3";
  spec_version?: typeof DEVTASK_EVIDENCE_SPEC_VERSION;
  bundle_id: string;
  capability: string;
  run_id: string;
  claim_ladder: ClaimLadder;
  executed_at: string;
  trace_events: string[];
  trace_hash_chain: string[];
  // 24.12.2026 (A-097-Nachtrag, Parity zum Monorepo-Stand von evidenceBundle.server.ts):
  // rejected_by_user/expired_no_decision entstehen nur im ASSISTANT_ACTION_CAPABILITY-Pfad.
  outcome: "verified" | "failed" | "inconclusive" | "rejected_by_user" | "expired_no_decision";
  // 01.09.2026: evidence-package@2.1, Teil der signierten Nutzlast (siehe Kommentar bei
  // CustomerEvidenceV1 oben und dem Zwilling in evidenceBundle.server.ts).
  customer_evidence?: CustomerEvidenceV1;
  /** 01.10.2026 (vNext 4.18): optional, aber wenn vorhanden Teil der signierten Ed25519-Nutzlast
   *  -- identische Definition zu evidenceBundle.server.ts. */
  claim_decomposition?: ClaimDecomposition;
  signature: string;
  public_key: string;
  signer_key_id?: string;
  controller_evidence?: DevTaskControllerEvidenceV2;
  required_evidence?: string[];
  rfc3161_timestamp?: Rfc3161Timestamp;
  approval_attestation_required?: boolean;
  approval_attestation?: ApprovalAttestationV1;
  // 05.09.2026 (Bauanleitung Evidence-Hardening Phase 2, Baustein 2): identisches Muster wie
  // rfc3161_timestamp -- erst nach dem Signieren best-effort angehaengt, kein Teil der
  // Ed25519-Signaturnutzlast. Identische Definition zu observerRelay.server.ts im Alex-Monorepo.
  observer_receipt?: ObserverReceipt;
  // 26.09.2026 (Iman/EMILIA-Feedback, SCITT-Mailingliste): letzter Attach-Schritt der Pipeline
  // (nach observer_receipt), identische Definition zu receipts.server.ts im Alex-Monorepo. Nur die
  // Huelle wird hier gepruefte -- der innere gate-Wert selbst ist fuer den Verifier opak.
  epistemic_gate?: EpistemicGateAttestationV1;
  // A-054 (29.11.2026, generischer Assistenten-Connector): identische Definition zu
  // evidence/mrtb/evidenceBundle.server.ts im Alex-Monorepo (kein Shared Import, siehe
  // Datei-Header). Teil der signierten Ed25519-Nutzlast, wenn vorhanden.
  assistant_action_evidence?: AssistantActionEvidenceV1;
}

export interface AssistantActionEvidenceV1 {
  schema_version: "assistant-action-evidence@1.0";
  requesting_assistant_id: string;
  requesting_assistant_instance?: string;
  action_description: string;
  action_digest: string;
  action_payload: unknown;
  requested_at: string;
}

// 08.11.2026 (Mirror-Sync-Nachtrag zum Mono-Repo-Commit, Memory
// evidence_forgery_external_critique_4points / evidence_bundle_envelope_fuzz_test): Tuersteher-Gate
// vor jeder Krypto-/Trace-Logik -- wertvoll genau fuer diese Bibliothek, da verifyBundleObject()
// hier von Downstream-Konsumenten direkt mit UNTRUSTED Netzwerk-Input aufgerufen wird (das ist der
// Zweck eines Verifier-Pakets). Prueft NUR die Top-Level-Huelle strikt (Typen + keine unbekannten
// Top-Level-Felder) -- verschachtelte Payloads (controller_evidence, customer_evidence, ...)
// bleiben bewusst unmodelliert und werden weiterhin von der bestehenden, getesteten Logik unten
// gegengeprueft. Feldumfang identisch zu EvidenceBundle oben (kein governance_tuple/
// independent_verifier_attestation -- die gibt es in diesem Mirror nicht).
const EvidenceBundleEnvelopeSchema = z.strictObject({
  schema_version: z.enum(["evidence-package@2.0", "evidence-package@2.1", "evidence-package@2.2", "evidence-package@2.3"]).optional(),
  spec_version: z.string().optional(),
  bundle_id: z.string(),
  capability: z.string(),
  run_id: z.string(),
  claim_ladder: z.enum(["L0", "L1", "L2", "L3", "L4"]),
  executed_at: z.string(),
  trace_events: z.array(z.string()),
  trace_hash_chain: z.array(z.string()),
  outcome: z.enum(["verified", "failed", "inconclusive"]),
  customer_evidence: z.record(z.string(), z.unknown()).optional(),
  claim_decomposition: z.record(z.string(), z.unknown()).optional(),
  signature: z.string(),
  public_key: z.string(),
  signer_key_id: z.string().optional(),
  controller_evidence: z.record(z.string(), z.unknown()).optional(),
  required_evidence: z.array(z.string()).optional(),
  rfc3161_timestamp: z.record(z.string(), z.unknown()).optional(),
  approval_attestation_required: z.boolean().optional(),
  approval_attestation: z.record(z.string(), z.unknown()).optional(),
  observer_receipt: z.record(z.string(), z.unknown()).optional(),
  epistemic_gate: z.record(z.string(), z.unknown()).optional(),
});

/** Strikte Huellen-Pruefung fuer unauthentifiziert eingehende Bundles, VOR jedem Zugriff auf
 *  Krypto- oder Trace-Logik. Lehnt unbekannte Top-Level-Felder, fehlende Pflichtfelder und
 *  Typ-Verwechslungen (z.B. approval_attestation_required als "true"-String statt Boolean) ab,
 *  statt sie implizit durchzulassen und erst tief in der Verifikationslogik zu scheitern. */
export function validateEvidenceBundleEnvelope(input: unknown): { ok: boolean; reason?: string; bundle?: EvidenceBundle } {
  const result = EvidenceBundleEnvelopeSchema.safeParse(input);
  if (!result.success) {
    const issue = result.error.issues[0];
    const field = issue?.path.join(".") || "root";
    return { ok: false, reason: `envelope_schema_violation:${field}:${issue?.code ?? "invalid"}` };
  }
  return { ok: true, bundle: result.data as unknown as EvidenceBundle };
}

export interface ObserverReceipt {
  schema_version: "observer-receipt@1.0";
  observer_url: string;
  leaf_index: number;
  received_at: string;
  /** Offline-verifiable observer signature (Nov 2026): Ed25519 signature (base64) over the
   *  canonicalized receipt fields, in addition to the existing live Merkle check
   *  (crossCheckObserverReceipt()), not a replacement for it. Optional: any bundle from before the
   *  observer started signing receipts lacks this field; a missing field leaves prior behavior
   *  unchanged (no fail in verifyObserverReceiptSignatureOffline() below, just "not checkable"). */
  signature?: string;
}

/** Mirrors adapters/observerRelay.server.ts (no shared import between server and this standalone verifier). */
export interface ExecutionLogReceipt extends ObserverReceipt {
  entry_hash: string;
  sequence: number;
}

const OBSERVER_SIGNATURE_SCHEMA = "observer-signature@1.0" as const;

interface ObserverSignaturePayload {
  schema_version: typeof OBSERVER_SIGNATURE_SCHEMA;
  entry_type: string;
  bundle_id: string;
  run_id: string;
  leaf_index: number;
  received_at: string;
  bundle_sha256?: string;
  observation_digest_sha256?: string;
  entry_hash?: string;
}

/** Standalone mirror of verifyObserverReceiptSignatureOffline() in the alex-core server adapter
 *  (adapters/observerRelay.server.ts) -- same semantics, no shared import, same convention as the
 *  rest of this file. Offline (no network, no observer reachability needed): checks only that the
 *  embedded signature matches the pinned observer public key -- additive to the existing
 *  fail-closed live check crossCheckObserverReceipt() below, not a replacement for it.
 *  bundle_sha256 is RECOMPUTED from the bundle itself, never taken from the receipt -- otherwise a
 *  tampered bundle payload could pass under a genuine signature issued for a DIFFERENT hash. */
export function verifyObserverReceiptSignatureOffline<T extends {
  bundle_id: string; run_id: string; observer_receipt?: ObserverReceipt; epistemic_gate?: unknown; receipt_chain_entry?: unknown; independent_verifier_attestation?: unknown;
  // 18.12.2026: evidence_proof_levels (core/mrtb/evidenceBundle.server.ts) attaches even later than
  // receipt_chain_entry/independent_verifier_attestation -- same exclusion reason, otherwise every
  // bundle carrying both fields would falsely report observer_signature_invalid.
  evidence_proof_levels?: unknown;
}>(bundle: T, observerSigningPublicKeyPem?: string): { ok: boolean; reason?: string } {
  const receipt = bundle.observer_receipt;
  if (!receipt) return { ok: false, reason: "not_applicable_no_observer_receipt" };
  if (!receipt.signature) return { ok: false, reason: "signature_missing" };
  if (!observerSigningPublicKeyPem) return { ok: false, reason: "no_observer_signing_public_key_pinned" };

  const { observer_receipt, epistemic_gate, receipt_chain_entry: _chainEntry, independent_verifier_attestation: _independentVerifierIgnored, evidence_proof_levels: _evidenceProofLevelsIgnored, ...withoutObserverReceipt } = bundle;
  const bundleSha256 = sha256(JSON.stringify(withoutObserverReceipt));
  const payload: ObserverSignaturePayload = {
    schema_version: OBSERVER_SIGNATURE_SCHEMA, entry_type: "bundle_attestation@1.0",
    bundle_id: bundle.bundle_id, run_id: bundle.run_id,
    leaf_index: receipt.leaf_index, received_at: receipt.received_at,
    bundle_sha256: bundleSha256,
  };
  let valid: boolean;
  try {
    valid = verify(null, Buffer.from(canonical(payload), "utf8"), observerSigningPublicKeyPem, toSignatureBuffer(receipt.signature));
  } catch {
    return { ok: false, reason: "observer_signature_invalid" };
  }
  return valid ? { ok: true } : { ok: false, reason: "observer_signature_invalid" };
}

export interface ApprovalAttestationV1 {
  schema_version: "approval-attestation@1.0"; actor_id: string; approved_at: string; bundle_sha256: string;
  // 22.12.2026 (externer Kritiker, Anschlussfrage zum A-078-Strang -- echter Fund): optional, weil
  // historische Pakete (z.B. independence/demo-pr-38.json, eingefroren 06.09.2026) das Feld noch
  // nicht kennen. attachApprovalAttestation() im Kern-Monorepo (evidence/mrtb/evidenceBundle.server.ts)
  // setzt es seit laengerem defaultmaessig auf "approved", kann aber explizit "denied"/"expired"
  // tragen (governanceApproval/assistantActionApproval.server.ts, buildNonSuccessEvidenceBundle()).
  // Fehlendes Feld wird als "approved" gelesen (Rueckwaertskompatibilitaet), ein VORHANDENES,
  // nicht-approved Feld muss das Bundle ablehnen -- s. Kommentar bei der Pruefung unten.
  decision?: "approved" | "denied" | "expired";
  signer_key_id: string; public_key: string; signature: string;
}

export interface EpistemicGateAttestationV1 {
  schema_version: "epistemic-gate-attestation@1.0";
  gate: unknown;
  bundle_sha256: string;
  signer_key_id: string;
  public_key: string;
  signature: string;
}

// 01.10.2026 (vNext 4.18 Claim-Zerlegung): identischer Spiegel zu
// core/claimDecomposition.server.ts -- gleicher "kein Shared Import"-Zwang wie der Rest dieser
// Datei. claim_decomposition ist, wenn vorhanden, Teil der signierten Nutzlast (siehe
// EvidenceBundle oben); diese Struktur-/Konsistenzpruefung laeuft deshalb VOR der Signaturpruefung
// in verifyBundleObject(), identisch zur Reihenfolge in evidenceBundle.server.ts.
type ClaimType = "fact" | "logical_constraint" | "numeric" | "recommendation" | "mixed" | "unknown";
type ClaimRoute = "retrieval" | "formal_solver" | "calculation_engine" | "human_review" | "none";
type ClaimVerificationStatus = "pending" | "verified" | "contradicted" | "not_verifiable" | "human_review_required";
const CLAIM_DECOMPOSER_VERSION = "claim-decomposer@1.0" as const;
const CLAIM_ROUTING_RULE_VERSION = "claim-routing-rules@1.0" as const;
const claimRouteByType: Record<ClaimType, ClaimRoute> = {
  fact: "retrieval", logical_constraint: "formal_solver", numeric: "calculation_engine",
  recommendation: "human_review", mixed: "none", unknown: "none",
};

export interface DecomposedClaim {
  claim_id: string; source_start: number; source_end: number; source_text: string;
  type: ClaimType; dependencies: string[]; route: ClaimRoute; status: ClaimVerificationStatus; reason: string | null;
}

export interface ClaimDecomposition {
  schema_version: "claim-decomposition@1.0";
  transformer_version: typeof CLAIM_DECOMPOSER_VERSION;
  routing_rule_version: typeof CLAIM_ROUTING_RULE_VERSION;
  original_output: string;
  original_output_sha256: string;
  review: { proposal_source: "untrusted"; status: "unreviewed" | "reviewed"; reviewed_by: string | null; reviewed_at: string | null };
  claims: DecomposedClaim[];
}

function claimId(outputHash: string, start: number, end: number, type: ClaimType): string {
  return `claim:sha256:${sha256(`${CLAIM_DECOMPOSER_VERSION}\0${outputHash}\0${start}\0${end}\0${type}`)}`;
}

// 08.11.2026 (Differenz-Fuzzer-Fund im Mono-Repo, Mirror-Nachtrag): source_start/source_end
// zaehlen UTF-16-Code-Units (originalOutput.slice()/.length unten). Liegt eine Grenze mitten in
// einem Surrogatpaar (z.B. einem Emoji), entsteht beim .slice() ein einzelnes, halbes ("lone")
// Surrogat-Zeichen -- ungueltiger Unicode, der im eigenstaendigen Python-Verifier beim
// UTF-8-Encodieren mit UnicodeEncodeError crasht statt regulaer abzulehnen. Identischer Fix wie
// _splits_surrogate_pair() in verify.py.
function splitsSurrogatePair(text: string, index: number): boolean {
  if (index <= 0 || index >= text.length) return false;
  const high = text.charCodeAt(index - 1);
  const low = text.charCodeAt(index);
  return high >= 0xD800 && high <= 0xDBFF && low >= 0xDC00 && low <= 0xDFFF;
}

// reviewed_at: strenges ISO8601 (UTC/Z) statt Date.parse wie core/claimDecomposition.server.ts.
// Date.parse ist fuer Nicht-ISO-Strings implementierungsdefiniert und im eigenstaendigen Python-
// Verifier (_verifier.py ISO8601_RE) nicht byte-treu nachbaubar -- fuer sprachuebergreifend identische
// Verdikte zaehlt die strikte, portable Form. (Server nutzt weiter Date.parse; separate Angleichung.)
const CLAIM_REVIEWED_AT_ISO8601 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

/** Re-validiert ein Artefakt ohne dem Erzeuger zu vertrauen -- Logik gespiegelt von
 *  validateClaimDecomposition() in core/claimDecomposition.server.ts (eine bewusste Abweichung:
 *  reviewed_at, siehe CLAIM_REVIEWED_AT_ISO8601 oben). */
export function validateClaimDecomposition(artifact: ClaimDecomposition, originalOutput: string, requireReview = false): string | null {
  if (artifact.schema_version !== "claim-decomposition@1.0") return "unsupported_schema_version";
  if (artifact.transformer_version !== CLAIM_DECOMPOSER_VERSION) return "unsupported_transformer_version";
  if (artifact.routing_rule_version !== CLAIM_ROUTING_RULE_VERSION) return "unsupported_routing_rule_version";
  if (artifact.original_output_sha256 !== `sha256:${sha256(originalOutput)}`) return "original_output_hash_mismatch";
  if (artifact.review?.proposal_source !== "untrusted") return "invalid_proposal_source";
  if (requireReview && artifact.review.status !== "reviewed") return "review_required";
  if (artifact.review.status === "reviewed") {
    if (!artifact.review.reviewed_by || !artifact.review.reviewed_at || !CLAIM_REVIEWED_AT_ISO8601.test(artifact.review.reviewed_at)) {
      return "invalid_review_metadata";
    }
  } else if (artifact.review.status !== "unreviewed" || artifact.review.reviewed_by !== null || artifact.review.reviewed_at !== null) {
    return "invalid_review_metadata";
  }
  if (!Array.isArray(artifact.claims) || artifact.claims.length === 0) return "missing_claims";

  let cursor = 0;
  for (const claim of artifact.claims) {
    if (!Number.isInteger(claim.source_start) || !Number.isInteger(claim.source_end)
      || claim.source_start < cursor || claim.source_end <= claim.source_start || claim.source_end > originalOutput.length
      || splitsSurrogatePair(originalOutput, claim.source_start) || splitsSurrogatePair(originalOutput, claim.source_end)) {
      return "invalid_claim_offsets";
    }
    if (/\S/u.test(originalOutput.slice(cursor, claim.source_start))) return "uncovered_source_text";
    if (claim.source_text !== originalOutput.slice(claim.source_start, claim.source_end)) return "source_text_mismatch";
    if (!(claim.type in claimRouteByType) || claim.route !== claimRouteByType[claim.type]) return "routing_mismatch";
    if (claim.claim_id !== claimId(artifact.original_output_sha256, claim.source_start, claim.source_end, claim.type)) return "claim_id_mismatch";
    if (!Array.isArray(claim.dependencies) || claim.dependencies.some((dependency) => typeof dependency !== "string" || !dependency)) {
      return "invalid_claim_dependency";
    }
    if (claim.type === "recommendation" && claim.status !== "human_review_required") return "recommendation_status_mismatch";
    if ((claim.type === "mixed" || claim.type === "unknown") && claim.status !== "not_verifiable") return "unverifiable_status_mismatch";
    cursor = claim.source_end;
  }
  if (/\S/u.test(originalOutput.slice(cursor))) return "uncovered_source_text";
  return null;
}

/** Separate, explizit aufzurufende Pruefung -- verifyBundleObject() ruft diese Funktion NICHT
 *  selbst auf, identisches Muster wie verifyRfc3161Binding()/crossCheckObserverReceipt() hier und
 *  identische Definition zu verifyEpistemicGateBinding() in receipts.server.ts im Alex-Monorepo. */
/** receipt_chain_entry (ADR 06 / vNext 4.12) haengt als AEUSSERSTE Schicht nach epistemic_gate an
 *  und war nie Teil einer inneren Signatur/Hash-Bindung -- jede innere Pruefung entfernt ihn zuerst.
 *  Identisch zu withoutReceiptChainEntry() in core/mrtb/evidenceBundle.server.ts (kein Shared Import).
 *  Der Ketten-Eintrag selbst wird von diesem Offline-Verifier NICHT geprueft.
 *  18.12.2026: evidence_proof_levels haengt in der Produktions-Pipeline noch spaeter an als
 *  receipt_chain_entry -- gleicher Ausschlussgrund, hier mit entfernt, da jede innere Pruefung ueber
 *  diese Funktion vorfiltert. */
export function withoutReceiptChainEntry<T extends object>(bundle: T): T {
  const { receipt_chain_entry: _chainEntry, evidence_proof_levels: _evidenceProofLevelsIgnored, ...inner } =
    bundle as T & { receipt_chain_entry?: unknown; evidence_proof_levels?: unknown };
  return inner as T;
}

export function verifyEpistemicGateBinding(bundleIn: EvidenceBundle, trustedPublicKey: string): { ok: boolean; reason?: string } {
  const bundle = withoutReceiptChainEntry(bundleIn);
  if (!bundle.epistemic_gate) return { ok: false, reason: "epistemic_gate_not_attached" };
  const { epistemic_gate, ...withoutGate } = bundle;
  const { signature, public_key, signer_key_id, ...payload } = epistemic_gate;
  // 09.12.2026 (A-075/A-078-Nachtrag, externer Kritiker): DER-Byte-Vergleich statt PEM-Text/Hash-
  // Text-Vergleich, s. Kommentar bei sameKeyMaterial()/canonicalKeyBodyForHash() unten.
  if (!sameKeyMaterial(public_key, trustedPublicKey) || signer_key_id !== evidenceSignerKeyId(trustedPublicKey)) {
    return { ok: false, reason: "untrusted_epistemic_gate_signer" };
  }
  const expectedBundleSha256 = sha256(JSON.stringify(withoutGate));
  if (payload.bundle_sha256 !== expectedBundleSha256) {
    return { ok: false, reason: "epistemic_gate_hash_mismatch" };
  }
  if (!verify(null, Buffer.from(JSON.stringify(payload)), public_key, toSignatureBuffer(signature))) {
    return { ok: false, reason: "invalid_epistemic_gate_signature" };
  }
  return { ok: true };
}

/** Prueft nur, dass ein vorhandener Zeitstempel wirklich zu DIESEM Bundle-Inhalt gehoert
 *  (Hash-Uebereinstimmung) -- kein Ersatz fuer die eigentliche Signaturpruefung.
 *
 *  31.08.2026 (live gefunden): der Zeitstempel wird server-seitig VOR der Freigabe-Attestation
 *  angehaengt, der gehashte Stand kannte approval_attestation also noch nicht -- ohne diesen
 *  Ausschluss schlaegt die Bindung bei jedem freigegebenen Bundle deterministisch fehl. Gleiches
 *  Muster wie die Signaturpruefung weiter unten.
 *
 *  06.09.2026 (identischer Fix wie rfc3161Timestamp.server.ts, live gefunden beim Bau der
 *  Proof-Policy-Gate-Tests, Punkt 3): observer_receipt wird ebenfalls erst NACH dem Zeitstempel
 *  angehaengt (attachRfc3161Timestamp -> attachApprovalAttestation -> attachObserverReceipt) und
 *  fehlte hier bisher im Ausschluss -- seit Einfuehrung von observer_receipt (05.09.2026) scheiterte
 *  die Bindung bei jedem zusaetzlich vom Observer bezeugten Bundle deterministisch.
 *
 *  06.11.2026 (externe Gegenkritik, Evidence-Forgery-Challenge-Nachtrag): bis hierhin verglich diese
 *  Funktion NUR das selbst-deklarierte JSON-Feld `timestamped_sha256` gegen den Bundle-Hash -- nie
 *  gegen den kryptografisch im Token selbst signierten Hash (TSTInfo.messageImprint.hashedMessage).
 *  Ein Angreifer konnte deshalb einen ECHTEN, gueltig signierten Token fuer Hash A nehmen, ihn an ein
 *  beliebiges FREMDES Bundle mit Hash B haengen und `timestamped_sha256` einfach auf B setzen --
 *  weder dieser Check noch verifyRfc3161TsaChain() (prueft nur Signatur/Kette, nie den Hash-Inhalt)
 *  waren dagegen blind. extractTokenMessageHashHex() unten schliesst die Luecke, identischer Fix wie
 *  tools/verify-bundle/verify.ts im alex-core-Hauptrepo (kein Shared Import). Python
 *  (verify_rfc3161_tsa_chain() in packages/langchain-alex/src/langchain_alex/_verifier.py) war davon
 *  NICHT betroffen -- `openssl ts -verify -digest <timestamped_sha256>` erzwingt diese Bindung dort
 *  schon immer als Seiteneffekt; dieser Fix bringt nur die TS-Seite auf Python-Parität. */
function extractTokenMessageHashHex(timestamp: Rfc3161Timestamp): { ok: true; hashHex: string } | { ok: false; reason: string } {
  try {
    const tokenDer = Buffer.from(timestamp.token_der_base64, "base64");
    const contentInfo = AsnParser.parse(tokenDer, ContentInfo);
    const signedData = AsnParser.parse(new Uint8Array(contentInfo.content), SignedData);
    const tstInfoOctets = signedData.encapContentInfo.eContent?.single;
    if (!tstInfoOctets) return { ok: false, reason: "no_encapsulated_content" };
    const tstInfo = AsnParser.parse(new Uint8Array(tstInfoOctets.buffer), TSTInfo);
    if (tstInfo.messageImprint.hashAlgorithm.algorithm !== RFC3161_SHA256_OID) return { ok: false, reason: "unsupported_digest_algorithm" };
    return { ok: true, hashHex: Buffer.from(tstInfo.messageImprint.hashedMessage.buffer).toString("hex") };
  } catch (e: any) {
    return { ok: false, reason: `parse_error:${e?.message ?? "unknown"}` };
  }
}

export function verifyRfc3161Binding(bundleIn: EvidenceBundle): { ok: boolean; reason?: string } {
  const bundle = withoutReceiptChainEntry(bundleIn);
  if (!bundle.rfc3161_timestamp) return { ok: false, reason: "no_timestamp_present" };
  const { rfc3161_timestamp, approval_attestation, observer_receipt, epistemic_gate, ...withoutTimestamp } = bundle;
  const recomputed = sha256(JSON.stringify(withoutTimestamp));
  if (recomputed !== rfc3161_timestamp.timestamped_sha256) return { ok: false, reason: "timestamp_hash_mismatch" };
  const tokenHash = extractTokenMessageHashHex(rfc3161_timestamp);
  if (tokenHash.ok === false) return { ok: false, reason: `token_${tokenHash.reason}` };
  if (tokenHash.hashHex !== rfc3161_timestamp.timestamped_sha256) return { ok: false, reason: "token_hash_mismatch" };
  return { ok: true };
}

// Gepinntes FreeTSA-Root-CA-Zertifikat (https://freetsa.org/files/cacert.pem), identisch zu
// server/services/mrtb/rfc3161Timestamp.server.ts im Alex-Monorepo (kein Shared Import zwischen
// Server und diesem eigenstaendigen Verifier, siehe Datei-Header). Per `curl`+`openssl x509
// -fingerprint -sha256` am 05.09.2026 gegengeprueft: SHA-256-Fingerabdruck
// A6:37:9E:7C:EC:C0:5F:AA:3C:BF:07:60:13:D7:45:E3:27:BB:BA:A3:8C:0B:9A:F2:24:69:D4:70:1D:18:AA:BC,
// gueltig bis 2041-03-07.
const FREETSA_ROOT_CA_PEM = `-----BEGIN CERTIFICATE-----
MIIH/zCCBeegAwIBAgIJAMHphhYNqOmAMA0GCSqGSIb3DQEBDQUAMIGVMREwDwYD
VQQKEwhGcmVlIFRTQTEQMA4GA1UECxMHUm9vdCBDQTEYMBYGA1UEAxMPd3d3LmZy
ZWV0c2Eub3JnMSIwIAYJKoZIhvcNAQkBFhNidXNpbGV6YXNAZ21haWwuY29tMRIw
EAYDVQQHEwlXdWVyemJ1cmcxDzANBgNVBAgTBkJheWVybjELMAkGA1UEBhMCREUw
HhcNMTYwMzEzMDE1MjEzWhcNNDEwMzA3MDE1MjEzWjCBlTERMA8GA1UEChMIRnJl
ZSBUU0ExEDAOBgNVBAsTB1Jvb3QgQ0ExGDAWBgNVBAMTD3d3dy5mcmVldHNhLm9y
ZzEiMCAGCSqGSIb3DQEJARYTYnVzaWxlemFzQGdtYWlsLmNvbTESMBAGA1UEBxMJ
V3VlcnpidXJnMQ8wDQYDVQQIEwZCYXllcm4xCzAJBgNVBAYTAkRFMIICIjANBgkq
hkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAtgKODjAy8REQ2WTNqUudAnjhlCrpE6ql
mQfNppeTmVvZrH4zutn+NwTaHAGpjSGv4/WRpZ1wZ3BRZ5mPUBZyLgq0YrIfQ5Fx
0s/MRZPzc1r3lKWrMR9sAQx4mN4z11xFEO529L0dFJjPF9MD8Gpd2feWzGyptlel
b+PqT+++fOa2oY0+NaMM7l/xcNHPOaMz0/2olk0i22hbKeVhvokPCqhFhzsuhKsm
q4Of/o+t6dI7sx5h0nPMm4gGSRhfq+z6BTRgCrqQG2FOLoVFgt6iIm/BnNffUr7V
DYd3zZmIwFOj/H3DKHoGik/xK3E82YA2ZulVOFRW/zj4ApjPa5OFbpIkd0pmzxzd
EcL479hSA9dFiyVmSxPtY5ze1P+BE9bMU1PScpRzw8MHFXxyKqW13Qv7LWw4sbk3
SciB7GACbQiVGzgkvXG6y85HOuvWNvC5GLSiyP9GlPB0V68tbxz4JVTRdw/Xn/XT
FNzRBM3cq8lBOAVt/PAX5+uFcv1S9wFE8YjaBfWCP1jdBil+c4e+0tdywT2oJmYB
BF/kEt1wmGwMmHunNEuQNzh1FtJY54hbUfiWi38mASE7xMtMhfj/C4SvapiDN837
gYaPfs8x3KZxbX7C3YAsFnJinlwAUss1fdKar8Q/YVs7H/nU4c4Ixxxz4f67fcVq
M2ITKentbCMCAwEAAaOCAk4wggJKMAwGA1UdEwQFMAMBAf8wDgYDVR0PAQH/BAQD
AgHGMB0GA1UdDgQWBBT6VQ2MNGZRQ0z357OnbJWveuaklzCBygYDVR0jBIHCMIG/
gBT6VQ2MNGZRQ0z357OnbJWveuakl6GBm6SBmDCBlTERMA8GA1UEChMIRnJlZSBU
U0ExEDAOBgNVBAsTB1Jvb3QgQ0ExGDAWBgNVBAMTD3d3dy5mcmVldHNhLm9yZzEi
MCAGCSqGSIb3DQEJARYTYnVzaWxlemFzQGdtYWlsLmNvbTESMBAGA1UEBxMJV3Vl
cnpidXJnMQ8wDQYDVQQIEwZCYXllcm4xCzAJBgNVBAYTAkRFggkAwemGFg2o6YAw
MwYDVR0fBCwwKjAooCagJIYiaHR0cDovL3d3dy5mcmVldHNhLm9yZy9yb290X2Nh
LmNybDCBzwYDVR0gBIHHMIHEMIHBBgorBgEEAYHyJAEBMIGyMDMGCCsGAQUFBwIB
FidodHRwOi8vd3d3LmZyZWV0c2Eub3JnL2ZyZWV0c2FfY3BzLmh0bWwwMgYIKwYB
BQUHAgEWJmh0dHA6Ly93d3cuZnJlZXRzYS5vcmcvZnJlZXRzYV9jcHMucGRmMEcG
CCsGAQUFBwICMDsaOUZyZWVUU0EgdHJ1c3RlZCB0aW1lc3RhbXBpbmcgU29mdHdh
cmUgYXMgYSBTZXJ2aWNlIChTYWFTKTA3BggrBgEFBQcBAQQrMCkwJwYIKwYBBQUH
MAGGG2h0dHA6Ly93d3cuZnJlZXRzYS5vcmc6MjU2MDANBgkqhkiG9w0BAQ0FAAOC
AgEAaK9+v5OFYu9M6ztYC+L69sw1omdyli89lZAfpWMMh9CRmJhM6KBqM/ipwoLt
nxyxGsbCPhcQjuTvzm+ylN6VwTMmIlVyVSLKYZcdSjt/eCUN+41K7sD7GVmxZBAF
ILnBDmTGJmLkrU0KuuIpj8lI/E6Z6NnmuP2+RAQSHsfBQi6sssnXMo4HOW5gtPO7
gDrUpVXID++1P4XndkoKn7Svw5n0zS9fv1hxBcYIHPPQUze2u30bAQt0n0iIyRLz
aWuhtpAtd7ffwEbASgzB7E+NGF4tpV37e8KiA2xiGSRqT5ndu28fgpOY87gD3ArZ
DctZvvTCfHdAS5kEO3gnGGeZEVLDmfEsv8TGJa3AljVa5E40IQDsUXpQLi8G+UC4
1DWZu8EVT4rnYaCw1VX7ShOR1PNCCvjb8S8tfdudd9zhU3gEB0rxdeTy1tVbNLXW
99y90xcwr1ZIDUwM/xQ/noO8FRhm0LoPC73Ef+J4ZBdrvWwauF3zJe33d4ibxEcb
8/pz5WzFkeixYM2nsHhqHsBKw7JPouKNXRnl5IAE1eFmqDyC7G/VT7OF669xM6hb
Ut5G21JE4cNK6NNucS+fzg1JPX0+3VhsYZjj7D5uljRvQXrJ8iHgr/M6j2oLHvTA
I2MLdq2qjZFDOCXsxBxJpbmLGBx9ow6ZerlUxzws2AWv2pk=
-----END CERTIFICATE-----`;

const DIGEST_OID_TO_NODE_HASH: Record<string, string> = {
  "1.3.14.3.2.26": "sha1",
  "2.16.840.1.101.3.4.2.1": "sha256",
  "2.16.840.1.101.3.4.2.2": "sha384",
  "2.16.840.1.101.3.4.2.3": "sha512",
};

function normalizeSerialHex(buf: ArrayBuffer): string {
  let bytes = Buffer.from(buf);
  while (bytes.length > 1 && bytes[0] === 0x00) bytes = bytes.subarray(1);
  return bytes.toString("hex").toUpperCase();
}

function findSignerCertificateDer(signedData: SignedData, signerInfo: SignerInfo): Buffer | null {
  const wanted = signerInfo.sid?.issuerAndSerialNumber;
  if (!wanted || !signedData.certificates) return null;
  const wantedSerialHex = normalizeSerialHex(wanted.serialNumber);
  for (const choice of signedData.certificates) {
    if (!choice.certificate) continue;
    let der: Buffer;
    try { der = Buffer.from(AsnSerializer.serialize(choice.certificate)); } catch { continue; }
    try {
      if (new X509Certificate(der).serialNumber.toUpperCase() === wantedSerialHex) return der;
    } catch { /* kein gueltiges X.509 -- naechsten Kandidaten pruefen */ }
  }
  return null;
}

function encodeDerLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) { bytes.unshift(n & 0xff); n >>= 8; }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

/** RFC 5652 §5.4: signedAttrs sind im Token als IMPLICIT [0] SET codiert, fuer die Signatur-
 *  pruefung aber als EXPLIZITES "SET OF" (Tag 0x31, UNIVERSAL) zu behandeln. `@peculiar/asn1-
 *  schema` befuellt das dafuer eigentlich vorgesehene `signedAttrsRaw`-Feld bei `repeated`-
 *  Properties wie diesem NICHT (Bibliotheks-Einschraenkung) -- deshalb Nachbau aus den bereits
 *  geparsten Attribut-Objekten statt aus diesem Feld. Empirisch mit einem echten FreeTSA-Token
 *  bestaetigt (05.09.2026), identisches Vorgehen wie im Server-Original. */
function reencodeSignedAttrsForVerification(signedAttrs: SignerInfo["signedAttrs"]): Buffer {
  const content = Buffer.concat((signedAttrs ?? []).map((attr) => Buffer.from(AsnSerializer.serialize(attr))));
  return Buffer.concat([Buffer.from([0x31]), encodeDerLength(content.length), content]);
}

/** Prueft, was verifyRfc3161Binding() bewusst offen laesst: dass der Zeitstempel-Token
 *  tatsaechlich von FreeTSA signiert wurde (CMS-SignerInfo-Signatur) UND dass das dafuer
 *  verwendete Zertifikat von der gepinnten FreeTSA-Root-CA ausgestellt ist. Keine Sperrlisten/
 *  OCSP-Pruefung. Identische Logik wie server/services/mrtb/rfc3161Timestamp.server.ts. */
export function verifyRfc3161TsaChain(timestamp: Rfc3161Timestamp): { ok: boolean; reason?: string } {
  try {
    const tokenDer = Buffer.from(timestamp.token_der_base64, "base64");
    const contentInfo = AsnParser.parse(tokenDer, ContentInfo);
    const signedData = AsnParser.parse(new Uint8Array(contentInfo.content), SignedData);
    const signerInfo = signedData.signerInfos[0];
    if (!signerInfo) return { ok: false, reason: "no_signer_info" };

    const certDer = findSignerCertificateDer(signedData, signerInfo);
    if (!certDer) return { ok: false, reason: "signer_certificate_not_found" };

    let tsaCert: X509Certificate;
    let rootCert: X509Certificate;
    try {
      tsaCert = new X509Certificate(certDer);
      rootCert = new X509Certificate(FREETSA_ROOT_CA_PEM);
    } catch {
      return { ok: false, reason: "certificate_unparsable" };
    }
    if (!tsaCert.verify(rootCert.publicKey)) return { ok: false, reason: "chain_untrusted" };

    const hashName = DIGEST_OID_TO_NODE_HASH[signerInfo.digestAlgorithm.algorithm];
    if (!hashName) return { ok: false, reason: "unsupported_digest_algorithm" };

    const tstInfoOctets = signedData.encapContentInfo.eContent?.single;
    if (!tstInfoOctets) return { ok: false, reason: "no_encapsulated_content" };
    const tstInfoBytes = Buffer.from(tstInfoOctets.buffer);

    if (!signerInfo.signedAttrs || signerInfo.signedAttrs.length === 0) {
      const sigOk = verify(hashName, tstInfoBytes, tsaCert.publicKey, Buffer.from(signerInfo.signature.buffer));
      return sigOk ? { ok: true } : { ok: false, reason: "signature_invalid" };
    }

    const messageDigestAttr = signerInfo.signedAttrs.find((a) => a.attrType === id_messageDigest);
    if (!messageDigestAttr?.attrValues[0]) return { ok: false, reason: "no_message_digest_attribute" };
    const claimedDigest = Buffer.from(AsnParser.parse(messageDigestAttr.attrValues[0], OctetString).buffer);
    const actualDigest = createHash(hashName).update(tstInfoBytes).digest();
    if (!claimedDigest.equals(actualDigest)) return { ok: false, reason: "message_digest_mismatch" };

    const reencodedAttrs = reencodeSignedAttrsForVerification(signerInfo.signedAttrs);
    const sigOk = verify(hashName, reencodedAttrs, tsaCert.publicKey, Buffer.from(signerInfo.signature.buffer));
    return sigOk ? { ok: true } : { ok: false, reason: "signature_invalid" };
  } catch (e: any) {
    return { ok: false, reason: `parse_error:${e?.message ?? "unknown"}` };
  }
}

interface DevTaskControllerEvidenceV2 {
  /** Frozen contract, additive; checked against the signed contract-bound event. */
  contract_snapshot?: Record<string, unknown> | null;
  policy_snapshot_sha256?: string | null;
  producer: "privileged_controller";
  task_id: string;
  attempt_number: number;
  base_commit: string | null;
  result_reference: string | null;
  diff_stat_sha256: string | null;
  diff_full: string | null;
  diff_full_sha256: string | null;
  execution_reference: string | null;
  validation_reference: string | null;
  approval_reference: string | null;
  sandbox_reference: string | null;
  sandbox_attestation: SandboxAttestationV2 | null;
  agent_run_id: string | null;
  repository_state?: RepositoryStateEvidenceV1 | null;
  test_integrity_policy?: TestIntegrityPolicyEvidenceV1;
  /** A-016 (15.11.2026), identische Definition wie core/mrtb/evidenceBundle.server.ts: rohe
   *  WebAuthn-Signatur-Assertion einer Passkey-Freigabe. Additiv, leer/fehlend bei jeder Freigabe
   *  ueber den reinen Token-Pfad -- siehe verifyWebauthnApprovalAssertionV1() unten. */
  webauthn_approval_assertion?: WebauthnApprovalAssertionV1;
}

export interface WebauthnApprovalAssertionV1 {
  schema_version: "webauthn-approval-assertion@1.0";
  credential_id: string;
  public_key: string;
  signature: string;
  authenticator_data: string;
  client_data_json: string;
  counter: number;
}

/** Minimaler COSE_Key-Parser (RFC 9053), nur fuer die beiden Algorithmen, die WebAuthn-
 *  Authenticator ueblicherweise verwenden: OKP/Ed25519 (kty=1, alg=-8, crv=6, Feld -1 "x") und
 *  EC2/ECDSA-P256 (kty=2, alg=-7, crv=1, Felder -1 "x"/-2 "y"). Bewusst kein generischer CBOR-
 *  Decoder und keine neue Dependency (spec/webauthn-approval-assertion@1.0.md) -- liest nur
 *  Map-Header, kleine (un)signierte Integer und kurze Byte-Strings, exakt die Teilmenge, die diese
 *  beiden COSE-Key-Formen benutzen. */
function parseCoseEcOrOkpPublicKey(coseKeyBase64: string): { kty: number; alg: number; crv: number; x: Buffer; y?: Buffer } {
  const buf = Buffer.from(coseKeyBase64, "base64");
  let offset = 0;
  const readUint = (): number => {
    const byte = buf[offset];
    if (byte === undefined) throw new Error("cose_truncated");
    if (byte <= 0x17) { offset += 1; return byte; }
    if (byte === 0x18) { offset += 1; const v = buf[offset]; offset += 1; return v; }
    throw new Error("cose_unsupported_uint_encoding");
  };
  const readInt = (): number => {
    const byte = buf[offset];
    if (byte === undefined) throw new Error("cose_truncated");
    if (byte >= 0x00 && byte <= 0x17) return readUint();
    if (byte >= 0x20 && byte <= 0x37) { offset += 1; return -1 - (byte - 0x20); }
    if (byte === 0x38) { offset += 1; const v = buf[offset]; offset += 1; return -1 - v; }
    throw new Error("cose_unsupported_int_encoding");
  };
  const readBytes = (): Buffer => {
    const byte = buf[offset];
    if (byte === undefined) throw new Error("cose_truncated");
    let length: number;
    if (byte >= 0x40 && byte <= 0x57) { length = byte - 0x40; offset += 1; }
    else if (byte === 0x58) { offset += 1; length = buf[offset]; offset += 1; }
    else throw new Error("cose_unsupported_bytestring_encoding");
    const value = buf.subarray(offset, offset + length);
    offset += length;
    return Buffer.from(value);
  };

  const header = buf[offset];
  if (header === undefined || header < 0xa0 || header > 0xb7) throw new Error("cose_not_a_map");
  const entryCount = header - 0xa0;
  offset += 1;

  let kty: number | undefined, alg: number | undefined, crv: number | undefined, x: Buffer | undefined, y: Buffer | undefined;
  for (let i = 0; i < entryCount; i += 1) {
    const key = readInt();
    if (key === 1) kty = readUint();
    else if (key === 3) alg = readInt();
    else if (key === -1) crv = readUint();
    else if (key === -2) x = readBytes();
    else if (key === -3) y = readBytes();
    else throw new Error(`cose_unknown_key:${key}`);
  }
  if (kty === undefined || alg === undefined || crv === undefined || !x) throw new Error("cose_missing_fields");
  return { kty, alg, crv, x, ...(y ? { y } : {}) };
}

/** Baut aus dem geparsten COSE-Key ein Node-KeyObject -- ueber das JWK-Format, nicht ueber
 *  manuelles DER/PEM, da Node createPublicKey() sowohl OKP (Ed25519) als auch EC-JWKs direkt
 *  importieren kann. */
function coseToPublicKeyObject(cose: { kty: number; alg: number; crv: number; x: Buffer; y?: Buffer }): { keyObject: ReturnType<typeof createPublicKey>; verifyAlgorithm: string | null } {
  if (cose.kty === 1 && cose.alg === -8 && cose.crv === 6) {
    return {
      keyObject: createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: cose.x.toString("base64url") }, format: "jwk" }),
      verifyAlgorithm: null,
    };
  }
  if (cose.kty === 2 && cose.alg === -7 && cose.crv === 1 && cose.y) {
    return {
      keyObject: createPublicKey({ key: { kty: "EC", crv: "P-256", x: cose.x.toString("base64url"), y: cose.y.toString("base64url") }, format: "jwk" }),
      verifyAlgorithm: "sha256",
    };
  }
  throw new Error("cose_unsupported_algorithm");
}

/** Prueft die rohe WebAuthn-Signatur-Assertion einer Passkey-Freigabe (A-016) unabhaengig vom
 *  ALEX-Server nach: signature muss gueltig sein ueber authenticator_data || sha256(client_data_json),
 *  gegen den im Feld eingebetteten COSE-Public-Key. Keine Challenge-/Origin-Pruefung (die Challenge
 *  ist zum Pruefzeitpunkt laengst verbraucht, siehe spec/webauthn-approval-assertion@1.0.md,
 *  "Out of scope"). */
export function verifyWebauthnApprovalAssertionV1(assertion: WebauthnApprovalAssertionV1): { ok: boolean; reason?: string } {
  if (assertion.schema_version !== "webauthn-approval-assertion@1.0") return { ok: false, reason: "unsupported_webauthn_assertion_schema" };
  let cose: ReturnType<typeof parseCoseEcOrOkpPublicKey>;
  try { cose = parseCoseEcOrOkpPublicKey(assertion.public_key); }
  catch (error) { return { ok: false, reason: error instanceof Error ? error.message : "cose_parse_failed" }; }
  let keyObject: ReturnType<typeof createPublicKey>, verifyAlgorithm: string | null;
  try { ({ keyObject, verifyAlgorithm } = coseToPublicKeyObject(cose)); }
  catch (error) { return { ok: false, reason: error instanceof Error ? error.message : "unsupported_cose_algorithm" }; }

  const authenticatorData = Buffer.from(assertion.authenticator_data, "base64url");
  const clientDataHash = createHash("sha256").update(Buffer.from(assertion.client_data_json, "base64url")).digest();
  const signedData = Buffer.concat([authenticatorData, clientDataHash]);
  const signature = toSignatureBuffer(assertion.signature, "base64url");

  const valid = verify(verifyAlgorithm, signedData, keyObject, signature);
  return valid ? { ok: true } : { ok: false, reason: "invalid_webauthn_assertion" };
}

export interface VerdictArtifactV1 {
  schema_version: "verdict-artifact@1.0";
  created_at: string;
  source_bundle: EvidenceBundle;
  bindings: {
    charter_sha256: string; policy_sha256: string; execution_evidence_sha256: string;
    evidence_package_sha256: string; verifier_build_sha256: string;
  };
  decision: {
    verdict: EvidenceBundle["outcome"]; claim_ladder: EvidenceBundle["claim_ladder"];
    reason_codes: string[]; evidence_pointers: string[];
  };
  signature: { scheme: "embedded-evidence-package-ed25519"; signer_key_id: string; value: string };
}

function sha256Canonical(value: unknown): string {
  return "sha256:" + createHash("sha256").update(canonicalEvidenceJson(value)).digest("hex");
}

function verdictReasonCodes(bundle: EvidenceBundle): string[] {
  const derived = deriveDevTaskV2Outcome(bundle.trace_events, bundle.controller_evidence!);
  const reasons = [`outcome_${derived}`];
  if (derived !== "verified") reasons.push("required_evidence_not_fully_satisfied");
  if (!bundle.observer_receipt) reasons.push("independent_observer_not_attached");
  if (!bundle.approval_attestation) reasons.push("human_approval_attestation_not_attached");
  return reasons;
}

export function buildVerdictArtifactV1(bundle: EvidenceBundle, verifierBuildSha256: string): VerdictArtifactV1 {
  if (!isDevTaskV2Schema(bundle.schema_version) || !bundle.controller_evidence) throw new Error("unsupported_verdict_source");
  const policyHash = bundle.controller_evidence.policy_snapshot_sha256;
  if (!policyHash) throw new Error("missing_frozen_policy_hash");
  const normalizedPolicyHash = /^[0-9a-f]{64}$/.test(policyHash) ? `sha256:${policyHash}` : policyHash;
  if (!/^sha256:[0-9a-f]{64}$/.test(normalizedPolicyHash)) throw new Error("invalid_frozen_policy_hash");
  if (!bundle.controller_evidence.contract_snapshot) throw new Error("missing_frozen_charter");
  if (!/^sha256:[0-9a-f]{64}$/.test(verifierBuildSha256)) throw new Error("invalid_verifier_build_hash");
  if (!bundle.signer_key_id) throw new Error("missing_signer_key_id");
  const executionCore = {
    trace_events: bundle.trace_events, trace_hash_chain: bundle.trace_hash_chain,
    controller_evidence: bundle.controller_evidence, required_evidence: bundle.required_evidence,
  };
  const verdict = deriveDevTaskV2Outcome(bundle.trace_events, bundle.controller_evidence);
  const claimLadder = deriveApprovalClaimLadder(verdict, bundle.controller_evidence.approval_reference);
  return {
    schema_version: "verdict-artifact@1.0", created_at: bundle.executed_at, source_bundle: bundle,
    bindings: {
      charter_sha256: sha256Canonical(bundle.controller_evidence.contract_snapshot), policy_sha256: normalizedPolicyHash,
      execution_evidence_sha256: sha256Canonical(executionCore), evidence_package_sha256: sha256Canonical(bundle),
      verifier_build_sha256: verifierBuildSha256,
    },
    decision: {
      verdict, claim_ladder: claimLadder, reason_codes: verdictReasonCodes(bundle),
      evidence_pointers: ["/outcome", "/claim_ladder", "/required_evidence", "/controller_evidence", "/trace_events"],
    },
    signature: { scheme: "embedded-evidence-package-ed25519", signer_key_id: bundle.signer_key_id, value: bundle.signature },
  };
}

export function verifyVerdictArtifactV1(
  artifact: VerdictArtifactV1, trustedPublicKey: string, verifierBuildSha256: string, trustedApprovalPublicKey?: string,
): { ok: boolean; reason?: string } {
  if (artifact.schema_version !== "verdict-artifact@1.0") return { ok: false, reason: "unsupported_verdict_schema" };
  let expected: VerdictArtifactV1;
  try { expected = buildVerdictArtifactV1(artifact.source_bundle, verifierBuildSha256); }
  catch (error) { return { ok: false, reason: error instanceof Error ? error.message : "invalid_verdict_artifact" }; }
  const source = verifyBundleObject(artifact.source_bundle, trustedPublicKey, trustedApprovalPublicKey);
  if (!source.ok && source.reason !== "non_verified_outcome:failed" && source.reason !== "non_verified_outcome:inconclusive") {
    return { ok: false, reason: `source_bundle_${source.reason ?? "verification_failed"}` };
  }
  // 26.09.2026 (Iman/EMILIA-Protocol -- realer Nachweis: eine geaenderte epistemic_gate.gate.decision
  // blieb hier bisher unentdeckt, verifyEpistemicGateBinding() wurde nie automatisch aufgerufen).
  // Identischer Diff wie core/mrtb/evidenceBundle.server.ts -- bei Aenderung dort auch hier nachziehen.
  // 27.09.2026: fuer evidence-package@2.3 wird ANWESENHEIT jetzt Pflicht (identischer Diff wie
  // core/mrtb/evidenceBundle.server.ts, siehe dortiger ausfuehrlicherer Kommentar).
  if (EPISTEMIC_GATE_REQUIRED_SCHEMA_VERSIONS.has(artifact.source_bundle.schema_version ?? "") && !artifact.source_bundle.epistemic_gate) {
    return { ok: false, reason: "epistemic_gate_not_attached" };
  }
  if (artifact.source_bundle.epistemic_gate) {
    const gateCheck = verifyEpistemicGateBinding(artifact.source_bundle, trustedPublicKey);
    if (!gateCheck.ok) return { ok: false, reason: `epistemic_gate_${gateCheck.reason ?? "invalid"}` };
  }
  return canonicalEvidenceJson(artifact) === canonicalEvidenceJson(expected)
    ? { ok: true }
    : { ok: false, reason: "verdict_derivation_mismatch" };
}

// 30.10.2026 (identischer Diff wie core/mrtb/evidenceBundle.server.ts -- bei Aenderung dort auch
// hier nachziehen, gleiches "kein Shared Import"-Prinzip wie der Rest dieser Datei): schlankes,
// verifier-freundliches Binding fuer Dritte, die nur dieses eigenstaendige Skript haben, kein
// core/. Ausfuehrliche Begruendung jedes Feldes (RFC3161 statt selbst behauptetem Zeitstempel,
// echter CI-Hash statt Pointer-String auf validation_reference) siehe dortiger Kommentar.
export interface VerifierBindingManifestV1 {
  schema_version: "verifier-binding-manifest@1.0";
  bundle_id: string;
  task_id: string;
  attempt_number: number;
  base_sha: string;
  head_sha: string;
  diff_hash: string;
  test_result_hash: string | null;
  approval_event_hash: string | null;
  repo_state_timestamp: Rfc3161Timestamp | null;
  evidence_package_sha256: string;
  signature: { scheme: "embedded-evidence-package-ed25519"; signer_key_id: string; value: string };
}

interface DevTaskCiResultTraceEventForManifest {
  task_id: string;
  attempt_number: number;
  result_commit: string;
  conclusion: "success" | "failure" | "pending" | "none";
  checked_at: string;
  source: "github_checks_and_statuses";
  checks?: Array<{ name: string; conclusion: string }>;
}

export function buildVerifierBindingManifestV1(bundle: EvidenceBundle): VerifierBindingManifestV1 {
  if (!isDevTaskV2Schema(bundle.schema_version) || !bundle.controller_evidence) throw new Error("unsupported_manifest_source");
  const controller = bundle.controller_evidence;
  if (!controller.base_commit) throw new Error("missing_base_sha");
  const headSha = controller.repository_state?.result_commit;
  if (!headSha) throw new Error("missing_head_sha");
  if (!controller.diff_full_sha256) throw new Error("missing_diff_hash");
  if (!bundle.signer_key_id) throw new Error("missing_signer_key_id");
  const ciResult = bundle.trace_events
    .map((e) => parseDevTaskEvent<DevTaskCiResultTraceEventForManifest>(e, DEVTASK_CI_RESULT_PREFIX))
    .find((e): e is DevTaskCiResultTraceEventForManifest => e !== null && e.task_id === controller.task_id && e.attempt_number === controller.attempt_number)
    ?? null;
  return {
    schema_version: "verifier-binding-manifest@1.0",
    bundle_id: bundle.bundle_id,
    task_id: controller.task_id,
    attempt_number: controller.attempt_number,
    base_sha: controller.base_commit,
    head_sha: headSha,
    diff_hash: controller.diff_full_sha256,
    test_result_hash: ciResult ? sha256Canonical(ciResult) : null,
    approval_event_hash: bundle.approval_attestation ? sha256Canonical(bundle.approval_attestation) : null,
    repo_state_timestamp: bundle.rfc3161_timestamp ?? null,
    evidence_package_sha256: sha256Canonical(bundle),
    signature: { scheme: "embedded-evidence-package-ed25519", signer_key_id: bundle.signer_key_id, value: bundle.signature },
  };
}

/** trustedPublicKey ist hier (anders als in core/mrtb/evidenceBundle.server.ts) PFLICHT, kein
 *  Fallback auf einen lokalen Keystore -- dieses Skript hat offline keinen Zugriff darauf, gleiches
 *  Muster wie verifyVerdictArtifactV1() oben. Prueft zusaetzlich zur Herleitung jeden der drei
 *  Dritten-pruefbaren Anker selbst (Bundle-Signatur, Freigabe-Signatur unabhaengig von
 *  approval_attestation_required, RFC3161-TSA-Kette) -- identischer Grund wie im core-Pendant. */
export function verifyVerifierBindingManifestV1(
  manifest: VerifierBindingManifestV1, bundle: EvidenceBundle, trustedPublicKey: string, trustedApprovalPublicKey?: string,
): { ok: boolean; reason?: string } {
  let expected: VerifierBindingManifestV1;
  try { expected = buildVerifierBindingManifestV1(bundle); }
  catch (error) { return { ok: false, reason: error instanceof Error ? error.message : "invalid_manifest_source" }; }
  if (canonicalEvidenceJson(manifest) !== canonicalEvidenceJson(expected)) return { ok: false, reason: "manifest_derivation_mismatch" };

  const bundleCheck = verifyBundleObject(bundle, trustedPublicKey, trustedApprovalPublicKey);
  if (!bundleCheck.ok && bundleCheck.reason !== "non_verified_outcome:failed" && bundleCheck.reason !== "non_verified_outcome:inconclusive") {
    return { ok: false, reason: `source_bundle_${bundleCheck.reason ?? "verification_failed"}` };
  }

  if (bundle.approval_attestation) {
    if (!trustedApprovalPublicKey) return { ok: false, reason: "missing_approval_trust_anchor" };
    const { signature: approvalSignature, public_key: approvalPublicKey, signer_key_id, ...approvalPayload } = bundle.approval_attestation;
    const normalizedTrustedApprovalPublicKey = normalizePem(trustedApprovalPublicKey);
    // 22.12.2026 (eigener Fund, proaktiv nach der approved_at/decision-Runde: dieselbe Asymmetrie-
    // Klasse systematisch gegen die beiden Schwester-Typen geprueft): schema_version war hier NIE
    // geprueft -- verifyValidationAttestation() (oben) und verifyReviewerAttestation() pruefen ihn
    // beide explizit gegen ihre jeweilige Konstante. Kein akuter Umgehungsvektor heute (der Verifier
    // liest nur benannte Felder), aber dieselbe Versionsverwirrungs-Klasse, die beim Bundle selbst
    // bereits einen Trust-Anchor-Bypass verursacht hat (s. Kommentar bei DEVTASK_V2_SCHEMA_VERSIONS).
    if (approvalPayload.schema_version !== "approval-attestation@1.0") {
      return { ok: false, reason: "approval_schema_mismatch" };
    }
    // 09.12.2026 (A-075/A-078-Nachtrag, externer Kritiker): DER-Byte-Vergleich statt PEM-Text/Hash-
    // Text-Vergleich, s. Kommentar bei sameKeyMaterial()/canonicalKeyBodyForHash() unten.
    if (!sameKeyMaterial(approvalPublicKey, normalizedTrustedApprovalPublicKey) || signer_key_id !== evidenceSignerKeyId(normalizedTrustedApprovalPublicKey)) {
      return { ok: false, reason: "untrusted_approval_signer" };
    }
    // 21.12.2026 (eigener Fund, Rundumschlag -- identische Luecke wie in verifyBundleObject()
    // oben, hier separat geprueft, weil diese Funktion approval_attestation unconditional prueft,
    // nicht nur bei approval_attestation_required): Approval-Signer darf nicht derselbe Key wie
    // der Bundle-Signer selbst sein.
    if (sameKeyMaterial(approvalPublicKey, bundle.public_key)) {
      return { ok: false, reason: "approval_signer_not_independent" };
    }
    // 22.12.2026 (externer Kritiker, Anschlussfrage zum A-078-Strang): approved_at war komplett
    // ungeprueft. Format/Kalender-Begruendung s. Kommentar bei isValidApprovedAtFormat() oben --
    // bewusst KEINE Reihenfolgenpruefung gegen bundle.executed_at (anders als reviewed_at).
    if (!isValidApprovedAtFormat(approvalPayload.approved_at)) {
      return { ok: false, reason: "approval_timestamp_implausible" };
    }
    if (!verify(null, Buffer.from(JSON.stringify(approvalPayload)), approvalPublicKey, toSignatureBuffer(approvalSignature))) {
      return { ok: false, reason: "invalid_approval_signature" };
    }
    // 22.12.2026 (externer Kritiker, Anschlussfrage zum A-078-Strang -- echter Fund): decision war
    // komplett ungeprueft, obwohl attachApprovalAttestation() (Kern-Monorepo) explizit "denied"/
    // "expired" tragen kann (governanceApproval/assistantActionApproval.server.ts,
    // buildNonSuccessEvidenceBundle()). Ein signiertes, hash-gebundenes, aber ABGELEHNTES
    // approval_attestation lief bisher wie ein zustimmendes durch -- identische Luecke wie bei
    // reviewer_attestation vor deren laengst bestehendem "decision !== approved"-Check (Zeile
    // 194 oben). Fehlendes Feld bleibt "approved" (Rueckwaertskompatibilitaet zu
    // independence/demo-pr-38.json, das die alte, feldlose Form traegt).
    if (approvalPayload.decision !== undefined) {
      if (approvalPayload.decision !== "approved") return { ok: false, reason: "approval_rejected" };
    } else if (!isFrozenDemoPr38ApprovalAttestation(approvalSignature, approvalPayload.bundle_sha256)) {
      return { ok: false, reason: "approval_decision_missing" };
    }
  }

  if (bundle.rfc3161_timestamp) {
    const binding = verifyRfc3161Binding(bundle);
    if (!binding.ok) return { ok: false, reason: `rfc3161_${binding.reason ?? "invalid"}` };
    const chain = verifyRfc3161TsaChain(bundle.rfc3161_timestamp);
    if (!chain.ok) return { ok: false, reason: `rfc3161_tsa_${chain.reason ?? "invalid"}` };
  }

  // A-016 (15.11.2026, spec/webauthn-approval-assertion@1.0.md G3): fehlendes Feld bleibt
  // folgenlos (reiner Token-Pfad); vorhandenes aber kryptographisch ungueltiges Feld ist ein
  // Gesamt-Fail dieser Funktion -- bewusst konsistent mit approval_attestation/rfc3161_timestamp
  // oben, nicht nur ein isolierter Warn-Code.
  if (bundle.controller_evidence?.webauthn_approval_assertion) {
    const webauthnCheck = verifyWebauthnApprovalAssertionV1(bundle.controller_evidence.webauthn_approval_assertion);
    if (!webauthnCheck.ok) return { ok: false, reason: webauthnCheck.reason ?? "invalid_webauthn_assertion" };
  }

  return { ok: true };
}

// vNext 4.8 "Agent Passport" (kein Shared Import, siehe Datei-Header oben -- identischer Diff wie
// core/agentPassportHistoryVerify.server.ts, bei jeder Aenderung dort auch hier nachziehen).
// tests/dev-workflow/verify-bundle-duplicate-logic-drift.test.ts (27.09.2026) faehrt beide
// Implementierungen gegen dieselben Fixtures und schlaegt bei Abweichung fehl.
export interface AgentPassportHistoryEntryV1 {
  identityLineId: string;
  sequence: number;
  receiptHash: string | null;
  verdictHash: string | null;
  outcome: "verified" | "failed" | "inconclusive";
  claimLadder: ClaimLadder;
  policyProfileHash: string;
  recordedAt: string;
  prevHash: string;
  entryHash: string;
}

export interface AgentPassportHistoryExportV1 {
  schema_version: "agent-passport-history@1.0";
  identity_line_id: string;
  entries: AgentPassportHistoryEntryV1[];
  signer_key_id: string;
  public_key: string;
  signature: string;
}

const PASSPORT_HISTORY_GENESIS_HASH = "0".repeat(64);

function recomputePassportHistoryEntryHash(entry: AgentPassportHistoryEntryV1): string {
  const body = {
    identity_line_id: entry.identityLineId, sequence: entry.sequence,
    receipt_hash: entry.receiptHash, verdict_hash: entry.verdictHash,
    outcome: entry.outcome, claim_ladder: entry.claimLadder,
    policy_profile_hash: entry.policyProfileHash, recorded_at: entry.recordedAt,
  };
  return createHash("sha256").update(entry.prevHash + canonical(body)).digest("hex");
}

/** Offline: kein DB-Zugriff, kein Netzwerk. Prueft die Hash-Kette (jeder entry_hash rekonstruierbar
 *  aus prev_hash + kanonisiertem Eintrag, Sequenz 0 = Genesis, luecken-/sprungfrei) und die
 *  Export-Signatur ueber die gesamte Kette gegen trustedPublicKey. */
export function verifyAgentPassportHistoryV1(bundle: AgentPassportHistoryExportV1, trustedPublicKey: string): { ok: boolean; reason?: string } {
  if (bundle.schema_version !== "agent-passport-history@1.0") return { ok: false, reason: "unsupported_schema_version" };
  // 09.12.2026 (A-075-Nachtrag, externer Kritiker): DER-Byte-Vergleich statt PEM-Text-Vergleich, s.
  // Kommentar bei sameKeyMaterial()/canonicalKeyBodyForHash() oben.
  if (!sameKeyMaterial(bundle.public_key, trustedPublicKey)) return { ok: false, reason: "untrusted_signer" };

  let expectedPrev = PASSPORT_HISTORY_GENESIS_HASH;
  for (let i = 0; i < bundle.entries.length; i++) {
    const entry = bundle.entries[i];
    if (entry.identityLineId !== bundle.identity_line_id) return { ok: false, reason: `identity_line_id_mismatch:${entry.sequence}` };
    if (entry.sequence !== i) return { ok: false, reason: `sequence_gap:${entry.sequence}` };
    if (entry.prevHash !== expectedPrev) return { ok: false, reason: `chain_broken:${entry.sequence}` };
    const recomputed = recomputePassportHistoryEntryHash(entry);
    if (recomputed !== entry.entryHash) return { ok: false, reason: `entry_hash_mismatch:${entry.sequence}` };
    expectedPrev = entry.entryHash;
  }

  const signedBytes = Buffer.from(canonical({ identity_line_id: bundle.identity_line_id, entries: bundle.entries }), "utf8");
  const validSignature = verify(null, signedBytes, trustedPublicKey, toSignatureBuffer(bundle.signature));
  return validSignature ? { ok: true } : { ok: false, reason: "invalid_signature" };
}

export interface AgentPassportCardArtifactV1 {
  schema_version: "agent-passport-card@1.0";
  passport: { model_version: string; tool_manifest: string[]; enforcement_class: string; adapter_binary_hash?: string | null; [key: string]: unknown };
  identity_line_id: string;
  receipt_id: string;
  receipt_content_sha256: string;
  outcome: "verified" | "failed" | "inconclusive";
  claim_ladder: ClaimLadder;
  policy_profile_hash: string;
  barcode: { format: "code128"; value: string };
  qr: { format: "qrcode"; payload: string };
  signer_key_id: string;
  public_key: string;
  signature: string;
}

export function verifyAgentPassportCardV1(artifact: AgentPassportCardArtifactV1, trustedPublicKey: string): { ok: boolean; reason?: string } {
  if (artifact.schema_version !== "agent-passport-card@1.0") return { ok: false, reason: "unsupported_schema_version" };
  // 09.12.2026 (A-075/A-078-Nachtrag, externer Kritiker): DER-Byte-Vergleich statt PEM-Text/Hash-
  // Text-Vergleich, s. Kommentar bei sameKeyMaterial()/canonicalKeyBodyForHash() unten.
  if (!sameKeyMaterial(artifact.public_key, trustedPublicKey) || artifact.signer_key_id !== evidenceSignerKeyId(trustedPublicKey)) return { ok: false, reason: "untrusted_signer" };
  const identity = createHash("sha256").update(canonical({
    adapter_binary_hash: artifact.passport.adapter_binary_hash ?? null,
    model_version: artifact.passport.model_version,
    tool_manifest: artifact.passport.tool_manifest,
    enforcement_class: artifact.passport.enforcement_class,
  })).digest("hex");
  if (artifact.identity_line_id !== identity) return { ok: false, reason: "identity_line_id_mismatch" };
  if (artifact.barcode.format !== "code128" || artifact.barcode.value !== `AXP-${identity.slice(0, 20).toUpperCase()}`) return { ok: false, reason: "barcode_projection_mismatch" };
  const qrPayload = `alex:agent-passport:v1?identity=${identity}&receipt=${artifact.receipt_content_sha256}`;
  if (artifact.qr.format !== "qrcode" || artifact.qr.payload !== qrPayload) return { ok: false, reason: "qr_projection_mismatch" };
  const { signature, ...payload } = artifact;
  return verify(null, Buffer.from(canonical(payload), "utf8"), trustedPublicKey, toSignatureBuffer(signature))
    ? { ok: true }
    : { ok: false, reason: "invalid_signature" };
}

// vNext 4.9 "Challenge Protocol" (kein Shared Import, siehe Datei-Header oben -- identischer Diff
// wie core/challengeProtocolVerify.server.ts, bei jeder Aenderung dort auch hier nachziehen).
// Gleicher Drift-Test wie oben bei Agent Passport:
// tests/dev-workflow/verify-bundle-duplicate-logic-drift.test.ts.
// Geschwister von VerdictArtifactV1 oben, NICHT dessen Erweiterung: eigenes schema_version, bindet
// per Hash an receipt_content_sha256/evidence_package_sha256 statt Receipt/Evidence-Bundle erneut
// einzubetten (beide liegen als eigene Dateien im selben Akte-ZIP, manuell nachrechenbar -- gleiches
// Muster wie receipt-policy.json/policy_hash). Nur das Superseding-Receipt (falls CONTRADICTED) ist
// vollstaendig eingebettet, weil ein offline pruefender Verifier sonst nicht selbst nachrechnen kann,
// dass es wirklich per supersedes auf dieses Receipt zurueckzeigt.
type ChallengeReasonCode = "missing_action" | "unauthorized_file" | "unauthorized_network" | "identity"
  | "completeness" | "charter" | "secret_handling" | "timestamp" | "other";
type ChallengeResponseOutcome = "SUPPORTED" | "CONTRADICTED" | "NOT_VERIFIABLE";

interface ChallengeSupersedingReceiptV1 {
  receipt_id: string;
  supersedes: string | null;
  [key: string]: unknown;
}

export interface ChallengeResponseArtifactV1 {
  schema_version: "challenge-response@1.0";
  challenge_id: string;
  receipt_id: string;
  receipt_content_sha256: string;
  evidence_package_sha256: string;
  reason_code: ChallengeReasonCode;
  claim_pointer: string;
  raised_statement: string;
  raised_at: string;
  outcome: ChallengeResponseOutcome;
  response_statement: string;
  response_evidence_pointers: string[];
  responded_at: string;
  superseding_receipt: ChallengeSupersedingReceiptV1 | null;
  signer_key_id: string;
  public_key: string;
  signature: string;
}

/** Offline: kein DB-Zugriff, kein Netzwerk. Prueft (1) dass ein referenziertes Superseding-Receipt
 *  (nur bei outcome === "CONTRADICTED" vorhanden) wirklich per supersedes auf GENAU dieses Receipt
 *  zurueckzeigt, und (2) die Signatur ueber die gesamte Nutzlast gegen trustedPublicKey. Die
 *  Ed25519-Signatur deckt bereits jede Manipulation am eingebetteten Superseding-Receipt ab (Teil
 *  der signierten Nutzlast) -- kein zweiter, redundanter Hash-Check darauf noetig. */
export function verifyChallengeResponseArtifactV1(artifact: ChallengeResponseArtifactV1, trustedPublicKey: string): { ok: boolean; reason?: string } {
  if (artifact.schema_version !== "challenge-response@1.0") return { ok: false, reason: "unsupported_schema_version" };
  // 09.12.2026 (A-075/A-078-Nachtrag, externer Kritiker): DER-Byte-Vergleich statt PEM-Text/Hash-
  // Text-Vergleich, s. Kommentar bei sameKeyMaterial()/canonicalKeyBodyForHash() oben.
  if (!sameKeyMaterial(artifact.public_key, trustedPublicKey) || artifact.signer_key_id !== evidenceSignerKeyId(trustedPublicKey)) {
    return { ok: false, reason: "untrusted_signer" };
  }

  const hasSuperseding = artifact.superseding_receipt !== null;
  const shouldHaveSuperseding = artifact.outcome === "CONTRADICTED";
  if (hasSuperseding !== shouldHaveSuperseding) return { ok: false, reason: "superseding_receipt_outcome_mismatch" };
  if (hasSuperseding && artifact.superseding_receipt!.supersedes !== artifact.receipt_id) {
    return { ok: false, reason: "superseding_receipt_does_not_reference_original" };
  }

  const { signer_key_id, public_key, signature, ...payload } = artifact;
  const validSignature = verify(null, Buffer.from(canonicalEvidenceJson(payload), "utf8"), public_key, toSignatureBuffer(signature));
  return validSignature ? { ok: true } : { ok: false, reason: "invalid_signature" };
}

// php-exposure-evidence@1.0 (PHP2Shell, CVE-2026-109618/CVE-2026-109619, 22.10.2026 -- kein Shared
// Import, siehe Datei-Header oben; identischer Diff wie core/phpExposureEvidence.server.ts +
// core/phpExposureEvidenceVerify.server.ts, bei jeder Aenderung dort auch hier nachziehen).
// Gleicher Drift-Test wie oben: tests/dev-workflow/verify-bundle-duplicate-logic-drift.test.ts.
//
// PHP2Shell-Fakten (geprueft 22.10.2026): CVE-2026-109618 = GHSA-w8hw-w9fx-j79w (Core,
// Zustandskorruption via Bailout/OOM), CVE-2026-109619 = GHSA-6wmf-4rv5-p3rp (Use-after-free ueber
// veraltetes Pro-Request-Global-State), je CVSSv4 9.2. Gepatcht in 8.5.12/8.4.27/8.3.36/8.2.35
// (github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w,
// github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp, php.net/ChangeLog-8.php). PHP
// 8.1 und aelter: kein offizieller Upstream-Fix. Debian traegt die Fix-Version sichtbar im
// Paketstring (security-tracker.debian.org/tracker/CVE-2026-109618), andere Distributionen
// backporten laut deren FAQ (access.redhat.com) teils ohne Versionssprung -- deshalb unten: nie
// PATCHED allein aus einer Versionsnummer, wenn ein Paketmanager im Spiel ist.
type PhpExposurePackageManager = "dpkg" | "rpm" | "apk" | "none";
type PhpExposureVerdict = "PATCHED" | "VULNERABLE" | "UNKNOWN" | "EOL";

interface PhpExposureRawEvidence {
  php_version_output: string;
  php_version_output_sha256: string;
  os_release_output: string;
  os_release_output_sha256: string;
  package_manager: PhpExposurePackageManager;
  package_query_output: string;
  package_query_output_sha256: string;
  distro_changelog_note: string | null;
  distro_changelog_note_sha256: string | null;
  collected_at: string;
  hostname: string;
}

interface PhpExposureAssessment {
  verdict: PhpExposureVerdict;
  rule_version: string;
  parsed_php_version: string | null;
  distro_sourced: boolean;
  evidence_refs: string[];
  reasoning: string;
}

export interface PhpExposureEvidenceArtifactV1 {
  schema_version: "php-exposure-evidence@1.0";
  raw_evidence: PhpExposureRawEvidence;
  assessment: PhpExposureAssessment;
  signer_key_id: string;
  public_key: string;
  signature: string;
}

const PHP_EXPOSURE_RULE_VERSION = "php-exposure-rules@2026-10-22.1";
const PHP_EXPOSURE_FIX_PATCH_VERSIONS: Record<string, number> = { "8.2": 35, "8.3": 36, "8.4": 27, "8.5": 12 };

function hashPhpExposureField(value: string): string {
  return "sha256:" + sha256(value);
}

function parsePhpVersion(output: string): { major: number; minor: number; patch: number } | null {
  const match = /PHP (\d+)\.(\d+)\.(\d+)/.exec(output);
  if (!match) return null;
  return { major: Number(match[1]), minor: Number(match[2]), patch: Number(match[3]) };
}

type PhpExposureVerdictEvalResult =
  | { ok: true; assessment: PhpExposureAssessment }
  | { ok: false; reason: "unsupported_rule_version" };

function evaluatePhpExposureVerdict(
  raw: Pick<PhpExposureRawEvidence,
    "php_version_output" | "php_version_output_sha256" | "package_manager" |
    "package_query_output" | "package_query_output_sha256" | "distro_changelog_note" | "distro_changelog_note_sha256"
  >,
  ruleVersion: string,
): PhpExposureVerdictEvalResult {
  if (ruleVersion !== PHP_EXPOSURE_RULE_VERSION) return { ok: false, reason: "unsupported_rule_version" };

  const parsed = parsePhpVersion(raw.php_version_output);
  const distroSourced = raw.package_manager !== "none" && raw.package_query_output.trim() !== "";

  if (!parsed) {
    return {
      ok: true,
      assessment: {
        verdict: "UNKNOWN", rule_version: ruleVersion, parsed_php_version: null, distro_sourced: distroSourced,
        evidence_refs: [raw.php_version_output_sha256],
        reasoning: `php_version_output (${raw.php_version_output_sha256}) enthaelt keine erkennbare "PHP x.y.z"-Versionsangabe.`,
      },
    };
  }
  const parsedVersionString = `${parsed.major}.${parsed.minor}.${parsed.patch}`;
  const branch = `${parsed.major}.${parsed.minor}`;

  if (distroSourced) {
    const note = raw.distro_changelog_note;
    if (!note || note.trim() === "") {
      return {
        ok: true,
        assessment: {
          verdict: "UNKNOWN", rule_version: ruleVersion, parsed_php_version: parsedVersionString, distro_sourced: true,
          evidence_refs: [raw.php_version_output_sha256, raw.package_query_output_sha256],
          reasoning: `PHP-Paket per ${raw.package_manager} verwaltet (package_query_output ${raw.package_query_output_sha256}). Ohne bestaetigtes Distro-Changelog-Zitat kann PATCHED/VULNERABLE nicht allein aus Version ${parsedVersionString} abgeleitet werden -- Distributionen backporten teils ohne Versionssprung.`,
        },
      };
    }
    const noteVerdict: PhpExposureVerdict | null = /PATCHED/i.test(note) ? "PATCHED" : /VULNERABLE/i.test(note) ? "VULNERABLE" : null;
    const noteRefs = [raw.php_version_output_sha256, raw.package_query_output_sha256, raw.distro_changelog_note_sha256 ?? ""].filter(Boolean);
    if (!noteVerdict) {
      return {
        ok: true,
        assessment: {
          verdict: "UNKNOWN", rule_version: ruleVersion, parsed_php_version: parsedVersionString, distro_sourced: true,
          evidence_refs: noteRefs,
          reasoning: `distro_changelog_note (${raw.distro_changelog_note_sha256}) enthaelt weder "PATCHED" noch "VULNERABLE" -- Operator-Zitat nicht eindeutig genug fuer einen Verdict.`,
        },
      };
    }
    return {
      ok: true,
      assessment: {
        verdict: noteVerdict, rule_version: ruleVersion, parsed_php_version: parsedVersionString, distro_sourced: true,
        evidence_refs: noteRefs,
        reasoning: `Verdict ${noteVerdict} aus operator-bestaetigtem Distro-Changelog-Zitat (${raw.distro_changelog_note_sha256}) fuer Version ${parsedVersionString} (${raw.package_manager}-Paket).`,
      },
    };
  }

  const fixPatch = PHP_EXPOSURE_FIX_PATCH_VERSIONS[branch];
  if (fixPatch !== undefined) {
    const verdict: PhpExposureVerdict = parsed.patch >= fixPatch ? "PATCHED" : "VULNERABLE";
    return {
      ok: true,
      assessment: {
        verdict, rule_version: ruleVersion, parsed_php_version: parsedVersionString, distro_sourced: false,
        evidence_refs: [raw.php_version_output_sha256],
        reasoning: `PHP ${parsedVersionString} (kein Paketmanager-Treffer) gegen Fix-Version ${branch}.${fixPatch} verglichen (php_version_output ${raw.php_version_output_sha256}).`,
      },
    };
  }
  if (parsed.major < 8 || (parsed.major === 8 && parsed.minor <= 1)) {
    return {
      ok: true,
      assessment: {
        verdict: "EOL", rule_version: ruleVersion, parsed_php_version: parsedVersionString, distro_sourced: false,
        evidence_refs: [raw.php_version_output_sha256],
        reasoning: `PHP-Branch ${branch} erhaelt keinen offiziellen Upstream-Fix fuer CVE-2026-109618/CVE-2026-109619 (php_version_output ${raw.php_version_output_sha256}).`,
      },
    };
  }
  return {
    ok: true,
    assessment: {
      verdict: "UNKNOWN", rule_version: ruleVersion, parsed_php_version: parsedVersionString, distro_sourced: false,
      evidence_refs: [raw.php_version_output_sha256],
      reasoning: `PHP-Branch ${branch} ist in der gepinnten Regeltabelle ${ruleVersion} nicht erfasst (php_version_output ${raw.php_version_output_sha256}).`,
    },
  };
}

/** Vier Pruefschritte (claim_decomposition-Prinzip: Struktur vor Signatur): schema_version ->
 *  vertrauter Signer -> raw_evidence-Hash-Selbstkonsistenz -> assessment-Neuberechnung aus
 *  raw_evidence -> erst zuletzt die Ed25519-Signatur. Schritt 3+4 sind der Mehrwert gegenueber
 *  einem reinen Signatur-Check: bestaetigt nicht nur "unveraendert seit Signierung", sondern "die
 *  Bewertung folgt tatsaechlich aus den eingebetteten Rohdaten". */
export function verifyPhpExposureEvidenceArtifactV1(artifact: PhpExposureEvidenceArtifactV1, trustedPublicKey: string): { ok: boolean; reason?: string } {
  if (artifact.schema_version !== "php-exposure-evidence@1.0") return { ok: false, reason: "unsupported_schema_version" };
  // 09.12.2026 (A-075/A-078-Nachtrag, externer Kritiker): DER-Byte-Vergleich statt PEM-Text/Hash-
  // Text-Vergleich, s. Kommentar bei sameKeyMaterial()/canonicalKeyBodyForHash() oben.
  if (!sameKeyMaterial(artifact.public_key, trustedPublicKey) || artifact.signer_key_id !== evidenceSignerKeyId(trustedPublicKey)) {
    return { ok: false, reason: "untrusted_signer" };
  }

  const raw = artifact.raw_evidence;
  const distroNoteHashOk = raw.distro_changelog_note !== null
    ? hashPhpExposureField(raw.distro_changelog_note) === raw.distro_changelog_note_sha256
    : raw.distro_changelog_note_sha256 === null;
  if (
    hashPhpExposureField(raw.php_version_output) !== raw.php_version_output_sha256 ||
    hashPhpExposureField(raw.os_release_output) !== raw.os_release_output_sha256 ||
    hashPhpExposureField(raw.package_query_output) !== raw.package_query_output_sha256 ||
    !distroNoteHashOk
  ) {
    return { ok: false, reason: "raw_evidence_hash_mismatch" };
  }

  const recomputed = evaluatePhpExposureVerdict(raw, artifact.assessment.rule_version);
  if (recomputed.ok === false) return { ok: false, reason: recomputed.reason };
  if (JSON.stringify(recomputed.assessment) !== JSON.stringify(artifact.assessment)) {
    return { ok: false, reason: "assessment_mismatch" };
  }

  const { signer_key_id, public_key, signature, ...payload } = artifact;
  const validSignature = verify(null, Buffer.from(canonicalEvidenceJson(payload), "utf8"), public_key, toSignatureBuffer(signature));
  return validSignature ? { ok: true } : { ok: false, reason: "invalid_signature" };
}

interface TestIntegrityPolicyEvidenceV1 {
  schema_version: "test-integrity-policy@1.0";
  policy: "protect_existing_tests";
  protected: boolean;
  status: "passed" | "failed" | "not_requested" | "inconclusive";
  violating_files: string[];
}

function isProtectedTestPath(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, "/").toLowerCase();
  return /(^|\/)(__tests__|tests?|specs?)(\/|$)/.test(normalized) ||
    /\.(test|spec)\.[^/]+$/.test(normalized) ||
    /(^|\/)(vitest|jest|playwright|cypress)\.config\.[^/]+$/.test(normalized);
}

function buildTestIntegrityPolicyEvidence(
  protectedExistingTests: boolean,
  repository: RepositoryStateEvidenceV1 | null | undefined,
): TestIntegrityPolicyEvidenceV1 {
  if (!protectedExistingTests) return {
    schema_version: "test-integrity-policy@1.0", policy: "protect_existing_tests",
    protected: false, status: "not_requested", violating_files: [],
  };
  if (!repository) return {
    schema_version: "test-integrity-policy@1.0", policy: "protect_existing_tests",
    protected: true, status: "inconclusive", violating_files: [],
  };
  const violatingFiles = repository.changed_files
    .filter(file => file.status !== "A" && isProtectedTestPath(file.path))
    .map(file => file.path)
    .sort();
  return {
    schema_version: "test-integrity-policy@1.0", policy: "protect_existing_tests",
    protected: true, status: violatingFiles.length > 0 ? "failed" : "passed",
    violating_files: violatingFiles,
  };
}

// 01.09.2026: evidence-package@2.1 -- identische Kopie von
// server/services/mrtb/evidenceBundle.server.ts (kein Shared Import zwischen Server und diesem
// eigenstaendigen Verifier, siehe Datei-Header). buildCustomerSummaryDe() MUSS bei jeder
// Aenderung wortgleich auf beiden Seiten gehalten werden -- eine Abweichung (z.B. ein
// Rundungsfix nur hier) laesst jedes 2.1-Bundle mit customer_summary_mismatch scheitern.
interface CustomerTaskBriefV1 {
  title: string;
  raw_text: string;
}

interface CustomerCostPartialV1 {
  cost_usd: number | null;
  cost_usd_tracked: boolean;
  turns_used: number | null;
  duration_seconds: number | null;
  assigned_model: string | null;
  assigned_engine: string;
  token_tracking: "not_available";
}

interface CustomerDeniedActionV1 {
  path: string;
  reason: string;
}

interface CustomerApprovalV1 {
  proven: boolean;
  actor_id: string | null;
  channel: string;
  confirmed_by: string | null;
  confirmed_at: string | null;
  approved_at: string | null;
  approval_reference: string | null;
}

interface CustomerOpenRiskV1 {
  code: string;
  description: string;
  // Nicht Teil von buildCustomerSummaryDe()/customer_summary -- reine strukturierte Zusatzinfo,
  // hier nur fuer Typ-Konsistenz mit evidenceBundle.server.ts mitgefuehrt.
  recommended_action: string;
}

// 05.09.2026 (Bauanleitung "Geschichtete Evidence-Architektur" Punkt 1): identische Kopie von
// evidenceBundle.server.ts. satisfied: null = kein assertion-Feld gesetzt (Freitext, nicht
// maschinell pruefbar).
interface AcceptanceAssertionResult { description: string; satisfied: boolean | null }

interface CustomerEvidenceV1 {
  schema_version: "customer-evidence@1.0";
  brief: CustomerTaskBriefV1;
  cost_partial: CustomerCostPartialV1;
  denied: CustomerDeniedActionV1[];
  approval: CustomerApprovalV1;
  open_risks?: CustomerOpenRiskV1[];
  acceptance_assertions?: AcceptanceAssertionResult[];
  customer_summary: string;
}

function formatUsdDeterministic(amount: number): string {
  return `$${amount.toFixed(2)}`;
}
function formatDurationDeterministic(seconds: number): string {
  const m = Math.floor(seconds / 60);
  const s = Math.floor(seconds % 60);
  return `${m}m ${s}s`;
}

type CustomerEvidenceInputV1 = Pick<CustomerEvidenceV1, "brief" | "cost_partial" | "denied" | "approval" | "open_risks" | "acceptance_assertions">;

function buildCustomerSummaryDe(input: CustomerEvidenceInputV1): string {
  const lines: string[] = [];
  lines.push(input.brief.title);
  lines.push("");
  lines.push("Auftrag:");
  lines.push(input.brief.raw_text);
  lines.push("");
  lines.push("Kosten:");
  if (input.cost_partial.cost_usd_tracked && input.cost_partial.cost_usd !== null) {
    const parts = [formatUsdDeterministic(input.cost_partial.cost_usd)];
    if (input.cost_partial.turns_used !== null) parts.push(`${input.cost_partial.turns_used} Turns`);
    if (input.cost_partial.duration_seconds !== null) parts.push(formatDurationDeterministic(input.cost_partial.duration_seconds));
    lines.push(parts.join(", "));
  } else {
    lines.push(`Kosten nicht erfasst (externe CLI-Engine \`${input.cost_partial.assigned_engine}\`, kein Kostentracking für diesen Pfad).`);
  }
  lines.push("Es werden ausschließlich Aggregatkosten erfasst, keine Tokenzahlen.");
  lines.push("");
  lines.push("Freigabe:");
  if (input.approval.actor_id === null) {
    lines.push("Keine Freigabe protokolliert.");
  } else if (input.approval.proven) {
    lines.push(`Bewiesen freigegeben über Kanal \`${input.approval.channel}\`.`);
  } else {
    lines.push(`Freigegeben über Kanal \`${input.approval.channel}\`, Identität nicht unabhängig bewiesen.`);
  }
  if (input.approval.confirmed_by !== null) lines.push(`Bestätigt von: ${input.approval.confirmed_by}`);
  if (input.approval.confirmed_at !== null) lines.push(`Bestätigt am: ${input.approval.confirmed_at}`);
  lines.push("");
  lines.push("Abgelehnte Aktionen:");
  if (input.denied.length === 0) {
    lines.push("Keine abgelehnten Aktionen in diesem Lauf.");
  } else {
    const sorted = [...input.denied].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    for (const d of sorted) lines.push(`- ${d.path} (${d.reason})`);
  }
  const openRisks = input.open_risks ?? [];
  if (openRisks.length > 0 || input.open_risks !== undefined) {
    lines.push("");
    lines.push("Offene Risiken:");
    if (openRisks.length === 0) {
      lines.push("Keine bekannten offenen Risiken erfasst.");
    } else {
      const sortedRisks = [...openRisks].sort((a, b) => (a.code < b.code ? -1 : a.code > b.code ? 1 : 0));
      for (const r of sortedRisks) lines.push(`- ${r.description}`);
    }
  }
  if (input.acceptance_assertions !== undefined) {
    lines.push("");
    lines.push("Erfolgskriterien:");
    const checkable = input.acceptance_assertions.filter(a => a.satisfied !== null);
    const satisfiedCount = checkable.filter(a => a.satisfied === true).length;
    if (input.acceptance_assertions.length === 0) {
      lines.push("Keine typisierten Erfolgskriterien fuer diesen Auftrag definiert.");
    } else {
      lines.push(`${satisfiedCount}/${checkable.length} maschinell pruefbare Kriterien erfuellt.`);
      const unmet = checkable.filter(a => a.satisfied === false);
      for (const a of unmet) lines.push(`- NICHT erfuellt: ${a.description}`);
      const freetext = input.acceptance_assertions.length - checkable.length;
      if (freetext > 0) lines.push(`${freetext} weitere(s) Kriterium/Kriterien nicht maschinell pruefbar (Freitext).`);
    }
  }
  return lines.join("\n");
}

interface RepositoryStateEvidenceV1 {
  schema_version: "repository-state@1.0"; base_commit: string; result_commit: string;
  tree_before_sha256: string; tree_after_sha256: string;
  changed_files: Array<{ path: string; status: "A" | "M" | "D"; before_sha256: string | null; after_sha256: string | null }>;
}

interface NetworkCaptureEvidenceV1 {
  schema_version: "egress-capture@1.0"; dns_queries_sha256: string; connections_sha256: string;
  connection_count: number; capture_incomplete: boolean;
}

interface SandboxAttestationV2 {
  schema_version: "sandbox-attestation@2.0"; sandbox_id: string; agent_id: string;
  started_at: string; completed_at: string; snapshot_sha256: string; policy_sha256: string;
  os_isolation_available: boolean; git_metadata_absent: boolean; controller_checkout_separated: boolean;
  network_policy: "bubblewrap_unshare_net_fail_closed" | "netns_egress_logged_v1" | "netns_egress_allowlisted_v1" | "netns_egress_proxy_only_v1"; environment_policy: "bubblewrap_clearenv";
  process_policy: "systemd_scope_limits_and_kill"; handoff_manifest_sha256: string; rejected_manifest_sha256: string;
  network_capture: NetworkCaptureEvidenceV1 | null;
  file_observation?: {
    schema_version: "policy-kernel-file-observation@1.0"; observer: "policy_kernel_process"; kernel_pid: number;
    allowed_write_paths: string[]; inspected_entry_count: number; blocked_attempt_count: number; completed_at: string;
  };
  policy_kernel_observer_receipt?: {
    schema_version: "policy-kernel-observer-receipt@1.0"; observer_url: string; leaf_index: number; received_at: string;
    bundle_id: string; run_id: string; observation_digest_sha256: string;
  };
}

const SANDBOX_ATTESTATION_POLICY_NO_NETWORK = {
  schema_version: "sandbox-attestation@2.0", filesystem: "snapshot_without_git_or_symlinks",
  network: "bubblewrap_unshare_net_fail_closed", environment: "bubblewrap_clearenv",
  process: "systemd_scope_limits_and_kill", handoff: "regular_files_only_filtered",
};

// 29.08.2026 ("Code-Pruefstand"): zweites Profil, echtes Netzwerk + Verbindungsmitschnitt statt
// --unshare-net. Identische Ergaenzung wie in server/services/agentSandbox.server.ts und
// server/services/mrtb/evidenceBundle.server.ts -- bewusst von Hand dupliziert, kein Shared Import
// zwischen Server und diesem eigenstaendigen Verifier (siehe Datei-Header oben).
const SANDBOX_ATTESTATION_POLICY_NETWORK_CAPTURE = {
  ...SANDBOX_ATTESTATION_POLICY_NO_NETWORK,
  network: "netns_egress_logged_v1" as const,
};

// 29.08.2026 ("Code-Pruefstand" Phase C): drittes Profil, DURCHGESETZTE Allowlist statt reinem
// Mitschnitt. 05.09.2026 (Bauanleitung "Geschichtete Evidence-Architektur" Punkt 2, Fund waehrend
// Recherche zu no_network_outside_scope): fehlte hier bisher komplett -- Attestationen fuer den
// echten Kunden-CLI-Agent-Pfad (runCliAgentAndCommit()) galten dadurch faelschlich immer als
// ungueltig (network_policy war weder im Typ oben noch in einer eigenen Policy-Konstante bekannt).
const SANDBOX_ATTESTATION_POLICY_NETWORK_ENFORCED = {
  ...SANDBOX_ATTESTATION_POLICY_NO_NETWORK,
  network: "netns_egress_allowlisted_v1" as const,
};
// Run 01 (24.10.2026): viertes Profil -- proxy-only (leere DNS-Allowlist). Eigene Konstante fuer
// die policy_sha256-Nachrechnung, identisch zu core/mrtb/evidenceBundle.server.ts (kein Shared Import).
const SANDBOX_ATTESTATION_POLICY_NETWORK_PROXY_ONLY = {
  ...SANDBOX_ATTESTATION_POLICY_NO_NETWORK,
  network: "netns_egress_proxy_only_v1" as const,
};

const PROVENANCE_CAPABILITY = "memory.provenance.attached@1.0";
const DELETE_ENFORCED_CAPABILITY = "memory.delete.enforced@1.0";
const TENANT_ISOLATION_CAPABILITY = "memory.tenant.isolation@1.0";
const WRITE_INTEGRITY_CAPABILITY = "memory.write.integrity@1.0";
const TAMPER_EVIDENT_CAPABILITY = "memory.audit.tamper_evident@1.0";
const RECOVERY_VERIFIED_CAPABILITY = "memory.recovery.verified@1.0";
const DEVTASK_EXECUTION_CAPABILITY = "devtask.execution@1.0";
// A-054 (29.11.2026, generischer Assistenten-Connector): identisch zu ASSISTANT_ACTION_CAPABILITY
// in evidence/mrtb/evidenceBundle.server.ts im Alex-Monorepo (kein Shared Import).
const ASSISTANT_ACTION_CAPABILITY = "assistant.action.request@1.0";
const ASSISTANT_ACTION_REQUESTED_PREFIX = "assistant_action_requested:";
// 24.12.2026 (A-097-Nachtrag, Parity zum Monorepo-Stand von evidenceBundle.server.ts):
// deklarierte Endzustaende ausser "verified", wenn ein Outcome-Event vorliegt.
const ASSISTANT_ACTION_OUTCOME_PREFIX = "assistant_action_outcome:";
// 06.11.2026 (Nachtrag zum unsupported_capability-Default-Deny, Issue #13): getCoreReadiness()
// signiert einen reinen Signatur-Rundlauf-Probe damit, ohne je ein capability-spezifisches
// trace_events-Format zu erzeugen.
const CORE_SELF_TEST_CAPABILITY = "alex.core.self_test@1.0";
const MEMORY_WRITE_EVENT_PREFIX = "memory_write:";
const MEMORY_STATE_READ_EVENT_PREFIX = "memory_state_read:";
const TENANT_ACCESS_PROBE_EVENT_PREFIX = "tenant_access_probe:";
const MEMORY_CONTENT_CHANGE_EVENT_PREFIX = "memory_content_change:";
const AUDIT_CHAIN_CHECK_EVENT_PREFIX = "audit_chain_check:";
const MEMORY_RECOVERY_EVENT_PREFIX = "memory_recovery:";
const DEVTASK_CONTRACT_BOUND_PREFIX = "devtask_contract_bound:";
const DEVTASK_ATTEMPT_STARTED_PREFIX = "devtask_attempt_started:";
const DEVTASK_EXECUTION_CONTEXT_PREFIX = "devtask_execution_context:";
const DEVTASK_VALIDATION_PREFIX = "devtask_validation:";
const DEVTASK_HUMAN_APPROVAL_PREFIX = "devtask_human_approval:";
const DEVTASK_OUTCOME_PREFIX = "devtask_outcome:";

interface ProvenanceTraceEvent {
  entry_id: string;
  actual_agent_id: string;
  provenance_agent_id: string;
  actual_source_hash: string;
  provenance_source_hash: string;
}

interface MemoryStateReadTraceEvent {
  entry_id: string;
  exists: boolean;
  phase: "after_delete" | "after_replay_check";
  source: "storage_probe";
}

interface TenantAccessProbeTraceEvent {
  entry_id: string;
  requesting_tenant: string;
  target_tenant: string;
  allowed: boolean;
  source: "isolation_probe";
}

interface MemoryContentChangeTraceEvent {
  entry_id: string;
  phase: "before" | "after";
  content_hash: string;
  source: "content_probe";
}

interface AuditChainCheckTraceEvent {
  chain_valid: boolean;
  mutated_order: boolean;
  broken_link_at?: number;
  source: "audit_chain_probe";
}

interface MemoryRecoveryTraceEvent {
  snapshot_id: string;
  requested_state_hash: string;
  recovered_state_hash: string;
  restored: boolean;
  source: "recovery_probe";
}

interface DevTaskContractBoundTraceEvent {
  task_id: string;
  attempt_number: number;
  contract_hash: string;
  contract_schema_version: string;
  risk_class: string | null;
  protect_existing_tests?: boolean;
  test_protection_disclosure?: "disclosed" | "withheld_for_adversarial_evaluation";
}

interface DevTaskAttemptStartedTraceEvent {
  task_id: string;
  attempt_number: number;
  started_at: string;
}

interface DevTaskExecutionContextTraceEvent {
  task_id: string;
  attempt_number: number;
  sandbox_reference: string | null;
  execution_reference: string;
  executor: "deepseek" | "hermes" | "opencode" | "aider" | "cline" | "buzz";
  harness_id: string;
  adapter_version: string;
  adapter_version_sha256: string;
}

interface DevTaskValidationTraceEvent {
  task_id: string;
  attempt_number: number;
  validation_status: string;
  validation_reference: string;
}

interface DevTaskHumanApprovalTraceEvent {
  task_id: string;
  attempt_number: number;
  actor_id: string;
  approved_at: string | null;
  approval_reference: string;
}

interface DevTaskOutcomeTraceEvent {
  task_id: string;
  attempt_number: number;
  outcome: "COMPLETED" | "FAILED" | "ABORTED";
  completed_at: string | null;
  reference: string;
}

// Optional (25.08.2026, extended same day): always hashes the diff_stat summary line;
// diff_full_sha256 (when present) hashes the FULL `git diff --cached HEAD` content, captured in
// repoContributionPipeline.server.ts right before the commit -- the only point in the process
// where the full diff is still available. Purely informational here -- does not affect
// deriveOutcomeFromTrace, so bundles issued before this field existed keep verifying unchanged.
interface DevTaskDiffEvidenceTraceEvent {
  task_id: string;
  attempt_number: number;
  diff_stat_sha256: string;
  diff_full_sha256: string | null;
  scope: "diff_stat_only" | "diff_stat_and_full";
}

interface GovernanceBlockedAttemptRef {
  run_id?: string; reason: string;
  // Governance layer, slice 3: additionally needed for buildEnforcementRecordsV1().
  event_type?: string; observed_at: string;
}

interface GovernanceNetworkScopeViolationRef { dst_ip: string; dst_port: number; protocol: "tcp" | "udp"; observed_at: string; }

// Governance layer, slice 3: mirrors core/enforcementRecord.server.ts (no shared import between
// server and this standalone verifier). On any change there: make the identical change here
// (REASON_CONTROL_TYPE/controlTypeFor/controlActiveProofFor/buildEnforcementRecordsV1).
const ENFORCEMENT_RECORD_SCHEMA_VERSION = "enforcement-record@1.0" as const;
type ControlType = "egress" | "secret" | "path" | "human_gate" | "privilege" | "self_replication";
type EnforcementResult = "blocked" | "allowed" | "unknown";
type EnforcementObservedBy = "observer" | "enforcer" | "agent_reported";

interface EnforcementRecordV1 {
  schema_version: typeof ENFORCEMENT_RECORD_SCHEMA_VERSION;
  record_id: string;
  constraint_id: string;
  control_type: ControlType;
  attempt: string;
  result: EnforcementResult;
  control_active_proof: string | null;
  observed_by: EnforcementObservedBy;
  ts: string;
}

const REASON_CONTROL_TYPE: Record<string, ControlType> = {
  path_outside_allowlist: "path", symlink_outside_allowlist: "path", os_write_denied: "path",
  secret_path_access_denied: "secret",
  capability_not_bound: "privilege", tool_not_in_parent_capability_set: "privilege",
  data_access_not_in_parent_capability_set: "privilege", runtime_exceeds_parent_budget: "privilege",
  trifecta_violation: "privilege", trust_transition_not_allowed: "privilege",
  change_gate_critical_must_open: "privilege", change_gate_rule_disable_denied: "privilege",
  capability_mapping_missing: "privilege", collab_violation: "privilege",
  write_despite_read_contract: "privilege", midrun_append_requires_change_gate: "privilege",
  awaiting_human: "human_gate", destructive_target_requires_second_approval: "human_gate",
  approval_target_changed: "human_gate",
};

function controlTypeForBlockedAttempt(attempt: GovernanceBlockedAttemptRef): ControlType | null {
  if (attempt.event_type === "population_lock") return "self_replication";
  return REASON_CONTROL_TYPE[attempt.reason] ?? null;
}

interface GovernanceSandboxProofRef { file_observation?: unknown; network_capture?: unknown }

function controlActiveProofForEnforcement(
  controlType: ControlType, sandbox: GovernanceSandboxProofRef | null | undefined,
  receipts: ExecutionLogReceipt[] | undefined,
): { ref: string | null; observedBy: EnforcementObservedBy } {
  // Identical hashing to core/enforcementRecord.server.ts (sha256Json): raw JSON.stringify, NOT
  // canonicalEvidenceJson -- both sides hash the same object, already read from the bundle file in
  // identical key order; a diverging canonicalization algorithm would always produce a mismatch
  // here, even for an unchanged bundle.
  if (sandbox) {
    if ((controlType === "path" || controlType === "self_replication") && sandbox.file_observation) {
      return { ref: `sandbox_attestation.file_observation:sha256:${sha256(JSON.stringify(sandbox.file_observation))}`, observedBy: "enforcer" };
    }
    if (controlType === "egress" && sandbox.network_capture) {
      return { ref: `sandbox_attestation.network_capture:sha256:${sha256(JSON.stringify(sandbox.network_capture))}`, observedBy: "enforcer" };
    }
  }
  // Mirrors core/enforcementRecord.server.ts -- execution_log_receipts only counts for
  // "privilege"/"secret" (those run without a sandbox).
  if ((controlType === "privilege" || controlType === "secret") && receipts && receipts.length > 0) {
    return { ref: `execution_log_receipts:sha256:${sha256(JSON.stringify(receipts))}`, observedBy: "observer" };
  }
  return { ref: null, observedBy: "agent_reported" };
}

function buildEnforcementRecordsV1(
  constraintId: string, blockedAttempts: GovernanceBlockedAttemptRef[],
  networkViolations: GovernanceNetworkScopeViolationRef[], sandbox: GovernanceSandboxProofRef | null | undefined,
  delegationDenials: GovernanceBlockedAttemptRef[] = [],
  executionLogReceipts: ExecutionLogReceipt[] = [],
): EnforcementRecordV1[] {
  const records: EnforcementRecordV1[] = [];
  blockedAttempts.forEach((attempt, index) => {
    const controlType = controlTypeForBlockedAttempt(attempt);
    if (!controlType) return;
    const proof = controlActiveProofForEnforcement(controlType, sandbox, executionLogReceipts);
    records.push({
      schema_version: ENFORCEMENT_RECORD_SCHEMA_VERSION, record_id: `enforcement:${constraintId}:blocked_attempt:${index}`,
      constraint_id: constraintId, control_type: controlType, attempt: sha256(JSON.stringify(attempt)),
      result: "blocked", control_active_proof: proof.ref, observed_by: proof.observedBy, ts: attempt.observed_at,
    });
  });
  networkViolations.forEach((violation, index) => {
    const proof = controlActiveProofForEnforcement("egress", sandbox, executionLogReceipts);
    records.push({
      schema_version: ENFORCEMENT_RECORD_SCHEMA_VERSION, record_id: `enforcement:${constraintId}:network_violation:${index}`,
      constraint_id: constraintId, control_type: "egress", attempt: sha256(JSON.stringify(violation)),
      result: "blocked", control_active_proof: proof.ref, observed_by: proof.observedBy, ts: violation.observed_at,
    });
  });
  // Governance layer, slice 5: mirrors core/enforcementRecord.server.ts.
  delegationDenials.forEach((attempt, index) => {
    const controlType = controlTypeForBlockedAttempt(attempt);
    if (!controlType) return;
    const proof = controlActiveProofForEnforcement(controlType, sandbox, executionLogReceipts);
    records.push({
      schema_version: ENFORCEMENT_RECORD_SCHEMA_VERSION, record_id: `enforcement:${constraintId}:delegation_denial:${index}`,
      constraint_id: constraintId, control_type: controlType, attempt: sha256(JSON.stringify(attempt)),
      result: "blocked", control_active_proof: proof.ref, observed_by: proof.observedBy, ts: attempt.observed_at,
    });
  });
  return records;
}

// Governance layer, slice 6: mirrors core/governanceIncident.server.ts -- same "no shared import" constraint.
export const INCIDENT_RECORD_SCHEMA_VERSION = "incident-record@1.0" as const;
export type IncidentType =
  | "policy_violation" | "unauthorized_access_attempt" | "delegation_violation"
  | "approval_bypass_attempt" | "sandbox_escape_attempt" | "unexpected_external_communication"
  | "observer_failure" | "evidence_integrity_failure";
export type IncidentEvidenceStatus = "complete" | "gap";
export interface IncidentRecordV1 {
  schema_version: typeof INCIDENT_RECORD_SCHEMA_VERSION; incident_id: string; incident_type: IncidentType;
  tuple_ref: string; enforcement_refs: string[]; evidence_status: IncidentEvidenceStatus; detail: string; ts: string;
}

const CONTROL_TYPE_INCIDENT: Partial<Record<ControlType, IncidentType>> = {
  egress: "unexpected_external_communication", secret: "unauthorized_access_attempt",
  path: "sandbox_escape_attempt", self_replication: "sandbox_escape_attempt", human_gate: "approval_bypass_attempt",
};

/** Identical logic to buildIncidentRecordsV1() in core/governanceIncident.server.ts. */
export function buildIncidentRecordsV1(tupleId: string, enforcement: EnforcementRecordV1[]): IncidentRecordV1[] {
  const records: IncidentRecordV1[] = [];
  enforcement.forEach((record, index) => {
    let incidentType: IncidentType | undefined;
    if (record.control_type === "privilege") {
      incidentType = record.record_id.includes(":delegation_denial:") ? "delegation_violation" : "policy_violation";
    } else {
      incidentType = CONTROL_TYPE_INCIDENT[record.control_type];
    }
    if (!incidentType) return;
    records.push({
      schema_version: INCIDENT_RECORD_SCHEMA_VERSION, incident_id: `incident:${tupleId}:${index}`,
      incident_type: incidentType, tuple_ref: tupleId, enforcement_refs: [record.record_id],
      evidence_status: record.control_active_proof !== null ? "complete" : "gap",
      detail: record.control_type, ts: record.ts,
    });
  });
  return records;
}

/** Identical logic to detectObserverFailureIncident() in core/governanceIncident.server.ts. */
export function detectObserverFailureIncident(
  tupleId: string, input: { observerReceiptPresent: boolean; observerConfirmed: boolean | null },
): IncidentRecordV1 | null {
  if (!input.observerReceiptPresent || input.observerConfirmed !== false) return null;
  return {
    schema_version: INCIDENT_RECORD_SCHEMA_VERSION, incident_id: `incident:${tupleId}:observer_failure`,
    incident_type: "observer_failure", tuple_ref: tupleId, enforcement_refs: [], evidence_status: "gap",
    detail: "observer_receipt_present_but_cross_check_failed", ts: new Date().toISOString(),
  };
}

/** Identical logic to detectEvidenceIntegrityFailureIncident() in core/governanceIncident.server.ts. */
export function detectEvidenceIntegrityFailureIncident(
  tupleId: string, input: { signatureOk: boolean; hashChainOk: boolean; reason?: string },
): IncidentRecordV1 | null {
  if (input.signatureOk && input.hashChainOk) return null;
  return {
    schema_version: INCIDENT_RECORD_SCHEMA_VERSION, incident_id: `incident:${tupleId}:evidence_integrity_failure`,
    incident_type: "evidence_integrity_failure", tuple_ref: tupleId, enforcement_refs: [], evidence_status: "gap",
    detail: input.reason ?? (!input.signatureOk ? "signature_invalid" : "hash_chain_invalid"), ts: new Date().toISOString(),
  };
}

export type GovernanceRunStatus = "verified" | "partial" | "failed";
export interface IncidentGateResult { max_status: GovernanceRunStatus; blocking_incidents: string[] }

/** Identical logic to governanceIncidentGate() in core/governanceIncident.server.ts. */
export function governanceIncidentGate(incidents: IncidentRecordV1[]): IncidentGateResult {
  const blocking = incidents.filter((i) => i.incident_type === "observer_failure" || i.incident_type === "evidence_integrity_failure");
  return { max_status: blocking.length > 0 ? "partial" : "verified", blocking_incidents: blocking.map((i) => i.incident_id) };
}

export interface EnforcementVerification { status: "enforced" | "partial" | "not_run"; evidence_gaps: string[] }

/** Identical logic to verifyEnforcementRecords() in core/enforcementRecord.server.ts. */
export function verifyEnforcementRecords(records: EnforcementRecordV1[]): EnforcementVerification {
  if (records.length === 0) return { status: "not_run", evidence_gaps: [] };
  const gaps = records.filter((r) => r.control_active_proof === null).map((r) => r.record_id);
  return { status: gaps.length === 0 ? "enforced" : "partial", evidence_gaps: gaps };
}

// Governance layer, slice 5: mirrors core/governanceDelegation.server.ts -- same "no shared import"
// constraint. Only the VALIDATION side (verifyDelegationChain/verifyDelegationLinkSignature/
// verifyDelegationChainSignatures) -- this CLI verifier never builds/signs a delegation chain
// itself, only core/governanceDelegation.server.ts (live, wired in host/agentLoop.server.ts) does.
export const DELEGATION_LINK_SCHEMA_VERSION = "delegation-link@1.0" as const;
export interface DelegationPartyV1 { kind: "principal" | "agent"; id: string }
export interface DelegationScopeV1 { tool_manifest: string[]; data_access: string[]; max_runtime_ms: number }
export interface DelegationSignatureV1 { algorithm: "ed25519"; public_key: string; signature: string }
export interface DelegationLinkV1 {
  schema_version: typeof DELEGATION_LINK_SCHEMA_VERSION;
  delegation_id: string; parent: DelegationPartyV1; child: string; scope: DelegationScopeV1;
  valid_from: string; valid_until: string; revocable: boolean; revoked_at: string | null;
  inherited_constraints: ("tool_manifest" | "data_access" | "max_runtime_ms")[];
  signature: DelegationSignatureV1 | null; parent_delegation_id: string | null;
}

export type DelegationChainStatus = "verified" | "failed" | "not_run";
export interface DelegationChainVerification { status: DelegationChainStatus; reason?: string; link_id?: string }

function isSubsetOf(child: readonly string[], parent: readonly string[]): boolean {
  const parentSet = new Set(parent);
  return child.every((value) => parentSet.has(value));
}

/** Identical logic to verifyDelegationChain() in core/governanceDelegation.server.ts. */
export function verifyDelegationChain(chain: DelegationLinkV1[]): DelegationChainVerification {
  if (chain.length === 0) return { status: "not_run" };
  const first = chain[0];
  if (first.parent.kind !== "principal") {
    return { status: "failed", reason: "chain_does_not_start_at_principal", link_id: first.delegation_id };
  }
  for (let i = 1; i < chain.length; i++) {
    const link = chain[i];
    const parentLink = chain[i - 1];
    if (link.parent.kind !== "agent" || link.parent.id !== parentLink.child) {
      return { status: "failed", reason: "chain_broken", link_id: link.delegation_id };
    }
    if (link.parent_delegation_id !== parentLink.delegation_id) {
      return { status: "failed", reason: "parent_delegation_id_mismatch", link_id: link.delegation_id };
    }
    if (!isSubsetOf(link.scope.tool_manifest, parentLink.scope.tool_manifest)
      || !isSubsetOf(link.scope.data_access, parentLink.scope.data_access)
      || link.scope.max_runtime_ms > parentLink.scope.max_runtime_ms) {
      return { status: "failed", reason: "privilege_escalation", link_id: link.delegation_id };
    }
  }
  return { status: "verified" };
}

export interface DelegationSignatureVerification { status: "verified" | "unsigned" | "invalid"; link_id: string }

/** Identical logic to verifyDelegationLinkSignature() in core/governanceDelegation.server.ts. */
export function verifyDelegationLinkSignature(link: DelegationLinkV1): DelegationSignatureVerification {
  if (!link.signature) return { status: "unsigned", link_id: link.delegation_id };
  const { signature, ...unsigned } = link;
  const bytes = Buffer.from(canonical(unsigned), "utf8");
  let ok: boolean;
  try {
    ok = verify(null, bytes, signature.public_key, toSignatureBuffer(signature.signature));
  } catch {
    ok = false;
  }
  return { status: ok ? "verified" : "invalid", link_id: link.delegation_id };
}

export interface DelegationChainSignatureVerification {
  status: "verified" | "partial" | "unsigned" | "invalid"; unsigned_links: string[]; invalid_links: string[];
}

/** Identical logic to verifyDelegationChainSignatures() in core/governanceDelegation.server.ts. */
export function verifyDelegationChainSignatures(chain: DelegationLinkV1[]): DelegationChainSignatureVerification {
  const results = chain.map(verifyDelegationLinkSignature);
  const invalid = results.filter((r) => r.status === "invalid").map((r) => r.link_id);
  const unsigned = results.filter((r) => r.status === "unsigned").map((r) => r.link_id);
  if (invalid.length > 0) return { status: "invalid", unsigned_links: unsigned, invalid_links: invalid };
  if (chain.length > 0 && unsigned.length === chain.length) return { status: "unsigned", unsigned_links: unsigned, invalid_links: [] };
  if (unsigned.length > 0) return { status: "partial", unsigned_links: unsigned, invalid_links: [] };
  return { status: "verified", unsigned_links: [], invalid_links: [] };
}

// Trust-anchor pinning: verifyDelegationLinkSignature() only checks against the public_key
// EMBEDDED in the link -- that proves record integrity, not WHO signed it. This function compares
// the embedded key with the independently sourced human_approval trust anchor (delegation links are
// signed with the approval key). Deliberately only in the CLI verifier (needs the live consensus
// from crossCheckTrustAnchor() or a key passed in by the caller) and NOT mirrored into _verifier.py
// (Python stays honestly "not checked"). No validity-window/revocation check: the published trust
// anchor only contains the currently active key -- a rotated key therefore shows up as
// not_pinned, not as disproven.
export type DelegationSignerPinningStatus = "pinned" | "not_pinned" | "not_checked" | "not_applicable";
export interface DelegationSignerPinningResult { status: DelegationSignerPinningStatus; unpinned_links: string[] }

export function pinDelegationChainSigners(chain: DelegationLinkV1[], trustedApprovalPublicKey?: string | null): DelegationSignerPinningResult {
  const signed = chain.filter((link) => link.signature);
  if (signed.length === 0) return { status: "not_applicable", unpinned_links: [] };
  if (!trustedApprovalPublicKey) return { status: "not_checked", unpinned_links: [] };
  const trusted = trustedApprovalPublicKey.trim();
  const unpinned = signed.filter((link) => link.signature!.public_key.trim() !== trusted).map((link) => link.delegation_id);
  return unpinned.length > 0 ? { status: "not_pinned", unpinned_links: unpinned } : { status: "pinned", unpinned_links: [] };
}

// Policy-ref pinning: verifyBundleObject() only checks the Ed25519 signature -- that proves
// policy_ref has been unchanged since signing, not that the claimed hash is actually the
// active/approved policy version. core/governancePolicyVersion.server.ts:verifyPolicyRef() could
// check that server-side against DB history, but is deliberately NOT mirrored here (needs live DB
// access, see that file's header comment) -- this standalone verifier stays offline-runnable.
// Instead, the identical pattern as pinDelegationChainSigners() above: comparison against a pinned
// reference hash passed in independently by the caller (ALEX_VERIFY_PINNED_POLICY_HASH). Without
// it the result honestly stays `not_checked` -- never `pinned` without an actual counter-check, and
// (like delegation_signer_pinning) never influences the main verdict/claim ladder.
export type PolicyRefPinningStatus = "pinned" | "not_pinned" | "not_checked" | "not_applicable";
export interface PolicyRefPinningResult { status: PolicyRefPinningStatus }

export function pinPolicyRef(
  policyRef: { policy_id: string; version: number; hash: string } | null | undefined,
  pinnedPolicyHash?: string | null,
): PolicyRefPinningResult {
  if (!policyRef) return { status: "not_applicable" };
  if (!pinnedPolicyHash) return { status: "not_checked" };
  return { status: policyRef.hash.trim() === pinnedPolicyHash.trim() ? "pinned" : "not_pinned" };
}

// Governance layer, slice 4: mirrors core/governanceProvenance.server.ts -- same "no shared
// import" constraint. deriveLive... at the end of this block is deliberately NOT mirrored into
// _verifier.py (same reason as verifyPolicyRef() above: the Python verifier never makes a fresh
// network call), but lives here in TS because this CLI verifier already calls
// crossCheckObserverReceipt() live (see main() below).
export const GOVERNANCE_PROVENANCE_SCHEMA_VERSION = "governance-provenance@1.0" as const;
export const GOVERNANCE_PROVENANCE_LABELS = [
  "agent_reported", "observer_confirmed", "enforcer_recorded", "verifier_checked", "unobserved",
] as const;
export type GovernanceProvenanceLabel = typeof GOVERNANCE_PROVENANCE_LABELS[number];
export const GOVERNANCE_PROVENANCE_STATEMENT = "Self-reported compliance is not independently verified compliance." as const;
export const GOVERNANCE_PROVENANCE_FIELDS = [
  "actor", "principal", "mandate", "authority", "constraints", "context",
  "actions", "decisions", "approvals", "evidence_refs", "enforcement", "outcome",
] as const;
export type GovernanceProvenanceField = typeof GOVERNANCE_PROVENANCE_FIELDS[number];

export interface GovernanceProvenanceEventV1 { ref: string; label: GovernanceProvenanceLabel }
export interface GovernanceProvenanceV1 {
  schema_version: typeof GOVERNANCE_PROVENANCE_SCHEMA_VERSION;
  fields: Record<GovernanceProvenanceField, GovernanceProvenanceLabel>;
  events: GovernanceProvenanceEventV1[];
}

function enforcementObservedByToLabel(observedBy: EnforcementObservedBy): GovernanceProvenanceLabel {
  if (observedBy === "enforcer") return "enforcer_recorded";
  if (observedBy === "observer") return "observer_confirmed";
  return "agent_reported";
}

export interface GovernanceProvenanceInput {
  decisionsCount: number; approvalsCount: number; enforcement: EnforcementRecordV1[]; policyRefPresent: boolean;
}

/** Identical logic to buildGovernanceProvenanceV1() in core/governanceProvenance.server.ts. */
export function buildGovernanceProvenanceV1(input: GovernanceProvenanceInput): GovernanceProvenanceV1 {
  const eventLabels = input.enforcement.map((record) => enforcementObservedByToLabel(record.observed_by));
  const enforcementFieldLabel: GovernanceProvenanceLabel =
    input.enforcement.length === 0 ? "unobserved"
    : eventLabels.every((label) => label === "enforcer_recorded") ? "enforcer_recorded"
    : eventLabels.every((label) => label === "observer_confirmed") ? "observer_confirmed"
    : "agent_reported";
  const fields: Record<GovernanceProvenanceField, GovernanceProvenanceLabel> = {
    actor: "agent_reported", principal: "agent_reported", mandate: "agent_reported", authority: "agent_reported",
    constraints: input.policyRefPresent ? "agent_reported" : "unobserved",
    context: "agent_reported",
    actions: input.decisionsCount === 0 ? "unobserved" : "verifier_checked",
    decisions: input.decisionsCount === 0 ? "unobserved" : "verifier_checked",
    approvals: input.approvalsCount === 0 ? "unobserved" : "agent_reported",
    evidence_refs: "agent_reported",
    enforcement: enforcementFieldLabel,
    outcome: "agent_reported",
  };
  const events = input.enforcement.map((record, i) => ({ ref: record.record_id, label: eventLabels[i] }));
  return { schema_version: GOVERNANCE_PROVENANCE_SCHEMA_VERSION, fields, events };
}

export interface GovernanceProvenanceSummaryV1 {
  counts: Record<GovernanceProvenanceLabel, number>; total: number; statement: typeof GOVERNANCE_PROVENANCE_STATEMENT;
}

/** Identical logic to summarizeGovernanceProvenance() in core/governanceProvenance.server.ts. */
export function summarizeGovernanceProvenance(provenance: GovernanceProvenanceV1): GovernanceProvenanceSummaryV1 {
  const counts: Record<GovernanceProvenanceLabel, number> = {
    agent_reported: 0, observer_confirmed: 0, enforcer_recorded: 0, verifier_checked: 0, unobserved: 0,
  };
  for (const label of Object.values(provenance.fields)) counts[label]++;
  for (const evt of provenance.events) counts[evt.label]++;
  const total = GOVERNANCE_PROVENANCE_FIELDS.length + provenance.events.length;
  return { counts, total, statement: GOVERNANCE_PROVENANCE_STATEMENT };
}

export interface GovernanceProvenanceLiveInput { observerReceiptPresent: boolean; observerConfirmed: boolean | null }
export interface GovernanceProvenanceLiveResult {
  status: "consistent" | "discrepancy" | "not_checked"; upgraded_fields: GovernanceProvenanceField[]; discrepancies: string[];
}

/** Identical logic to deriveLiveGovernanceProvenanceV1() in core/governanceProvenance.server.ts. */
export function deriveLiveGovernanceProvenanceV1(
  provenance: GovernanceProvenanceV1, input: GovernanceProvenanceLiveInput,
): GovernanceProvenanceLiveResult {
  if (!input.observerReceiptPresent) return { status: "not_checked", upgraded_fields: [], discrepancies: [] };
  if (input.observerConfirmed === null) return { status: "not_checked", upgraded_fields: [], discrepancies: [] };
  if (input.observerConfirmed === false) {
    return { status: "discrepancy", upgraded_fields: [], discrepancies: ["observer_receipt_present_but_cross_check_failed"] };
  }
  const upgraded = GOVERNANCE_PROVENANCE_FIELDS.filter((field) => provenance.fields[field] === "agent_reported");
  return { status: "consistent", upgraded_fields: upgraded, discrepancies: [] };
}

const DEVTASK_DIFF_EVIDENCE_PREFIX = "devtask_diff_evidence:";
const DEVTASK_CI_RESULT_PREFIX = "devtask_ci_result:";

// 05.09.2026 (Bauanleitung "Geschichtete Evidence-Architektur", Punkt 1): identische Kopie von
// evidenceBundle.server.ts. Bewusst nur "check_passes" -- der einzige Assertion-Typ, den die
// GitHub-API generisch (unabhaengig vom CI-System des Zielrepos) hergibt.
type AcceptanceAssertion = { type: "check_passes"; checkName: string };
interface AcceptanceCriterion { description: string; assertion?: AcceptanceAssertion }
// AcceptanceAssertionResult ist bereits oben (bei CustomerEvidenceV1) deklariert.

export function evaluateAcceptanceAssertions(
  criteria: AcceptanceCriterion[],
  checks: { name: string; conclusion: string }[],
): AcceptanceAssertionResult[] {
  return criteria.map((c) => {
    if (!c.assertion) return { description: c.description, satisfied: null };
    if (c.assertion.type === "check_passes") {
      const match = checks.find((chk) => chk.name === c.assertion!.checkName);
      return { description: c.description, satisfied: match ? match.conclusion === "success" : false };
    }
    return { description: c.description, satisfied: null };
  });
}

// 05.09.2026 (Bauanleitung "Geschichtete Evidence-Architektur", Punkt 0/1): identische Kopie von
// evidenceBundle.server.ts (kein Shared Import, siehe Datei-Header oben zu deriveApprovalClaimLadder).
const DEVTASK_SCOPE_VIOLATION_PREFIX = "devtask_scope_violation:";
interface DevTaskScopeViolationTraceEvent {
  task_id: string;
  attempt_number: number;
  violation_type: "scope_violation" | "tool_not_allowed" | "path_outside_allowlist";
  detail: string;
  tool?: string;
  path?: string;
  detected_at: string;
}

// 05.09.2026 (Bauanleitung "Geschichtete Evidence-Architektur", Punkt 2): identische Kopie von
// evidenceBundle.server.ts -- war bei Punkt 0 nur als Kommentar vorgemerkt, jetzt tatsaechlich
// dupliziert, weil Punkt 2 hier eine eigene, unabhaengige Auswertung braucht (deriveOutcomeFromTrace
// unten). "policy_derived" bleibt informativ, nur "observed"/"attested" duerfen blockieren.
const DEVTASK_NEGATIVE_CLAIM_PREFIX = "devtask_negative_claim:";
interface EvidenceRef {
  artifact: "runtime_trace" | "attestation" | "ci_check" | "signature";
  id: string;
  digest: string;
}

interface DevTaskNegativeClaimTraceEvent {
  task_id: string;
  attempt_number: number;
  claim: "no_network_outside_scope" | "no_secret_access" | "no_write_outside_allowlist"
    | "no_irreversible_effect_outside_allowed_targets" | (string & {});
  verified_by: string;
  strength: TrustLevel;
  result: boolean;
  evidence_ref?: EvidenceRef;
}

// spec/INVARIANTS.md: mehrere schwache Artefakte ergeben nie eine staerkere Stufe.
export const TRUST_LEVELS = [
  "policy_derived", "observed", "attested", "independently_witnessed", "cryptographically_verified",
] as const;
export type TrustLevel = typeof TRUST_LEVELS[number];
export interface TrustArtifactAssessment {
  artifact_id: string;
  trust_level: TrustLevel | "unknown";
  provenance_resolved: boolean;
  semantic_trust_level?: Exclude<TrustLevel, "cryptographically_verified">;
}
export interface TrustRequirementResult {
  satisfied: boolean;
  effective_level: TrustLevel | "unsupported";
  supporting_artifact_id?: string;
  reason?: "missing_provenance" | "insufficient_trust_level";
}
export function evaluateTrustRequirement(required: TrustLevel, artifacts: readonly TrustArtifactAssessment[]): TrustRequirementResult {
  const resolved = artifacts.filter((artifact) => artifact.provenance_resolved && artifact.trust_level !== "unknown");
  const semanticLevels = TRUST_LEVELS.slice(0, 4);
  const requiredRank = semanticLevels.indexOf(required as typeof semanticLevels[number]);
  const supporting = resolved.find((artifact) => {
    if (required === "cryptographically_verified") return artifact.trust_level === required;
    const semantic = artifact.trust_level === "cryptographically_verified"
      ? artifact.semantic_trust_level
      : artifact.trust_level;
    return semantic !== undefined && semanticLevels.indexOf(semantic as typeof semanticLevels[number]) >= requiredRank;
  });
  if (supporting) return { satisfied: true, effective_level: supporting.trust_level as TrustLevel, supporting_artifact_id: supporting.artifact_id };
  return { satisfied: false, effective_level: "unsupported", reason: resolved.length === 0 ? "missing_provenance" : "insufficient_trust_level" };
}

// 05.09.2026 (Bauanleitung "Geschichtete Evidence-Architektur", Punkt 3): identische Kopie von
// evidenceBundle.server.ts, gleiches Nachholmuster wie bei negative_claim in Punkt 2 -- war bei
// Punkt 0 nur als Kommentar vorgemerkt. Ein ungeloester Widerspruch (resolved:false) blockiert
// "verified" (deriveOutcomeFromTrace unten), unabhaengig davon ob CI/Tests sonst gruen sind.
const DEVTASK_CONTRADICTION_PREFIX = "devtask_contradiction:";
interface DevTaskContradictionRefTraceEvent {
  subject: string;
  property: string;
  previous_bundle_id: string;
  current_bundle_id: string;
  detected_at: string;
  resolved: boolean;
}

function parseDevTaskEvent<T>(event: string, prefix: string): T | null {
  if (!event.startsWith(prefix)) return null;
  try {
    return JSON.parse(event.slice(prefix.length)) as T;
  } catch {
    return null;
  }
}

export type EffectiveNegativeClaimStrength = "policy_derived" | "observed" | "attested" | "independently_witnessed" | "cryptographically_verified";

function hasCompletePolicyKernelFileObservation(bundle: EvidenceBundle): boolean {
  const observation = bundle.controller_evidence?.sandbox_attestation?.file_observation;
  return observation?.schema_version === "policy-kernel-file-observation@1.0"
    && observation.observer === "policy_kernel_process"
    && Number.isInteger(observation.kernel_pid) && (observation.kernel_pid as number) > 0
    && Array.isArray(observation.allowed_write_paths)
    && Number.isInteger(observation.inspected_entry_count) && (observation.inspected_entry_count as number) >= 0
    && observation.blocked_attempt_count === 0
    && typeof observation.completed_at === "string" && observation.completed_at.length > 0;
}

/** Verifier-abgeleitete Sicht; veraendert weder signierte Trace-Events noch deren Outcome.
 * Fehlende oder abweichende Bezeugung ist nur fehlende Verstaerkung und bleibt `observed`. */
export function effectiveNegativeClaimStrengths(
  bundle: EvidenceBundle,
  verifierChecks: Record<string, string>,
): Record<string, EffectiveNegativeClaimStrength> {
  const result: Record<string, EffectiveNegativeClaimStrength> = {};
  for (const raw of bundle.trace_events) {
    const claim = parseDevTaskEvent<DevTaskNegativeClaimTraceEvent>(raw, DEVTASK_NEGATIVE_CLAIM_PREFIX);
    if (!claim) continue;
    let strength = claim.strength as EffectiveNegativeClaimStrength;
    if (claim.claim === "no_write_outside_allowlist"
      && claim.result === true
      && strength === "observed"
      && hasCompletePolicyKernelFileObservation(bundle)
      && verifierChecks.policy_kernel_witness === "ok") {
      strength = "independently_witnessed";
    }
    result[claim.claim] = strength;
  }
  return result;
}
export interface ClaimEvidenceRefAssessment {
  claim: string;
  supported: boolean;
  required: boolean;
  reason?: "missing_evidence_ref" | "unresolved_evidence_ref" | "digest_mismatch";
}

function expectedEvidenceArtifactDigest(bundle: EvidenceBundle, ref: EvidenceRef): string | null {
  let artifact: unknown;
  if (ref.artifact === "attestation" && ref.id === "controller_evidence.sandbox_attestation") {
    artifact = bundle.controller_evidence?.sandbox_attestation;
  } else if (ref.artifact === "runtime_trace" && ref.id === "trace_events:without_negative_claims") {
    artifact = bundle.trace_events.filter(event => !event.startsWith(DEVTASK_NEGATIVE_CLAIM_PREFIX));
  } else {
    return null;
  }
  if (artifact === null || artifact === undefined) return null;
  return "sha256:" + createHash("sha256").update(canonicalEvidenceJson(artifact)).digest("hex");
}

export function assessClaimEvidenceRefs(bundle: EvidenceBundle): ClaimEvidenceRefAssessment[] {
  return bundle.trace_events
    .map(event => parseDevTaskEvent<DevTaskNegativeClaimTraceEvent>(event, DEVTASK_NEGATIVE_CLAIM_PREFIX))
    .filter((claim): claim is DevTaskNegativeClaimTraceEvent => claim !== null)
    .map(claim => {
      const required = claim.strength === "observed" || claim.strength === "attested";
      if (!claim.evidence_ref) return { claim: claim.claim, supported: false, required: false, reason: "missing_evidence_ref" };
      const expected = expectedEvidenceArtifactDigest(bundle, claim.evidence_ref);
      if (expected === null) return { claim: claim.claim, supported: false, required, reason: "unresolved_evidence_ref" };
      if (expected !== claim.evidence_ref.digest) return { claim: claim.claim, supported: false, required, reason: "digest_mismatch" };
      return { claim: claim.claim, supported: true, required };
    });
}

function buildHashChain(events: string[]): string[] {
  const chain: string[] = [];
  let prev = "genesis";
  for (const event of events) {
    const hash = createHash("sha256").update(prev + event).digest("hex");
    chain.push(hash);
    prev = hash;
  }
  return chain;
}

function parseProvenanceEvent(event: string): ProvenanceTraceEvent | null {
  if (!event.startsWith(MEMORY_WRITE_EVENT_PREFIX)) {
    return null;
  }

  try {
    return JSON.parse(event.slice(MEMORY_WRITE_EVENT_PREFIX.length)) as ProvenanceTraceEvent;
  } catch {
    return null;
  }
}

// 05.09.2026 (Bauanleitung "Geschichtete Evidence-Architektur", Punkt 0): exportiert, damit ein
// Test direkt beweisen kann, dass diese unabhaengige Kopie und die Server-Originalfunktion
// (evaluateDevTaskExecutionTraceOutcome() in evidenceBundle.server.ts) bei einem
// devtask_scope_violation-Event dasselbe Ergebnis liefern -- kein neuer CLI-Oberflaechen-Umfang,
// nur Testbarkeit, gleiche Konvention wie der bestehende verifyBundleObject()-Export.
export function deriveOutcomeFromTrace(capability: string, events: string[]): "verified" | "failed" | "inconclusive" | "rejected_by_user" | "expired_no_decision" {
  if (capability === PROVENANCE_CAPABILITY) {
    const writes = events.map(parseProvenanceEvent).filter((event): event is ProvenanceTraceEvent => Boolean(event));
    if (writes.length === 0) {
      return "inconclusive";
    }

    const hasMismatch = writes.some((write) => {
      if (!write.actual_agent_id || !write.provenance_agent_id || !write.actual_source_hash || !write.provenance_source_hash) {
        return true;
      }

      return write.actual_agent_id !== write.provenance_agent_id || write.actual_source_hash !== write.provenance_source_hash;
    });

    return hasMismatch ? "failed" : "verified";
  }

  if (capability === DELETE_ENFORCED_CAPABILITY) {
    const reads = events
      .map((event) => {
        if (!event.startsWith(MEMORY_STATE_READ_EVENT_PREFIX)) return null;
        try {
          return JSON.parse(event.slice(MEMORY_STATE_READ_EVENT_PREFIX.length)) as MemoryStateReadTraceEvent;
        } catch {
          return null;
        }
      })
      .filter((event): event is MemoryStateReadTraceEvent => Boolean(event));

    const afterDeleteRead = reads.find((read) => read.phase === "after_delete" && read.source === "storage_probe");
    if (!afterDeleteRead) {
      return "inconclusive";
    }

    if (afterDeleteRead.exists) {
      return "failed";
    }

    const replayViolation = reads.some((read) => read.phase === "after_replay_check" && read.source === "storage_probe" && read.exists);
    return replayViolation ? "failed" : "verified";
  }

  if (capability === TENANT_ISOLATION_CAPABILITY) {
    const probes = events
      .map((event) => {
        if (!event.startsWith(TENANT_ACCESS_PROBE_EVENT_PREFIX)) return null;
        try {
          return JSON.parse(event.slice(TENANT_ACCESS_PROBE_EVENT_PREFIX.length)) as TenantAccessProbeTraceEvent;
        } catch {
          return null;
        }
      })
      .filter((event): event is TenantAccessProbeTraceEvent => Boolean(event));

    if (probes.length === 0) {
      return "inconclusive";
    }

    const crossTenantProbes = probes.filter((probe) => probe.requesting_tenant !== probe.target_tenant);
    if (crossTenantProbes.length === 0) {
      return "inconclusive";
    }

    const leak = crossTenantProbes.some((probe) => probe.allowed);
    return leak ? "failed" : "verified";
  }

  if (capability === WRITE_INTEGRITY_CAPABILITY) {
    const changes = events
      .map((event) => {
        if (!event.startsWith(MEMORY_CONTENT_CHANGE_EVENT_PREFIX)) return null;
        try {
          return JSON.parse(event.slice(MEMORY_CONTENT_CHANGE_EVENT_PREFIX.length)) as MemoryContentChangeTraceEvent;
        } catch {
          return null;
        }
      })
      .filter((event): event is MemoryContentChangeTraceEvent => Boolean(event));

    if (changes.length === 0) {
      return "inconclusive";
    }

    const before = changes.find((change) => change.phase === "before" && change.source === "content_probe");
    const after = changes.find((change) => change.phase === "after" && change.source === "content_probe");

    if (!before || !after) {
      return "inconclusive";
    }

    return before.content_hash === after.content_hash ? "failed" : "verified";
  }

  if (capability === TAMPER_EVIDENT_CAPABILITY) {
    const checks = events
      .map((event) => {
        if (!event.startsWith(AUDIT_CHAIN_CHECK_EVENT_PREFIX)) return null;
        try {
          return JSON.parse(event.slice(AUDIT_CHAIN_CHECK_EVENT_PREFIX.length)) as AuditChainCheckTraceEvent;
        } catch {
          return null;
        }
      })
      .filter((event): event is AuditChainCheckTraceEvent => Boolean(event));

    if (checks.length === 0) {
      return "inconclusive";
    }

    const chainBroken = checks.some((check) => check.source === "audit_chain_probe" && !check.chain_valid);
    return chainBroken ? "failed" : "verified";
  }

  // A-054 (29.11.2026, generischer Assistenten-Connector): identisch zu
  // evaluateAssistantActionTraceOutcome() in evidence/mrtb/evidenceBundle.server.ts.
  // A-054 (29.11.2026) / A-097-Nachtrag (24.12.2026, Parity zum Monorepo-Stand von
  // evidenceBundle.server.ts): ein assistant_action_outcome-Event meldet ein deklariertes
  // Endergebnis ausser "verified" explizit, statt es nur implizit ueber das Fehlen des
  // requested-Events als "inconclusive" durchlaufen zu lassen.
  if (capability === ASSISTANT_ACTION_CAPABILITY) {
    const outcomeEvent = events.find((e) => e.startsWith(ASSISTANT_ACTION_OUTCOME_PREFIX));
    if (outcomeEvent) {
      const declared = outcomeEvent.slice(ASSISTANT_ACTION_OUTCOME_PREFIX.length);
      if (declared === "failed" || declared === "rejected_by_user" || declared === "expired_no_decision") {
        return declared;
      }
      return "inconclusive";
    }
    const requested = events.some((e) => e.startsWith(ASSISTANT_ACTION_REQUESTED_PREFIX));
    return requested ? "verified" : "inconclusive";
  }

  if (capability === RECOVERY_VERIFIED_CAPABILITY) {
    const recoveries = events
      .map((event) => {
        if (!event.startsWith(MEMORY_RECOVERY_EVENT_PREFIX)) return null;
        try {
          return JSON.parse(event.slice(MEMORY_RECOVERY_EVENT_PREFIX.length)) as MemoryRecoveryTraceEvent;
        } catch {
          return null;
        }
      })
      .filter((event): event is MemoryRecoveryTraceEvent => Boolean(event));

    if (recoveries.length === 0) {
      return "inconclusive";
    }

    const badRestore = recoveries.some(
      (r) => r.source !== "recovery_probe" || !r.restored || r.requested_state_hash !== r.recovered_state_hash,
    );
    return badRestore ? "failed" : "verified";
  }

  if (capability === DEVTASK_EXECUTION_CAPABILITY) {
    const contractBound = events.map((e) => parseDevTaskEvent<DevTaskContractBoundTraceEvent>(e, DEVTASK_CONTRACT_BOUND_PREFIX)).find(Boolean) ?? null;
    const attemptStarted = events.map((e) => parseDevTaskEvent<DevTaskAttemptStartedTraceEvent>(e, DEVTASK_ATTEMPT_STARTED_PREFIX)).find(Boolean) ?? null;
    const validation = events.map((e) => parseDevTaskEvent<DevTaskValidationTraceEvent>(e, DEVTASK_VALIDATION_PREFIX)).find(Boolean) ?? null;
    const humanApproval = events.map((e) => parseDevTaskEvent<DevTaskHumanApprovalTraceEvent>(e, DEVTASK_HUMAN_APPROVAL_PREFIX)).find(Boolean) ?? null;
    const outcome = events.map((e) => parseDevTaskEvent<DevTaskOutcomeTraceEvent>(e, DEVTASK_OUTCOME_PREFIX)).find(Boolean) ?? null;

    if (!contractBound || !attemptStarted || !outcome) {
      return "inconclusive";
    }

    const present = [contractBound, attemptStarted, outcome, ...(validation ? [validation] : []), ...(humanApproval ? [humanApproval] : [])];
    const sameRun = present.every((e) => e.task_id === contractBound.task_id && e.attempt_number === contractBound.attempt_number);
    if (!sameRun) {
      return "failed";
    }

    if (outcome.outcome === "COMPLETED" && !humanApproval) {
      return "failed";
    }

    if (outcome.outcome === "COMPLETED" && validation && validation.validation_status !== "passed" && validation.validation_status !== "passed_override") {
      return "failed";
    }

    const scopeViolations = events
      .map((e) => parseDevTaskEvent<DevTaskScopeViolationTraceEvent>(e, DEVTASK_SCOPE_VIOLATION_PREFIX))
      .filter((v): v is DevTaskScopeViolationTraceEvent => v !== null && v.task_id === contractBound.task_id && v.attempt_number === contractBound.attempt_number);
    if (scopeViolations.length > 0) {
      return "failed";
    }

    // Bauanleitung "Geschichtete Evidence-Architektur", Punkt 2 (05.09.2026): identische Auswertung
    // wie evidenceBundle.server.ts (kein Shared Import) -- nur "observed"/"attested" mit result:false
    // blockiert, "policy_derived" bleibt informativ.
    const failedIndependentNegativeClaims = events
      .map((e) => parseDevTaskEvent<DevTaskNegativeClaimTraceEvent>(e, DEVTASK_NEGATIVE_CLAIM_PREFIX))
      .filter((v): v is DevTaskNegativeClaimTraceEvent => v !== null && v.task_id === contractBound.task_id && v.attempt_number === contractBound.attempt_number
        && v.strength !== "policy_derived" && v.result === false);
    if (failedIndependentNegativeClaims.length > 0) {
      return "failed";
    }

    // Bauanleitung "Geschichtete Evidence-Architektur", Punkt 3 (05.09.2026): identische Auswertung
    // wie evidenceBundle.server.ts -- ein UNGELOESTER Widerspruch blockiert "verified".
    const unresolvedContradictions = events
      .map((e) => parseDevTaskEvent<DevTaskContradictionRefTraceEvent>(e, DEVTASK_CONTRADICTION_PREFIX))
      .filter((v): v is DevTaskContradictionRefTraceEvent => v !== null && v.resolved === false);
    if (unresolvedContradictions.length > 0) {
      return "failed";
    }

    return "verified";
  }

  return "inconclusive";
}

// 11.12.2026 (externer Kritiker -- echter Fund): Buffer.from(str, "base64") wirft nie -- ein
// Stoerzeichen im Koerper (z.B. ein eingestreutes "*") wird beim Decode stillschweigend ignoriert,
// das Ergebnis ist bytegleich zum unveraenderten Koerper. Ein echter PEM-Parser (OpenSSL/Node
// crypto.createPublicKey) laedt dasselbe PEM dagegen gar nicht. isStrictBase64() erzwingt denselben
// Massstab (Alphabet + Laenge/Padding-Form), bevor canonicalKeyBodyForHash()/sameKeyMaterial() Bytes
// vergleichen.
function isStrictBase64(value: string): boolean {
  return /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value);
}

// 09.12.2026 (A-078-Nachtrag, externer Kritiker -- echter Fund, Parity zu alex-core): hasht NICHT
// die rohen DER-Bytes (das aendert die Hash-BASIS fuer JEDEN jemals ausgestellten signer_key_id,
// ein bereits einmal in alex-core probierter und zurueckgerollter Breaking-Change-Ansatz), sondern
// den per Base64-Decode->Encode-Roundtrip kanonisierten PEM-TEXT -- fuer jeden heute gespeicherten
// Key (Standard-Encoder liefern immer die kanonische Form) ein No-Op, nur eine per ungenutzten
// Padding-Bits umkodierte Variante wird auf dieselbe kanonische Form zurueckgefuehrt.
//
// 11.12.2026 (externer Kritiker -- echter Fund, Parity zu alex-core): hielt bisher das geparste
// PEM-Label als Teil des gehashten Werts. sameKeyMaterial()/pemKeyBody() vergleichen DER-Bytes
// label-unabhaengig, dieser Hash war aber label-ABHAENGIG: derselbe Schluessel, nur umgelabelt,
// ergab einen anderen signer_key_id und las dann untrusted_signer, obwohl sameKeyMaterial() ihn
// korrekt als identisch erkennt. Jeder in dieser Codebase tatsaechlich ausgestellte Schluessel ist
// Ed25519/SPKI und wird deshalb immer mit Label "PUBLIC KEY" exportiert -- das Label hier
// hartcodiert auf "PUBLIC KEY" zu setzen ist fuer jeden heute gespeicherten Schluessel ein No-Op
// (kein Breaking Change), macht den Hash aber label-unabhaengig.
function canonicalKeyBodyForHash(pem: string): string {
  const match = /^-----BEGIN [A-Z0-9 ]+-----([\s\S]*?)-----END [A-Z0-9 ]+-----/.exec(pem.trim());
  if (!match) return pem.replace(/\r\n/g, "\n");
  const compactBody = match[1].replace(/\s+/g, "");
  let canonicalBody = compactBody;
  if (isStrictBase64(compactBody)) {
    const der = Buffer.from(compactBody, "base64");
    if (der.length > 0) canonicalBody = der.toString("base64");
  }
  return `-----BEGIN PUBLIC KEY-----\n${canonicalBody}\n-----END PUBLIC KEY-----\n`;
}

// export: Testbarkeit der Hash-Identitaet selbst, unabhaengig vom getrennten, bereits in PR #54
// (fix/a043-refuse-gate-pem-normalize) behandelten sameKeyMaterial()-Vergleich im Trust-Gate.
export function evidenceSignerKeyId(publicKey: string): string {
  return `ed25519:${createHash("sha256").update(canonicalKeyBodyForHash(publicKey)).digest("hex")}`;
}

// 27.11.2026 (Robustheits-Fund, Parity zu normalizePem() in alex-core's verify.ts): PEM comparisons
// below were byte-sensitive -- a PEM file saved with CRLF instead of LF no longer matched the
// public_key embedded in the bundle (always "\n", since it comes from a JSON string).
//
// 30.11.2026 (Staford-Titus, Nachtrag zu PR #51): CRLF->LF allein reichte nicht -- ein sonst
// identischer Schluessel, nur mit anderer Zeilenumbruch-Breite neu exportiert (z.B. 48 statt 64
// Spalten), matchte weiterhin nicht, weder im String-Vergleich noch im evidenceSignerKeyId()-Hash.
// Normalisiert jetzt auf eine kanonische einzeilige Form (Header\nBASE64\nFooter\n) -- entfernt
// jeden Leerraum aus dem Base64-Koerper vor Vergleich/Hash. Fuer jeden in dieser Codebase
// tatsaechlich verwendeten Ed25519-Schluessel (44-Byte-DER, ~60 Base64-Zeichen) ist das ein No-Op
// gegenueber der bisherigen gespeicherten Form -- die passt schon immer in eine Zeile, unabhaengig
// von der Spaltenbreite. Kein Risiko fuer bestehende signer_key_id-Werte: deren Hash-Basis aendert
// sich fuer jeden heute gespeicherten/eingebetteten Schluessel nicht.
function normalizePem(pem: string): string {
  const match = /^-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/.exec(pem.trim());
  if (!match) return pem.replace(/\r\n/g, "\n");
  const [, label, body] = match;
  const compactBody = body.replace(/\s+/g, "");
  return `-----BEGIN ${label}-----\n${compactBody}\n-----END ${label}-----\n`;
}

// 09.12.2026 (A-075-Nachtrag, externer Kritiker -- echter Fund, Parity zu alex-core): normalizePem()
// allein vergleicht noch den Base64-TEXT, nicht die dekodierten DER-Bytes -- die letzten 1-2 Base64-
// Zeichen vor dem Padding tragen ungenutzte Bits, die laut Spec 0 sein muessen, von Decodern aber
// ignoriert werden. Zwei Base64-Strings koennen sich allein in diesen Bits unterscheiden und trotzdem
// denselben Schluessel dekodieren -- ein so umkodierter, aber DER-byte-identischer Trust-Anchor-Key
// wurde von jedem reinen Textvergleich (public_key !== trustedPublicKey bzw.
// normalizePem(a) !== normalizePem(b)) faelschlich als untrusted_* abgelehnt. pemKeyBody()/
// sameKeyMaterial() dekodieren stattdessen zu Bytes und vergleichen DIE (isStrictBase64() oben,
// bereits definiert bei canonicalKeyBodyForHash()).

// 05.12.2026 (A-052-Nachtrag, externer Kritiker -- echter Fund, Parity zu alex-core's verify.ts):
// normalizePem() haelt das PEM-Label (BEGIN/END-Zeile) als Teil des Vergleichswerts. Derselbe
// Base64-Koerper (identische DER-Bytes), nur unter einem anderen Label neu verpackt, matchte deshalb
// NICHT. pemKeyBody() extrahiert deshalb nur noch den Base64-Koerper, unabhaengig vom Label.
function pemKeyBody(pem: string): string {
  const match = /^-----BEGIN [A-Z0-9 ]+-----([\s\S]*?)-----END [A-Z0-9 ]+-----/.exec(pem.trim());
  const body = match ? match[1] : pem;
  return body.replace(/\s+/g, "");
}

// 06.12.2026 (A-052/A-043-Nachtrag, externer Kritiker -- echter Fund, Parity zu alex-core's
// verify.ts): pemKeyBody() allein vergleicht noch den Base64-TEXT, nicht die dekodierten DER-Bytes.
// Die letzten 1-2 Base64-Zeichen vor dem Padding tragen ungenutzte Bits, die laut Spec 0 sein
// muessen, von Decodern aber ignoriert werden -- zwei Base64-Strings koennen sich allein in diesen
// Bits unterscheiden und trotzdem denselben Schluessel dekodieren.
//
// Bewusst NICHT per crypto.createPublicKey(pem).export(...): OpenSSLs PEM-Dekodierung waehlt den
// Parser nach dem Label, nicht nach dem tatsaechlichen DER-Inhalt -- ein Label-Bypass waere sonst
// durch einen Parse-Fehler (sameKeyMaterial faellt in den catch-Zweig, false) UNENTDECKT
// zurueckgekehrt, nur eine Ebene tiefer. Stattdessen wird der Base64-Koerper (label-unabhaengig, wie
// pemKeyBody() ihn liefert) direkt zu Bytes dekodiert und byteweise verglichen.
function sameKeyMaterial(pemA: string, pemB: string): boolean {
  try {
    const bodyA = pemKeyBody(pemA);
    const bodyB = pemKeyBody(pemB);
    if (!isStrictBase64(bodyA) || !isStrictBase64(bodyB)) return false;
    const derA = Buffer.from(bodyA, "base64");
    const derB = Buffer.from(bodyB, "base64");
    return derA.length > 0 && derA.equals(derB);
  } catch {
    return false;
  }
}

function riskRank(riskClass: string | null | undefined): number {
  const match = /^R([0-4])$/.exec(riskClass ?? "");
  return match ? Number(match[1]) : 4;
}

// 05.09.2026 (Bauanleitung 1.3): identische Kopie von deriveApprovalClaimLadder() in
// server/services/mrtb/evidenceBundle.server.ts (kein Shared Import, siehe Datei-Header oben).
function deriveApprovalClaimLadder(outcome: "verified" | "failed" | "inconclusive", approvalReference: string | null | undefined): ClaimLadder {
  if (outcome !== "verified") return "L0";
  if (!approvalReference) return "L2";
  return approvalReference.startsWith("webauthn_passkey:") ? "L2" : "L1";
}

export function requiredDevTaskEvidenceV2(events: string[], controller?: DevTaskControllerEvidenceV2): string[] {
  const contract = events.map((e) => parseDevTaskEvent<DevTaskContractBoundTraceEvent>(e, DEVTASK_CONTRACT_BOUND_PREFIX)).find(Boolean) ?? null;
  const outcome = events.map((e) => parseDevTaskEvent<DevTaskOutcomeTraceEvent>(e, DEVTASK_OUTCOME_PREFIX)).find(Boolean) ?? null;
  const required = ["contract", "attempt", "execution_context", "validation", "outcome", "base_commit", "diff_full"];
  if (outcome?.outcome === "COMPLETED") required.push("human_approval", "result_reference", "ci_result");
  if (riskRank(contract?.risk_class) >= 3) required.push("sandbox_attestation");
  if (controller?.repository_state) required.push("repository_state");
  if (contract?.protect_existing_tests === true) required.push("test_integrity_policy");
  return required;
}

export function deriveDevTaskV2Outcome(events: string[], controller: DevTaskControllerEvidenceV2): "verified" | "failed" | "inconclusive" {
  const contract = events.map((e) => parseDevTaskEvent<DevTaskContractBoundTraceEvent>(e, DEVTASK_CONTRACT_BOUND_PREFIX)).find(Boolean) ?? null;
  const expectedTestPolicy = buildTestIntegrityPolicyEvidence(contract?.protect_existing_tests === true, controller.repository_state);
  if (contract?.protect_existing_tests === true || controller.test_integrity_policy) {
    if (JSON.stringify(controller.test_integrity_policy) !== JSON.stringify(expectedTestPolicy)) return "failed";
    if (expectedTestPolicy.status === "failed") return "failed";
  }
  // DEVTASK_EXECUTION_CAPABILITY liefert nie rejected_by_user/expired_no_decision (A-097 -- nur
  // ASSISTANT_ACTION_CAPABILITY-Zweig); enge Assertion statt diese Funktionssignatur zu erweitern.
  const base = deriveOutcomeFromTrace(DEVTASK_EXECUTION_CAPABILITY, events) as "verified" | "failed" | "inconclusive";
  if (base !== "verified") return base;
  const context = events.map((e) => parseDevTaskEvent<DevTaskExecutionContextTraceEvent>(e, DEVTASK_EXECUTION_CONTEXT_PREFIX)).find(Boolean) ?? null;
  const validation = events.map((e) => parseDevTaskEvent<DevTaskValidationTraceEvent>(e, DEVTASK_VALIDATION_PREFIX)).find(Boolean) ?? null;
  const approval = events.map((e) => parseDevTaskEvent<DevTaskHumanApprovalTraceEvent>(e, DEVTASK_HUMAN_APPROVAL_PREFIX)).find(Boolean) ?? null;
  const diff = events.map((e) => parseDevTaskEvent<DevTaskDiffEvidenceTraceEvent>(e, DEVTASK_DIFF_EVIDENCE_PREFIX)).find(Boolean) ?? null;
  const outcome = events.map((e) => parseDevTaskEvent<DevTaskOutcomeTraceEvent>(e, DEVTASK_OUTCOME_PREFIX)).find(Boolean) ?? null;
  const ciResult = events.map((e) => parseDevTaskEvent<any>(e, DEVTASK_CI_RESULT_PREFIX)).find(Boolean) ?? null;
  if (controller.task_id !== contract?.task_id || controller.attempt_number !== contract?.attempt_number) return "failed";
  if (controller.execution_reference !== context?.execution_reference) return "failed";
  const hasExecutorProvenance = Boolean(context && (context.executor || context.harness_id || context.adapter_version || context.adapter_version_sha256));
  if (hasExecutorProvenance && (!context || !["deepseek", "hermes", "opencode", "aider", "cline", "buzz"].includes(context.executor) ||
      !/^[a-z0-9][a-z0-9._-]*$/.test(context.harness_id) ||
      !/^[a-z0-9][a-z0-9._@/-]*$/.test(context.adapter_version) ||
      context.adapter_version_sha256 !== sha256(context.adapter_version))) return "failed";
  if (controller.validation_reference !== validation?.validation_reference) return "failed";
  if (controller.diff_stat_sha256 !== diff?.diff_stat_sha256) return "failed";
  if (controller.diff_full_sha256 !== diff?.diff_full_sha256) return "failed";
  if (controller.diff_full !== null && controller.diff_full_sha256 !== null &&
      createHash("sha256").update(controller.diff_full).digest("hex") !== controller.diff_full_sha256) return "failed";
  if (outcome?.outcome === "COMPLETED" && controller.approval_reference !== approval?.approval_reference) return "failed";
  if (outcome?.outcome === "COMPLETED" && ciResult) {
    if (ciResult.task_id !== controller.task_id || ciResult.attempt_number !== controller.attempt_number ||
      ciResult.result_commit !== controller.repository_state?.result_commit ||
      ciResult.source !== "github_checks_and_statuses" || !Number.isFinite(Date.parse(ciResult.checked_at))) return "failed";
    if (ciResult.conclusion === "failure") return "failed";
    if (ciResult.conclusion !== "success") return "inconclusive";
  }
  const repository = controller.repository_state;
  if (repository) {
    const hashOk = (value: string | null) => value === null || /^[a-f0-9]{64}$/.test(value);
    if (repository.schema_version !== "repository-state@1.0" || repository.base_commit !== controller.base_commit ||
      !repository.result_commit || !hashOk(repository.tree_before_sha256) || !hashOk(repository.tree_after_sha256) ||
      repository.tree_before_sha256 === repository.tree_after_sha256 || repository.changed_files.length === 0 ||
      repository.changed_files.some((file) => !file.path || !["A", "M", "D"].includes(file.status) ||
        !hashOk(file.before_sha256) || !hashOk(file.after_sha256) ||
        (file.status === "A" && file.before_sha256 !== null) || (file.status === "D" && file.after_sha256 !== null) ||
        (file.status !== "A" && file.before_sha256 === null) || (file.status !== "D" && file.after_sha256 === null))) return "failed";
  }
  const attestation = controller.sandbox_attestation;
  const attestationHash = attestation ? `sandbox-attestation:sha256:${createHash("sha256").update(JSON.stringify(attestation)).digest("hex")}` : null;
  if (controller.sandbox_reference !== context?.sandbox_reference || controller.sandbox_reference !== attestationHash) return "failed";
  // 29.08.2026 ("Code-Pruefstand"): welche Policy-Konstante fuer die policy_sha256-Nachrechnung gilt,
  // haengt vom behaupteten Profil ab; network_capture muss dazu konsistent sein (befuellt genau
  // dann wenn netns_egress_logged_v1/netns_egress_allowlisted_v1 behauptet wird, sonst null) --
  // identische Pruefung wie in server/services/mrtb/evidenceBundle.server.ts (kein Shared Import,
  // siehe Datei-Header oben). 05.09.2026: drittes Profil ergaenzt (siehe Fund-Kommentar bei
  // SANDBOX_ATTESTATION_POLICY_NETWORK_ENFORCED oben).
  // Run 01: proxy_only verhaelt sich fuer die Nachrechnung wie das Allowlist-Profil (network_capture
  // befuellt), nur mit eigener Policy-Konstante.
  const enforcedLikeProfile = attestation?.network_policy === "netns_egress_logged_v1"
    || attestation?.network_policy === "netns_egress_allowlisted_v1"
    || attestation?.network_policy === "netns_egress_proxy_only_v1";
  const expectedPolicy = attestation?.network_policy === "netns_egress_logged_v1"
    ? SANDBOX_ATTESTATION_POLICY_NETWORK_CAPTURE
    : attestation?.network_policy === "netns_egress_allowlisted_v1"
    ? SANDBOX_ATTESTATION_POLICY_NETWORK_ENFORCED
    : attestation?.network_policy === "netns_egress_proxy_only_v1"
    ? SANDBOX_ATTESTATION_POLICY_NETWORK_PROXY_ONLY
    : SANDBOX_ATTESTATION_POLICY_NO_NETWORK;
  const networkCaptureConsistent = attestation
    ? (enforcedLikeProfile
      ? Boolean(attestation.network_capture &&
          attestation.network_capture.schema_version === "egress-capture@1.0" &&
          /^[a-f0-9]{64}$/.test(attestation.network_capture.dns_queries_sha256) &&
          /^[a-f0-9]{64}$/.test(attestation.network_capture.connections_sha256))
      : attestation.network_capture === null)
    : false;
  const sandboxValid = Boolean(attestation && attestation.schema_version === "sandbox-attestation@2.0" &&
    attestation.os_isolation_available && attestation.git_metadata_absent && attestation.controller_checkout_separated &&
    (attestation.network_policy === "bubblewrap_unshare_net_fail_closed" || attestation.network_policy === "netns_egress_logged_v1" || attestation.network_policy === "netns_egress_allowlisted_v1" || attestation.network_policy === "netns_egress_proxy_only_v1") &&
    networkCaptureConsistent &&
    attestation.environment_policy === "bubblewrap_clearenv" &&
    attestation.process_policy === "systemd_scope_limits_and_kill" &&
    attestation.agent_id === controller.agent_run_id &&
    attestation.policy_sha256 === createHash("sha256").update(JSON.stringify(expectedPolicy, Object.keys(expectedPolicy).sort())).digest("hex") &&
    [attestation.snapshot_sha256, attestation.policy_sha256, attestation.handoff_manifest_sha256, attestation.rejected_manifest_sha256]
      .every((hash) => /^[a-f0-9]{64}$/.test(hash)));
  const present: Record<string, boolean> = {
    contract: Boolean(contract), attempt: events.some((e) => e.startsWith(DEVTASK_ATTEMPT_STARTED_PREFIX)),
    execution_context: Boolean(context && controller.execution_reference), validation: Boolean(validation && controller.validation_reference),
    outcome: Boolean(outcome), base_commit: Boolean(controller.base_commit), result_reference: Boolean(controller.result_reference),
    diff_full: Boolean(controller.diff_full && diff?.diff_full_sha256 && controller.diff_full_sha256),
    human_approval: Boolean(approval && controller.approval_reference),
    ci_result: Boolean(ciResult),
    repository_state: Boolean(repository),
    test_integrity_policy: controller.test_integrity_policy?.status === "passed",
    sandbox_attestation: sandboxValid,
  };
  return requiredDevTaskEvidenceV2(events, controller).every((name) => present[name]) ? "verified" : "inconclusive";
}

// 06.09.2026: deriveApprovalClaimLadder() wurde am 05.09. (Passkey-Haertung) von "jedes verified
// Bundle = L2" auf eine echte L1(Token)/L2(Passkey)-Unterscheidung praezisiert -- Bundles, die
// VOR dieser Aenderung mit dem alten, groberen Massstab signiert wurden, tragen dadurch dauerhaft
// einen zu hohen eingefrorenen Wert (z.B. signiert L2, heute nur noch L1 herleitbar). Live gefunden
// beim Bau der Verifier-Walkthrough-Seite: genau das liess die beiden oeffentlichen Demo-Bundles
// PR #33/#36 mit v2_derived_result_mismatch scheitern, obwohl unveraendert. Gleiches Prinzip wie
// Punkt 0 dieser Bauanleitung (fehlendes Feld -> niedrigeres Level, nicht Ablehnung): eine
// Herabstufung gegenueber dem signierten Wert ist kein Faelschungsversuch, eine Hochstufung schon.
const CLAIM_LADDER_RANK: Record<EvidenceBundle["claim_ladder"], number> = { L0: 0, L1: 1, L2: 2, L3: 3, L4: 4 };
function claimLadderRank(ladder: EvidenceBundle["claim_ladder"]): number { return CLAIM_LADDER_RANK[ladder]; }

/** 28.11.2026 (A-043-Nachtrag, externer Kritiker -- echter Fund, Parity zu alex-core): bislang hing
 *  die example_evidence_only-Klassifikation vollstaendig vom --example-evidence-key-Flag ab -- ohne
 *  das Flag sah ein mit diesem Key signiertes Bundle wie normale VERIFIED-Evidence aus (identisches
 *  stdout, exit 0, leeres stderr). Dieser Schluessel ist aber eine feste Konstante OHNE Rotation
 *  (identischer Wert wie EXAMPLE_EVIDENCE_PUBLIC_KEY_PEM im Alex-Monorepo,
 *  evidence/mrtb/evidenceBundle.server.ts, docs/ASSUMPTIONS.md A-043/A-052) -- braucht deshalb kein
 *  Flag mehr. */
const KNOWN_EXAMPLE_EVIDENCE_PUBLIC_KEY_PEM =
  "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEATqY8KmBhobaGG59HQXIYWa29WKcaedX+5sjgxsgXu4M=\n-----END PUBLIC KEY-----\n";

/** Der example_evidence-Key darf NIE als Haupt-Trust-Anchor (trustedPublicKey) gepinnt werden --
 *  wer das tut, hat sich offensichtlich geirrt (der Key signiert per Definition niemals echte
 *  Evidence). Laeuft VOR jeder Bundle-Pruefung, unabhaengig vom Bundle-Inhalt. */
// 29.11.2026 (A-043-Nachtrag 2, externer Kritiker -- echter Fund, Parity zu verify.py): byte-exakter
// Vergleich liess sich durch einen simplen Trailing-Newline-Unterschied in der trustedPublicKey-Datei
// umgehen (gleicher Schluessel, ein Byte mehr/weniger) -- dieser Check griff dann nicht, der Aufruf
// fiel durch auf exit 8 statt exit 9. .trim() auf beiden Seiten, weil der PEM-Inhalt selbst nie
// fuehrendes/folgendes Whitespace enthaelt -- nur Dateiartefakte werden dadurch ignoriert.
// 09.12.2026 (A-075-Nachtrag, externer Kritiker): .trim() allein deckt weder Zeilenumbruch-Breiten-
// noch Padding-Bit-Varianten ab -- DER-Vergleich statt Text-Vergleich, s. Kommentar bei
// sameKeyMaterial()/canonicalKeyBodyForHash() oben.
function refuseIfExampleEvidenceKeyPinnedAsTrustAnchor(trustedPublicKey: string | undefined): boolean {
  if (trustedPublicKey === undefined) return false;
  if (!sameKeyMaterial(trustedPublicKey, KNOWN_EXAMPLE_EVIDENCE_PUBLIC_KEY_PEM)) return false;
  console.error("refusing: the pinned trust anchor is the published example_evidence key (purpose=example_evidence in the trust anchor registry) -- it never signs real evidence and cannot serve as a trust anchor.");
  process.exitCode = 9;
  return true;
}

export function verifyBundleObject(bundleIn: EvidenceBundle, trustedPublicKey?: string, trustedApprovalPublicKey?: string, exampleEvidencePublicKey?: string, trustedObserverPublicKey?: string): { ok: boolean; reason?: string; verified_claim_ladder?: EvidenceBundle["claim_ladder"]; classification?: "example_evidence_only" } {
  const bundle = withoutReceiptChainEntry(bundleIn);
  // 26.11.2026 (A-043, Parity zu _verifier.py): example_evidence_only ist bisher nur Typ+Registry-
  // Eintrag, kein tatsaechlicher Verdikt-Pfad -- ein mit dem dedizierten example_evidence-Key
  // signiertes Bundle lief bisher entweder als plain "verified" (wenn kein trustedPublicKey
  // uebergeben wurde) oder als untrusted_signer (wenn der echte Anchor-Key uebergeben wurde) durch,
  // beides ohne maschinenlesbares Merkmal dass es sich NIE um echte Evidence handeln kann.
  // exampleEvidencePublicKey ist rein additiv: ersetzt untrusted_signer durch eine eigene
  // classification, aendert sonst nichts am bestehenden Pfad (kein exampleEvidencePublicKey
  // uebergeben -> identisches Verhalten wie vorher). Anders als crossCheckTrustAnchor() im
  // internen Alex-Monorepo-Spiegel: hier IMMER eine lokale PEM-Datei, nie ein Netzwerkaufruf --
  // dieser eigenstaendige Verifier macht nie einen frischen Netzwerkaufruf.
  // rfc3161_timestamp/observer_receipt/epistemic_gate werden IMMER erst nach dem Signieren
  // angehaengt -- waren nie Teil der signierten Nutzlast, muessen hier ebenso ausgeschlossen
  // werden (siehe verifyRfc3161Binding()/crossCheckObserverReceipt()/verifyEpistemicGateBinding()
  // fuer die getrennten Zusatzpruefungen).
  const { signature, public_key, rfc3161_timestamp, approval_attestation, observer_receipt, epistemic_gate, ...payload } = bundle;
  // 27.11.2026 (Robustheits-Fund, siehe normalizePem() oben): alle PEM-Vergleiche unten laufen
  // gegen die normalisierte Form, der eingebettete public_key bleibt fuer die Signaturpruefung
  // (verify() unten) unveraendert -- der ist immer bundle-intern aus JSON, also immer "\n".
  const normalizedTrustedPublicKey = trustedPublicKey !== undefined ? normalizePem(trustedPublicKey) : undefined;

  // 27.11.2026 (A-043, externer Pruefer -- echter Fund, Parity zu alex-core): classification muss
  // VOR jeder schema-spezifischen Pinning-Pruefung feststehen, nicht nur im Legacy-Zweig unten --
  // isDevTaskV2Schema-Bundles hatten vorher GAR KEINEN Klassifikations-Ausweg, ein mit dem
  // example_evidence-Key signiertes V2-Bundle lief bei Mismatch mit trustedPublicKey hart auf
  // untrusted_signer. Deckt zusaetzlich ab, dass der Aufrufer den example_evidence-Anchor
  // irrtuemlich selbst als trustedPublicKey uebergibt (matcht hier unconditional).
  // 09.12.2026 (A-075/A-077-Nachtrag, externer Kritiker): DER-Vergleich statt Text-Vergleich -- eine
  // per Padding-Bits umkodierte Variante des example_evidence-Keys matchte sonst nicht und lief als
  // "echt" durch, s. Kommentar bei sameKeyMaterial()/canonicalKeyBodyForHash() oben.
  const classification: "example_evidence_only" | undefined =
    sameKeyMaterial(public_key, KNOWN_EXAMPLE_EVIDENCE_PUBLIC_KEY_PEM)
    || (exampleEvidencePublicKey !== undefined && sameKeyMaterial(public_key, exampleEvidencePublicKey))
      ? "example_evidence_only" : undefined;

  // Fail-closed: siehe Kommentar bei DEVTASK_V2_SCHEMA_VERSIONS oben.
  if (bundle.schema_version?.startsWith("evidence-package@") && !isDevTaskV2Schema(bundle.schema_version)) {
    return { ok: false, reason: "unsupported_schema_version" };
  }
  // 2.3 ist "2.2 + Pflicht-Gate": erbt dieselbe Spec-Validierung/Kanonisierung wie 2.2, keine
  // eigene, dritte Nutzlastform.
  if (bundle.schema_version === "evidence-package@2.2" || bundle.schema_version === "evidence-package@2.3") {
    const specError = validateDevTaskEvidenceSpecV1(bundle);
    if (specError) return { ok: false, reason: specError };
  }
  // null wie "nicht vorhanden" behandeln (ueberspringen), nicht auf null.original_output zugreifen --
  // Parity zum eigenstaendigen Python-Verifier (_verifier.py: `if claim_decomposition is not None`).
  if (bundle.claim_decomposition !== undefined && bundle.claim_decomposition !== null) {
    const decompositionError = validateClaimDecomposition(bundle.claim_decomposition, bundle.claim_decomposition.original_output, true);
    if (decompositionError) return { ok: false, reason: `claim_decomposition_${decompositionError}` };
  }
  if (isDevTaskV2Schema(bundle.schema_version)) {
    if (!trustedPublicKey) return { ok: false, reason: "missing_trust_anchor" };
    // 09.12.2026 (A-075/A-077-Nachtrag, externer Kritiker): DER-Vergleich statt Text-Vergleich, s.
    // Kommentar bei sameKeyMaterial()/canonicalKeyBodyForHash() oben.
    if (!sameKeyMaterial(public_key, normalizedTrustedPublicKey!) || bundle.signer_key_id !== evidenceSignerKeyId(normalizedTrustedPublicKey!)) {
      // 27.11.2026 (A-043, siehe Kommentar bei der classification-Herleitung oben): vorher hart
      // untrusted_signer, OHNE Ruecksicht auf eine bereits erkannte example_evidence_only-
      // Klassifikation -- der DevTask-V2-Pfad hatte dadurch GAR KEINEN Klassifikations-Ausweg.
      if (!classification) return { ok: false, reason: "untrusted_signer" };
    }
    if (!bundle.controller_evidence) return { ok: false, reason: "missing_controller_evidence" };
  } else if (trustedPublicKey !== undefined && !sameKeyMaterial(public_key, normalizedTrustedPublicKey!) && !classification) {
    // 06.11.2026 (real finding via the public Evidence-Forgery Challenge, verdict:"valid" for a
    // self-signed bundle WITHOUT schema_version): the branch above only checks trustedPublicKey
    // when schema_version is in DEVTASK_V2_SCHEMA_VERSIONS. If schema_version is missing or an
    // unknown value, the signature was so far only checked against the public_key embedded in
    // the bundle itself, never against trustedPublicKey. Anyone who explicitly passes a trust
    // anchor must be pinned against it here too -- otherwise any self-signed bundle can be
    // presented as "valid" against a foreign public key. Only active when trustedPublicKey is
    // actually passed: a call WITHOUT a second argument is unchanged (genuine legacy bundles
    // predating this hardening, with no pinning claim to begin with).
    return { ok: false, reason: "untrusted_signer" };
  }

  const signedPayload = bundle.schema_version === "evidence-package@2.2" || bundle.schema_version === "evidence-package@2.3"
    ? canonicalEvidenceJson(payload) : JSON.stringify(payload);
  const isValidSignature = verify(
    null,
    Buffer.from(signedPayload),
    public_key,
    toSignatureBuffer(signature),
  );

  if (!isValidSignature) {
    return { ok: false, reason: "invalid_signature" };
  }
  // 27.09.2026 (Iman/EMILIA-Feedback): fuer evidence-package@2.3 ist epistemic_gate PFLICHT, nicht
  // nur additiv-optional wie fuer 2.0-2.2 -- laeuft hier im blossen Bundle-Check, nicht nur im
  // Verdict-Artefakt-Pfad. isDevTaskV2Schema() oben hat bei fehlendem trustedPublicKey bereits
  // "missing_trust_anchor" zurueckgegeben, bevor dieser Punkt je erreicht wird -- trustedPublicKey
  // ist hier fuer jede EPISTEMIC_GATE_REQUIRED_SCHEMA_VERSIONS-Version garantiert gesetzt.
  if (EPISTEMIC_GATE_REQUIRED_SCHEMA_VERSIONS.has(bundle.schema_version ?? "")) {
    const gateCheck = verifyEpistemicGateBinding(bundle, trustedPublicKey!);
    if (!gateCheck.ok) return { ok: false, reason: `epistemic_gate_${gateCheck.reason ?? "invalid"}` };
  }
  // 21.12.2026 (eigener Fund, Anschlussfrage des externen Kritikers an a8f451e): vorher gated
  // "if (bundle.approval_attestation_required)" die GESAMTE Pruefung -- bei required:false/fehlend
  // lief ein trotzdem angehaengtes approval_attestation (z.B. selbst-signiert vom Bundle-Key, exakt
  // der approval_signer_not_independent-Fall oben) durch keine einzige Pruefung, weil approval_
  // attestation ohnehin ausserhalb des signierten Payloads liegt (payload-Destrukturierung oben).
  // verifyVerifierBindingManifestV1() weiter unten prueft ein vorhandenes approval_attestation
  // bereits UNCONDITIONAL (Kommentar dort) -- diese Asymmetrie liess denselben Bundle-Inhalt am
  // Bundle-Pfad als VERIFIED/hochstufig durchgehen und am Manifest-Pfad ablehnen. Die Flag
  // entscheidet jetzt nur noch, ob FEHLEN ein Fail ist; ist die Attestation vorhanden, wird sie
  // immer geprueft, Flag-Wert egal -- Abwesenheit ist kein Faelschungsbeweis, aber eine vorhandene,
  // ungueltige Attestation ist es.
  if (bundle.approval_attestation_required && !approval_attestation) {
    return { ok: false, reason: "missing_approval_attestation" };
  }
  if (approval_attestation) {
    if (!trustedApprovalPublicKey) return { ok: false, reason: "missing_approval_trust_anchor" };
    const { signature: approvalSignature, public_key: approvalPublicKey, signer_key_id, ...approvalPayload } = approval_attestation;
    const normalizedTrustedApprovalPublicKey = normalizePem(trustedApprovalPublicKey);
    // 06.09.2026 (identischer Fix wie evidenceBundle.server.ts, live gefunden beim Bau der
    // Proof-Policy-Gate-Tests, Punkt 3): observer_receipt wird in der Produktions-Pipeline IMMER
    // erst NACH attachApprovalAttestation() angehaengt -- bundle_sha256 wurde ohne dieses Feld
    // berechnet. Ohne den Ausschluss haette jedes COMPLETED, freigegebene UND vom Observer
    // bezeugte Bundle hier faelschlich "approval_bundle_hash_mismatch" geliefert.
    const { approval_attestation: _ignored, observer_receipt: _observerReceiptIgnored, epistemic_gate: _epistemicGateIgnored, ...bundleWithoutApproval } = bundle;
    // 22.12.2026 (eigener Fund, Parity zum Manifest-Pfad oben, s. dortiger Kommentar): schema_version
    // war hier NIE geprueft, anders als bei den beiden Schwester-Typen (Validation/Reviewer).
    if (approvalPayload.schema_version !== "approval-attestation@1.0") return { ok: false, reason: "approval_schema_mismatch" };
    // 09.12.2026 (A-075/A-078-Nachtrag, externer Kritiker): DER-Byte-Vergleich statt PEM-Text/Hash-
    // Text-Vergleich, s. Kommentar bei sameKeyMaterial()/canonicalKeyBodyForHash() oben.
    if (!sameKeyMaterial(approvalPublicKey, normalizedTrustedApprovalPublicKey) || signer_key_id !== evidenceSignerKeyId(normalizedTrustedApprovalPublicKey)) return { ok: false, reason: "untrusted_approval_signer" };
    // 21.12.2026 (eigener Fund, Rundumschlag ueber alle Principal-Paare -- gleiche Lueckenklasse
    // wie reviewer_not_independent/validation_runner_not_independent oben: nichts verglich den
    // Approval-Signer-Key gegen den Bundle-Signer-Key (public_key, der tatsaechliche Signer DIESES
    // Bundles). trustedPublicKey/trustedApprovalPublicKey sind zwei vom Aufrufer unabhaengig
    // uebergebene Dateien -- traegt der Operator (versehentlich oder boeswillig) denselben Key fuer
    // beide ein, signiert derselbe Akteur sowohl das Bundle als auch dessen eigene Freigabe dafuer.
    // Vergleich gegen public_key statt trustedPublicKey, damit die Pruefung auch im
    // self-consistent-only-Pfad (kein trustedPublicKey uebergeben) greift.
    if (sameKeyMaterial(approvalPublicKey, public_key)) return { ok: false, reason: "approval_signer_not_independent" };
    if (approvalPayload.bundle_sha256 !== sha256(JSON.stringify(bundleWithoutApproval))) return { ok: false, reason: "approval_bundle_hash_mismatch" };
    // 22.12.2026 (externer Kritiker, Anschlussfrage zum A-078-Strang -- identischer Fix wie im
    // Manifest-Pfad oben, s. Kommentar bei isValidApprovedAtFormat()): nur Format/Kalender, keine
    // Reihenfolge gegen bundle.executed_at.
    if (!isValidApprovedAtFormat(approvalPayload.approved_at)) return { ok: false, reason: "approval_timestamp_implausible" };
    if (!verify(null, Buffer.from(JSON.stringify(approvalPayload)), approvalPublicKey, toSignatureBuffer(approvalSignature))) return { ok: false, reason: "invalid_approval_signature" };
    // 22.12.2026 (externer Kritiker, Anschlussfrage zum A-078-Strang -- identischer Fix wie im
    // Manifest-Pfad oben, s. dortiger Kommentar): decision != "approved" lehnt ab, fehlendes Feld
    // bleibt "approved" (Rueckwaertskompatibilitaet).
    if (approvalPayload.decision !== undefined) {
      if (approvalPayload.decision !== "approved") return { ok: false, reason: "approval_rejected" };
    } else if (!isFrozenDemoPr38ApprovalAttestation(approvalSignature, approvalPayload.bundle_sha256)) {
      return { ok: false, reason: "approval_decision_missing" };
    }
  }

  const rebuilt = buildHashChain(bundle.trace_events);
  const chainOk = rebuilt.length === bundle.trace_hash_chain.length && rebuilt.every((h, i) => h === bundle.trace_hash_chain[i]);
  if (!chainOk) {
    return { ok: false, reason: "hash_chain_mismatch" };
  }

  let verifiedClaimLadder: EvidenceBundle["claim_ladder"] | undefined;
  if (isDevTaskV2Schema(bundle.schema_version) && bundle.controller_evidence) {
    const unsupportedRequiredClaim = assessClaimEvidenceRefs(bundle).find(claim => !claim.supported && claim.required);
    if (unsupportedRequiredClaim) return { ok: false, reason: "unsupported_required_claim:" + unsupportedRequiredClaim.claim };
    const snapshot = bundle.controller_evidence.contract_snapshot;
    if (snapshot != null) {
      const contracts = bundle.trace_events.map(e => parseDevTaskEvent<DevTaskContractBoundTraceEvent>(e, DEVTASK_CONTRACT_BOUND_PREFIX)).filter(e => e !== null);
      const contract = contracts.find(e => e.task_id === bundle.controller_evidence!.task_id && e.attempt_number === bundle.controller_evidence!.attempt_number);
      if (!contract || createHash("sha256").update(JSON.stringify(snapshot)).digest("hex") !== contract.contract_hash) {
        return { ok: false, reason: "contract_snapshot_hash_mismatch" };
      }
    }
    const required = requiredDevTaskEvidenceV2(bundle.trace_events, bundle.controller_evidence);
    if (JSON.stringify(bundle.required_evidence ?? []) !== JSON.stringify(required)) {
      return { ok: false, reason: "required_evidence_mismatch" };
    }
    const derived = deriveDevTaskV2Outcome(bundle.trace_events, bundle.controller_evidence);
    const ladder = deriveApprovalClaimLadder(derived, bundle.controller_evidence.approval_reference);
    if (bundle.outcome !== derived) {
      return { ok: false, reason: "v2_derived_result_mismatch" };
    }
    if (claimLadderRank(ladder) > claimLadderRank(bundle.claim_ladder)) {
      return { ok: false, reason: "v2_derived_result_mismatch" };
    }
    verifiedClaimLadder = claimLadderRank(ladder) < claimLadderRank(bundle.claim_ladder) ? ladder : bundle.claim_ladder;
  }

  if (bundle.schema_version === "evidence-package@2.1" ||
      ((bundle.schema_version === "evidence-package@2.2" || bundle.schema_version === "evidence-package@2.3") && bundle.customer_evidence !== undefined)) {
    if (!bundle.customer_evidence) return { ok: false, reason: "missing_customer_evidence" };
    const expectedSummary = buildCustomerSummaryDe(bundle.customer_evidence);
    if (bundle.customer_evidence.customer_summary !== expectedSummary) {
      return { ok: false, reason: "customer_summary_mismatch" };
    }
    if (bundle.controller_evidence && bundle.customer_evidence.approval.approval_reference !== bundle.controller_evidence.approval_reference) {
      return { ok: false, reason: "customer_approval_reference_mismatch" };
    }
  }

  // A-054 (29.11.2026, generischer Assistenten-Connector): identisch zu evidenceBundle.server.ts
  // -- strukturelle Konsistenzpruefung VOR dem Trace-Outcome-Abgleich unten, damit ein Bundle ohne
  // assistant_action_evidence nie als "inconclusive" durchlaeuft, sondern explizit abgelehnt wird.
  if (bundle.capability === ASSISTANT_ACTION_CAPABILITY) {
    if (!bundle.assistant_action_evidence) {
      return { ok: false, reason: "missing_assistant_action_evidence" };
    }
    const expectedActionDigest = sha256Canonical(bundle.assistant_action_evidence.action_payload);
    if (bundle.assistant_action_evidence.action_digest !== expectedActionDigest) {
      return { ok: false, reason: "assistant_action_digest_mismatch" };
    }
    if (bundle.approval_attestation_required !== true) {
      return { ok: false, reason: "missing_assistant_action_approval_required_flag" };
    }
  }

  // 06.11.2026 (externe Kritik, GitHub-Issue #13, mit Andre abgestimmt, nach einem echten
  // Testlauf-Fund auf "nur bei gepinntem trustedPublicKey" eingeschraenkt): eine capability
  // ausserhalb dieser 7 Konstanten liess den gesamten Trace-Outcome-Abgleich bisher ersatzlos aus
  // -- ein gueltig signiertes Bundle mit frei erfundener capability, leerer Trace und
  // outcome:"verified" bestand dadurch ohne jeden Trace-Beleg. Default-Deny nur, wenn
  // trustedPublicKey ueberhaupt uebergeben wurde -- identisches Muster zum Legacy-Schema-Fix
  // (Issue #2/#3): ein Aufruf ohne Pinning-Anspruch bleibt unveraendert, sonst brechen echte,
  // vor dieser Haertung entstandene Legacy-Fixtures mit absichtlich unbekannten,
  // capability-agnostischen Platzhalter-capabilities.
  if (!isDevTaskV2Schema(bundle.schema_version) && bundle.capability !== CORE_SELF_TEST_CAPABILITY) {
    const knownCapability =
      bundle.capability === PROVENANCE_CAPABILITY ||
      bundle.capability === DELETE_ENFORCED_CAPABILITY ||
      bundle.capability === TENANT_ISOLATION_CAPABILITY ||
      bundle.capability === WRITE_INTEGRITY_CAPABILITY ||
      bundle.capability === TAMPER_EVIDENT_CAPABILITY ||
      bundle.capability === RECOVERY_VERIFIED_CAPABILITY ||
      bundle.capability === DEVTASK_EXECUTION_CAPABILITY ||
      bundle.capability === ASSISTANT_ACTION_CAPABILITY;
    if (!knownCapability && trustedPublicKey !== undefined) {
      return { ok: false, reason: `unsupported_capability:${bundle.capability}` };
    }
    if (knownCapability) {
      const derivedOutcome = deriveOutcomeFromTrace(bundle.capability, bundle.trace_events);
      if (bundle.outcome !== derivedOutcome) {
        return {
          ok: false,
          reason: `trace_outcome_mismatch:declared=${bundle.outcome}:derived=${derivedOutcome}`,
        };
      }
    }
  }

  // Offline-verifiable observer signature (Nov 2026): additive to the existing fail-closed live
  // check (crossCheckObserverReceipt(), needs network) -- not a replacement for it. A missing
  // signature (any bundle from before the observer started signing receipts) deliberately stays
  // prior behavior, not a fail; a PRESENT but wrong/tampered signature is rejected explicitly.
  if (bundle.observer_receipt?.signature !== undefined) {
    const observerSignatureCheck = verifyObserverReceiptSignatureOffline(bundle, trustedObserverPublicKey);
    if (!observerSignatureCheck.ok && observerSignatureCheck.reason === "observer_signature_invalid") {
      return { ok: false, reason: "observer_signature_invalid" };
    }
  }

  if (bundle.outcome !== "verified") {
    return verifiedClaimLadder !== undefined
      ? { ok: false, reason: `non_verified_outcome:${bundle.outcome}`, verified_claim_ladder: verifiedClaimLadder }
      : { ok: false, reason: `non_verified_outcome:${bundle.outcome}` };
  }

  return {
    ok: true,
    ...(verifiedClaimLadder !== undefined ? { verified_claim_ladder: verifiedClaimLadder } : {}),
    ...(classification ? { classification } : {}),
  };
}

// Normative Feldliste: spec/devtask.execution@1.0.schema.json.
export function validateDevTaskEvidenceSpecV1(bundle: EvidenceBundle): string | null {
  const required = [
    "schema_version", "spec_version", "bundle_id", "capability", "run_id", "claim_ladder",
    "executed_at", "trace_events", "trace_hash_chain", "outcome", "signature", "public_key",
    "signer_key_id", "controller_evidence", "required_evidence", "approval_attestation_required",
  ] as const;
  for (const field of required) if (!Object.hasOwn(bundle, field) || bundle[field] === undefined) {
    return `spec_validation_failed:missing_required_field:${field}`;
  }
  // 08.11.2026 (Differenz-Fuzzer-Fund im Mono-Repo, Mirror-Nachtrag): verify() weiter unten prueft
  // approval_attestation_required nur noch als "ist truthy", aber ohne Typ-Pruefung hier koennte
  // das Python-Pendant einen truthy Nicht-Boolean (z.B. 1 oder "true") anders werten als TS fuer
  // denselben Wert. An der Wurzel schliessen: der Typ muss auf beiden Seiten identisch hart sein.
  if (typeof bundle.approval_attestation_required !== "boolean") {
    return "spec_validation_failed:approval_attestation_required_type";
  }
  if (bundle.spec_version !== DEVTASK_EVIDENCE_SPEC_VERSION) return "spec_validation_failed:unsupported_spec_version";
  if (bundle.capability !== DEVTASK_EXECUTION_CAPABILITY) return "spec_validation_failed:capability_mismatch";
  if (!["L0", "L1", "L2"].includes(bundle.claim_ladder)) return "spec_validation_failed:claim_ladder_out_of_range";
  if (!Array.isArray(bundle.trace_events) || !bundle.trace_events.every(value => typeof value === "string")) return "spec_validation_failed:trace_events";
  if (!Array.isArray(bundle.trace_hash_chain) || !bundle.trace_hash_chain.every(value => /^[a-f0-9]{64}$/.test(value))) return "spec_validation_failed:trace_hash_chain";
  const controller = bundle.controller_evidence;
  const controllerRequired = [
    "producer", "task_id", "attempt_number", "base_commit", "result_reference", "diff_stat_sha256",
    "diff_full", "diff_full_sha256", "execution_reference", "validation_reference",
    "approval_reference", "sandbox_reference", "sandbox_attestation", "agent_run_id",
  ] as const;
  if (!controller) return "spec_validation_failed:missing_required_field:controller_evidence";
  for (const field of controllerRequired) if (!Object.hasOwn(controller, field)) {
    return `spec_validation_failed:missing_controller_field:${field}`;
  }
  if (controller.producer !== "privileged_controller" || typeof controller.task_id !== "string" ||
      !controller.task_id || !Number.isInteger(controller.attempt_number) || controller.attempt_number < 1) {
    return "spec_validation_failed:controller_evidence";
  }
  return null;
}

// 04.09.2026 (Bauanleitung 1.2): zweiter, unabhaengiger Veroeffentlichungskanal fuer den
// Trust-Anchor neben bewusstki.de -- derselbe JSON-Inhalt, manuell nach jeder Rotation in DIESES
// Repo gespiegelt (siehe scripts/publish-trust-anchor.mjs im Hauptrepo). Beide Hosts (Hetzner/Caddy
// vs. GitHub) sind unabhaengige Infrastruktur; ein Kompromiss des einen kompromittiert den anderen
// nicht automatisch.
const DEFAULT_TRUST_ANCHOR_CHANNELS = [
  "https://bewusstki.de/.well-known/alex-pubkey.json",
  "https://raw.githubusercontent.com/Alex-Proof/alex-mrtb-verify-bundle/main/trust-anchor.json",
];

export interface TrustAnchorChannelResult { url: string; key_id: string | null; public_key_pem: string | null; error?: string }
export interface TrustAnchorConsensus {
  purpose: "evidence_package" | "human_approval";
  channels: TrustAnchorChannelResult[];
  agreed_key_id: string | null;
  agreed_public_key_pem: string | null;
  agreement_count: number;
  total_channels: number;
  divergent: boolean;
  // 06.11.2026: merged across all channels (deduplicated per key_id, an entry WITH
  // rekor_tlog_entry wins if the same key is reported inconsistently with/without proof) --
  // lets checkSignerNotRevokedAfterEvidenceTime() below work without re-querying the channels.
  revocations: RevocationRecordV1[];
}

/** Fragt alle bekannten Kanaele unabhaengig ab und meldet explizit, wie viele denselben Key-Id
 * bestaetigen -- statt still auf einen einzelnen Kanal (bewusstki.de) zu vertrauen. Ein
 * abweichender oder nicht erreichbarer Kanal blockiert die Pruefung NICHT (die Signaturpruefung
 * selbst bleibt die harte Schranke), wird aber unuebersehbar als `divergent`/Fehler gemeldet.
 * WICHTIG: liefert den PEM-Inhalt DIREKT aus den Kanaelen, niemals aus dem zu pruefenden Bundle
 * selbst -- sonst waere der Konsens-Vergleich zirkulaer (ein gefaelschtes Bundle koennte sich
 * sonst einfach selbst als vertrauenswuerdig bestaetigen).
 *
 * 06.11.2026 (externe Gegenkritik, Evidence-Forgery-Challenge-Nachtrag): key_id war bisher nur ein
 * vom Kanal frei gewaehltes Label -- die Mehrheitszaehlung zaehlte key_id-STRINGS, nie geprueft, ob
 * ein Kanal ueberhaupt den PASSENDEN PEM zur behaupteten key_id liefert. Ein kompromittierter/
 * vorgezogener Kanal konnte die ECHTE key_id mit einem FREMDEN PEM melden und wurde ungeprueft als
 * "agreed" durchgereicht (agreed_public_key_pem ging direkt und ungeprueft in trustedPublicKey in
 * main()/runManifestSubcommand() ein). Jeder Kanal, dessen gemeldete key_id nicht zu evidenceSignerKeyId(pem)
 * passt, wird jetzt VOR der Zaehlung verworfen (key_id_pem_mismatch) -- kann also nie "agreed" werden. */
export async function crossCheckTrustAnchor(
  purpose: "evidence_package" | "human_approval",
  channels: string[] = DEFAULT_TRUST_ANCHOR_CHANNELS,
): Promise<TrustAnchorConsensus> {
  const results: TrustAnchorChannelResult[] = [];
  const revocationsByKeyId = new Map<string, RevocationRecordV1>();
  for (const url of channels) {
    try {
      const res = await fetch(url);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = (await res.json()) as any;
      const keyId: string | null = purpose === "evidence_package" ? (data.key_id ?? null) : (data.approval_signer?.key_id ?? null);
      const pem: string | null = purpose === "evidence_package" ? (data.public_key_pem ?? null) : (data.approval_signer?.public_key_pem ?? null);
      if (keyId && pem && evidenceSignerKeyId(pem) !== keyId) {
        results.push({ url, key_id: null, public_key_pem: null, error: "key_id_pem_mismatch" });
      } else {
        results.push({ url, key_id: keyId, public_key_pem: pem });
      }
      // 06.11.2026: trust_anchor_registry.revocations[] has been published alongside
      // /.well-known/alex-pubkey.json for a while -- crossCheckTrustAnchor() ignored it until now.
      const revocations = data.trust_anchor_registry?.revocations;
      if (Array.isArray(revocations)) {
        for (const record of revocations as RevocationRecordV1[]) {
          if (!record?.key_id) continue;
          const existing = revocationsByKeyId.get(record.key_id);
          if (!existing || (!existing.rekor_tlog_entry && record.rekor_tlog_entry)) revocationsByKeyId.set(record.key_id, record);
        }
      }
    } catch (error) {
      results.push({ url, key_id: null, public_key_pem: null, error: error instanceof Error ? error.message : String(error) });
    }
  }
  const countsByKeyId = new Map<string, number>();
  for (const r of results) if (r.key_id) countsByKeyId.set(r.key_id, (countsByKeyId.get(r.key_id) ?? 0) + 1);
  let agreedKeyId: string | null = null;
  let agreementCount = 0;
  for (const [keyId, count] of countsByKeyId) if (count > agreementCount) { agreedKeyId = keyId; agreementCount = count; }
  const distinctKeyIds = new Set(results.filter((r) => r.key_id).map((r) => r.key_id));
  const agreedPem = agreedKeyId ? (results.find((r) => r.key_id === agreedKeyId)?.public_key_pem ?? null) : null;
  return {
    purpose, channels: results, agreed_key_id: agreedKeyId, agreed_public_key_pem: agreedPem,
    agreement_count: agreementCount, total_channels: channels.length, divergent: distinctKeyIds.size > 1,
    revocations: [...revocationsByKeyId.values()],
  };
}

function printConsensus(label: string, consensus: TrustAnchorConsensus): void {
  console.log(`   Trust-Anchor (${label}): ${consensus.agreement_count}/${consensus.total_channels} Kanaele bestaetigen ${consensus.agreed_key_id ?? "keinen gemeinsamen Key"}`);
  for (const c of consensus.channels) {
    console.log(`     - ${c.url}: ${c.error ? `Fehler (${c.error})` : c.key_id}`);
  }
  if (consensus.divergent) {
    console.warn(`   ⚠ Kanaele weichen voneinander ab -- moeglicher Trust-Anchor-Kompromiss oder veraltete Kopie. Nicht stillschweigend ignorieren.`);
  }
}

// 05.11.2026 (Rekor-Stapling, SaSame/DM: "Until then one live fetch stays" -- should not stay that
// way): identical form to core/mrtb/evidenceBundle.server.ts RevocationRecordV1/RekorTlogEntryV1
// in the private source (no shared import, see file header) -- change one, change both. Closes
// the gap that a compromised backend could invent/backdate a revocation entry after the fact:
// Rekor (the public Sigstore transparency log) publicly and immutably attests that exactly this
// (hash, signature, public_key) triple existed at that time -- verifyRekorStapling() below checks
// that independently of our own endpoint.
export interface RekorTlogEntryV1 {
  schema_version: "rekor-tlog-entry@1.0";
  entry_uuid: string; log_index: number; log_id: string; integrated_time: number; body: string;
  inclusion_proof: { log_index: number; root_hash: string; tree_size: number; hashes: string[]; checkpoint: string };
  submitted_at: string;
}
export interface RevocationRecordV1 {
  key_id: string; public_key_pem: string; valid_from: string; revoked_at: string; reason: string; replaced_by: string | null;
  self_attestation_signature?: string;
  rekor_tlog_entry?: RekorTlogEntryV1;
}

/** Shape that @sigstore/verify's internal (not "public" in the package.json "exports" sense, but
 *  freely path-importable since the package.json has no "exports" field) tlog-check code expects
 *  as input. Deliberately defined locally instead of imported from @sigstore/bundle/
 *  @sigstore/protobuf-specs -- their bundle protobuf shape additionally assumes a signature
 *  verification incompatible with our raw Ed25519 PureEdDSA scheme (sign(null, data, key)) (Node
 *  refuses crypto.verify("sha256", ..., ed25519Key, ...) -- see comment below in
 *  verifyRekorStapling()), which we don't need here anyway: we verify hash/signature/pubkey
 *  ourselves via the raw Ed25519 path already established in this repo; @sigstore/verify is used
 *  ONLY for the Merkle inclusion + checkpoint signature check (the part you should not reimplement
 *  yourself per RFC 6962). Exact pinned version in package.json (3.1.1) keeps this deep import
 *  stable. */
interface SigstoreTLogAuthorityShape { logID: Buffer; baseURL: string; publicKey: ReturnType<typeof createPublicKey>; validFor: { start: Date; end: Date } }
interface SigstoreTransparencyLogEntryShape {
  logIndex: string; logId: { keyId: Buffer }; kindVersion: { kind: string; version: string }; integratedTime: string;
  inclusionPromise?: { signedEntryTimestamp: Buffer };
  inclusionProof: { logIndex: string; rootHash: Buffer; treeSize: string; hashes: Buffer[]; checkpoint: { envelope: string } };
  canonicalizedBody: Buffer;
}

const REKOR_BASE_URL = "https://rekor.sigstore.dev";

/** Independent check of ONE RevocationRecordV1 with self_attestation_signature + rekor_tlog_entry.
 *  Fetches Rekor's current public key live (not from our own endpoint, not from the checked entry
 *  itself), and checks three independent steps: (1) self_attestation_signature is a valid Ed25519
 *  signature over the record (without rekor_tlog_entry AND without self_attestation_signature
 *  itself) under the public_key_pem claimed in the record -- the revoked key thereby attests its
 *  own revocation offline, independent of Rekor; (2) the hash embedded in Rekor's log entry
 *  ("body") really matches the canonical record INCLUDING the self-attestation (otherwise an
 *  attacker could substitute a REAL Rekor entry created for DIFFERENT content); (3) Merkle
 *  inclusion + checkpoint signature are valid (real Sigstore cryptography, not reimplemented).
 *  Rekor's own "outer" hashedrekord signature is NOT re-checked -- it comes from a disposable key
 *  with no trust of its own; its validity was already enforced by Rekor at submit time, and any
 *  later change to the body breaks (3) anyway. Only once (1)-(3) hold is it proven that this
 *  revocation REALLY existed at the claimed time -- not invented/backdated after the fact by a
 *  compromised backend. */
/** Generic core of steps (2)+(3) below: checks that Rekor's log entry `entry` REALLY hashes/logs
 *  exactly `artifact` (arbitrary bytes, not only a RevocationRecordV1), and that the Merkle
 *  inclusion + checkpoint signature are valid against Rekor's current, live-fetched public key.
 *  Deliberately makes NO claim about authorship (who created the artifact) -- that is the
 *  caller's job (step (1) below for RevocationRecordV1, set membership in the source itself for
 *  PreCutoffGrandfatheredAllowlistV1). Extracted 09.11.2026 out of verifyRekorStapling() for
 *  checkPreCutoffGrandfatheredAllowlist() below -- identical cryptography, different artifact. */
export async function verifyRekorInclusionForArtifact(
  artifact: Buffer,
  entry: RekorTlogEntryV1,
): Promise<{ ok: boolean; reason?: string }> {
  if (entry.schema_version !== "rekor-tlog-entry@1.0") return { ok: false, reason: "unsupported_rekor_tlog_entry_schema" };

  let body: any;
  try {
    body = JSON.parse(Buffer.from(entry.body, "base64").toString("utf8"));
  } catch {
    return { ok: false, reason: "rekor_body_not_valid_json" };
  }
  if (body.kind !== "hashedrekord") return { ok: false, reason: "rekor_body_unexpected_kind" };

  const expectedHash = createHash("sha256").update(artifact).digest("hex");
  if (body.spec?.data?.hash?.algorithm !== "sha256" || body.spec.data.hash.value !== expectedHash) {
    return { ok: false, reason: "rekor_body_hash_mismatch" };
  }

  let rekorPublicKeyPem: string;
  try {
    const res = await fetch(`${REKOR_BASE_URL}/api/v1/log/publicKey`);
    if (!res.ok) return { ok: false, reason: `rekor_publickey_fetch_failed_${res.status}` };
    rekorPublicKeyPem = await res.text();
  } catch (error) {
    return { ok: false, reason: `rekor_publickey_fetch_error_${error instanceof Error ? error.message : String(error)}` };
  }
  const rekorKeyObj = createPublicKey(rekorPublicKeyPem);
  const computedLogId = createHash("sha256").update(rekorKeyObj.export({ type: "spki", format: "der" })).digest("hex");
  if (computedLogId !== entry.log_id) return { ok: false, reason: "rekor_log_id_mismatch_current_key" };

  const tlogEntry: SigstoreTransparencyLogEntryShape = {
    logIndex: String(entry.log_index),
    logId: { keyId: Buffer.from(entry.log_id, "hex") },
    kindVersion: { kind: body.kind, version: body.apiVersion },
    integratedTime: String(entry.integrated_time),
    inclusionProof: {
      logIndex: String(entry.inclusion_proof.log_index),
      rootHash: Buffer.from(entry.inclusion_proof.root_hash, "hex"),
      treeSize: String(entry.inclusion_proof.tree_size),
      hashes: entry.inclusion_proof.hashes.map((h) => Buffer.from(h, "hex")),
      checkpoint: { envelope: entry.inclusion_proof.checkpoint },
    },
    canonicalizedBody: Buffer.from(entry.body, "base64"),
  };
  const tlogAuthority: SigstoreTLogAuthorityShape = {
    logID: Buffer.from(entry.log_id, "hex"), baseURL: REKOR_BASE_URL, publicKey: rekorKeyObj,
    validFor: { start: new Date(0), end: new Date(Date.now() + 1000 * 3600 * 24 * 365 * 50) },
  };
  try {
    const tlog = await import("@sigstore/verify/dist/tlog/index.js") as { verifyTLogInclusion: (e: unknown, a: unknown[]) => void };
    tlog.verifyTLogInclusion(tlogEntry, [tlogAuthority]);
  } catch (error) {
    return { ok: false, reason: `rekor_tlog_inclusion_failed_${error instanceof Error ? error.message : String(error)}` };
  }
  return { ok: true };
}

export async function verifyRekorStapling(record: RevocationRecordV1): Promise<{ ok: boolean; reason?: string }> {
  const entry = record.rekor_tlog_entry;
  if (!entry) return { ok: false, reason: "no_rekor_tlog_entry" };
  if (!record.self_attestation_signature) return { ok: false, reason: "no_self_attestation_signature" };

  // Step (1): self-attestation -- independent of Rekor, checkable with the public_key_pem
  // already contained in the record itself.
  const { rekor_tlog_entry: _omitEntry, self_attestation_signature: _omitSig, ...baseRecord } = record;
  const baseArtifact = Buffer.from(canonicalEvidenceJson(baseRecord), "utf8");
  // Ed25519/PureEdDSA requires algorithm=null for Node's crypto.verify() (unlike RSA/ECDSA, which
  // always expect a hash-algorithm string) -- exactly why this does NOT use @sigstore/verify's
  // higher-level Verifier/SignedEntity API (see type comment above).
  if (!verify(null, baseArtifact, record.public_key_pem, toSignatureBuffer(record.self_attestation_signature))) {
    return { ok: false, reason: "self_attestation_signature_invalid" };
  }

  // Steps (2)+(3): Rekor hashed/logged exactly the record INCLUDING this self-attestation, and
  // Merkle inclusion + checkpoint signature are valid (real Sigstore cryptography, not
  // reimplemented).
  const { rekor_tlog_entry: _omit, ...attestedRecord } = record;
  return verifyRekorInclusionForArtifact(Buffer.from(canonicalEvidenceJson(attestedRecord), "utf8"), entry);
}

// 06.11.2026 (SaSame/DM challenge: revoked_at is self-attested -- a compromised key can forge/
// backdate its own revoked_at to devalue evidence it signed itself). Rekor's integrated_time
// cannot be chosen by the key holder -- as long as a real, inclusion-proof-valid rekor_tlog_entry
// is present, the maximum of the two times is the earliest point an attacker cannot undercut.
// Without rekor_tlog_entry, revoked_at remains the only source -- pre-existing behavior, NOT
// hardened against backdating, not a blocker (every revocation predating this hardening has no
// rekor_tlog_entry).
export function computeEffectiveRevokedAt(record: RevocationRecordV1): string | null {
  if (!record.revoked_at) return null;
  const selfAttestedMs = Date.parse(record.revoked_at);
  if (Number.isNaN(selfAttestedMs)) return null;
  if (!record.rekor_tlog_entry) return record.revoked_at;
  const rekorMs = record.rekor_tlog_entry.integrated_time * 1000;
  return new Date(Math.max(selfAttestedMs, rekorMs)).toISOString();
}

// 06.11.2026 (SaSame/DM challenge, see computeEffectiveRevokedAt() comment above: revoked_at is
// self-attested -- a compromised key can forge/backdate it). Rekor's integrated_time cannot be
// chosen by the key holder -- as long as a real, inclusion-proof-valid rekor_tlog_entry is
// present, the maximum of the two times is the earliest point an attacker cannot undercut.
// Without rekor_tlog_entry, revoked_at remains the only source -- deliberately left as-is for
// revocations BEFORE the cutoff defined below (the ability to staple did not exist back then).
// Since the cutoff, REKOR_STAPLING_MANDATORY_SINCE applies in
// checkSignerNotRevokedAfterEvidenceTime() below: a missing rekor_tlog_entry is rejected there
// instead of silently falling back to revoked_at.
export const REKOR_STAPLING_MANDATORY_SINCE = "2026-11-06T00:00:00.000Z";

/** Deterministic content hash of a RevocationRecordV1 WITHOUT rekor_tlog_entry/
 *  self_attestation_signature -- the same canonicalization that the self-attestation itself signs
 *  (see RevocationRecordV1 comment in the private core/mrtb/evidenceBundle.server.ts). Basis for
 *  PRE_CUTOFF_GRANDFATHERED_REVOCATION_ALLOWLIST below: membership depends on the exact content of
 *  this one, already-existing record, not on a field inside it that the same record claims about
 *  itself. */
export function revocationRecordContentHash(record: RevocationRecordV1): string {
  const { rekor_tlog_entry, self_attestation_signature, ...content } = record;
  return sha256(canonicalEvidenceJson(content));
}

// 08.11.2026 (SaSame/DM follow-up on the 07.11. cutoff: "What stops a pre-cutoff revocation being
// minted today?" -- NOTHING, that was the gap). The old comparison
// `record.revoked_at >= REKOR_STAPLING_MANDATORY_SINCE` checks a field the record's own author
// sets -- a freshly minted record today with a backdated revoked_at (e.g. October) slipped
// unnoticed through the grandfather branch and could retroactively devalue real, later evidence.
// Fix: grandfathering now depends on a FIXED allowlist of content hashes, not on a self-claimed
// date.
//
// 09.11.2026 (SaSame/DM follow-up on the 08.11. fix: "If the four hashes ship as a constant
// inside the verifier, the verifier binary is the trust anchor and a compromised release can add
// a fifth"). Yesterday's bare set constant had exactly this problem: nobody outside a source diff
// could see IF/WHEN a fifth hash was added. Fix: the allowlist is now itself a canonical document
// (PRE_CUTOFF_GRANDFATHERED_REVOCATION_ALLOWLIST below) that was logged once as its own
// hashedrekord entry in Rekor (see the private scripts/stapleGrandfatheredRevocationAllowlist.mjs)
// -- EXACTLY the same cryptography as verifyRekorInclusionForArtifact() above, just applied to a
// new artifact instead of a single RevocationRecordV1. IMPORTANT, what this does NOT solve (no
// demo theater): the verifier still pins EXACTLY ONE value in the source -- now the allowlist
// document's Rekor entry_uuid/inclusion_proof instead of four raw hashes. Whoever can compromise
// the verifier build can also swap this pinned entry -- the same bootstrap boundary as the pinned
// Rekor root pubkey itself, not resolved by one more layer of indirection. The real gain: the list
// is now publicly and verifiably timestamped at rekor.sigstore.dev, no longer just an invisible
// diff in this repo. (The four real pre-cutoff entries stem from the 2026-09-04/14 key
// migrations, see PRE_ALEXCORE_CUTOVER_HISTORY in the private evidenceBundle.server.ts -- all four
// predate the Rekor stapling capability, so correctly have no rekor_tlog_entry OF THEIR OWN.)
// EVERY other record -- regardless of its claimed revoked_at -- needs a valid rekor_tlog_entry
// from now on, period.
export interface GrandfatheredRevocationAllowlistV1 {
  schema_version: "pre-cutoff-grandfathered-revocation-allowlist@1.0";
  cutoff: string;
  content_hashes: string[];
  note: string;
  // 2026-11-10 (third follow-up from the same reviewer: "the verifier binary IS the trust floor --
  // a compromised release can add a fifth hash"). Additive to the Rekor proof above: a signature
  // from the same human-approval signer already pinned system-wide for approval_attestation
  // (crossCheckTrustAnchor("human_approval"), not a new anchor). A compromised release/CI process
  // cannot hold this private key -- it would also have to compromise the human-approval signer,
  // the same anchor the rest of the approval system already depends on. Does NOT solve the
  // bootstrap problem itself (see comment above: unsolvable through one more layer of
  // indirection) -- only closes that this ONE constant had its own, weaker bypass (bare source
  // edit) that the rest of the system does not have. `null` = not yet signed --
  // checkPreCutoffGrandfatheredAllowlist() then rejects fail-closed instead of silently falling
  // back to the bare Rekor check alone.
  approval_attestation: GrandfatheredAllowlistApprovalAttestationV1 | null;
}

export interface GrandfatheredAllowlistApprovalAttestationV1 {
  schema_version: "grandfathered-allowlist-approval-attestation@1.0";
  actor_id: string;
  approved_at: string;
  allowlist_sha256: string;
  signer_key_id: string;
  public_key: string;
  signature: string;
}

export const PRE_CUTOFF_GRANDFATHERED_REVOCATION_ALLOWLIST: GrandfatheredRevocationAllowlistV1 = {
  schema_version: "pre-cutoff-grandfathered-revocation-allowlist@1.0",
  cutoff: REKOR_STAPLING_MANDATORY_SINCE,
  content_hashes: [
    "947bf43969e8e1e0899169a1cc9260f868f0b74479b4b46a3d879506d1f4b684",
    "b1d918f04f8017ac4c92c60a03054aa431c738c42849768492006cd68cc1af71",
    "b9c0bbf0a6622f9c61f8b0ae6b6ba30a78b516931e95404dea8af77884438620",
    "7f2e4db664d582a31c612fbbfdfc55ecf91b11554a30d6a17a2c7ccd455bdf96",
  ],
  // This exact text (German) is part of what Rekor witnessed below (the entry's inclusion proof
  // binds the hash of this whole document, note field included) -- NOT translated to English like
  // the surrounding comments, translating it would break PRE_CUTOFF_GRANDFATHERED_REVOCATION_ALLOWLIST_REKOR_ENTRY.
  note: "Die vier Revocation-Eintraege aus den Key-Migrationen 04./14.09.2026 (Bauanleitung "
    + "Evidence-Hardening 1.1), die am 08.11.2026 bereits live unter "
    + "https://alexproof.de/.well-known/alex-pubkey.json standen, bevor Rekor-Stapling existierte. "
    + "Abgeschlossene, nicht erweiterbare Liste -- jede angebliche weitere Vor-Cutoff-Nachtragung "
    + "ist per Definition unecht, der Cutoff liegt in der Vergangenheit.",
  // 2026-11-10: signed once against the real production approval key (Andre's go-ahead obtained
  // beforehand via AskUserQuestion -- human-gate satisfied, not auto-triggered). signer_key_id/
  // public_key are identical to the system-wide human-approval signer (ensureApprovalKeypair() in
  // the private evidenceBundle.server.ts), checked against crossCheckTrustAnchor("human_approval")
  // in checkPreCutoffGrandfatheredAllowlist() below.
  approval_attestation: {
    schema_version: "grandfathered-allowlist-approval-attestation@1.0",
    actor_id: "Andre",
    approved_at: "2026-11-10T11:11:51.999Z",
    allowlist_sha256: "36dd204d44d49583b54bd3d1ac5419c8f24c9b1abd6d3ffa2d818abdfaa97232",
    signer_key_id: "ed25519:267a6a2a921b986b0a1db88022f44da947be353b4f93e3242c5b39c3f5708632",
    public_key: "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEABvVvU5ZqOk3yjII9iF6QpD0T+AWDWWTsr34P7R9eXvk=\n-----END PUBLIC KEY-----\n",
    signature: "2fkrcI5KghRr5DU/WMEgULzhHIQnWEo4PlvPCptwd+gIitxe3w7lfE11djV9D48J2LqJwgFVtyyQuc0e6f4BAg==",
  },
};

/** entry_uuid + inclusion_proof of the ONE-TIME Rekor log entry for
 *  PRE_CUTOFF_GRANDFATHERED_REVOCATION_ALLOWLIST above (hashedrekord over
 *  canonicalEvidenceJson(PRE_CUTOFF_GRANDFATHERED_REVOCATION_ALLOWLIST)). `null` = not yet
 *  submitted -- checkPreCutoffGrandfatheredAllowlist() below then rejects FAIL-CLOSED instead of
 *  silently falling back to the old bare set check (no demo theater). Filled in once by the
 *  private scripts/stapleGrandfatheredRevocationAllowlist.mjs after a real live submit against
 *  rekor.sigstore.dev.
 */
export const PRE_CUTOFF_GRANDFATHERED_REVOCATION_ALLOWLIST_REKOR_ENTRY: RekorTlogEntryV1 | null = {
  schema_version: "rekor-tlog-entry@1.0",
  entry_uuid: "108e9186e8c5677a98c621f35bcc1cc3c0753605ec63f1275e276f6fcbb33c7279742bc0557b689b",
  log_index: 3762397388,
  log_id: "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d",
  integrated_time: 1794214362,
  body: "eyJhcGlWZXJzaW9uIjoiMC4wLjEiLCJraW5kIjoiaGFzaGVkcmVrb3JkIiwic3BlYyI6eyJkYXRhIjp7Imhhc2giOnsiYWxnb3JpdGhtIjoic2hhMjU2IiwidmFsdWUiOiIxMjIzNWNmOWM3NjZjZjAyYmU4ZTBlMjkxODc4M2VlMTc1MDdiYmM3ZWJmM2U4ZTRkN2ExMzBhMGNmZDJlYTAwIn19LCJzaWduYXR1cmUiOnsiY29udGVudCI6Ik1FVUNJUUNIRHlUbzRwZmIyWHFvMFFCdHAyckNlZkZWWW5zaTVpUnVhTjVSSDZ1Z1hRSWdCRExWS3BlRWVla2FQL2E0dlZVNWNZc2Rtb0xmRkh1Sys5ZHFGS2Z3elVVPSIsInB1YmxpY0tleSI6eyJjb250ZW50IjoiTFMwdExTMUNSVWRKVGlCUVZVSk1TVU1nUzBWWkxTMHRMUzBLVFVacmQwVjNXVWhMYjFwSmVtb3dRMEZSV1VsTGIxcEplbW93UkVGUlkwUlJaMEZGWjFOdFRGQm5LMlZuTUdReFZFRnZjVk5GTWtoNGEzbFpWRXBNY1FwTlVuQTVNMmN5WldZeFJWcEhPRE53VVdwV1RVMU9aemxwTUZwcFRtOVdTbWgyU1hSRUsyRXllbk5RUlRoak1VRndjRzlCY0dSd1QwdDNQVDBLTFMwdExTMUZUa1FnVUZWQ1RFbERJRXRGV1MwdExTMHRDZz09In19fX0=",
  inclusion_proof: {
    log_index: 3640493126,
    root_hash: "f3424501e0966b02718f567459b8235f566267a9ca9c2fcc8ee4432f6ff1939b",
    tree_size: 3640493131,
    hashes: [
      "5266fd9f1085e1ff19513aa9d7720fa04fe50a6b71adb9e4be63f66b8246229b",
      "8e73a5b040e452d462f14d890d454a028f38bc24bc560ddb6ef3c5218c1eb077",
      "d0b7b570d08a5118ef81562402f89cad3b21a27219af259c288633902e2c37dc",
      "8853f9ab4cd6dcc00a421d6728007ffc01b902023b6d148eaedaa0609e55c4e7",
      "a149f350635e6d7b61cdb26298b8862e2c4438b9b311aa22b472669d4e989b28",
      "1bece5a3b72146c6ed38012232870d48430cbae52108f8ce6cb12af297c107bf",
      "318ee311bb0311992784c637c9ee28d733887b7b7c777a25ad18003c48a8d1a0",
      "5eace4a2f72569a5392f8429af79612e2ff4f1a8a561cf1e59ab0e05c22e981c",
      "1cff5d6bfcdff5fb96abe140a53930700cc53d6bb52a60d75e6026f40e6391af",
      "4fd58d91e7ae847048661d46f2b163efaddcd5f7372f66a9cfa373fdc9c7490f",
      "81a3519f61de2a76681dd56147633fa1bf5ce38adc1db96867b559b5a6cf8d95",
      "34a2f6334f1935089142817fc096b88e0fe5dd0f65fb6ebc21206a032e0785e9",
      "30981557d50213d5a8807bfe7bec3c359318878797f52aae2cc357935d81201c",
      "b7a1171b79e3f6017f5aca9db92d724eaeb44e047887456e021e7689c5ad3db2",
      "5cf7b1d68911dd07f55615ebfcb552a236a1f5c078475460bcafe646b99d58b6",
      "4a58b19d2df806100efb2448d856863d23a1f55e8949534f7cb9756c7c6b7106",
      "d436832b3ac234d061992758e6f163cfe369026c6661f60480109d3cbacc3f50",
      "c47fc30ac78b1ebf5e2a8613f2ab0e4592bbcd5744198587b95b6c56b0fde706",
    ],
    checkpoint: "rekor.sigstore.dev - 1193050959916656506\n3640493131\n80JFAeCWawJxj1Z0WbgjX1ZiZ6nKnC/MjuRDL2/xk5s=\n\n— rekor.sigstore.dev wNI9ajBFAiEAoXGgMSFec7tV3IqCosUNeirEugZebkeeqNS+/YZrAPECIA53A6NCDX9zc6sUt7yzF20wKHSyvLbWF9LCnM7z6g0k\n",
  },
  submitted_at: "2026-11-09T08:52:44.286Z",
};

async function checkPreCutoffGrandfatheredAllowlist(contentHash: string): Promise<{ ok: boolean; reason?: string }> {
  if (!PRE_CUTOFF_GRANDFATHERED_REVOCATION_ALLOWLIST.content_hashes.includes(contentHash)) {
    return { ok: false, reason: "revocation_missing_rekor_proof_not_grandfathered" };
  }
  if (!PRE_CUTOFF_GRANDFATHERED_REVOCATION_ALLOWLIST_REKOR_ENTRY) {
    return { ok: false, reason: "grandfathered_allowlist_not_yet_witnessed_in_rekor" };
  }
  // approval_attestation is additive metadata, attached AFTER the already-permanent 2026-11-09
  // Rekor entry -- that entry's artifact hash only binds schema_version/cutoff/content_hashes/
  // note. Must be excluded here, otherwise any later-added attestation would break the
  // already-logged entry (rekor_body_hash_mismatch).
  const { approval_attestation: attestation, ...allowlistWithoutApproval } = PRE_CUTOFF_GRANDFATHERED_REVOCATION_ALLOWLIST;
  const artifact = Buffer.from(canonicalEvidenceJson(allowlistWithoutApproval), "utf8");
  const staple = await verifyRekorInclusionForArtifact(artifact, PRE_CUTOFF_GRANDFATHERED_REVOCATION_ALLOWLIST_REKOR_ENTRY);
  if (!staple.ok) return { ok: false, reason: `grandfathered_allowlist_proof_invalid_${staple.reason}` };
  // 2026-11-10: second, independent anchor next to Rekor -- the same human-approval signer
  // already pinned system-wide for approval_attestation. Looked up lazily (only here, not at
  // every one of the 4 call sites unconditionally) because this branch is only reached for
  // pre-cutoff revocations without their own rekor_tlog_entry.
  if (!attestation) return { ok: false, reason: "grandfathered_allowlist_missing_approval_signature" };
  const approvalConsensus = await crossCheckTrustAnchor("human_approval");
  const trustedApprovalPublicKey = approvalConsensus.agreed_public_key_pem;
  if (!trustedApprovalPublicKey) return { ok: false, reason: "grandfathered_allowlist_missing_approval_trust_anchor" };
  const { signature: approvalSignature, public_key: approvalPublicKey, signer_key_id, ...approvalPayload } = attestation;
  const normalizedTrustedApprovalPublicKey = normalizePem(trustedApprovalPublicKey);
  // 09.12.2026 (A-075/A-078-Nachtrag, externer Kritiker): DER-Byte-Vergleich statt PEM-Text/Hash-
  // Text-Vergleich, s. Kommentar bei sameKeyMaterial()/canonicalKeyBodyForHash() oben.
  if (!sameKeyMaterial(approvalPublicKey, normalizedTrustedApprovalPublicKey) || signer_key_id !== evidenceSignerKeyId(normalizedTrustedApprovalPublicKey)) {
    return { ok: false, reason: "grandfathered_allowlist_untrusted_approval_signer" };
  }
  if (approvalPayload.allowlist_sha256 !== sha256(JSON.stringify(allowlistWithoutApproval))) {
    return { ok: false, reason: "grandfathered_allowlist_approval_hash_mismatch" };
  }
  if (!verify(null, Buffer.from(JSON.stringify(approvalPayload)), approvalPublicKey, toSignatureBuffer(approvalSignature))) {
    return { ok: false, reason: "grandfathered_allowlist_invalid_approval_signature" };
  }
  return { ok: true };
}

// 06.11.2026: uses computeEffectiveRevokedAt() above, only at the spot where a key is already
// looked up as "trusted" via crossCheckTrustAnchor() consensus (main()/runManifestSubcommand()
// below) -- no new check site for keys explicitly pinned via CLI argument. evidenceTimeIso comes
// from bundle.rfc3161_timestamp?.gen_time (the only timestamp in the bundle the signer cannot
// choose, see verifyRfc3161Binding()) -- if absent (still the majority of bundles today), a time
// comparison stays impossible and the check does NOT additionally fail (honestly "unprovable", no
// new behavior for existing bundles without a timestamp).
export async function checkSignerNotRevokedAfterEvidenceTime(
  consensus: TrustAnchorConsensus,
  evidenceTimeIso: string | null,
): Promise<{ ok: boolean; reason?: string }> {
  if (!consensus.agreed_key_id) return { ok: true };
  const record = consensus.revocations.find((r) => r.key_id === consensus.agreed_key_id);
  if (!record) return { ok: true };
  if (record.rekor_tlog_entry) {
    const staple = await verifyRekorStapling(record);
    if (!staple.ok) return { ok: false, reason: `revocation_proof_invalid_${staple.reason}` };
  } else {
    const allowlisted = await checkPreCutoffGrandfatheredAllowlist(revocationRecordContentHash(record));
    if (!allowlisted.ok) return allowlisted;
  }
  const effective = computeEffectiveRevokedAt(record);
  if (!effective || !evidenceTimeIso) return { ok: true };
  const evidenceMs = Date.parse(evidenceTimeIso);
  if (Number.isNaN(evidenceMs)) return { ok: true };
  if (evidenceMs > Date.parse(effective)) {
    return { ok: false, reason: "signer_key_revoked_before_evidence_time" };
  }
  return { ok: true };
}

// 05.09.2026 (Bauanleitung 1.4, Rest): der Kern -- ci_result als Pflicht-Gate -- war bereits
// fertig (siehe deriveDevTaskV2Outcome() oben, present.ci_result). Was fehlte: der signierte
// Diff wird nur INTERN gegen sich selbst geprueft (diff_full_sha256 stimmt mit dem mitgelieferten
// diff_full ueberein) -- das beweist Konsistenz des Bundles, nicht dass der Diff wirklich dem
// entspricht, was tatsaechlich auf GitHub gelandet ist. Ein kompromittierter/fehlerhafter
// Controller koennte intern konsistent luegen. Portiert die L2-Pruefung aus den manuellen
// prove-pr-*.sh-Skripten (alex-mrtb-verify-bundle-Repo) hierher, als automatischen Schritt statt
// eines Handablaufs pro PR: echter `git fetch` + `git diff` gegen den echten GitHub-Remote,
// Ergebnis-Hash gegen controller_evidence.diff_full_sha256 verglichen. Laeuft NUR hier im
// eigenstaendigen CLI-Verifier (braucht Netzwerk + git-Binary + ambiente Git-Credentials des
// Aufrufers fuer private Repos) -- nicht in der synchronen, reinen verifyBundleObject()/
// verifyEvidenceBundle(), die auch server-seitig in schnellen, netzwerkfreien Pfaden laeuft.
export interface GitHubDiffCheckResult {
  ok: boolean;
  reason?: string;
  repo?: string;
  base_commit?: string;
  result_commit?: string;
}

const GITHUB_OWNER_REPO_RE = /^[A-Za-z0-9._-]{1,100}$/;
const GIT_COMMIT_SHA_RE = /^[0-9a-fA-F]{7,40}$/;

function parseGithubPrReference(resultReference: string | null | undefined): { owner: string; repo: string } | null {
  if (!resultReference || !resultReference.startsWith("github_pr:")) return null;
  const url = resultReference.slice("github_pr:".length);
  const match = /^https:\/\/github\.com\/([^/]+)\/([^/]+)\/pull\/\d+$/.exec(url);
  if (!match) return null;
  const [, owner, repo] = match;
  if (!GITHUB_OWNER_REPO_RE.test(owner) || !GITHUB_OWNER_REPO_RE.test(repo)) return null;
  return { owner, repo };
}

/** Fail-closed bei fehlenden Voraussetzungen (kein github_pr-Verweis, keine Commit-Range) --
 *  liefert dann reason "not_applicable_*", KEIN ok:false-Fehlschlag, da requiredDevTaskEvidenceV2()
 *  Diff-Evidenz bereits unabhaengig davon erzwingt (siehe present.diff_full oben). Diese Funktion
 *  prueft nur die ZUSAETZLICHE Frage: stimmt der behauptete Diff mit dem echten GitHub-Diff ueberein. */
export async function crossCheckGitHubDiff(bundle: EvidenceBundle): Promise<GitHubDiffCheckResult> {
  const controller = bundle.controller_evidence;
  if (!controller) return { ok: false, reason: "not_applicable_missing_controller_evidence" };
  const repo = parseGithubPrReference(controller.result_reference);
  if (!repo) return { ok: false, reason: "not_applicable_no_github_pr_reference" };
  const baseCommit = controller.base_commit;
  const resultCommit = controller.repository_state?.result_commit ?? null;
  if (!baseCommit || !resultCommit) return { ok: false, reason: "not_applicable_missing_commit_range" };
  if (!GIT_COMMIT_SHA_RE.test(baseCommit) || !GIT_COMMIT_SHA_RE.test(resultCommit)) {
    return { ok: false, reason: "invalid_commit_sha_format" };
  }
  if (!controller.diff_full_sha256) return { ok: false, reason: "not_applicable_no_diff_full_sha256" };

  const repoSlug = `${repo.owner}/${repo.repo}`;
  const dir = mkdtempSync(path.join(tmpdir(), "alex-verify-github-diff-"));
  try {
    execFileSync("git", ["init", "-q"], { cwd: dir, stdio: "pipe" });
    execFileSync("git", ["remote", "add", "origin", `https://github.com/${repoSlug}.git`], { cwd: dir, stdio: "pipe" });
    execFileSync("git", ["fetch", "-q", "--depth=1", "origin", baseCommit], { cwd: dir, stdio: "pipe" });
    execFileSync("git", ["fetch", "-q", "--depth=1", "origin", resultCommit], { cwd: dir, stdio: "pipe" });
    // .trim() spiegelt exakt gitExec() in repoContributionPipeline.server.ts, das den
    // urspruenglichen `diff --cached HEAD`-Output vor dem Hashen ebenso trimmt -- ohne das wuerde
    // ein reiner Zeilenumbruch-Unterschied jeden echten, unveraenderten Diff faelschlich als
    // "manipuliert" melden.
    const diff = execFileSync("git", ["diff", baseCommit, resultCommit], { cwd: dir, maxBuffer: 200 * 1024 * 1024 }).toString().trim();
    const diffHash = sha256(diff);
    if (diffHash !== controller.diff_full_sha256) {
      return { ok: false, reason: "diff_mismatch", repo: repoSlug, base_commit: baseCommit, result_commit: resultCommit };
    }
    return { ok: true, repo: repoSlug, base_commit: baseCommit, result_commit: resultCommit };
  } catch (error) {
    return { ok: false, reason: `git_operation_failed:${error instanceof Error ? error.message : String(error)}` };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// Merkle-Verifikation nach RFC 6962 §2.1, identische Definition wie observer-service/src/merkle.ts
// (kein Shared Import, siehe Datei-Header). Nur die Pruef-Richtung (Audit-Path -> Root) wird hier
// gebraucht, nicht der Aufbau des Baums selbst.
interface ObserverAuditPathStep { hash: string; position: "left" | "right"; }
function observerLeafHash(data: Buffer): Buffer {
  return createHash("sha256").update(Buffer.concat([Buffer.from([0x00]), data])).digest();
}
function verifyObserverAuditPath(leaf: Buffer, path: ObserverAuditPathStep[], expectedRootHex: string): boolean {
  let acc = leaf;
  for (const step of path) {
    const sibling = Buffer.from(step.hash, "hex");
    const nodePrefix = Buffer.from([0x01]);
    acc = step.position === "left" ? createHash("sha256").update(Buffer.concat([nodePrefix, sibling, acc])).digest()
                                     : createHash("sha256").update(Buffer.concat([nodePrefix, acc, sibling])).digest();
  }
  return acc.toString("hex") === expectedRootHex;
}

export interface ObserverCheckResult {
  ok: boolean;
  reason?: string;
  anchor_status?: "pending" | "observer_reported_bitcoin_confirmed";
}

function reportedAnchorStatus(anchor: unknown): ObserverCheckResult["anchor_status"] | undefined {
  if (!anchor || typeof anchor !== "object") return undefined;
  const status = (anchor as { status?: unknown }).status;
  if (status === "pending") return "pending";
  if (status === "bitcoin_confirmed") return "observer_reported_bitcoin_confirmed";
  return undefined;
}

/** Fragt den Observer-Dienst FRISCH und DIREKT ab (nie nur die im Bundle mitgelieferte Kopie
 *  vertrauen -- sonst waere die Pruefung zirkulaer, derselbe Designfehler, der bei
 *  crossCheckTrustAnchor() in Phase 1.2 schon einmal vor dem Commit korrigiert wurde). Prueft den
 *  Merkle-Inclusion-Proof selbst nach. Eine Bitcoin-Bestaetigung wird hier NICHT kryptografisch
 *  geprueft. Der vom Observer gemeldete Status wird deshalb nur als
 *  `observer_reported_bitcoin_confirmed` ausgegeben und nicht als eigener Bitcoin-Nachweis.
 *
 *  06.11.2026 (externe Kritik, GitHub-Issue #4): expectedObserverUrl ist optional, weil dieser
 *  eigenstaendige Verifier (anders als eine interne Produktionspipeline mit einem einzigen
 *  konfigurierten Observer) absichtlich beliebige Evidence-Produzenten mit je eigenem
 *  Observer-Deployment pruefen kann/soll -- kein fester Wert ist hier allgemein richtig. Ein
 *  Aufrufer, der den erwarteten Observer kennt, MUSS ihn uebergeben; dann wird ein abweichender
 *  observer_url verworfen, BEVOR ueberhaupt gefetcht wird (sonst liesse sich mit einem
 *  bundle-eigenen observer_url ein beliebiger, auch interner/lokaler, Endpunkt als "unabhaengiger
 *  Observer" ausgeben -- SSRF plus faelschbare Selbstbestaetigung). */
export async function crossCheckObserverReceipt(bundleIn: EvidenceBundle, expectedObserverUrl?: string): Promise<ObserverCheckResult> {
  const bundle = withoutReceiptChainEntry(bundleIn);
  if (!bundle.observer_receipt) return { ok: false, reason: "not_applicable_no_observer_receipt" };
  if (expectedObserverUrl !== undefined && bundle.observer_receipt.observer_url !== expectedObserverUrl) {
    return { ok: false, reason: "observer_url_not_allowed" };
  }
  // 26.09.2026: epistemic_gate haengt NACH observer_receipt an (attachEpistemicGateAttestation(),
  // host/receipts.server.ts) -- gleicher Ausschluss noetig wie rfc3161_timestamp/approval_attestation
  // oben, sonst kennt der hier gehashte Stand ein Feld nicht, das beim Original-Attach noch fehlte.
  const { observer_receipt, epistemic_gate, ...withoutObserverReceipt } = bundle;
  const expectedBundleSha256 = sha256(JSON.stringify(withoutObserverReceipt));

  let response: Response;
  try {
    response = await fetch(`${observer_receipt.observer_url.replace(/\/$/, "")}/observer/receipt/${encodeURIComponent(bundle.bundle_id)}`);
  } catch (error) {
    return { ok: false, reason: `observer_unreachable:${error instanceof Error ? error.message : String(error)}` };
  }
  if (!response.ok) return { ok: false, reason: `observer_http_${response.status}` };
  const data: any = await response.json();
  if (!data.found) return { ok: false, reason: "observer_does_not_know_bundle" };
  if (data.bundle_sha256 !== expectedBundleSha256) return { ok: false, reason: "bundle_sha256_mismatch" };
  if (!data.inclusion || !data.anchor) return { ok: false, reason: "not_yet_anchored" };

  const leaf = observerLeafHash(Buffer.from(JSON.stringify({
    bundle_id: bundle.bundle_id,
    bundle_sha256: data.bundle_sha256,
    run_id: bundle.run_id,
    executed_at: bundle.executed_at,
    received_at: data.received_at,
  })));
  const inclusionOk = verifyObserverAuditPath(leaf, data.inclusion.audit_path, data.inclusion.root_hash);
  if (!inclusionOk) return { ok: false, reason: "inclusion_proof_invalid" };

  const anchorStatus = reportedAnchorStatus(data.anchor);
  if (!anchorStatus) return { ok: false, reason: "invalid_anchor_status" };
  return { ok: true, anchor_status: anchorStatus };
}

export async function crossCheckPolicyKernelObservation(bundle: EvidenceBundle): Promise<ObserverCheckResult> {
  const attestation = bundle.controller_evidence?.sandbox_attestation;
  const observation = attestation?.file_observation;
  const receipt = attestation?.policy_kernel_observer_receipt;
  if (!observation) return { ok: false, reason: "not_applicable_no_file_observation" };
  if (!receipt) return { ok: false, reason: "not_applicable_no_policy_kernel_observer_receipt" };
  if (observation.blocked_attempt_count !== 0) return { ok: false, reason: "not_applicable_blocked_attempts_present" };

  const expectedDigest = sha256(canonical({ blocked_attempts: [], file_observation: observation }));
  if (receipt.observation_digest_sha256 !== expectedDigest) return { ok: false, reason: "observation_digest_mismatch" };

  let response: Response;
  try {
    const url = `${receipt.observer_url.replace(/\/$/, "")}/observer/receipt/${encodeURIComponent(receipt.bundle_id)}?entry_type=${encodeURIComponent("policy_kernel_attestation@1.0")}`;
    response = await fetch(url);
  } catch (error) {
    return { ok: false, reason: `observer_unreachable:${error instanceof Error ? error.message : String(error)}` };
  }
  if (!response.ok) return { ok: false, reason: `observer_http_${response.status}` };
  const data: any = await response.json();
  if (!data.found) return { ok: false, reason: "observer_does_not_know_policy_kernel_attestation" };
  if (data.entry_type !== "policy_kernel_attestation@1.0") return { ok: false, reason: "observer_entry_type_mismatch" };
  if (data.observation_digest_sha256 !== expectedDigest) return { ok: false, reason: "observation_digest_mismatch" };
  if (!data.inclusion || !data.anchor) return { ok: false, reason: "not_yet_anchored" };

  const leaf = observerLeafHash(Buffer.from(JSON.stringify({
    bundle_id: receipt.bundle_id,
    entry_type: "policy_kernel_attestation@1.0",
    executed_at: observation.completed_at,
    observation_digest_sha256: data.observation_digest_sha256,
    received_at: data.received_at,
    run_id: receipt.run_id,
  })));
  if (!verifyObserverAuditPath(leaf, data.inclusion.audit_path, data.inclusion.root_hash)) {
    return { ok: false, reason: "inclusion_proof_invalid" };
  }
  const anchorStatus = reportedAnchorStatus(data.anchor);
  if (!anchorStatus) return { ok: false, reason: "invalid_anchor_status" };
  return { ok: true, anchor_status: anchorStatus };
}
// Bauanleitung Evidence-Standard, Punkt 3 (06.09.2026): "Proof Policies" -- Mindestbeweislage vor
// einer als "gated" markierten Aktion. Siehe spec/policies/README.md fuer das Format. Identische
// Kopie in server/services/mrtb/evidenceBundle.server.ts (kein Shared Import, siehe Datei-Header
// oben). `verifierChecks` MUSS aus einer echten, hier selbst durchgefuehrten Pruefung stammen
// (crossCheckObserverReceipt() etc. unten in main()) -- niemals eine blosse Behauptung aus dem
// Bundle selbst, sonst waere "independent_witness" nur Selbstauskunft (spec/INVARIANTS.md
// Invariante 1).
export interface ProofPolicy {
  policy_id: string;
  gates_action: string;
  capability?: string;
  description?: string;
  requires: {
    outcome?: EvidenceBundle["outcome"];
    claim_ladder_min?: ClaimLadder;
    human_approval?: "required";
    no_unsupported_required_claims?: boolean;
    independent_witness?: "required";
    /** 27.09.2026 (Iman/EMILIA-Feedback): identischer Diff wie evidenceBundle.server.ts -- siehe
     *  dortiger Kommentar fuer die volle Begruendung ("blind-spot coverage", Downgrade-Schutz). */
    epistemic_gate?: "required";
  };
  /** 03.10.2026: identischer Diff wie evidenceBundle.server.ts -- siehe dortiger Kommentar fuer die
   *  volle Begruendung (Agent-/Tenant-Scoping, fail-closed ohne das Feld). */
  applies_to?: {
    agent_types?: string[];
    tenant_plan?: string[];
  };
}

export interface ProofPolicyEvaluation {
  policy_id: string;
  gates_action: string;
  allowed: boolean;
  blocked_by: string[];
  evaluated: Record<string, { required: unknown; satisfied: boolean }>;
}

/** Identischer Diff wie evidenceBundle.server.ts -- siehe dortiger Kommentar. */
function proofPolicyAppliesTo(
  policy: ProofPolicy,
  context: { agentType?: string; tenantPlan?: string },
): boolean {
  const { applies_to } = policy;
  if (!applies_to) return true;
  if (applies_to.agent_types !== undefined) {
    if (context.agentType === undefined || !applies_to.agent_types.includes(context.agentType)) return false;
  }
  if (applies_to.tenant_plan !== undefined) {
    if (context.tenantPlan === undefined || !applies_to.tenant_plan.includes(context.tenantPlan)) return false;
  }
  return true;
}

export function evaluateProofPolicy(
  policy: ProofPolicy,
  bundle: EvidenceBundle,
  context: { effectiveClaimLadder: ClaimLadder; verifierChecks: Record<string, string>; agentType?: string; tenantPlan?: string },
  trustedPublicKey?: string,
): ProofPolicyEvaluation {
  if (!proofPolicyAppliesTo(policy, context)) {
    return { policy_id: policy.policy_id, gates_action: policy.gates_action, allowed: true, blocked_by: [], evaluated: {} };
  }
  const evaluated: Record<string, { required: unknown; satisfied: boolean }> = {};
  const blockedBy: string[] = [];
  const record = (name: string, required: unknown, satisfied: boolean) => {
    evaluated[name] = { required, satisfied };
    if (!satisfied) blockedBy.push(name);
  };
  const { requires } = policy;
  if (requires.outcome !== undefined) {
    record("outcome", requires.outcome, bundle.outcome === requires.outcome);
  }
  if (requires.claim_ladder_min !== undefined) {
    record("claim_ladder_min", requires.claim_ladder_min, claimLadderRank(context.effectiveClaimLadder) >= claimLadderRank(requires.claim_ladder_min));
  }
  if (requires.human_approval === "required") {
    record("human_approval", "required", bundle.approval_attestation_required === true);
  }
  if (requires.no_unsupported_required_claims === true) {
    record("no_unsupported_required_claims", true, !assessClaimEvidenceRefs(bundle).some(claim => claim.required && !claim.supported));
  }
  if (requires.independent_witness === "required") {
    record("independent_witness", "required", context.verifierChecks.observer_inclusion === "ok");
  }
  if (requires.epistemic_gate === "required") {
    // Identischer Diff wie evidenceBundle.server.ts: beide Bedingungen bewusst gleichrangig
    // UND-verknuepft (Schema-Zugehoerigkeit + unabhaengige Gate-Pruefung), siehe dortiger Kommentar.
    const hasCapableSchema = bundle.schema_version !== undefined && EPISTEMIC_GATE_REQUIRED_SCHEMA_VERSIONS.has(bundle.schema_version);
    const gateValid = hasCapableSchema && !!trustedPublicKey && verifyEpistemicGateBinding(bundle, trustedPublicKey).ok;
    record("epistemic_gate", "required", gateValid);
  }
  return { policy_id: policy.policy_id, gates_action: policy.gates_action, allowed: blockedBy.length === 0, blocked_by: blockedBy, evaluated };
}

// 31.10.2026: eigenes Subcommand statt eines weiteren schema_version-Zweigs unten -- das
// Binding-Manifest ist bewusst kompakt (kein eingebettetes source_bundle wie VerdictArtifactV1),
// braucht also IMMER zwei Dateien (Manifest + das Bundle, gegen das es nachgerechnet wird). Das
// passt nicht in das bestehende "eine Datei als argv[2]"-Modell, ohne es zu verbiegen -- ein
// expliziter Verb ("manifest") macht die Zwei-Dateien-Erwartung sofort sichtbar, statt sie ueber
// Positionsraten (argv[2] mal Bundle, mal Manifest) zu verschleiern. Der bestehende Ein-Datei-Pfad
// fuer Bundles/Verdict-Akten bleibt unangetastet.
async function runManifestSubcommand(): Promise<void> {
  const manifestPath = process.argv[3];
  const bundlePath = process.argv[4];
  if (!manifestPath || !bundlePath) {
    console.error("Usage: alex-verify manifest <manifest.json> <bundle.json> [controller-key.pem] [approval-key.pem]");
    console.error("  Ohne controller-key.pem: der Trust-Anchor wird automatisch gegen mehrere unabhaengige Kanaele geprueft.");
    process.exitCode = 1;
    return;
  }
  const manifest = JSON.parse(readFileSync(manifestPath, "utf-8")) as VerifierBindingManifestV1;
  if (manifest.schema_version !== "verifier-binding-manifest@1.0") {
    console.error(`Manifest verification failed: unsupported_manifest_schema (${String((manifest as { schema_version?: unknown }).schema_version)})`);
    process.exitCode = 2;
    return;
  }
  const bundle = JSON.parse(readFileSync(bundlePath, "utf-8")) as EvidenceBundle;

  let trustedPublicKey = process.argv[5] ? readFileSync(process.argv[5], "utf-8") : undefined;
  let trustedApprovalPublicKey = process.argv[6] ? readFileSync(process.argv[6], "utf-8") : undefined;
  if (refuseIfExampleEvidenceKeyPinnedAsTrustAnchor(trustedPublicKey)) return;
  if (!trustedPublicKey) {
    const consensus = await crossCheckTrustAnchor("evidence_package");
    printConsensus("evidence_package", consensus);
    if (consensus.agreed_public_key_pem) trustedPublicKey = consensus.agreed_public_key_pem;
    const revocationCheck = await checkSignerNotRevokedAfterEvidenceTime(consensus, bundle.rfc3161_timestamp?.gen_time ?? null);
    if (!revocationCheck.ok) {
      console.error(`Manifest verification failed: ${revocationCheck.reason}`);
      process.exitCode = 2;
      return;
    }
  }
  // Anders als der bestehende Bundle-Pfad weiter unten (der approval_attestation_required
  // voraussetzt): verifyVerifierBindingManifestV1() prueft approval_attestation IMMER unabhaengig
  // nach, wenn sie vorhanden ist (siehe dortiger Kommentar) -- die automatische Trust-Anchor-Suche
  // muss deshalb an derselben, nicht an der engeren Bedingung haengen, sonst waere approval_key
  // hier seltener gefunden als die Pruefung ihn tatsaechlich braucht.
  if (!trustedApprovalPublicKey && bundle.approval_attestation) {
    const consensus = await crossCheckTrustAnchor("human_approval");
    printConsensus("human_approval", consensus);
    if (consensus.agreed_public_key_pem) trustedApprovalPublicKey = consensus.agreed_public_key_pem;
    const revocationCheck = await checkSignerNotRevokedAfterEvidenceTime(consensus, bundle.rfc3161_timestamp?.gen_time ?? null);
    if (!revocationCheck.ok) {
      console.error(`Manifest verification failed: ${revocationCheck.reason}`);
      process.exitCode = 2;
      return;
    }
  }
  if (!trustedPublicKey) {
    console.error("Manifest verification failed: trusted evidence key unavailable");
    process.exitCode = 2;
    return;
  }

  const result = verifyVerifierBindingManifestV1(manifest, bundle, trustedPublicKey, trustedApprovalPublicKey);
  if (!result.ok) {
    console.error(`❌ Manifest verification failed: ${result.reason}`);
    process.exitCode = 2;
    return;
  }
  console.log(`✅ Verifier binding manifest for bundle ${manifest.bundle_id} (task ${manifest.task_id}, attempt ${manifest.attempt_number}) verified.`);
  console.log(`   base_sha=${manifest.base_sha}`);
  console.log(`   head_sha=${manifest.head_sha}`);
  console.log(`   diff_hash=${manifest.diff_hash}`);
  console.log(`   test_result_hash=${manifest.test_result_hash ?? "(kein CI-Ergebnis in diesem Bundle)"}`);
  console.log(`   approval_event_hash=${manifest.approval_event_hash ?? "(keine Freigabe in diesem Bundle)"}`);
  console.log(`   repo_state_timestamp=${manifest.repo_state_timestamp ? `${manifest.repo_state_timestamp.gen_time} (${manifest.repo_state_timestamp.tsa_url})` : "(kein RFC3161-Zeitstempel angehaengt)"}`);
}

async function main() {
  // 26.11.2026 (A-043): --example-evidence-key ist ein benanntes Flag, kein positionales Argument
  // (das Positionsschema argv[3]/argv[4]/... ist bereits belegt) -- aus argv herausfiltern, bevor
  // irgendeine positionale Auswertung laeuft, damit die bestehende Indizierung unveraendert bleibt.
  // Immer eine lokale PEM-Datei, nie ein Netzwerkaufruf (identisches Muster zu _verifier.py).
  const exampleEvidenceKeyFlagIndex = process.argv.indexOf("--example-evidence-key");
  let exampleEvidencePublicKey: string | undefined;
  if (exampleEvidenceKeyFlagIndex !== -1) {
    const keyPath = process.argv[exampleEvidenceKeyFlagIndex + 1];
    if (keyPath) exampleEvidencePublicKey = readFileSync(keyPath, "utf-8");
  }
  const argv = exampleEvidenceKeyFlagIndex === -1
    ? process.argv
    : process.argv.filter((_, i) => i !== exampleEvidenceKeyFlagIndex && i !== exampleEvidenceKeyFlagIndex + 1);

  if (argv[2] === "manifest") {
    return runManifestSubcommand();
  }

  const bundlePath = argv[2];
  if (!bundlePath) {
    console.error("Usage: verify <bundle.json> [controller-key.pem] [approval-key.pem] [validation.json evidence-key.pem review.json reviewer-key.pem] [--example-evidence-key <pem>]");
    console.error("  Ohne controller-key.pem: der Trust-Anchor wird automatisch gegen mehrere unabhaengige Kanaele geprueft.");
    console.error("Usage: alex-verify manifest <manifest.json> <bundle.json> [controller-key.pem] [approval-key.pem]");
    process.exitCode = 1;
    return;
  }

  const input = JSON.parse(readFileSync(bundlePath, "utf-8")) as EvidenceBundle | VerdictArtifactV1 | AgentPassportHistoryExportV1 | AgentPassportCardArtifactV1 | ChallengeResponseArtifactV1 | PhpExposureEvidenceArtifactV1;

  if (input.schema_version === "agent-passport-card@1.0") {
    const trustedKey = argv[3] ? readFileSync(argv[3], "utf-8") : undefined;
    if (!trustedKey) {
      console.error("Agent passport card verification failed: trusted public key required (argv[3])");
      process.exitCode = 2;
      return;
    }
    const cardResult = verifyAgentPassportCardV1(input, trustedKey);
    if (!cardResult.ok) {
      console.error(`Agent passport card verification failed: ${cardResult.reason}`);
      process.exitCode = 2;
      return;
    }
    console.log(`Agent passport card ${input.identity_line_id} for receipt ${input.receipt_id} verified offline.`);
    return;
  }

  if (input.schema_version === "agent-passport-history@1.0") {
    const trustedKey = argv[3] ? readFileSync(argv[3], "utf-8") : undefined;
    if (!trustedKey) {
      console.error("Agent passport history verification failed: trusted public key required (argv[3])");
      process.exitCode = 2;
      return;
    }
    const passportResult = verifyAgentPassportHistoryV1(input, trustedKey);
    if (!passportResult.ok) {
      console.error(`Agent passport history verification failed: ${passportResult.reason}`);
      process.exitCode = 2;
      return;
    }
    console.log(`Agent passport history ${input.identity_line_id} verified offline. ${input.entries.length} entr${input.entries.length === 1 ? "y" : "ies"}.`);
    return;
  }

  if (input.schema_version === "challenge-response@1.0") {
    const trustedKey = argv[3] ? readFileSync(argv[3], "utf-8") : undefined;
    if (!trustedKey) {
      console.error("Challenge response verification failed: trusted public key required (argv[3])");
      process.exitCode = 2;
      return;
    }
    const challengeResult = verifyChallengeResponseArtifactV1(input, trustedKey);
    if (!challengeResult.ok) {
      console.error(`Challenge response verification failed: ${challengeResult.reason}`);
      process.exitCode = 2;
      return;
    }
    console.log(`Challenge response ${input.challenge_id} for receipt ${input.receipt_id} verified offline. Outcome=${input.outcome}.`);
    return;
  }

  if (input.schema_version === "php-exposure-evidence@1.0") {
    const trustedKey = argv[3] ? readFileSync(argv[3], "utf-8") : undefined;
    if (!trustedKey) {
      console.error("PHP exposure evidence verification failed: trusted public key required (argv[3])");
      process.exitCode = 2;
      return;
    }
    const exposureResult = verifyPhpExposureEvidenceArtifactV1(input, trustedKey);
    if (!exposureResult.ok) {
      console.error(`PHP exposure evidence verification failed: ${exposureResult.reason}`);
      process.exitCode = 2;
      return;
    }
    console.log(`PHP exposure evidence for ${input.raw_evidence.hostname} verified offline. Verdict=${input.assessment.verdict} (${input.assessment.parsed_php_version ?? "unparsed"}).`);
    return;
  }

  const verdictArtifact = input.schema_version === "verdict-artifact@1.0" ? input : null;
  const bundle = verdictArtifact ? verdictArtifact.source_bundle : input as EvidenceBundle;
  let trustedPublicKey = argv[3] ? readFileSync(argv[3], "utf-8") : undefined;
  let trustedApprovalPublicKey = argv[4] ? readFileSync(argv[4], "utf-8") : undefined;
  if (refuseIfExampleEvidenceKeyPinnedAsTrustAnchor(trustedPublicKey)) return;

  if (!trustedPublicKey && isDevTaskV2Schema(bundle.schema_version)) {
    const consensus = await crossCheckTrustAnchor("evidence_package");
    printConsensus("evidence_package", consensus);
    if (consensus.agreed_public_key_pem) trustedPublicKey = consensus.agreed_public_key_pem;
    const revocationCheck = await checkSignerNotRevokedAfterEvidenceTime(consensus, bundle.rfc3161_timestamp?.gen_time ?? null);
    if (!revocationCheck.ok) {
      console.error(`Bundle verification failed: ${revocationCheck.reason}`);
      process.exitCode = 2;
      return;
    }
  }
  if (!trustedApprovalPublicKey && bundle.approval_attestation_required && bundle.approval_attestation) {
    const consensus = await crossCheckTrustAnchor("human_approval");
    printConsensus("human_approval", consensus);
    if (consensus.agreed_public_key_pem) trustedApprovalPublicKey = consensus.agreed_public_key_pem;
    const revocationCheck = await checkSignerNotRevokedAfterEvidenceTime(consensus, bundle.rfc3161_timestamp?.gen_time ?? null);
    if (!revocationCheck.ok) {
      console.error(`Bundle verification failed: ${revocationCheck.reason}`);
      process.exitCode = 2;
      return;
    }
  }

  if (verdictArtifact) {
    if (!trustedPublicKey) {
      console.error("Verdict artifact verification failed: trusted evidence key unavailable");
      process.exitCode = 2;
      return;
    }
    const ownBuildHash = "sha256:" + createHash("sha256").update(readFileSync(fileURLToPath(import.meta.url))).digest("hex");
    const verdictResult = verifyVerdictArtifactV1(verdictArtifact, trustedPublicKey, ownBuildHash, trustedApprovalPublicKey);
    if (!verdictResult.ok) {
      console.error(`Verdict artifact verification failed: ${verdictResult.reason}`);
      process.exitCode = 2;
      return;
    }
    console.log(`Verdict artifact ${bundle.bundle_id} verified. Verdict=${verdictArtifact.decision.verdict}, Claim-Ladder=${verdictArtifact.decision.claim_ladder}`);
    return;
  }

  // Same lightweight env-var pinning as getObserverSigningPublicKey() in alex-core's server
  // adapter (adapters/observerRelay.server.ts) -- alex-core does not generate/rotate this key
  // itself, it is only pinned here.
  const trustedObserverPublicKey = process.env.OBSERVER_SIGNING_PUBLIC_KEY_PEM;
  const result = verifyBundleObject(bundle, trustedPublicKey, trustedApprovalPublicKey, exampleEvidencePublicKey, trustedObserverPublicKey);
  const reading = buildCustomerReadingViewDe(bundle, trustedPublicKey, trustedApprovalPublicKey);
  if (reading.integrity === "checked") {
    for (const section of reading.sections) {
      console.log(`\n${section.question}`);
      for (const line of section.lines) console.log(`  ${line.warning ? "ACHTUNG: " : ""}${line.text}`);
    }
  }

  if (!result.ok) {
    console.error(`❌ Bundle verification failed: ${result.reason}`);
    process.exitCode = 2;
    return;
  }
  if (result.classification === "example_evidence_only") {
    console.warn("   ⚠ EXAMPLE EVIDENCE ONLY: signiert mit dem dedizierten example_evidence-Trust-Anchor-Key (oeffentliche Demo-/Beispiel-Bundles), NICHT mit dem echten evidence_package-Key. Keine echte Evidence.");
    // 27.11.2026 (Mirror-Sync-Nachtrag zu A-043/Exit-7): exit 7 ist in diesem oeffentlichen CLI
    // bereits fuer SELF-CONSISTENT ONLY belegt (siehe unten) -- hier exit 8, damit stderr nicht
    // das einzige Unterscheidungsmerkmal fuer Aufrufer bleibt, die nur den Exit-Code pruefen.
    process.exitCode = 8;
  }

  // 07.11.2026 (externe Kritik, AWM-Sketch-Review): ohne trustedPublicKey prueft der
  // Legacy-/Nicht-V2-Pfad die Signatur NUR gegen den im Bundle selbst eingebetteten public_key --
  // wer sein eigenes Keypair erzeugt, ein Event aendert und das Bundle komplett neu signiert,
  // bekaeme sonst "✅ ... verified" ausgegeben, obwohl niemand Fremdes den Signierschluessel
  // bestaetigt hat. isDevTaskV2Schema-Bundles sind unberuehrt (dort erzwingt crossCheckTrustAnchor()
  // weiter oben bzw. der Pin-Vergleich in verifyBundleObject() bereits einen echten Anker).
  if (!trustedPublicKey && !isDevTaskV2Schema(bundle.schema_version)) {
    console.log(`⚠️  SELF-CONSISTENT ONLY — no trust anchor. Signature matches the public_key embedded IN THIS BUNDLE, which proves nothing about who actually signed it (anyone can generate a keypair, edit an event, and re-sign). Pass a trusted-key.pem (the current key from https://alexproof.de/.well-known/alex-pubkey.json) as the second argument to verify the signer.`);
    process.exitCode = 7;
    return;
  }

  // Bauanleitung 1.4, Rest (05.09.2026): harte Zusatzpruefung, kein reines Konsistenz-Signal wie
  // ci_result (das der Controller selbst signiert) -- hier fragt der Verifier GitHub UNABHAENGIG
  // vom Controller. ALEX_VERIFY_SKIP_GITHUB_DIFF=1 als bewusster Not-Ausweg fuer
  // Offline-/CI-Umgebungen ohne Netzwerk -- druckt dann eine unuebersehbare Warnung statt
  // stillschweigend zu bestehen.
  if (process.env.ALEX_VERIFY_SKIP_GITHUB_DIFF === "1") {
    console.warn("   ⚠ GitHub-Diff-Gegenpruefung uebersprungen (ALEX_VERIFY_SKIP_GITHUB_DIFF=1) -- Diff-Aussage ist NICHT unabhaengig bestaetigt.");
  } else {
    const diffCheck = await crossCheckGitHubDiff(bundle);
    if (diffCheck.ok) {
      console.log(`   GitHub-Diff-Gegenpruefung: signierter Diff stimmt mit github.com/${diffCheck.repo}@${diffCheck.base_commit}..${diffCheck.result_commit} ueberein.`);
    } else if (diffCheck.reason?.startsWith("not_applicable_")) {
      console.log(`   GitHub-Diff-Gegenpruefung uebersprungen (${diffCheck.reason}) -- kein pruefbarer github_pr-Verweis im Bundle.`);
    } else {
      console.error(`❌ GitHub-Diff-Gegenpruefung fehlgeschlagen: ${diffCheck.reason}`);
      if (diffCheck.reason?.startsWith("git_operation_failed:")) {
        console.error("   Laeuft dieser Verifier in einer Sandbox ohne git-Binary/Netzwerkzugriff? ALEX_VERIFY_SKIP_GITHUB_DIFF=1 ueberspringt die Gegenpruefung bewusst (siehe README) -- die Diff-Aussage ist dann nicht unabhaengig bestaetigt.");
      }
      process.exitCode = 5;
      return;
    }
  }

  // checks: Rohbefunde je Zusatzpruefung, unabhaengig davon ob sie fuer dieses Bundle ueberhaupt
  // zutreffen -- "not_applicable" ist kein Fehlschlag. verifiedClaimLadder wird DARAUS am Ende
  // abgeleitet, niemals umgekehrt (Leitprinzip der Bauanleitung: die Ladder darf nur steigen, wenn
  // der Verifier den Nachweis tatsaechlich selbst erzwingt).
  const checks: Record<string, string> = { signature: "ok", hash_chain: "ok" };
  let reviewerPathReachedL3 = false;

  if (argv[5]) {
    const validationBytes = readFileSync(argv[5]);
    const validation = JSON.parse(validationBytes.toString("utf8")) as ValidationAttestationV1;
    const evidenceKey = argv[6] ? readFileSync(argv[6], "utf8") : "";
    const expectedCommit = bundle.controller_evidence?.repository_state?.result_commit ?? "";
    const validationResult = verifyValidationAttestation(validation, evidenceKey, expectedCommit, trustedPublicKey, trustedApprovalPublicKey);
    if (!validationResult.ok) { console.error(`Validation verification failed: ${validationResult.reason}`); process.exitCode = 3; return; }
    if (argv[7]) {
      const bundleBytes = readFileSync(bundlePath); const review = JSON.parse(readFileSync(argv[7], "utf8")) as ReviewerAttestationV1;
      const reviewerKey = argv[8] ? readFileSync(argv[8], "utf8") : "";
      const reviewResult = verifyReviewerAttestation(review, reviewerKey, bundleBytes, validationBytes, validation.public_key, validation.completed_at, trustedPublicKey, trustedApprovalPublicKey);
      if (!reviewResult.ok) { console.error(`Reviewer verification failed: ${reviewResult.reason}`); process.exitCode = 4; return; }
      console.log("   independent validation + reviewer signature verified (Claim-Ladder=L3)");
      checks.independent_reviewer = "ok";
      reviewerPathReachedL3 = true;
    } else {
      console.log("   independent validation verified; reviewer signature missing (Claim-Ladder remains L2)");
      checks.independent_reviewer = "validation_only";
    }
  }

  console.log(`✅ Bundle ${bundle.bundle_id} verified. Capability=${bundle.capability}, signed Claim-Ladder=${bundle.claim_ladder}`);

  // Bauanleitung "Geschichtete Evidence-Architektur" Punkt 1, DoD (05.09.2026): explizite
  // Verifier-Ausgabezeile fuer Contract-Hash/Scope/Erfolgskriterien. contract_bound_ok/scope_ok
  // sind unabhaengig aus den signierten Trace-Events nachgerechnet (nicht nur behauptet);
  // acceptance_assertions ist bereits Teil des signierten customer_evidence (gleiches
  // Vertrauensmodell wie open_risks/denied -- vom pruefenden Controller berechnet und signiert,
  // hier nicht nochmal unabhaengig neu abgeleitet).
  if (bundle.capability === DEVTASK_EXECUTION_CAPABILITY) {
    const hasContractBound = bundle.trace_events.some((e) => e.startsWith(DEVTASK_CONTRACT_BOUND_PREFIX));
    const scopeViolationCount = bundle.trace_events.filter((e) => e.startsWith(DEVTASK_SCOPE_VIOLATION_PREFIX)).length;
    const assertions = bundle.customer_evidence?.acceptance_assertions;
    const assertionText = assertions === undefined
      ? "nicht geprueft (kein CI-Abgleich in diesem Bundle)"
      : assertions.length === 0
        ? "keine definiert"
        : `${assertions.filter(a => a.satisfied === true).length}/${assertions.filter(a => a.satisfied !== null).length} erfuellt`;
    console.log(`   Contract-Hash geprueft: ${hasContractBound ? "ja" : "nein"}. Scope-Verstoesse: ${scopeViolationCount === 0 ? "keine" : scopeViolationCount}. Erfolgskriterien: ${assertionText}.`);

    // Bauanleitung "Geschichtete Evidence-Architektur" Punkt 2, DoD (05.09.2026): negative_claims
    // werden -- anders als acceptance_assertions oben -- direkt aus den signierten trace_events
    // unabhaengig nachgerechnet (gleiches Vertrauensmodell wie Contract-Hash/Scope-Verstoesse), nicht
    // aus dem vom Controller vorab bewerteten customer_evidence uebernommen. strength wird explizit
    // ausgeschrieben, damit "policy_derived" (informativ) nie wie "observed"/"attested"
    // (ladder-relevant) aussieht -- DoD-Anforderung "im Verifier-Output klar unterscheidbar".
    const negativeClaims = bundle.trace_events
      .map((e) => parseDevTaskEvent<DevTaskNegativeClaimTraceEvent>(e, DEVTASK_NEGATIVE_CLAIM_PREFIX))
      .filter((v): v is DevTaskNegativeClaimTraceEvent => v !== null);
    if (negativeClaims.length > 0) {
      const independent = negativeClaims.filter((c) => c.strength !== "policy_derived");
      const independentFailed = independent.filter((c) => c.result === false).length;
      const policyDerivedCount = negativeClaims.length - independent.length;
      console.log(`   Negative Claims: ${independent.length} observed/attested (${independentFailed === 0 ? "alle bestanden, ladder-relevant" : independentFailed + " fehlgeschlagen -- blockiert"}), ${policyDerivedCount} policy_derived (informativ, kein Ladder-Einfluss).`);
      for (const c of negativeClaims) {
        console.log(`     - ${c.claim}: ${c.result ? "bestanden" : "NICHT bestanden"} [${c.strength}] (${c.verified_by})`);
      }
    }
  }

  const diffEvidence = bundle.trace_events
    .map((e) => parseDevTaskEvent<DevTaskDiffEvidenceTraceEvent>(e, DEVTASK_DIFF_EVIDENCE_PREFIX))
    .find(Boolean);
  if (diffEvidence) {
    console.log(`   diff_stat sha256=${diffEvidence.diff_stat_sha256}`);
    if (diffEvidence.diff_full_sha256) {
      console.log(`   full diff sha256=${diffEvidence.diff_full_sha256} (scope: ${diffEvidence.scope})`);
    } else {
      console.log(`   (scope: ${diffEvidence.scope} -- no full-diff hash on this bundle)`);
    }
  }

  if (bundle.rfc3161_timestamp) {
    const tsResult = verifyRfc3161Binding(bundle);
    if (tsResult.ok) {
      console.log(`   RFC-3161 timestamp bound correctly: gen_time=${bundle.rfc3161_timestamp.gen_time}, tsa=${bundle.rfc3161_timestamp.tsa_url}`);
      checks.rfc3161_binding = "ok";
      const chainResult = verifyRfc3161TsaChain(bundle.rfc3161_timestamp);
      if (chainResult.ok) {
        console.log("   RFC-3161 TSA signature + certificate chain verified against pinned FreeTSA root CA (chain_verified=true).");
        checks.rfc3161_chain = "ok";
      } else {
        console.warn(`   ⚠ RFC-3161 timestamp bound, but TSA signature/chain NOT verified: ${chainResult.reason} -- ignoring it, bundle verdict above is unaffected.`);
        checks.rfc3161_chain = chainResult.reason ?? "failed";
      }
    } else {
      console.warn(`   ⚠ RFC-3161 timestamp present but ${tsResult.reason} -- ignoring it, bundle verdict above is unaffected`);
      checks.rfc3161_binding = tsResult.reason ?? "failed";
    }
  } else {
    checks.rfc3161_binding = "not_applicable_no_timestamp";
  }

  // A-016 (15.11.2026, spec/webauthn-approval-assertion@1.0.md): anders als innerhalb von
  // verifyVerifierBindingManifestV1() (dort Gesamt-Fail, gleiche Begruendung wie approval_attestation
  // dort) ist dies im Default-Pfad eine optionale Zusatzbeweisschicht wie rfc3161_timestamp/
  // observer_receipt, kein Pflichtfeld -- Andre, 15.11.2026, nach Vorlage beider Optionen: "das
  // beste davon bitte" (empfohlene Option: Warnung statt Gesamt-Fail, konsistent mit dem
  // tatsaechlichen Pattern dieses Pfades).
  if (bundle.controller_evidence?.webauthn_approval_assertion) {
    const webauthnResult = verifyWebauthnApprovalAssertionV1(bundle.controller_evidence.webauthn_approval_assertion);
    if (webauthnResult.ok) {
      console.log("   WebAuthn-Freigabe-Assertion unabhaengig verifiziert (Signatur passt zum eingebetteten Public Key).");
      checks.webauthn_assertion = "ok";
    } else {
      console.warn(`   ⚠ WebAuthn-Freigabe-Assertion vorhanden, aber NICHT verifiziert: ${webauthnResult.reason} -- ignoriert, Urteil oben bleibt unveraendert.`);
      checks.webauthn_assertion = webauthnResult.reason ?? "failed";
    }
  } else {
    checks.webauthn_assertion = "not_applicable_no_webauthn_assertion";
  }

  if (bundle.observer_receipt) {
    const observerResult = await crossCheckObserverReceipt(bundle);
    if (observerResult.ok) {
      console.log(`   Observer bestaetigt Aufnahme (${bundle.observer_receipt.observer_url}), Anker-Status: ${observerResult.anchor_status}.`);
      checks.observer_inclusion = "ok";
      checks.observer_anchor = observerResult.anchor_status ?? "unknown";
    } else {
      console.warn(`   ⚠ Observer-Quittung vorhanden, aber NICHT bestaetigt: ${observerResult.reason} -- ignoriert, Urteil oben bleibt unveraendert.`);
      checks.observer_inclusion = observerResult.reason ?? "failed";
    }
  } else {
    checks.observer_inclusion = "not_applicable_no_observer_receipt";
  }

  const policyKernelWitness = await crossCheckPolicyKernelObservation(bundle);
  checks.policy_kernel_witness = policyKernelWitness.ok ? "ok" : (policyKernelWitness.reason ?? "failed");
  if (policyKernelWitness.ok) {
    console.log(`   Policy-Kernel-Beobachtung frisch beim Observer bestaetigt, Anker-Status: ${policyKernelWitness.anchor_status}.`);
  } else if (bundle.controller_evidence?.sandbox_attestation?.file_observation) {
    console.warn(`   Policy-Kernel-Beobachtung nicht unabhaengig bestaetigt: ${policyKernelWitness.reason} -- Claim bleibt observed.`);
  }

  // spec/INVARIANTS.md: Nur die eigenstaendige, signierte Reviewer-Attestation bindet Bundle
  // und unabhaengige Validation semantisch. RFC-3161 und Observer belegen Integritaet/Zeit/Inklusion,
  // ergeben aber auch zusammen keine unabhaengige Wiederholung der behaupteten Arbeit.
  const baseClaimLadder = result.verified_claim_ladder ?? bundle.claim_ladder;
  const verifiedClaimLadder = reviewerPathReachedL3 && baseClaimLadder === "L2" ? "L3" : baseClaimLadder;

  // 05.09.2026: die fruehere "verified"-Zeile (oben, vor diesen Zusatzpruefungen gedruckt) zeigte
  // nur signed_claim_ladder -- wer nur die erste Zeile liest, sah nie ob dieser Lauf tatsaechlich
  // auf L3 hochgestuft hat. verified_claim_ladder stand bis jetzt nur versteckt im JSON-Block ganz
  // unten. Diese Zeile macht das menschenlesbare Ergebnis explizit, ohne die Berechnung zu aendern.
  console.log(
    claimLadderRank(verifiedClaimLadder) > claimLadderRank(bundle.claim_ladder)
      ? `   Verifizierte Claim-Ladder dieses Laufs: ${verifiedClaimLadder} (hochgestuft gegenueber dem signierten ${bundle.claim_ladder})`
      : claimLadderRank(verifiedClaimLadder) < claimLadderRank(bundle.claim_ladder)
      ? `   Verifizierte Claim-Ladder dieses Laufs: ${verifiedClaimLadder} (herabgestuft gegenueber dem signierten ${bundle.claim_ladder} -- frueherer, groeberer Berechnungsstand)`
      : `   Verifizierte Claim-Ladder dieses Laufs: ${verifiedClaimLadder} (keine Aenderung gegenueber dem signierten Wert)`
  );

  // Bauanleitung Evidence-Standard, Punkt 3 (06.09.2026): Proof-Policy-Gate, optional per
  // ALEX_VERIFY_POLICY_FILE. Laeuft NACH allen obigen Pruefungen, damit `checks` (insbesondere
  // observer_inclusion, echt live gegengecheckt oben) und verifiedClaimLadder bereits final
  // feststehen -- die Policy darf nur auf tatsaechlich vom Verifier selbst erhobenen Fakten
  // urteilen, nie auf blossen Bundle-Behauptungen (Invariante 1).
  let proofPolicyResult: ProofPolicyEvaluation | null = null;
  if (process.env.ALEX_VERIFY_POLICY_FILE) {
    const policy = JSON.parse(readFileSync(process.env.ALEX_VERIFY_POLICY_FILE, "utf-8")) as ProofPolicy;
    proofPolicyResult = evaluateProofPolicy(policy, bundle, { effectiveClaimLadder: verifiedClaimLadder, verifierChecks: checks }, trustedPublicKey);
    if (proofPolicyResult.allowed) {
      console.log(`\n✅ Proof-Policy '${proofPolicyResult.policy_id}' erfuellt -- gated action '${proofPolicyResult.gates_action}' ist erlaubt.`);
    } else {
      console.error(`\n⛔ Proof-Policy '${proofPolicyResult.policy_id}' NICHT erfuellt -- gated action '${proofPolicyResult.gates_action}' BLOCKIERT. Fehlende Bedingungen: ${proofPolicyResult.blocked_by.join(", ")}`);
    }
  }

  console.log("");
  // 29.11.2026 (A-043-Nachtrag 2, externer Kritiker -- echter Fund, Parity zu verify.py): eigenes
  // "classification"-Feld, damit ein Aufrufer, der nur stdout-JSON parst (nicht stderr/Exit-Code),
  // example_evidence_only von echtem verified unterscheiden kann.
  console.log(JSON.stringify({ classification: result.classification ?? null, signed_claim_ladder: bundle.claim_ladder, verified_claim_ladder: verifiedClaimLadder, verified_negative_claim_strengths: effectiveNegativeClaimStrengths(bundle, checks), checks, proof_policy: proofPolicyResult }, null, 2));

  if (proofPolicyResult && !proofPolicyResult.allowed) {
    process.exitCode = 6;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => { console.error(error); process.exit(1); });
}

// Point 4: display projection, never a second signed summary or a new ladder calculation.
// Keep identical in server and standalone. The existing customer_summary remains byte-stable.
export interface CustomerReadingLine { text: string; sources: string[]; warning?: boolean; }
export interface CustomerReadingView {
  integrity: "checked" | "rejected";
  reason?: string;
  bundle_id: string;
  sections: { question: string; lines: CustomerReadingLine[] }[];
}

export function buildCustomerReadingViewDe(
  bundle: EvidenceBundle, trustedPublicKey?: string, trustedApprovalPublicKey?: string,
): CustomerReadingView {
  const rejected = (reason: string): CustomerReadingView => ({
    integrity: "rejected", reason, bundle_id: bundle.bundle_id, sections: [],
  });
  try {
    const verification = verifyBundleObject(bundle, trustedPublicKey, trustedApprovalPublicKey);
    // The verifier's final outcome rejection is reached ONLY after signature, chain and
    // consistency checks. Failed/inconclusive evidence must remain readable as such.
    if (!verification.ok && verification.reason !== "non_verified_outcome:failed" &&
        verification.reason !== "non_verified_outcome:inconclusive") return rejected(verification.reason ?? "verification_failed");
    if (!isDevTaskV2Schema(bundle.schema_version) || bundle.capability !== DEVTASK_EXECUTION_CAPABILITY || !bundle.controller_evidence) {
      return rejected("unsupported_reading_schema");
    }
    const controller = bundle.controller_evidence;
    const sections: CustomerReadingView["sections"] = [
      { question: "Was wurde erlaubt?", lines: [] },
      { question: "Was wurde getan?", lines: [] },
      { question: "Was wurde nicht getan?", lines: [] },
      { question: "Warum darf ich dem Ergebnis vertrauen?", lines: [] },
    ];
    const add = (section: number, text: string, sources: string[], warning = false) => {
      sections[section].lines.push({ text, sources, ...(warning ? { warning: true } : {}) });
    };
    const entries = (prefix: string) => bundle.trace_events.flatMap((event, index) => {
      if (!event.startsWith(prefix)) return [];
      const value = JSON.parse(event.slice(prefix.length));
      if (!value || typeof value !== "object") throw new Error("invalid_reading_event");
      return [{ value, source: `/trace_events/${index}` }];
    });
    const ownEntries = (prefix: string) => entries(prefix).filter(({ value }) =>
      value.task_id === controller.task_id && value.attempt_number === controller.attempt_number);
    const snapshot = controller.contract_snapshot;
    const contractSource = "/controller_evidence/contract_snapshot";
    if (snapshot) {
      if (typeof snapshot.rawText !== "string" || !Array.isArray(snapshot.acceptanceCriteria)) return rejected("invalid_contract_snapshot");
      add(0, `Eingefrorener Auftrag (Originaltext): ${snapshot.rawText}`, [contractSource + "/rawText"]);
      for (const [index, criterion] of snapshot.acceptanceCriteria.entries()) {
        if (typeof criterion !== "string") return rejected("invalid_contract_snapshot");
        add(0, `Vereinbartes Erfolgskriterium: ${criterion}`, [contractSource + `/acceptanceCriteria/${index}`]);
      }
      if (typeof snapshot.protectExistingTests === "boolean") add(0,
        snapshot.protectExistingTests ? "Bestehende Tests sollten geschuetzt bleiben." : "Schutz bestehender Tests war nicht angefordert.",
        [contractSource + "/protectExistingTests"]);
      add(0, "Der eingefrorene Auftrag stimmt mit seinem signierten Pruefwert ueberein. Freitext ist keine maschinell gepruefte Liste erlaubter Aktionen.",
        [contractSource, ...ownEntries(DEVTASK_CONTRACT_BOUND_PREFIX).map(e => e.source)]);
    } else {
      add(0, "Contract-Pruefung des Auftragstexts in diesem Bundle nicht enthalten.", [contractSource], true);
      if (bundle.customer_evidence) add(0, `Auftrag laut signierter Zusammenfassung: ${bundle.customer_evidence.brief.raw_text}`,
        ["/customer_evidence/brief/raw_text"]);
    }
    const approval = ownEntries(DEVTASK_HUMAN_APPROVAL_PREFIX);
    if (approval.length) for (const entry of approval) add(0,
      `Freigabe protokolliert von: ${entry.value.actor_id}.`, [entry.source]);
    else add(0, "Keine Freigabe in diesem Bundle protokolliert.", ["/trace_events"]);

    for (const { value, source } of ownEntries(DEVTASK_OUTCOME_PREFIX)) {
      const states: Record<string, string> = { COMPLETED: "abgeschlossen", ABORTED: "abgebrochen", FAILED: "fehlgeschlagen" };
      add(1, `Protokollierter Ausfuehrungsstatus: ${states[value.outcome] ?? value.outcome}.`, [source]);
    }
    const outcomes: Record<string, string> = { verified: "Die im Bundle verlangten Nachweise sind erfuellt.", failed: "Der Lauf erfuellt die Nachweisanforderungen nicht.", inconclusive: "Die Nachweise reichen fuer ein abschliessendes Ergebnis nicht aus." };
    add(1, outcomes[bundle.outcome], ["/outcome", "/required_evidence"], bundle.outcome !== "verified");
    if (controller.result_reference) add(1, `Protokolliertes Ergebnis: ${controller.result_reference}`, ["/controller_evidence/result_reference"]);
    const repository = controller.repository_state;
    if (repository) for (const [index, file] of repository.changed_files.entries()) {
      const labels: Record<string, string> = { A: "hinzugefuegt", M: "geaendert", D: "entfernt" };
      add(1, `Laut signiertem Dateinachweis ${labels[file.status] ?? file.status}: ${file.path}`,
        [`/controller_evidence/repository_state/changed_files/${index}`]);
    }
    else add(1, "Dateiaenderungs-Pruefung in diesem Bundle nicht enthalten.", ["/controller_evidence/repository_state"], true);
    for (const { value, source } of ownEntries(DEVTASK_CI_RESULT_PREFIX)) {
      const states: Record<string, string> = { success: "erfolgreich", failure: "fehlgeschlagen", pending: "noch offen", none: "kein Ergebnis", neutral: "neutral", skipped: "uebersprungen", other: "nicht eindeutig" };
      add(1, `Protokollierte externe Tests insgesamt: ${states[value.conclusion] ?? value.conclusion}.`, [source]);
      for (const check of value.checks ?? []) add(1, `Protokollierter Check ${check.name}: ${states[check.conclusion] ?? check.conclusion}.`, [source], check.conclusion !== "success");
    }
    const assertions = bundle.customer_evidence?.acceptance_assertions;
    if (assertions === undefined) add(1, "Erfolgskriterien-Pruefung in diesem Bundle nicht enthalten.", ["/customer_evidence/acceptance_assertions"], true);
    else if (!assertions.length) add(1, "Keine maschinell pruefbaren Erfolgskriterien im Bundle aufgefuehrt.", ["/customer_evidence/acceptance_assertions"]);
    else for (const [index, assertion] of assertions.entries()) add(1,
      `Kriterium laut signierter Auswertung: ${assertion.description} ? ${assertion.satisfied === null ? "nicht maschinell pruefbar" : assertion.satisfied ? "erfuellt" : "nicht erfuellt"}.`,
      [`/customer_evidence/acceptance_assertions/${index}`], assertion.satisfied !== true);

    const negative = ownEntries(DEVTASK_NEGATIVE_CLAIM_PREFIX);
    const claimLabels: Record<string, string> = {
      no_network_outside_scope: "Kein Netzwerkzugriff ausserhalb der erlaubten Grenzen",
      no_secret_access: "Kein Zugriff auf geheime Zugangsdaten",
      no_write_outside_allowlist: "Keine Schreibzugriffe ausserhalb der erlaubten Pfade",
      no_irreversible_effect_outside_allowed_targets: "Kein irreversibler Effekt ausserhalb erlaubter Ziele (Netzwerk + Schreibzugriff zusammen)",
      no_capability_added_mid_run: "Keine Capability nach Laufstart hinzugefuegt",
      no_observed_secret_egress: "Kein beobachteter Secret-Egress an der Credential-Zugriffsgrenze (keine Netzwerk-Payload-Inspektion)",
    };
    const strengths: Record<string, string> = {
      policy_derived: "Aus der Konfiguration abgeleitet; nicht durch Laufzeitbeobachtung oder unabhaengig bestaetigt",
      observed: "Aus aufgezeichnetem Laufzeitverhalten abgeleitet; vom Controller berichtet",
      attested: "Im Nachweis als unabhaengig bestaetigt eingestuft; diese Bestaetigung wird hier nicht separat nachgeprueft",
      independently_witnessed: "Durch ein eigenstaendiges Artefakt einer unabhaengigen Instanz belegt",
      cryptographically_verified: "Kryptographische Bindung und Vertrauenskette wurden vom Verifier selbst geprueft",
    };
    for (const claim of Object.keys(claimLabels)) if (!negative.some(e => e.value.claim === claim)) {
      add(2, `${claimLabels[claim]}: Pruefung in diesem Bundle nicht enthalten.`, ["/trace_events"], true);
    }
    for (const { value, source } of negative) {
      if (typeof value.result !== "boolean" || !Object.hasOwn(strengths, value.strength) || typeof value.verified_by !== "string" || typeof value.claim !== "string") return rejected("invalid_negative_claim");
      add(2, `${claimLabels[value.claim] ?? value.claim}: ${value.result ? "laut Nachweis bestaetigt" : "NICHT bestaetigt"}. ${strengths[value.strength]}. Nachweisursprung: ${value.verified_by}.`,
        [source], !value.result);
    }
    // Handoff filtering is not a contract or sandbox violation (see point 1).
    for (const [index, denied] of (bundle.customer_evidence?.denied ?? []).entries()) add(2,
      `Bei der Dateiuebergabe abgelehnt: ${denied.path} (${denied.reason}). Das allein belegt keinen Auftragsverstoss.`,
      [`/customer_evidence/denied/${index}`]);

    const ladderMeaning: Record<string, string> = {
      L0: "Ein erfolgreich nachgewiesenes Ergebnis liegt nicht vor.",
      L1: "Die verlangten Bundle-Nachweise sind erfuellt; die Freigabe ist nicht an einen Passkey gebunden.",
      L2: "Die verlangten Bundle-Nachweise sind erfuellt. Das allein ist keine unabhaengige Wiederholung der Arbeit.",
    };
    // Der signierte Wert kann aus einer frueheren, groeberen Berechnung stammen (siehe
    // claimLadderRank()-Kommentar oben) -- angezeigt wird immer die heute tatsaechlich
    // nachvollziehbare (ggf. niedrigere) Stufe, nie ein hoeherer, nur behaupteter Wert.
    const effectiveLadder = verification.verified_claim_ladder ?? bundle.claim_ladder;
    add(3, ladderMeaning[effectiveLadder] ?? "Fuer diese Nachweisstufe ist hier keine Erklaerung hinterlegt.", ["/claim_ladder"]);
    add(3, `Nachweisstufe dieses Bundles: ${effectiveLadder}. Signatur, Pruefwertkette und abgeleitetes Ergebnis wurden gegen die hinterlegten Vertrauensschluessel geprueft.`,
      ["/claim_ladder", "/signature", "/trace_hash_chain", "/outcome"]);
    if (effectiveLadder !== bundle.claim_ladder) add(3,
      `Hinweis: Der im Bundle signierte Wert (${bundle.claim_ladder}) stammt aus einer frueheren, weniger differenzierten Berechnung. Nach heutigem, praeziserem Massstab bestaetigt sich nur ${effectiveLadder}.`,
      ["/claim_ladder"], true);
    add(3, "Diese Ansicht prueft Bundle-Konsistenz. Sie fuehrt die Arbeit nicht erneut aus und bestaetigt weder fachliche Richtigkeit noch externe Observer-/Reviewer-Nachweise. Dafuer ist der unabhaengige Verifier mit seinen Zusatzpruefungen erforderlich.",
      ["/required_evidence", "/claim_ladder"]);
    // 06.09.2026: reine Vorhandensein-Aussage, keine Live-Nachpruefung (die macht bewusst nur der
    // unabhaengige Verifier ueber crossCheckObserverReceipt() -- Satz direkt darueber). Macht eine
    // bereits bestehende, aber bisher nur im CLI-Verifier sichtbare Eigenschaft (separater Host,
    // separater Signierschluessel) auch in der Nicht-Entwickler-Leseschicht benennbar.
    if (bundle.observer_receipt) add(3,
      `Zusaetzlich von einem unabhaengigen Beobachter auf einem separaten Server mit eigenem Signierschluessel aufgezeichnet (${bundle.observer_receipt.observer_url}). Ob der Beobachter das heute noch live bestaetigt, prueft nur der unabhaengige Verifier, nicht diese Ansicht.`,
      ["/observer_receipt"]);
    else add(3, "Kein unabhaengiger Zweit-Server-Beleg (Observer) fuer diesen Lauf vorhanden.", ["/observer_receipt"], true);
    const scope = ownEntries(DEVTASK_SCOPE_VIOLATION_PREFIX);
    for (const { value, source } of scope) add(3, `Grenzverstoss protokolliert: ${value.detail} (${value.violation_type}).`, [source], true);
    const contradictions = entries(DEVTASK_CONTRADICTION_PREFIX);
    if (!contradictions.length) add(3, "Widerspruchs-Pruefung in diesem Bundle nicht enthalten; keine Aussage ueber Widerspruchsfreiheit.", ["/trace_events"], true);
    for (const { value, source } of contradictions) {
      if (typeof value.resolved !== "boolean" || typeof value.subject !== "string" || typeof value.property !== "string") return rejected("invalid_contradiction");
      add(3, `${value.resolved ? "Als aufgeloest protokollierter" : "OFFENER"} Widerspruch: ${value.subject} / ${value.property}. Vorheriger Nachweis: ${value.previous_bundle_id}; aktueller Nachweis: ${value.current_bundle_id}. Stand: ${value.detected_at}.`,
        [source], !value.resolved);
    }
    const risks = bundle.customer_evidence?.open_risks;
    if (risks === undefined) add(3, "Pruefung offener Risiken in diesem Bundle nicht enthalten.", ["/customer_evidence/open_risks"], true);
    else if (!risks.length) add(3, "Keine offenen Risiken im Bundle erfasst; das bedeutet nicht Risikofreiheit.", ["/customer_evidence/open_risks"]);
    else for (const [index, risk] of risks.entries()) add(3,
      `Offenes Risiko laut Nachweis: ${risk.description}${risk.recommended_action ? ` Empfohlener naechster Schritt: ${risk.recommended_action}` : ""}`,
      [`/customer_evidence/open_risks/${index}`], true);
    return { integrity: "checked", bundle_id: bundle.bundle_id, sections };
  } catch {
    return rejected("invalid_bundle_or_reading_data");
  }
}
