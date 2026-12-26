#!/usr/bin/env node
// Reason-Code-Paritaetscheck zwischen verify.ts und verify.py.
//
// Hintergrund: fast jeder externe Fund im A-078/A-043-Strang seit November war eine
// Luecke, die in einer Sprache laengst geschlossen war und in der anderen nicht (Stichworte:
// decision=null, schema_version, Key-Normalisierung). Dieses Skript findet genau diese Klasse
// von Luecken automatisch, statt sie Runde fuer Runde einzeln von aussen gemeldet zu bekommen.
//
// Vorgehen:
// 1. Top-level-Funktionen in beiden Dateien einsammeln.
// 2. Paare bilden ueber die Namenskonvention snake_case(py) <-> camelCase(ts), die im Code
//    durchgehend eingehalten wird (verify_reviewer_attestation <-> verifyReviewerAttestation
//    usw.), plus eine kurze manuelle Ausnahmeliste fuer die bekannten Abweichungen
//    (verify()/verifyBundleObject()).
// 3. Innerhalb jedes Funktionspaars alle literalen Reason-Codes aus "ok: false, reason: ..."
//    (TS) bzw. "return False, ..." (Python) extrahieren und die Mengen je Code zaehlen.
// 4. Abweichende Zaehlungen melden.
//
// Bewusste Grenzen (siehe docs/ASSUMPTIONS.md-Eintrag, falls einer existiert -- sonst hier):
// - Nur Funktionen, die ueber die Namenskonvention oder die manuelle Liste gepaart werden,
//   werden verglichen. Funktionen, die nur in einer Sprache existieren (z.B. live Rekor-/
//   Git-/Observer-HTTP-Operationen, die es im schlanken Python-Skript nicht gibt), werden
//   NICHT als Luecke gemeldet -- das waere by design und nur Rauschen.
// - Nur Reason-Codes, die als String-Literal (ggf. mit Template-/f-string-Praefix vor der
//   ersten Interpolation) erkennbar sind, werden gezaehlt. Reine Pass-through-Reasons
//   (`reason: someCheck.reason`, `return False, str(error)`) werden ignoriert, weil sie
//   dynamisch sind und nicht sinnvoll gegen eine feste Zeichenkette verglichen werden koennen.
// - Eine Zaehlungs-Uebereinstimmung beweist nicht, dass der Code an der semantisch *gleichen*
//   Stelle ausgeloest wird -- nur, dass er in beiden Dateien gleich oft als Literal vorkommt.
//   Das Skript ersetzt keine Tests, nur die Suche nach Kandidaten.
//
// Nutzung: node tools/gapscan/reason-code-parity.mjs [verify.ts] [verify.py]
// Ohne Argumente: verify.ts/verify.py im Repo-Root (relativ zu diesem Skript).

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const tsPath = process.argv[2] ?? join(repoRoot, "verify.ts");
const pyPath = process.argv[3] ?? join(repoRoot, "verify.py");

let tsSrc = readFileSync(tsPath, "utf8");
const pySrc = readFileSync(pyPath, "utf8");

// Der einzige bekannte Fall eines mehrzeiligen "ok: false, ... reason:"-Objekts im Code
// (trace_outcome_mismatch) auf eine Zeile ziehen, damit die zeilenbasierte Extraktion unten
// ihn erfasst.
tsSrc = tsSrc.replace(/ok:\s*false,\s*\n\s*/g, "ok: false, ");

const tsLines = tsSrc.split("\n");
const pyLines = pySrc.split("\n");

function camelToSnake(s) {
  return s.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
}

// --- Funktionsgrenzen einsammeln ---

const tsFns = [];
tsLines.forEach((line, i) => {
  const m = line.match(/^(export )?(async )?function ([A-Za-z0-9_]+)\(/);
  if (m) tsFns.push({ name: m[3], start: i });
});

function tsFnBody(idx) {
  const fn = tsFns[idx];
  const limit = idx + 1 < tsFns.length ? tsFns[idx + 1].start : tsLines.length;
  let depth = 0;
  let started = false;
  let end = limit - 1;
  for (let i = fn.start; i < limit; i++) {
    for (const ch of tsLines[i]) {
      if (ch === "{") { depth++; started = true; }
      else if (ch === "}") depth--;
    }
    if (started && depth <= 0) { end = i; break; }
  }
  return tsLines.slice(fn.start, end + 1);
}

const pyFns = [];
pyLines.forEach((line, i) => {
  const m = line.match(/^def ([A-Za-z0-9_]+)\(/);
  if (m) pyFns.push({ name: m[1], start: i });
});

function pyFnBody(idx) {
  const limit = idx + 1 < pyFns.length ? pyFns[idx + 1].start : pyLines.length;
  return pyLines.slice(pyFns[idx].start, limit);
}

// --- Paarung ---

// Bekannte Ausnahmen von der snake_case<->camelCase-Konvention. Neue Eintraege hier nur mit
// Begruendung im Commit -- jede weitere Ausnahme ist ein Signal, dass die Konvention selbst
// broeckelt.
const MANUAL_PAIRS = [["verifyBundleObject", "verify"]];

const pyBySnake = new Map(pyFns.map((f, i) => [f.name, i]));
const pairs = [];
tsFns.forEach((tf, i) => {
  const snake = camelToSnake(tf.name);
  if (pyBySnake.has(snake)) pairs.push({ tsName: tf.name, pyName: snake, tsIdx: i, pyIdx: pyBySnake.get(snake) });
});
for (const [tsName, pyName] of MANUAL_PAIRS) {
  if (!pairs.some((p) => p.tsName === tsName)) {
    const tsIdx = tsFns.findIndex((f) => f.name === tsName);
    if (tsIdx !== -1 && pyBySnake.has(pyName)) pairs.push({ tsName, pyName, tsIdx, pyIdx: pyBySnake.get(pyName) });
  }
}

// --- Reason-Code-Extraktion (nur literale/praefix-erkennbare Codes, s. Grenzen oben) ---

function classifyTsLine(line) {
  let m;
  if (/reason:\s*string\b/.test(line)) return null; // Typ-Deklaration, keine echte Rueckgabe
  if ((m = line.match(/reason:\s*`([^`]*?)\$\{/))) return m[1];
  if ((m = line.match(/reason:\s*"([a-zA-Z0-9_:]+)"\s*\+/))) return m[1];
  if ((m = line.match(/reason:\s*"([a-zA-Z0-9_]+)"/))) return m[1];
  if ((m = line.match(/reason:\s*[a-zA-Z0-9_.]+\s*\?\?\s*"([a-zA-Z0-9_]+)"/))) return m[1];
  if ((m = line.match(/instanceof\s+Error\s*\?[^:]+:\s*"([a-zA-Z0-9_]+)"/))) return m[1];
  return null;
}

function classifyPyLine(line) {
  let m;
  if ((m = line.match(/return False,\s*f"([a-zA-Z0-9_:]*?)\{/))) return m[1];
  if ((m = line.match(/return False,\s*"([a-zA-Z0-9_:]+)"\s*\+/))) return m[1];
  if ((m = line.match(/return False,\s*"([a-zA-Z0-9_]+)"/))) return m[1];
  if ((m = line.match(/return False,\s*[a-zA-Z0-9_.]+\s*or\s*"([a-zA-Z0-9_]+)"/))) return m[1];
  return null;
}

function tally(lines, isMarker, classify) {
  const t = new Map();
  for (const l of lines) {
    if (!isMarker(l)) continue;
    const code = classify(l);
    if (code) t.set(code, (t.get(code) || 0) + 1);
  }
  return t;
}

let totalDiffs = 0;
const report = [];
for (const p of pairs) {
  const tsTally = tally(tsFnBody(p.tsIdx), (l) => l.includes("ok: false"), classifyTsLine);
  const pyTally = tally(pyFnBody(p.pyIdx), (l) => /return False,/.test(l), classifyPyLine);
  const allCodes = new Set([...tsTally.keys(), ...pyTally.keys()]);
  for (const code of allCodes) {
    const tN = tsTally.get(code) || 0;
    const pN = pyTally.get(code) || 0;
    if (tN !== pN) {
      report.push({ pair: `${p.tsName}()/${p.pyName}()`, code, ts: tN, py: pN });
      totalDiffs++;
    }
  }
}

console.log(`Geprueft: ${pairs.length} Funktionspaare (Namenskonvention + ${MANUAL_PAIRS.length} manuelle Ausnahme(n)).`);
if (report.length === 0) {
  console.log("Keine Abweichungen gefunden.");
} else {
  console.log(`\n${report.length} abweichende Reason-Code-Zaehlung(en):\n`);
  for (const r of report) {
    console.log(`  [${r.pair}] "${r.code}": ts=${r.ts} py=${r.py}`);
  }
}
process.exitCode = totalDiffs > 0 ? 1 : 0;
