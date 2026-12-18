# Independent Evidence Bundle Verifier

[![test](https://github.com/Alex-Proof/alex-mrtb-verify-bundle/actions/workflows/test.yml/badge.svg)](https://github.com/Alex-Proof/alex-mrtb-verify-bundle/actions/workflows/test.yml)

Der wichtigste Unabhaengigkeitstest ist als reproduzierbares Paket unter `independence/`
dokumentiert: offline, auf einem fremden Linux-System und bei vollstaendig gestoppter
ALEX-Runtime.

## Worum es geht

ALEX erzeugt zu jedem Lauf ein signiertes Beweispaket. **Du musst uns nicht glauben, dass es stimmt --
du kannst es selbst nachrechnen.** Genau das macht dieser Verifier: offline, auf deinem eigenen Rechner,
ohne Zugriff auf ALEX oder Bewusst.Ki.

Das Besondere: es gibt ihn **zweimal** -- einmal in TypeScript, einmal in Python, als zwei voneinander
unabhaengige Implementierungen. Beide kommen fuer jedes Beweispaket **zeichengenau zum selben Urteil**.
Du vertraust also nicht einmal einem einzelnen Pruefprogramm: zwei getrennte Programme muessen sich
einig sein.

Was der Verifier **nicht** behauptet: dass eine Aenderung fachlich *richtig* war -- das entscheidet eine
Review gegen Auftrag und Abnahmekriterien. Er beweist: die Beweiskette ist echt, unveraendert und von
ALEX signiert, nachrechenbar von jedem.

## Prüf es selbst (ca. 1 Minute)

Voraussetzung: [Node.js ≥ 20](https://nodejs.org) und/oder Python 3 (fuer Python genuegt das
System-OpenSSL, keine zusaetzlichen Pakete).

```bash
git clone https://github.com/Alex-Proof/alex-mrtb-verify-bundle
cd alex-mrtb-verify-bundle
npm install && npm run build
```

**Ein echtes, signiertes Ergebnis selbst prüfen** -- in Python:

```bash
python verify.py independence/demo-pr-38.json \
  independence/trusted-evidence.pem independence/trusted-approval.pem
# -> VERIFIED
```

…oder in TypeScript, dasselbe Urteil (beendet mit Code 0, verified_claim_ladder: L1):

```bash
node dist/verify.js independence/demo-pr-38.json \
  independence/trusted-evidence.pem independence/trusted-approval.pem
```

(Offline zeigt der Report `observer_inclusion: observer_unreachable` -- der live laufende, unabhaengige
Beobachter-Dienst ist dann nicht erreichbar. Das aendert das Urteil nicht.)

**Beweisen, dass beide Programme wirklich identisch urteilen** (braucht Node UND Python):

```bash
npm test
# 52 Tests gruen -- darunter fuer JEDEN Artefakttyp ein Vergleich, der ein byte-genau
# identisches Urteil (Ergebnis UND Begruendung) in TypeScript UND Python erzwingt.
```

Mehr Hintergrund und die drei reproduzierbaren Unabhaengigkeitstests (offline, auf einem fremden
Linux-System, bei vollstaendig gestoppter ALEX-Runtime): Ordner [`independence/`](independence/).
**Achtung:** `independence/verify.py` ist auf Quellstand `b3d1148` eingefroren und prueft NUR
`independence/demo-pr-38.json` -- fuer jedes andere Bundle immer `verify.py`/`dist/verify.js` aus
diesem Wurzelverzeichnis verwenden (siehe Warnung in [`independence/README.md`](independence/README.md)).

## Änderungsverlauf

**Zuletzt bearbeitet:** 2026-11-17 (Action-SHA-Pins + Dependabot)
**Von:** Alex-Proof

`test.yml` nutzte als einziger Workflow noch Tag-Referenzen (`actions/checkout@v4`,
`actions/setup-node@v4`, `actions/setup-python@v5`) statt der vollen Commit-SHA, die
`release.yml`/`critical-file-cooldown.yml` bereits verwenden -- jetzt auf dieselben SHAs
umgestellt. Zusaetzlich `.github/dependabot.yml` neu angelegt: woechentliches npm-Update
gezielt fuer die vier `@peculiar/asn1-*`-Pakete (`asn1-cms`, `asn1-schema`, `asn1-tsp`,
`asn1-x509`) sowie ein `github-actions`-Eintrag, damit zukuenftige SHA-Pins nicht unbemerkt
veralten.

**Zuletzt bearbeitet:** 2026-11-17 (CI-Badge)
**Von:** Alex-Proof

CI-Status-Badge oben ergaenzt (verlinkt auf `test.yml`-Workflow-Laeufe) -- Branch Protection auf
`main` existiert bereits seit 13.11. (siehe Eintrag unten), nur die sichtbare Verknuepfung im
README fehlte noch.

**Zuletzt bearbeitet:** 2026-11-13 (signierter Branch-Protection-Snapshot pro Release)
**Von:** Alex-Proof

Externer Pruefer (Bluesky) auf `critical-file-cooldown.yml`: "protection and the cooldown are live
GitHub state, not evidence -- a digest built in a window when the rules were off verifies exactly
like one built with them on." Richtige Frage. Jeder getaggte Release liefert jetzt zusaetzlich eine
eigenstaendig signierte `*.protection-snapshot.json` (gleicher cosign/OIDC-Flow wie der Tarball,
eigene Signatur) mit dem tatsaechlichen `branches/main/protection`-Zustand zum Build-Zeitpunkt
(`enforce_admins`, `required_signatures`, `required_status_checks`-Kontexte, geforderte Review-
Anzahl). Was das NICHT beweist -- Momentaufnahme statt Verlauf, 24h-Cooldown ist Sichtbarkeit statt
zweite pruefende Person, diese CI kann die eigene Integritaet nicht bezeugen -- steht ausfuehrlich
und unverkuerzt in [`TRUST-BOUNDARY.md`](TRUST-BOUNDARY.md#what-a-release-does-not-prove-branch-protection-cooldown-and-the-limits-of-ci-self-attestation).
Kein neuer Trust-Anchor, kein neues Signaturschema.

Externer Pruefer (vierte Folgefrage in der Eskalationskette): "the verifier binary IS the trust
floor -- a compromised release can add a fifth hash" auf
`PRE_CUTOFF_GRANDFATHERED_REVOCATION_ALLOWLIST`. `checkPreCutoffGrandfatheredAllowlist()` in
`verify.ts` verlangt jetzt ZUSAETZLICH zum bestehenden Rekor-Inclusion-Proof eine Signatur des
system-weiten Human-Approval-Signers (`crossCheckTrustAnchor("human_approval")`, kein neuer
Anker) -- ein kompromittierter Release-/CI-Prozess kann diesen privaten Schluessel nicht
besitzen. `approval_attestation` ist additiv und musste beim Rekor-Artefakt-Hash explizit
ausgeschlossen werden, sonst haette das neue Feld den bereits permanenten Rekor-Eintrag vom
09.11.2026 gebrochen. Die vier real gepinnten Pre-Cutoff-Hashes sowie der Rekor-Eintrag selbst
sind unveraendert aus dem privaten `tools/verify-bundle/verify.ts` uebernommen (identische
Logik/Feldnamen/reason-Strings). `test/rekor-stapling.test.mjs` 1:1 an die neue Gate-Reihenfolge
angepasst, volle Suite 228/228 gruen vor dem Push. (Diese Haertung loest NICHT das darunterliegende
Bootstrap-Problem -- wer den Verifier-Build selbst kompromittiert, kann weiterhin jeden gepinnten
Wert austauschen, siehe Kommentar in `verify.ts`.)

Phase 1 von 4 eines abgestimmten Sync-Plans fuer die Governance-Schicht (Scheiben 1-7, privat
gebaut 30.10.-09.11.2026) -- die unabhaengigen Fundament-Bausteine, die noch keine
`GovernanceTupleV1`-Verdrahtung brauchen. Aus dem privaten `tools/verify-bundle/verify.ts`
uebernommen, identische Logik/Feldnamen/reason-Strings:

- **Enforcement Records** (`buildEnforcementRecordsV1`, intern/unexportiert wie privat;
  `verifyEnforcementRecords` exportiert): leitet pro `blocked_attempt`/`network_violation`/
  `delegation_denial` einen `EnforcementRecordV1` ab und ordnet ihm einen Control-Active-Beleg zu
  (Sandbox-Attestation fuer `path`/`egress`/`self_replication`, `execution_log_receipts` fuer
  `privilege`/`secret` ohne Sandbox). Vier-Zustaende-Verifikation ist Fail-closed: fehlt auch nur
  EIN Beleg, bleibt der Status `partial`, nie `enforced`.
- **Delegation Chains** (`verifyDelegationChain`, `verifyDelegationLinkSignature`,
  `verifyDelegationChainSignatures`, `pinDelegationChainSigners`): prueft eine
  Mensch-&gt;Agent-&gt;Agent-&gt;Tool-Kette auf echte Teilmengen-Verengung (nie erweiternd),
  Ed25519-Signatur pro Glied, und optional Trust-Anchor-Pinning des eingebetteten Signierschluessels
  gegen einen unabhaengig mitgegebenen Approval-Schluessel.
- **Policy-Ref-Pinning** (`pinPolicyRef`): gleiches Pinning-Muster fuer den behaupteten
  Policy-Hash -- bleibt ohne mitgegebenen Referenzwert ehrlich `not_checked`.
- **Incident Records** (`buildIncidentRecordsV1`, `detectObserverFailureIncident`,
  `detectEvidenceIntegrityFailureIncident`, `governanceIncidentGate`): leitet aus Enforcement-Records
  Incident-Typen ab (`policy_violation`/`delegation_violation`/`sandbox_escape_attempt`/...),
  erkennt Observer- und Evidence-Integritaets-Ausfaelle separat. Nur `observer_failure` und
  `evidence_integrity_failure` blockieren den Gesamtstatus (`partial` statt `verified`).
- **Governance Provenance** (`buildGovernanceProvenanceV1`, `summarizeGovernanceProvenance`,
  `deriveLiveGovernanceProvenanceV1`): ordnet jedem der zwoelf Governance-Felder ein
  Herkunfts-Label zu (`agent_reported`/`observer_confirmed`/`enforcer_recorded`/`verifier_checked`/
  `unobserved`) -- macht explizit, welcher Teil einer Compliance-Behauptung tatsaechlich
  unabhaengig bestaetigt wurde und welcher nur selbst gemeldet ist.

`ExecutionLogReceipt` (Erweiterung von `ObserverReceipt` um `entry_hash`/`sequence`) als
notwendige Typ-Abhaengigkeit mitgezogen. `test/governance-foundation.test.mjs` neu (22 Tests,
node:test-Stil): deckt alle sechs Bloecke ueber die EXPORTIERTEN Funktionen ab, inkl. einer echten
Ed25519-signierten Delegationskette (frisch generiertes Schluesselpaar, kein Mock). `verify.py`/
`_verifier.py` bewusst NICHT angefasst (Python bleibt auf den Evidence-Bundle-Pfad beschraenkt,
siehe Eintrag vom 29.10. unten). **Noch NICHT Teil dieser Phase** (folgende Phasen):
`GovernanceTupleV1`/`validateGovernanceTupleV1`/`verifyGovernanceTuple` (Phase 2, braucht die
`EvidenceBundle`-Erweiterung um `governance_tuple`), `computeGovernanceVerifierSummaryV1` +
CLI-Verdrahtung (Phase 3), `IndependentVerifierAttestationV1`/`verifyIndependentVerifierBinding`
(Phase 4).

**Vorheriger Eintrag -- 2026-11-10 (Rekor-Stapling: Mandatory-Cutoff + witnessed Grandfathering-Allowlist):**

Drei aufeinander aufbauende Haertungsschritte fuer die Revocation-Pruefung aus dem privaten
`tools/verify-bundle/verify.ts` nachgezogen (eine externe SaSame/DM-Gegenkritik-Reihe, siehe
Kommentare im Quelltext fuer die volle Herleitung):

- **`REKOR_STAPLING_MANDATORY_SINCE`** (ab 2026-11-06): ein Revocation-Eintrag ohne
  `rekor_tlog_entry` faellt nicht mehr still auf das selbst-attestierte `revoked_at` zurueck,
  sondern wird in `checkSignerNotRevokedAfterEvidenceTime()` abgelehnt -- verhindert, dass ein
  kompromittierter Schluessel sein eigenes `revoked_at` zurueckdatiert, um damit signierte Evidence
  rueckwirkend zu entwerten.
- **`revocationRecordContentHash()` + `PRE_CUTOFF_GRANDFATHERED_REVOCATION_ALLOWLIST`**:
  Grandfathering fuer die vier echten Revocations VOR dem Cutoff (04./14.09.2026-Key-Migrationen)
  haengt jetzt an einer festen Inhalts-Hash-Allowlist statt am selbst behaupteten `revoked_at` --
  sonst liesse sich ein heute neu gemintetet Record mit zurueckdatiertem `revoked_at` unbemerkt
  als "alt genug" durchschleusen.
- **`verifyRekorInclusionForArtifact()`** (aus `verifyRekorStapling()` extrahiert, identische
  Kryptologik) **+ `PRE_CUTOFF_GRANDFATHERED_REVOCATION_ALLOWLIST_REKOR_ENTRY`**: die Allowlist
  selbst ist kein nackter `Set<string>`-Konstante im Quelltext mehr, sondern ein kanonisches
  Dokument, dessen Inhalts-Hash einmalig live gegen `rekor.sigstore.dev` geloggt wurde (`entry_uuid`
  im Quelltext gepinnt) -- `checkPreCutoffGrandfatheredAllowlist()` prueft die Inclusion live nach,
  fail-closed wenn der Eintrag fehlt. Loest nicht die Bootstrap-Grenze des gepinnten Werts selbst
  (siehe Kommentar in `verify.ts`), macht die Liste aber oeffentlich nachpruefbar statt nur ein
  unsichtbarer Diff in diesem Repo.

`test/rekor-stapling.test.mjs` um die Cutoff-/Allowlist-Faelle ergaenzt (`revocationRecordContentHash`
gegen den real gepinnten Hash gegengeprueft, `verifyRekorInclusionForArtifact()` gegen einen echten,
live submittierten Rekor-Eintrag verifiziert). `verify.py`/`_verifier.py` bewusst NICHT angefasst --
diese Pruefung bleibt eine dokumentierte TS-only-Luecke.

Externe Kritik (GitHub-Issues #5/#6/#8/#12 in diesem Repo, Sparkz400/Nico Schuermann). Vier reale
Luecken, alle direkt am Code gegengeprueft, keine Rueckmeldung des Melders zu den Fixes bisher:

- **#12** `verifyRfc3161Binding()` verglich nur das selbst-deklarierte Feld `timestamped_sha256`
  gegen den Bundle-Hash, nie gegen den kryptografisch im Token signierten Hash
  (`TSTInfo.messageImprint.hashedMessage`). Ein echter, gueltig signierter Token fuer Hash A liess
  sich an ein fremdes Bundle mit Hash B haengen, solange `timestamped_sha256` auf B gesetzt wurde.
  `extractTokenMessageHashHex()` parst jetzt `TSTInfo` und bindet den Hash kryptografisch.
  `verify.py` war nicht betroffen -- `openssl ts -verify -digest` erzwingt die Bindung dort schon
  als Seiteneffekt.
- **#5** `crossCheckTrustAnchor()` zaehlte `key_id`-Strings pro Kanal und nahm den PEM des ersten
  Treffers, ohne je zu pruefen, ob ein Kanal ueberhaupt den passenden PEM zur behaupteten `key_id`
  liefert. Jeder Kanal mit `key_id`/PEM-Fehlpaarung wird jetzt vor der Zaehlung verworfen
  (`key_id_pem_mismatch`).
- **#6** `verify.py` prueft jetzt `sha256(compact(contract_snapshot))` gegen den `contract_hash`
  aus dem passenden `devtask_contract_bound`-Trace-Event -- Parity zu `verifyBundleObject()` in
  `verify.ts`.
- **#8** `build_customer_summary_de()` portiert `buildCustomerSummaryDe()` 1:1 nach Python;
  `verify()` vergleicht `customer_evidence.customer_summary` exakt und bindet
  `approval_reference`.

Neue Regressionstests: `test/rfc3161-token-binding.test.mjs`, `test/trust-anchor-consensus.test.mjs`,
`test/python-parity-gaps.test.mjs`. 81/81 Tests gruen.

**Zuvor, ebenfalls 2026-11-06:** Rekor-Stapling fuer die Trust-Anchor-Registry nachgezogen --
SaSame/DM: Zurueckdatierungs-Haertung + Checkpoint-Pruefung statt Registry-Walk.

Externe Rueckmeldung (privates Bluesky-DM): `revoked_at` ist self-attestiert -- ein
kompromittierter Schluessel kann sein eigenes `revoked_at` faelschen/zurueckdatieren, um Evidence
zu entwerten, die er selbst signiert hat. Rekors `integratedTime` kann der Schluesselhalter NICHT
waehlen. Umgesetzt: neue
`computeEffectiveRevokedAt()` nimmt bei vorhandenem `rekor_tlog_entry` das Maximum aus
`Date.parse(revoked_at)` und `integrated_time` (Sekunden -> ms). Fuer das offene Wiring: kein
Registry-Walk, um zu pruefen OB eine Revocation existiert (Abwesenheit kann ein Live-Fetch nicht
beweisen) -- `verifyRekorStapling()` (bereits vorher in diesem Repo gebaut, siehe Eintrag weiter
unten) prueft stattdessen den EINEN im Record referenzierten Log-Eintrag per Merkle-Inclusion-
Proof + Checkpoint-Signatur gegen Rekors eigenen, live abgefragten Log-Pubkey -- kein Vollvertrauen
in eine blosse "ist enthalten"-Antwort. Neue `checkSignerNotRevokedAfterEvidenceTime()` verdrahtet
beides an den 4 Stellen in `verify.ts`, an denen ein Schluessel bereits per `crossCheckTrustAnchor()`-
Konsens als trusted gilt (`main()` x2, `runManifestSubcommand()` x2); `crossCheckTrustAnchor()`
liest `trust_anchor_registry.revocations[]` jetzt aus allen Kanaelen. Vergleichszeit ist
`bundle.rfc3161_timestamp?.gen_time` -- der einzige Zeitstempel im Bundle, den der Signer nicht
waehlen kann; fehlt er (die Mehrheit der Bundles heute), bleibt der Zeitvergleich ehrlich
unmoeglich, kein neues Verhalten fuer unzeitgestempelte Bestandsbundles. `verify.py` bekommt
bewusst KEIN Pendant hierzu (identische Asymmetrie wie im privaten `_verifier.py`-Paket: kein
RFC-6962-Nachbau in Python). 10 neue Tests in `test/rekor-stapling.test.mjs` (4 echte Live-
Rundlaeufe gegen `rekor.sigstore.dev`, 6 neue fuer die beiden neuen Funktionen, inkl. eines
gefaelschten/nicht-pruefbaren `rekor_tlog_entry` -> Ablehnung, nie fail-open). 75/75 Tests gruen.

**Zuvor, ebenfalls 2026-11-06:** Sicherheitsfund ueber die oeffentliche Evidence-Forgery-
Challenge: Trust-Anchor-Pin griff nicht im Legacy-Pfad ohne/mit fremdem `schema_version`, gefixt.

Echter Fund ueber die oeffentliche Evidence-Forgery-Challenge (`challenge.alexproof.de`), nicht
von einem externen Melder: `verifyBundleObject()` pruefte den uebergebenen `trustedPublicKey`
bisher NUR innerhalb des `isDevTaskV2Schema()`-Zweigs. Fehlte `schema_version` komplett oder war
es ein unbekannter Fremdwert, verifizierte die Signatur nur gegen den IM BUNDLE SELBST
mitgelieferten `public_key` -- nie gegen `trustedPublicKey`. Ein selbst signiertes Bundle ohne
`schema_version` wurde dadurch faelschlich als `valid` gegenueber einem fremden Trust-Anchor
akzeptiert. Details, Repro und Fix: [Issue](https://github.com/Alex-Proof/alex-mrtb-verify-bundle/issues)
("Trust-anchor pin bypassed in the legacy/unknown schema_version path").

Fix: wird `trustedPublicKey` explizit uebergeben, muss `public_key` auch im Nicht-devtask-v2-Zweig
dagegen passen. Ein Aufruf OHNE `trustedPublicKey`-Argument bleibt unveraendert (echte, vor dieser
Haertung entstandene Legacy-Bundles ohne Pinning-Anspruch). Der eigenstaendige Python-Verifier
(`verify.py`) hatte diese Luecke nie -- er verlangt `trusted_key` unbedingt und lehnt jeden
unbekannten `schema_version` von vornherein ab, ohne ungepinnten Fallback-Pfad. Neue Tests
(`test/trust-anchor-legacy-path-bypass.test.mjs`, 4 Faelle). 65 Tests gruen.

**Zuvor, 2026-10-31:** Vertrauensgrenze getestet: gueltiger Token vs. vertraute TSA -- dabei einen
echten TS<->Python-Reason-Code-Drift gefunden und gefixt.

SaSames dritte Rueckfrage: einen echten, korrekt signierten RFC3161-Token von einer NICHT
gepinnten Root einsetzen -- Herleitung und Message-Imprint-Bindung muessen bestehen, erst die
Vertrauenskette selbst muss getrennt scheitern. Beweist, dass "gueltiger Token" nicht mit
"vertraute TSA" verwechselt wird.

Neuer Test (`test/verifier-binding-manifest-rfc3161-trust-boundary.test.mjs`) baut dafuer zur
Laufzeit per System-OpenSSL eine eigene, bewusst NICHT FreeTSA-abstammende Root-CA + TSA-
Zertifikat und laesst damit einen echten RFC3161-Token fuer genau den richtigen Digest ausstellen.
`verifyRfc3161Binding()`: `ok:true` (der Token passt zum Bundle). `verifyRfc3161TsaChain()`:
`chain_untrusted` (Signer echt, Signatur intern gueltig, aber nie von der gepinnten Root
ausgestellt). **Dabei ein echter, bis dahin nie gepruefter Drift gefunden:** der eigenstaendige
Python-Verifier delegiert die Kettenpruefung komplett an `openssl ts -verify` und fiel fuer genau
diesen Fall bisher auf einen generischen `tsa_chain_verification_failed` zurueck, waehrend
`verify.ts` (eigene ASN.1-Kettenpruefung) `chain_untrusted` liefert -- keiner der vorherigen Tests
hatte je einen Token von einer wirklich unbekannten Root, der Drift blieb unentdeckt. Gefixt: die
Python-Seite liest jetzt OpenSSLs eigene, stabile Verify-Fehlertexte (`self-signed certificate in
certificate chain` u.ae.) und meldet denselben `chain_untrusted`-Code. Byte-gleich in TS und
Python. 61 Tests gruen.

---

**Zuletzt bearbeitet:** 2026-10-31 (Nachtrag: RFC3161-Bindung an einem echten, aber fuer ein
ANDERES Bundle ausgestellten FreeTSA-Token isoliert getestet)
**Von:** Alex-Proof

SaSame prüfte die beiden vorherigen Haertungstests nach und fand eine Luecke: beide scheitern
schon VOR der RFC3161-Pruefung selbst (ueber `manifest_derivation_mismatch`), keiner beweist,
dass die RFC3161-Bindung tatsaechlich etwas prueft. Sein Gegenvorschlag: einen echten, bei
FreeTSA gueltigen Token eines ANDEREN Bundles einsetzen -- das unveraenderte Bundle muss die
Herleitung bestehen, und erst DANACH muss die Bindung selbst wegen des falschen Hashes scheitern.

Neuer Testfall, drittes Quell-Bundle bewusst synthetisch (kein `approval_attestation`): alle vier
echten Fixtures mit vollstaendigen Feldern haben `approval_attestation_required=true`, dessen
`bundle_sha256`-Pruefung einen Token-Tausch VORHER abfaengt (der Hash wurde ueber den
urspruenglichen Token berechnet) -- das haette dieselbe Maskierung nur eine Ebene tiefer wieder
erzeugt. Ergebnis: `verifyRfc3161TsaChain()` bestaetigt den fremden Token als echt und gueltig
signiert (`{ok: true}`) -- die Herleitung passt (das Manifest wird korrekt aus dem jetzt
fremd-datierten Bundle neu gebaut, nichts weicht ab) -- und erst dann scheitert die Pruefung
exakt mit `rfc3161_timestamp_hash_mismatch`. Byte-gleich in TS und Python. 60 Tests gruen.

---

**Zuletzt bearbeitet:** 2026-10-31 (Haertungsvorschlag umgesetzt: RFC3161-Bindung an echtem Token
adversarial getestet)
**Von:** Alex-Proof

Vorschlag von aussen (SaSame, @sasame-mcp.bsky.social): nach Ausstellung des RFC3161-Tokens einmal
nur ein Manifest-Feld faelschen (Token unangetastet), einmal umgekehrt das Manifest unangetastet
lassen und das Bundle darunter veraendern -- beides muss scheitern, sonst bindet der Zeitstempel
nur grob "irgendein Lauf", nicht die exakten Beweis-Bytes. Neuer Test
(`test/verifier-binding-manifest-rfc3161-adversarial.test.mjs`) gegen ein ECHTES, bei FreeTSA
bezogenes Token (`independence/demo-pr-38.json`, kein Mock): beide Faelschungen fallen auf
`manifest_derivation_mismatch` -- bei der Bundle-Faelschung schon ueber `evidence_package_sha256`
(bindet das GESAMTE Bundle, nicht nur die sechs genannten Anker), bevor ueberhaupt die
RFC3161-Pruefung oder die Ed25519-Signatur erreicht wird. Byte-gleich in TS und Python. 59 Tests
gruen.

---

**Zuletzt bearbeitet:** 2026-10-31 (kompaktes Verifier-Binding-Manifest: `verifier-binding-manifest@1.0`)
**Von:** Alex-Proof

Ein Dritter sollte ein paar konkrete Fakten -- Basis-/Ergebnis-Commit, Diff-Hash, Testergebnis,
Freigabe, Zeitstempel -- nachrechnen koennen, ohne das ganze Beweispaket zu lesen oder der
ALEX-Oberflaeche zu vertrauen. Neues `verifier-binding-manifest@1.0`: sechs Anker (`base_sha`,
`head_sha`, `diff_hash`, `test_result_hash`,
`approval_event_hash`, `repo_state_timestamp`), jeder davon gegen eine externe Quelle pruefbar (das
Git-Repo selbst, GitHubs Check-Runs-API, eine RFC3161-Zeitstempelstelle). `test_result_hash` haengt
am echten, typisierten `ci_result`-Trace-Event (GitHub-Checks-API-Antwort fuer den Ergebnis-Commit),
nicht an einem Pointer-String. `repo_state_timestamp` ist der tatsaechliche RFC3161-Zeitstempel,
nicht ein selbst behauptetes Datum -- ein reiner Zeitstempel-String waere von ALEX selbst frei
waehlbar, ein RFC3161-Token ist gegen FreeTSA extern pruefbar. Beide Felder sind ehrlich `null`, wenn
die Information im Quell-Bundle fehlt, nie ein erfundener Platzhalter.

**Das Manifest ist nicht separat signiert** -- sein `signature`-Feld ist eine Kopie der
Original-Bundle-Signatur, keine neue. Pruefung braucht deshalb immer BEIDE Dateien, Manifest und
Quell-Bundle:

```bash
node dist/verify.js manifest manifest.json bundle.json trusted-evidence.pem trusted-approval.pem
python verify.py manifest manifest.json bundle.json trusted-evidence.pem trusted-approval.pem
```

`verifyVerifierBindingManifestV1()` prueft dabei nicht nur, ob die sechs Werte zur Herleitung aus
dem Bundle passen, sondern auch die Bundle-Signatur selbst, die Freigabe-Signatur (unabhaengig davon
ob das Bundle eine zweite Freigabe ueberhaupt verlangt -- ein Luecke, die der blosse Bundle-Check
offenlaesst) und die RFC3161-TSA-Kette gegen die gepinnte FreeTSA-Root, falls ein Zeitstempel
angehaengt ist. Byte-gleiche TS==Python-Paritaet (`test/verifier-binding-manifest.test.mjs`, 4
Testfaelle inkl. zwei gezielter Faelschungen: ein manipulierter `diff_hash` und eine manipulierte
Freigabe-Signatur, die den sichtbaren Hash unangetastet laesst). 56 Tests gruen.

---

**Zuletzt bearbeitet:** 2026-10-29 (volle Paritaet erreicht: JEDER Artefakttyp jetzt auch im
eigenstaendigen Python-Verifier offline pruefbar, byte-gleich zum TS-Verifier)
**Von:** Alex-Proof

Die vier verbleibenden Hilfsverifier sind nach Python portiert und per TS==Python-Paritaetstest belegt
(`test/python-helpers.test.mjs`, `test/python-verdict.test.mjs`): `agent-passport-history@1.0`
(signierte, luecken-/sprungfreie Hash-Kette), `challenge-response@1.0` (Superseding-Receipt-Bindung +
Signatur), `php-exposure-evidence@1.0` (raw_evidence-Hash-Selbstkonsistenz + Neuberechnung des Verdikts
aus den Rohdaten) und `verdict-artifact@1.0` (deterministische Neu-Ableitung der gesamten Verdict-Akte
aus dem Quell-Bundle). Die Python-CLI dispatcht alle nach `schema_version`. Damit kennt der
eigenstaendige `verify.py` jetzt JEDEN Artefakttyp, den `verify.ts` kennt, und liefert fuer jeden
byte-gleich dasselbe Verdikt (gleiches Ergebnis UND gleicher reason-code) -- unabhaengig nachpruefbar
in TypeScript ODER Python, ganz ohne Zugriff auf ALEX. 52 Tests gruen.

---

**Zuletzt bearbeitet:** 2026-10-29 (eigenstaendiger Python-Verifier + CLI: `agent-passport-card@1.0`
offline pruefbar, byte-gleich zum TS-Verifier)
**Von:** Alex-Proof

Der eigenstaendige `verify.py` prueft jetzt auch `agent-passport-card@1.0` (zuvor nur `verify.ts`):
`verify_agent_passport_card_v1()` rechnet `identity_line_id` = sha256(canonical({adapter_binary_hash,
model_version, tool_manifest, enforcement_class})), die Projektionen `barcode` (`AXP-<identity[:20]
.upper>`) und `qr` sowie die Ed25519-Signatur offline nach. Die CLI (`python verify.py <artefakt>
<key.pem>`) dispatcht jetzt nach `schema_version` -- Hilfsartefakte laufen ueber ihren eigenen Verifier
statt faelschlich durch den Evidence-Bundle-Pfad. Neuer TS==Python-Paritaetstest
(`test/python-passport-card.test.mjs`) ueber eine valide Karte + alle reason-codes. `verify.ts` wurde
dabei auf denselben Verifier + CLI-Dispatch nachgezogen (zuvor nur im internen Stand). 48 Tests gruen.

---

**Zuletzt bearbeitet:** 2026-10-29 (eigenstaendiger Python-Verifier: volle Paritaet der devtask-
Outcome-Ableitung inkl. Sandbox-Attestation mit vier Profilen (proxy_only) + Executor-Provenance)
**Von:** Alex-Proof

Der eigenstaendige `verify.py` leitet das devtask-Outcome (`derive()`) jetzt byte-gleich zu
`deriveDevTaskV2Outcome()` in `verify.ts` ab -- zuvor fehlte die gesamte Sandbox-Attestations-
Ableitung auf der Python-Seite. Neu in Python nachgezogen und als TS==Python-Paritaetstest
(`test/python-devtask-derive.test.mjs`, 24 Zweige, Verdikt byte-gleich) belegt:
- Sandbox-Attestation: vier `network_policy`-Profile inkl. `netns_egress_proxy_only_v1`, die
  `policy_sha256`-Nachrechnung (sortiert-kompakte Policy-Serialisierung, byte-gleich zu
  `JSON.stringify(policy, Object.keys(policy).sort())`), `network_capture`-Konsistenz je Profil und
  `sandbox_reference == context == Attestation-Hash`.
- Executor-Provenance (`executor`/`harness_id`/`adapter_version`/`adapter_version_sha256`).
- Basis-Gate: `scope_violation`, unabhaengige `negative_claim` (result=false), ungeloeste
  `contradiction`; sowie `diff_full === null` -> `inconclusive` (nicht `failed`).
`verify.ts` wurde dabei auf das vierte Profil (`netns_egress_proxy_only_v1`) nachgezogen (zuvor nur
im internen Stand vorhanden). Damit ist die bisher als "ausgelassen" vermerkte proxy_only-/Sandbox-
Luecke geschlossen -- TS und Python decken denselben Ableitungsumfang byte-gleich ab.

---

**Zuletzt bearbeitet:** 2026-10-29 (Fundament-Paritaetstest: Python-Kanonisierung byte-gleich zur
TS-Kanonisierung gegen das Goldfile)
**Von:** Alex-Proof

Neuer Test `test/python-canonical.test.mjs`: beweist, dass der eigenstaendige Python-Verifier
(`canonical_evidence_bytes`) dasselbe Goldfile (`spec/canonicalization-v1.gold.json`) BYTE-GLEICH
kanonisiert wie der TS-`canonicalEvidenceJson` -- gleiche rekursive Schluesselsortierung, kompakte
Separatoren und UTF-8-Ausgabe. Dreifache Zusicherung: TS == Goldfile == Python (Bytes + sha256). Das
ist das Fundament fuer jede sprachuebergreifende Hash-/Signatur-Paritaet (insb. die kommende
`policy_sha256`-Nachrechnung der Sandbox-Attestation). Keine Verifier-Logik geaendert.

---

**Zuletzt bearbeitet:** 2026-10-29 (`reviewed_at` auf strenges ISO8601 vereinheitlicht,
`claim_decomposition: null` wird uebersprungen -- zwei vorbestehende TS/Python-Divergenzen aufgeloest)
**Von:** Alex-Proof

Zwei schon vor dieser Session in der `claim_decomposition`-Pruefung von `verify.ts` steckende
Abweichungen vom eigenstaendigen `verify.py` aufgeloest -- jeweils zugunsten der strengeren,
sprachuebergreifend portablen Semantik des Python-Verifiers:
(1) `reviewed_at` wird jetzt gegen strenges ISO8601 (UTC/`Z`) geprueft statt per `Date.parse`.
`Date.parse` ist fuer Nicht-ISO-Strings implementierungsdefiniert und laesst sich im eigenstaendigen
Python-Verifier nicht byte-treu nachbauen -- fuer sprachuebergreifend identische Verdikte zaehlt die
strikte, portable Form.
(2) `claim_decomposition: null` wird wie "nicht vorhanden" behandelt (uebersprungen) statt mit einem
Zugriff auf `null.original_output` abzubrechen. Der eigenstaendige `verify.py` blieb unveraendert
(hatte beide Regeln bereits korrekt); nur `verify.ts` zieht nach. `test/claim-decomposition.test.mjs`
deckt beide Faelle als byte-gleichen TS==Python-Paritaetstest ab (jetzt 45 Tests gesamt, alle gruen).

---

**Zuletzt bearbeitet:** 2026-10-29 (`claim-decomposition@1.0` in BEIDE Verifier portiert --
TS/Python-Paritaet gewahrt)
**Von:** Alex-Proof

Die Claim-Zerlegungs-Pruefung (`claim-decomposition@1.0`, vNext 4.18) in `verify.ts` UND den
eigenstaendigen `verify.py` aufgenommen -- beide re-validieren ein `claim_decomposition`-Artefakt
(sofern vorhanden) VOR der Signaturpruefung: Schema-/Transformer-/Routing-Version, Hash des
Originaltexts, Review-Status, luecken- und ueberlappungsfreie Quelltext-Abdeckung, deterministische
`claim_id`- und Routing-Ableitung. Die neue Regression `test/claim-decomposition.test.mjs` jagt
dasselbe Artefakt durch beide Verifier und erzwingt bei jedem reason-code byte-gleiches Verdikt
(TS == Python). Bewusst OHNE die server-exklusive `review.accepted_claim_ids`-Pruefung -- der
Offline-Verifier re-validiert nur die signierte Kernstruktur. `proxy_only`-Attestationsprofil und
`agent-passport-card` bleiben weiterhin ausgelassen, bis der eigenstaendige Python-Verifier sie
ebenfalls kann (Parity-Pflicht, kein TS-only).

---

**Zuletzt bearbeitet:** 2026-10-29 (drei weitere veroeffentlichte Negativ-Akten ergaenzt, keine
Verifier-Logik geaendert)
**Von:** Alex-Proof

Drei auf alexproof.de veroeffentlichte, echte `outcome: failed`-Negativ-Akten in dieses Repo
aufgenommen: `enforced-egress-proxy-only-canary-1.json` (proxy-only Egress-Durchsetzung, Run 01),
`cline-acp-anthropic-canary-1.json` und `cline-acp-openai-canary-1.json` (Cline-ACP-Effect-Boundary
fuer die Anthropic-/OpenAI-Engine). TS- und Python-Verifier lehnen alle drei byte-gleich mit
`non_verified_outcome:failed` ab -- FEHLGESCHLAGEN by design ist hier das staerkere Ergebnis.
Bewusst KEINE Aenderung an `verify.ts`/`verify.py`: die bestehenden Verifier rechnen alle drei
unveraendert korrekt gegen den Trust-Anchor `ed25519:6920d245...` nach (gegengeprueft TS + Python).
Die lokal experimentell weiter fortgeschrittene TS-Logik (proxy-only-Attestationsprofil,
agent-passport-card) wurde NICHT uebernommen, da sie im eigenstaendigen Python-Verifier keinen
Gegenpart hat -- die TS/Python-Paritaet bleibt gewahrt, bis beide Seiten gemeinsam nachziehen.

---

**Zuletzt bearbeitet:** 2026-10-24 (`php-exposure-collector/` -- PHP2Shell-Exposure-Collector
veroeffentlicht, `verify.ts` um das `php-exposure-evidence@1.0`-Schema ergaenzt)
**Von:** Alex-Proof

Neuer Unterordner `php-exposure-collector/` ergaenzt: ein read-only Collector-Skript, das lokal
prueft, ob der PHP auf diesem Host von CVE-2026-109618/CVE-2026-109619 ("PHP2Shell", CVSSv4 9.2)
betroffen ist, und das Ergebnis vom ALEX-Vertrauensanker signieren laesst -- offline nachpruefbar
mit dem `verify.ts`/`verify.js` dieses Repos. Dafuer musste `verify.ts` zuerst um das Schema
`php-exposure-evidence@1.0` ergaenzt werden, das hier bisher fehlte (zuletzt synchronisiert am
16.10., das Schema kam privat erst am 22.10. dazu). Details: siehe
[PHP2Shell-Exposure-Collector](#php2shell-exposure-collector) unten.

---

**Zuletzt bearbeitet:** 2026-10-16 (`rights-gate-check.sh` -- live Vorab-Check, bewusst KEIN
unabhaengiger Beweis)
**Von:** Alex-Proof

Neues Skript `rights-gate-check.sh` ergaenzt: fragt den live laufenden Policy Kernel von ALEX, was
er fuer einen geplanten Auftrag erlauben oder verweigern wuerde, BEVOR der Auftrag laeuft. Anders
als `verify.ts`/`verify.py` ist das ausdruecklich kein unabhaengiger, netzloser Beweis -- es
vertraut dem Server unter `alexproof.de` fuer die Dauer der Anfrage, genau wie die bestehenden
`prove-pr-*.sh`-Skripte das bereits fuer den Observer-Dienst und FreeTSA tun. Details, Beispiel-Plan
(`sample-rights-gate-plan.json`) und die Abgrenzung zum Rest dieses Repos: siehe
[Live-Vorab-Check](#live-vorab-check-rights-gate-checksh) unten.

---

**Zuletzt bearbeitet:** 2026-09-06 (PR #38 -- echter Slack-Befehl mit Abnahmekriterien statt
leerer Testaufgabe)
**Von:** Alex-Proof

`prove-pr-38.sh` beweist ein Bundle (`demo-pr-38.json`), das ueber einen echten `/devtask`-Befehl
im Slack-Kanal ausgeloest wurde (Token-Bucket-Rate-Limiter, 369 Zeilen inkl. Tests, explizite
Abnahmekriterien im Befehl selbst) -- Freigabe ebenfalls im Kanal. Traegt wie PR #37
`approval_attestation` + `rfc3161_timestamp` + `observer_receipt` gemeinsam. Ersetzt PR #36 als
Slack-Beleg: #36s Auftragstext war "Testaufgabe zum Ausprobieren" (bewusst leer, reiner
Pipeline-Rauchtest) -- #38 zeigt denselben Mechanismus mit echtem Inhalt.

---

**Zuletzt bearbeitet:** 2026-09-06 (PR #37 -- erstes Paket mit Freigabe + Zeitstempel + Beobachter
gemeinsam)
**Von:** Alex-Proof

`prove-pr-37.sh` beweist ein echtes, live durchgespieltes Bundle (`demo-pr-37.json`), das
`approval_attestation`, `rfc3161_timestamp` UND `observer_receipt` gleichzeitig traegt -- die
Kombination, die genau den Bindungsfix von weiter unten (05.09.-Sync) braucht, um korrekt zu
verifizieren. Vor diesem Fix waere dieses Bundle faelschlich als manipuliert abgelehnt worden.
`observer_inclusion` kann direkt nach der Aufnahme kurzzeitig `not_yet_anchored` statt `ok` zeigen
(der Bitcoin-Anker des Beobachters laeuft stuendlich) -- das Gesamturteil `VERIFIED` bleibt davon
unberuehrt.

---

**Zuletzt bearbeitet:** 2026-09-06 (Sync -- war seit der RFC-3161-Kettenpruefung vom 05.09. hinter
dem echten Stand zurueck)
**Von:** Alex-Proof

Dieses Repository war seit dem 05.09.2026 nicht mehr synchron mit dem tatsaechlich verwendeten
Verifier -- `verify.ts` kannte weder die RFC-3161-Zertifikatsketten-Pruefung noch den unabhaengigen
Observer-Cross-Check, und `verify.py` fehlte hier komplett. Jetzt nachgezogen:

- **Proof Policies (Runtime Gate):** `evaluateProofPolicy()` prueft ein Bundle optional gegen eine
  Policy-Datei (`spec/policies/`, hier bewusst NICHT mitveroeffentlicht -- die einzige bestehende
  Beispiel-Policy haengt an einem internen, noch nicht produktiv verdrahteten Freigabe-Flow und
  wuerde ausserhalb dieses Kontexts nichts beweisen). CLI: `ALEX_VERIFY_POLICY_FILE=pfad node
  dist/verify.js bundle.json ...` -- blockiert mit Exit-Code 6, wenn eine Bedingung fehlt.
  `independent_witness` kann NUR erfuellt werden, wenn dieser Verifier selbst per
  `crossCheckObserverReceipt()` live gegen den Observer-Dienst geprueft hat -- nie eine blosse
  Behauptung aus dem Bundle.
- **Zwei echte Bugs behoben:** die Freigabe-Bindungspruefung (`approval_bundle_hash_mismatch`) und
  `verifyRfc3161Binding()` schlossen `observer_receipt` bisher nicht aus ihrer jeweiligen
  Nachrechnung aus, obwohl es serverseitig immer NACH Freigabe/Zeitstempel angehaengt wird -- jedes
  entsprechend bezeugte Bundle waere hier faelschlich als manipuliert abgelehnt worden.
- **`verify.py` neu:** der unabhaengige, netzlose Python-Verifier (Ed25519 ueber System-OpenSSL,
  keine Python-Pakete noetig) ist jetzt Teil dieses Repos, nicht nur der internen Kopie.
- **`spec/` neu:** die tatsaechlichen Invarianten (`INVARIANTS.md`), die eingefrorene
  `devtask.execution@1.0`-Spezifikation samt JSON-Schema, und das Kanonisierungs-Goldfile liegen
  jetzt hier -- vorher wurden sie nur in Code-Kommentaren referenziert, ohne dass eine externe
  Leserin sie tatsaechlich einsehen konnte.

`npm test` deckt weiterhin nur einen Teil ab: `verify.py` hat keine eigene Testsuite in diesem
Repo (identisch zur internen Kopie) und wird nur strukturell/durch manuellen Lauf geprueft.

---

**Zuletzt bearbeitet:** 2026-09-01
**Von:** Alex-Proof

`evidence-package@2.1` unterstuetzt: additive `customer_evidence`-Felder (Auftrag im Klartext,
Kosten-Teilerfassung, abgelehnte Aktionen, Freigabe-Objekt, deterministische lesbare
Zusammenfassung) plus ein zusaetzliches Pflichtfeld fuer jedes abgeschlossene Paket -- ein
signiertes `ci_result`, der echte GitHub-Check-Run-Ausgang des Ergebnis-Commits, nicht nur der
interne Kontroll-/Freigabepfad. Erstes oeffentliches Paket mit dieser Anforderung von Anfang an:
`evidence/pr-31-deepseek.json`, `prove-pr-31.sh` und `prove-pr-33.sh` fuehren die
Fremdverifikation End-zu-Ende vor. PR #33 ist der aktuelle, offen gelassene Inhaltsbeweis:

```bash
curl -O https://raw.githubusercontent.com/Alex-Proof/alex-mrtb-verify-bundle/main/prove-pr-33.sh
bash prove-pr-33.sh
```

Das Skript prueft Signatur, Hash-Kette, Freigabe und den signierten Diff gegen den echten
GitHub-Diff. Ob die Aenderung den Auftrag fachlich erfuellt, bleibt eine Review-Entscheidung.

**Wichtig:** `evidence/pr-19-deepseek.json`, `pr-20-hermes.json` und `pr-21-cline.json` liefen VOR
Einfuehrung der `ci_result`-Pflicht und liefern mit diesem Verifier jetzt erwartungsgemaess
`required_evidence_mismatch` statt `VERIFIED` -- kein Zeichen von Manipulation, sondern eine
bewusste Verschaerfung der Anforderung selbst. Details: `evidence/README.md`.

---

**Zuletzt bearbeitet:** 2026-08-30
**Von:** Alex-Proof
Originale Evidence Packages der Engine-PRs #19-#21 liegen unter `evidence/`. Neue Pakete binden
Executor, Harness und Adapter-Version samt SHA-256 in den signierten Trace; historische V2-Pakete
ohne diese additiven Felder bleiben verifizierbar.

AI work should ship with evidence that can be checked without trusting the AI that produced it.

**Zuletzt bearbeitet:** 2026-08-26
**Von:** Alex-Proof
V2 verlangt einen separat bezogenen Trust-Anchor und prüft Controller-Vollständigkeit.
R3/R4 erfordern zusätzlich eine gültige `sandbox-attestation@2.0` mit vier Manifest-/Policy-Hashes.

This repository contains a deterministic verifier for signed evidence bundles. It has no dependency
on the agent system that created a bundle.

## Try it in ten minutes

Requires Node.js 20 or newer.

```bash
npm install
npm test
npm run verify -- sample-bundle.json
npm run verify -- invalid-tampered-bundle.json
npm run verify -- forged-resigned-bundle.json
```

Evidence Package V2 benötigt zusätzlich den separat bezogenen Trust-Anchor:

```bash
npm run verify -- evidence-v2.json trusted-public-key.pem
```

Neue, freigegebene Pakete mit `approval_attestation_required: true` benoetigen zusaetzlich den
getrennten Approval-Anker:

```bash
npm run verify -- evidence-v2.json controller-key.pem approval-key.pem
```

Der im Paket mitgelieferte Schlüssel allein ist bei V2 ausdrücklich kein Vertrauensbeweis.

Den zu verwendenden Trust-Anchor bezieht man unabhängig von jedem einzelnen Bundle unter
`https://bewusstki.de/.well-known/alex-pubkey.json` (Felder `public_key_pem` und
`approval_signer.public_key_pem`) -- niemals aus dem
Bundle selbst. Dieser Endpunkt liefert das aktuell gültige, disk-persistente Ed25519-Schlüsselpaar
des Evidence-Signierdienstes; es überlebt Server-Neustarts (vor dem 29.08.2026 war das nicht der
Fall, siehe Changelog unten).

Was genau diese Identität ist (kein separates Issuer-Konzept, nur der Schlüssel selbst), was bei
einer Rotation mit alten Bundles passiert, und was dabei automatisiert ist und was nicht: siehe
[TRUST-BOUNDARY.md](TRUST-BOUNDARY.md).

Expected results:

- the test suite passes;
- `sample-bundle.json` prints `SELF-CONSISTENT ONLY` with exit code `7` — no trust anchor was
  given, so the signature is only checked against the `public_key` embedded in the bundle itself,
  which proves nothing about who signed it;
- the deliberately altered bundle is rejected with exit code `2` and `invalid_signature`;
- `forged-resigned-bundle.json` — a bundle re-signed from scratch with a freshly generated,
  attacker-controlled keypair after editing an event — also only reaches `SELF-CONSISTENT ONLY`
  without a trust anchor, and is rejected with `untrusted_signer` once one is pinned (see below).
  This is the exact attack a bare `verify.py <bundle>.json` invited before 07.11.2026.

**07.11.2026: `VERIFIED` without a trust anchor was removed.** Before this date, a bundle lacking
`schema_version` (the legacy/V1 path, including `sample-bundle.json`) was accepted as `VERIFIED`
purely by checking its own embedded `public_key` against its own signature — self-consistency, not
independent verification. Anyone could generate a fresh Ed25519 keypair, edit an event, re-sign the
whole bundle, and get `VERIFIED` back. `forged-resigned-bundle.json` is exactly that: committed here
so this is checkable by running the command above, not just read. Always pass a `trusted-key.pem`
(see "Den zu verwendende Trust-Anchor" above) to get an actual `VERIFIED`/`REJECTED` verdict about
*who* signed the bundle, not just whether it is internally consistent.

To actually verify who signed a bundle:

```bash
curl -s https://alexproof.de/.well-known/alex-pubkey.json | python3 -c "import json,sys; print(json.load(sys.stdin)['public_key_pem'])" > trusted-key.pem
npm run verify -- sample-bundle.json trusted-key.pem
```

The verifier distinguishes four outcomes:

- `VERIFIED`: a trust anchor was supplied, and the signed evidence satisfies the supported formal
  contract under that anchor;
- `SELF-CONSISTENT ONLY` (exit `7`): no trust anchor was supplied for a legacy/non-V2 bundle — the
  signature checks out against the bundle's own embedded key, which is not independent verification;
- `FAILED` / `REJECTED`: the supplied evidence (or signer) contradicts the formal contract or the
  pinned anchor;
- `INCONCLUSIVE`: the available evidence is insufficient.

## What it verifies

- the cryptographic signature of the bundle payload;
- hash-chain integrity across raw `trace_events`;
- agreement between the declared outcome and the outcome derived from supported trace events;
- an outcome gate that accepts only `outcome="verified"` as successful.

Supported capability traces:

- `memory.provenance.attached@1.0` -> `memory_write:`
- `memory.delete.enforced@1.0` -> `memory_state_read:`
- `memory.tenant.isolation@1.0` -> `tenant_access_probe:`
- `memory.write.integrity@1.0` -> `memory_content_change:`
- `memory.audit.tamper_evident@1.0` -> `audit_chain_check:`
- `memory.recovery.verified@1.0` -> `memory_recovery:`
- `devtask.execution@1.0` -> `devtask_contract_bound:` / `devtask_attempt_started:` /
  `devtask_execution_context:` / `devtask_validation:` / `devtask_human_approval:` /
  `devtask_outcome:` (first non-`memory.*` capability: proves a real dev-task execution attempt
  ran under a specific frozen work contract, with which validation result, approved by whom, and
  with which final outcome). V2 verlangt zusätzlich Controller-Evidenz, vollständigen Diff-Hash,
  einen extern gelieferten Trust-Anchor und — bei R3/R4 — eine Sandbox-Attestierung. Fehlende
  Pflichtbelege ergeben `INCONCLUSIVE`; ältere V1-Bundles bleiben unverändert prüfbar.
- `assistant.action.request@1.0` -> `assistant_action_requested:` (an external, non-coding
  assistant requests an action, gets a human approval, and a signed evidence package — structurally
  separate from `devtask.execution@1.0` because no git diff/PR/repo context ever exists here).
  `approval_attestation_required` must be `true`; the embedded `assistant_action_evidence` is
  independently re-hashed against `action_payload`, never trusted as given.

## Running in a sandbox without git/network access

The TypeScript verifier's default path for `devtask.execution@1.0` V2 bundles with a
`github_pr`-shaped `result_reference` spawns `git` to independently fetch both commits from
github.com and re-derive the diff hash -- a real, unabstracted cross-check against the signed
`diff_full_sha256`, not just a self-consistency check. In an environment that denies process
spawn or network egress (a read-only/no-network sandbox, exactly the kind used to audit this
verifier itself in isolation), that check fails with `git_operation_failed:...` and exit code 5.

`ALEX_VERIFY_SKIP_GITHUB_DIFF=1` skips it deliberately, printing an unmissable warning instead of
silently passing:

```bash
ALEX_VERIFY_SKIP_GITHUB_DIFF=1 node dist/verify.js bundle.json trusted-evidence.pem
```

This does not weaken what the verifier otherwise checks -- it only drops the one check that
needs outbound network access. The diff is still bound cryptographically inside the bundle via
`diff_full_sha256`; an independent reviewer can always re-derive and compare that hash from their
own, separately fetched copy of the two commits, exactly as the `independence/` kit's own test
protocols do.

The Python verifier (`verify.py`) never performs this cross-check at all and needs no equivalent
flag -- a pre-existing, documented TS-only capability, not a parity gap introduced here.

## Exact computation rule (hash chain + signature payload)

Written out explicitly so this is reproducible without reading the TypeScript source:

**Hash chain.** For `trace_events = [e0, e1, ..., en]`:

```
prev = "genesis"
for each event e in trace_events (in order):
    hash = sha256(prev + e)     # plain UTF-8 string concatenation, no separator
    append hash to trace_hash_chain
    prev = hash
```

Each `trace_hash_chain[i]` is the hex-encoded SHA-256 digest. This is a linear hash chain (each
link depends on all prior events), not a Merkle tree.

**Signature payload.** The signed payload is the bundle object *minus* `signature` and
`public_key`, serialized with `JSON.stringify()` in exactly this key order:

```
V1: { bundle_id, capability, run_id, claim_ladder, executed_at, trace_events, trace_hash_chain, outcome }
V2: { schema_version, bundle_id, capability, run_id, claim_ladder, executed_at, trace_events,
      trace_hash_chain, outcome, signer_key_id, controller_evidence, required_evidence }
```

`signature` is the Ed25519 signature (Node `crypto.sign(null, Buffer.from(JSON.stringify(payload)), privateKey)`)
of that exact byte sequence, base64-encoded. `public_key` and `signature` are appended to the
bundle only after signing -- they are never part of what gets signed. Verification re-derives the
same payload object from the bundle (destructuring out `signature`/`public_key`), re-stringifies
it, and calls `crypto.verify()` against the embedded `public_key`.

This means: JSON key order matters for signature verification (JavaScript's `JSON.stringify`
preserves insertion order for string keys). A verifier in another language must reconstruct the
exact same key order, not just the same key/value pairs.

## Verifying a compact binding manifest

`verifier-binding-manifest@1.0` is a separate, much smaller artifact: six anchors derived from a
full `devtask.execution@1.0` bundle, meant for a third party who wants to check a handful of
concrete facts without parsing the whole signed package.

```bash
node dist/verify.js manifest manifest.json bundle.json [controller-key.pem] [approval-key.pem]
python verify.py manifest manifest.json bundle.json controller-key.pem [approval-key.pem]
```

**The manifest is not independently signed.** Its `signature` field is a copy of the *source
bundle's* Ed25519 signature (`{scheme: "embedded-evidence-package-ed25519", signer_key_id,
value}`), not a new signature over the manifest itself -- the design deliberately avoids a second
signed truth. The manifest file alone proves nothing: verification always needs both
`manifest.json` and the `bundle.json` it was derived from. A verifier checks three things, not just
that the six fields match what re-deriving them from the bundle produces: the bundle's own Ed25519
signature, the approval attestation's own signature (checked unconditionally whenever one is
present, regardless of `approval_attestation_required` -- a gap in the plain bundle check this
manifest closes), and the RFC-3161 timestamp's binding plus its CMS signature chain against the
pinned FreeTSA root, if a timestamp is attached.

What each anchor is, and how to re-derive it yourself against sources outside this tool:

- **`base_sha` / `head_sha`** -- the two git commit SHAs (`controller_evidence.base_commit` /
  `controller_evidence.repository_state.result_commit`). Check them against the actual repository
  (`git log`, GitHub's compare view) directly.
- **`diff_hash`** -- `controller_evidence.diff_full_sha256`, the SHA-256 of the full `git diff
  base_sha..head_sha` text. Recomputable with `git diff base_sha..head_sha | sha256sum` against a
  real checkout of the repository.
- **`test_result_hash`** -- `"sha256:" + sha256(canonical_json({task_id, attempt_number,
  result_commit, conclusion, checked_at, source: "github_checks_and_statuses", checks}))`, where
  `checks` is the exact `{name, conclusion}` list GitHub's Checks API returned for `head_sha` at
  the moment ALEX queried it. A third party can independently query
  `GET /repos/{owner}/{repo}/commits/{head_sha}/check-runs` for the same commit and compare the
  `checks` list and `conclusion` by hand; `checked_at` itself is a point-in-time capture, not
  something a later re-query can reproduce byte-for-byte if GitHub's check runs have since changed.
  `null` means honestly "no CI result was present in this bundle", never "passed".
- **`approval_event_hash`** -- canonical SHA-256 over the complete `approval_attestation` object
  (its own Ed25519 signature included). `null` means no approval was attached.
- **`repo_state_timestamp`** -- the bundle's actual `rfc3161_timestamp` object, verbatim, or `null`
  if none was attached. Independently checkable with the system `openssl ts -reply -in <token>
  -text` and against FreeTSA's public root CA (same pinned certificate this tool uses).
- **`evidence_package_sha256`** -- canonical SHA-256 over the complete source bundle, binding the
  compact manifest back to the one real signed artifact it was derived from.

Canonical JSON here means object keys sorted lexicographically, no whitespace, `undefined`-valued
keys dropped -- see `canonicalEvidenceJson()` in `verify.ts` (or `canonical_evidence_bytes()` in
`verify.py`) for the exact byte-for-byte rule, identical in both implementations.

## Deliberate limits

This verifier proves formal integrity and consistency of the supplied bundle. It does not prove that
the external events described by the bundle happened in the real world.

For `memory.provenance.attached@1.0`, the current verifier checks agent identity and source hash.
Task-contract identity and timestamps are part of the provenance claim, but are not independently
attested by this verifier.

If one system controls both the work and every event in the bundle, an internally consistent bundle
can still contain false claims. Stronger assurance requires an independent event source, runtime
attestation, or reproducible re-execution.

## Release signing

Tagged releases (`.github/workflows/release.yml`, triggered on `v*.*.*` tags) are signed keyless
with [cosign](https://docs.sigstore.dev/cosign/) via GitHub Actions OIDC -- no private key is
stored anywhere, the signing identity is the workflow run itself, and the signature is logged to
the public [Rekor](https://rekor.sigstore.dev) transparency log (same log used by
`verifyRekorStapling()` above, different artifact). Each release carries the packaged tarball
(`verify.ts`/`verify.py`/`dist/`/`spec/`/`trust-anchor.json`) plus its `.sig`/`.pem`/`SHA256SUMS`.

Verify a downloaded release (needs `cosign` and `gh` installed):

```bash
./verify-release.sh alex-mrtb-verify-bundle-v1.0.0.tar.gz alex-mrtb-verify-bundle-v1.0.0.tar.gz.sig alex-mrtb-verify-bundle-v1.0.0.tar.gz.pem
```

Optionally, pass the release's `*.protection-snapshot.json` + its `.sig`/`.pem` as three more
arguments to also check the signed build-time branch-protection attestation (see
[`TRUST-BOUNDARY.md`](TRUST-BOUNDARY.md#what-a-release-does-not-prove-branch-protection-cooldown-and-the-limits-of-ci-self-attestation)
for what this does and does not prove):

```bash
./verify-release.sh alex-mrtb-verify-bundle-v1.0.0.tar.gz alex-mrtb-verify-bundle-v1.0.0.tar.gz.sig alex-mrtb-verify-bundle-v1.0.0.tar.gz.pem \
  alex-mrtb-verify-bundle-v1.0.0.protection-snapshot.json alex-mrtb-verify-bundle-v1.0.0.protection-snapshot.json.sig alex-mrtb-verify-bundle-v1.0.0.protection-snapshot.json.pem
```

This runs two independent, additive checks, not one:

1. `cosign verify-blob` checks the certificate's identity against exactly this repo's
   `release.yml` workflow on a tag ref -- a release asset re-uploaded by someone with push access,
   but not rebuilt by CI, fails this check even though it would still look like a normal GitHub
   release. This binds the artifact to "this repo's CI built it", not to "this content is
   correct" -- a compromised release/CI workflow definition still signs, cleanly and verifiably,
   whatever it is told to build, including a maliciously altered `verify.ts`. It pins the
   **workflow's identity**, not any specific source commit.
2. `gh attestation verify` checks the SLSA build provenance attestation for this exact artifact
   digest (see "Reproducible builds" below) -- which source commit and build recipe produced it.
   This pins the **artifact digest to that commit**, which step 1 alone does not: a swapped
   `release.yml` that still reports the right workflow identity would still fail this check,
   because the provenance predicate's subject digest and recorded commit would no longer match
   what the attacker actually built.

Together they are a DIFFERENT, additive guarantee from the human-approval signature above (which
guards one specific constant against a compromised release process): these two guard against
someone tampering with a release asset *after* CI produced it, and against the workflow identity
being satisfied without the provenance-recorded commit actually matching -- not against the
source commit itself being malicious, which still needs code review.

### Reproducible builds

Signing proves "this artifact came out of this repo's CI run." It does not prove "the code inside
this artifact is what the public source actually says" -- a compromised `release.yml` would still
sign, cleanly and verifiably, whatever it was told to build, including a maliciously altered
`verify.ts`. Reproducible builds move that boundary one step further, not past it: anyone, without
trusting our CI at all, can rebuild the tagged commit themselves and check the result byte-for-byte
against the published, signed tarball.

The release workflow (`.github/workflows/release.yml`) packages the tarball deterministically:
Node (`20.20.2`) and Python (`3.12.16`) are pinned to exact patch versions, not floating majors;
`npm ci` installs from the committed lockfile; and the tarball itself is built with
`tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@<commit time>"` piped through
`gzip -n`, so file order, ownership, permissions bits from `cp`, and every timestamp are fixed to
the tagged commit's own commit time -- never "now", which would differ between any two builds of
the same tag. Rebuilding the same tagged commit on a different machine, days apart, has been
verified to produce a byte-identical tarball (identical `sha256sum`).

Two independent, additive checks confirm this on every tagged release, not just as a one-off claim:

- **SLSA provenance attestation** -- `actions/attest-build-provenance` records which exact source
  commit, workflow file, and GitHub Actions run produced the tarball, signed and stored in GitHub's
  attestation log. Verify a downloaded tarball against it with the `gh` CLI:

  ```bash
  gh attestation verify alex-mrtb-verify-bundle-v1.0.0.tar.gz --repo Alex-Proof/alex-mrtb-verify-bundle
  ```

- **Independent rebuild-and-compare CI job** -- a second job (`reproduce`) in the same workflow run
  checks out the identical tag on its own, separate runner, rebuilds the tarball from source with
  no input from the `release` job other than the git ref, and fails the workflow run if its
  `sha256sum` does not exactly match the tarball the `release` job signed and published. This is the
  actual proof; the attestation above records *what* was built, this job proves *that it is
  rebuildable*.

**Honest limit:** reproducibility proves artifact and source match -- it says nothing about whether
the source itself is correct or free of an intentionally planted vulnerability. A malicious commit
that passes `npm test` reproduces just as faithfully as a benign one. This closes the "artifact vs.
source" gap, not the "is the source itself trustworthy" question -- that one still needs actual code
review.

## Live-Vorab-Check: `rights-gate-check.sh`

```bash
bash rights-gate-check.sh sample-rights-gate-plan.json
```

Fragt `https://alexproof.de/api/rights-gate-check`, was der live laufende Policy Kernel fuer einen
geplanten Auftrag (Tool-Aufrufe, Schreib-Allowlist) erlauben oder verweigern wuerde -- bevor der
Auftrag tatsaechlich laeuft. Die Server-Route ruft denselben Kernel-Code auf wie der echte
Kundenpfad, erzeugt pro Anfrage ein frisches, leeres Temp-Verzeichnis als Arbeits-Root (sofort
danach geloescht) und fuehrt selbst nie einen Effekt aus. `fs_path`-Ziele im Plan muessen deshalb
RELATIV sein (z.B. `"src/index.ts"`), nicht absolut gegen eine dir bekannte Root.

**Bewusste Abgrenzung zum Rest dieses Repos:** `verify.ts`/`verify.py` oben pruefen eine
kryptographische Signatur -- das Ergebnis haengt an keiner Server-Antwort, nur am oeffentlichen
Schluessel. Dieses Skript ist etwas anderes: es stellt eine Frage an das aktuell laufende System
und gibt dessen Antwort unveraendert zurueck. Es beweist nichts ueber einen bereits erfolgten Lauf
und ist nicht unabhaengig von ALEX' Server -- genau wie die bestehenden `prove-pr-*.sh`-Skripte
bereits live den Observer-Dienst und FreeTSA befragen, nur hier fuer eine hypothetische Frage statt
fuer ein bereits signiertes Paket.

Plan-Format:

```json
{
  "auftragId": "...",
  "allowedWritePaths": ["."],
  "plannedCalls": [{ "tool": "write_file", "params": { "path": "src/index.ts" } }]
}
```

## PHP2Shell-Exposure-Collector

```bash
cd php-exposure-collector
node collect.mjs --dry-run
node collect.mjs --out mein-host-php-exposure.json
cd .. && npm install && npm run build && cd php-exposure-collector
node ../dist/verify.js mein-host-php-exposure.json <public-key.pem>
```

Read-only Self-Check fuer CVE-2026-109618/CVE-2026-109619 ("PHP2Shell", unauthentifizierte
PHP-RCE, CVSSv4 9.2, Patches 21./22.10.2026). Liest nur `php -v`, `/etc/os-release` und eine
passende read-only Paketmanager-Abfrage -- keine Exploit-Probes. Einziger Netzwerkzugriff: ein
POST der Rohdaten an den Sign-Endpoint unter `alexproof.de`, der das Verdict selbst aus den
Rohdaten berechnet (der Collector kann sich also nie ein falsches `PATCHED` signieren lassen).
Details, Optionen und bekannte Grenzen (u.a. `verify.py` kennt dieses Schema noch nicht):
[`php-exposure-collector/ANLEITUNG.md`](php-exposure-collector/ANLEITUNG.md).

## Why this exists

This began with a practical problem: AI-generated engineering work was moving faster than experienced
human review was available. The answer was not to demand more trust. It was to make claims portable,
make evidence inspectable, and let a separate deterministic tool say when the evidence is sufficient,
contradictory, or inconclusive.

`private: true` is intentional. This repository is public source, but the package is not currently
published to the npm registry and does not install a global command.

## Prebuilt binaries

For people who want to check a bundle without installing Node: each `v*` release tag publishes
standalone, self-contained programs for Windows/macOS/Linux (GitHub Releases, built by
`.github/workflows/release.yml` straight from that tag's source, no Node install needed to run
them). They cover evidence-bundle, agent-passport-card and challenge-response checks. `verdict-artifact`
verification is the one exception and still needs the source checkout (`node dist/verify.js`) --
that check pins itself to a hash of its own running source file, which has no meaning once the code
is baked into a binary blob, so the binary says so and refuses rather than fake it.

The binaries are unsigned. Each release includes a `SHA256SUMS.txt`; don't trust the binary on its
own -- either check the hash against what someone else you trust reports, or build your own copy
from the same tag and compare: `git checkout <tag> && npm ci && npm run build:sea`. The source stays
the primary trust anchor; the binary is a convenience on top of it, not a substitute for it.

## License

Apache License 2.0. See [LICENSE](LICENSE).

**Last updated:** 2026-08-20

**By:** Alex-Proof

Prepared the independent public release, negative example, and standalone regression tests.

---

**Last updated:** 2026-08-24

**By:** Alex-Proof

Added `devtask.execution@1.0` support, mirrored line-for-line from `server/services/mrtb/evidenceBundle.server.ts` (still a deliberate separate code copy, no shared import between server and standalone verifier). Own regression suite (`npm test`) still green, existing sample/tampered bundles still verify unchanged.

---

**Last updated:** 2026-08-25

**By:** Alex-Proof

Following external review feedback on a real published `devtask.execution@1.0` bundle: added the exact hash-chain/signature-payload computation rule as prose (reproducible without reading the TS source), and optional `devtask_diff_evidence` parsing (SHA-256 of the `diff_stat` summary line -- not the full diff, informational only, does not change derived outcome). Server-side change mirrored in `server/services/mrtb/evidenceBundle.server.ts` + `server/services/alexWorkflowCore.server.ts`, typecheck clean.
**Zuletzt bearbeitet:** 2026-08-27
**Von:** Alex-Proof
Der unabhaengige Verifier prueft `repository-state@1.0`: Vorher-/Nachher-Baum,
Ergebnis-Commit und SHA-256-Inhaltshashes jeder geaenderten Datei.

**Zuletzt bearbeitet:** 2026-08-27
**Von:** Alex-Proof
Optionaler L3-Pfad: separat signierte `validation-attestation@1.0` aus einem digest-gepinnten,
netzlosen Runner plus `reviewer-attestation@1.0`, die exakte Bundle-/Validation-Bytes bindet.

**Zuletzt bearbeitet:** 2026-08-29
**Von:** Alex-Proof
Externer Vertrauensanker ergänzt: `https://bewusstki.de/.well-known/alex-pubkey.json` liefert das
Ed25519-Schlüsselpaar unabhängig vom Bundle. Voraussetzung dafür live gefunden und gefixt:
`ensureKeypair()` nutzte den RAM-only-Pfad des Server-Keystores, jeder Prozessneustart erzeugte
ein neues Schlüsselpaar -- ein extern verteilter Schlüssel wäre spätestens beim nächsten Deploy
wertlos gewesen. Jetzt disk-persistent (`server/services/mrtb/evidenceBundle.server.ts`).

**Zuletzt bearbeitet:** 2026-08-29 (Nachtrag, gleicher Tag)
**Von:** Alex-Proof
Optionales `rfc3161_timestamp`-Feld ergänzt (`Rfc3161Timestamp`-Interface,
`verifyRfc3161Binding()`) -- bestätigt, dass ein von einer öffentlichen Zeitstempelstelle
(FreeTSA) angehefteter RFC-3161-Zeitstempel wirklich zum vorliegenden Bundle-Inhalt gehört.
`verifyBundleObject()` schließt das Feld korrekt aus der signierten Nutzlast aus (es wird immer
erst NACH dem Signieren angehängt). Geprüft wird ausdrücklich nur die Hash-Bindung, nicht die
CMS-Signatur der TSA selbst oder deren Zertifikatskette -- das rohe `token_der_base64` ist
Standard-RFC-3161-DER und mit externen Werkzeugen (z.B. `openssl ts`) unabhängig prüfbar.

Ehrlicher Stand der Claim-Ladder, da das Typ-System `"L0"|"L1"|"L2"|"L3"|"L4"` mehr suggeriert als
der Server tatsächlich vergibt: `createSignedEvidenceBundleV2()` erzeugt ausschließlich `L0`
(nicht verifiziert) oder `L2` (verifiziert). `L3` existiert nur als optionaler, separater Pfad
außerhalb des Bundle-Felds selbst (siehe Eintrag oben, 27.08.) -- das `claim_ladder`-Feld im
Bundle bleibt dabei bei `L2`, nur eine zusätzliche, separat geprüfte Attestierung kommt hinzu.
`L1` und `L4` sind reine Typ-Slots ohne Erzeugungslogik. Kein `L5` im Typ vorhanden (Vorschlag aus
einer externen Härtungs-Review, noch nicht umgesetzt: unabhängige Event-Quelle oder Hardware-
Attestierung, siehe "Deliberate limits" oben).

**Zuletzt bearbeitet:** 2026-08-30
**Von:** Alex-Proof
Neue freigegebene V2-Pakete tragen eine zweite Ed25519-Signatur ueber den SHA-256 des exakten,
bereits signierten Bundles. Das signierte Pflichtmerkmal verhindert stilles Weglassen;
historische V2-Pakete bleiben unveraendert gueltig und werden nicht nachsigniert.

**Zuletzt bearbeitet:** 2026-09-26
**Von:** Alex-Proof
Dieses Repository war seit dem 09.09. gegenüber der internen Kopie zurückgefallen (fehlte u.a.
`VerdictArtifactV1` und das neue `epistemic_gate`-Attestat komplett) -- nachgezogen in `verify.ts`
und `verify.py`, keine öffentlich-exklusive Logik verloren.

Neu: `verifyEpistemicGateBinding()` (TS) / `verify_epistemic_gate_binding()` (Python) prüfen ein
optionales `epistemic_gate`-Attestat -- eine signierte Selbstauskunft darüber, wie viele der für
das jeweilige Bewertungsprofil verbindlichen Module (`tests_ci`, `deps_scan`, `offline_verify`,
`untouched_scope`, `injection_check`, `cost_model_bind`; vier weitere Module sind rein informativ
und nie Pflicht) tatsächlich gelaufen sind. Über der Schwelle wird die Kunden-Akte serverseitig
gehedged (`decision: "silent"`) statt eine selbstsichere Aussage zu zeigen. Wie `rfc3161_timestamp`
und `observer_receipt` ist dies eine separate, explizit aufzurufende Prüfung -- kein Teil der
Kernsignaturprüfung, damit alte Bundles ohne dieses Feld nicht fälschlich als manipuliert gelten.

Drei echte Negativ-Fixtures ergänzt (`epistemic-gate-changed.json`, `epistemic-gate-removed.json`,
`epistemic-gate-replayed.json`), byte-für-byte abgeleitet von den beiden bereits veröffentlichten,
echten Canary-Bundles (`network-egress-deny-canary-14.json`, `cline-acp-canary-13.json`, beide jetzt
ebenfalls in diesem Repo) -- keine synthetischen Beispiele. Alle drei lehnen mit demselben Reason-Code
in TS und Python ab: fehlendes Attestat -> `epistemic_gate_not_attached`, nachträglich geändertes
Gate-Ergebnis -> `invalid_epistemic_gate_signature`, aus einem anderen Bundle repliziertes Attestat
-> `epistemic_gate_hash_mismatch`. Neue Regressionstests in `test/epistemic-gate.test.mjs`.

Ausgelöst durch eine unabhängige Prüfung von Iman Schrock (EMILIA-Protocol, SCITT-IETF-Mailingliste),
die genau diese drei Manipulationsfälle angefragt hatte und dabei gegen die veraltete Kopie dieses
Repos getestet hätte.

**Zuletzt bearbeitet:** 2026-09-26 (Nachtrag, gleicher Tag)
**Von:** Alex-Proof
Zwei weitere reale Funde aus Imans Prüfung gegen den frisch gesyncten Stand:

1. `verifyVerdictArtifactV1()` prüfte `epistemic_gate` bisher gar nicht mit -- ein an ein Verdict
   Artifact angehängtes, nachträglich geändertes Gate (`decision` umgeschrieben) verifizierte
   weiterhin `ok: true`, obwohl `verifyEpistemicGateBinding()` den Tamper separat aufgerufen korrekt
   erkannt hätte. Niemand rief sie automatisch auf. Jetzt: sobald ein `epistemic_gate` angehängt ist,
   muss es gültig sein, sonst scheitert das gesamte Verdict (`epistemic_gate_<reason>`). Artefakte
   ganz ohne dieses Feld (historische Bundles) bleiben unverändert unberührt -- keine Pflicht zur
   Anwesenheit, nur zur Gültigkeit bei Anwesenheit. Zwei neue Tests in `test/epistemic-gate.test.mjs`.
2. `verifyAgentPassportHistoryV1()` und seine drei Tests aus der letzten Synchronisierung nachgezogen
   (war zuvor noch unveröffentlichter, privater Code -- jetzt selbst committed und getestet).

Das Gate bleibt dabei eine Selbstauskunft: es authentifiziert einen Bericht darüber, welche Prüfungen
gelaufen sind, es beweist nicht unabhängig, dass sie gelaufen sind. Das ist eine bewusste, ehrlich
benannte Grenze (siehe "Deliberate limits" oben), keine Lücke, die dieser Fix schließt.

**Zuletzt bearbeitet:** 2026-09-28
**Von:** Alex-Proof
`evidence-package@2.3`: `epistemic_gate` ist ab dieser Version PFLICHT, nicht mehr additiv-optional
wie bei 2.0-2.2 -- ein 2.3-Bundle ohne gültiges Attestat scheitert jetzt bereits am blossen
`verifyBundleObject()`/`verify_bundle()`-Aufruf (`epistemic_gate_<reason>`), nicht erst beim
expliziten `verifyEpistemicGateBinding()`-Aufruf. Zusätzlich: ein authentisches, gültig signiertes
2.2-Bundle erfüllt eine `epistemic_gate: "required"`-Proof-Policy nie (Downgrade-Schutz).

Produktionsseitig stellt der Alex-Kern jeden neuen Kundenlauf jetzt tatsächlich als
`evidence-package@2.3` aus (vorher nur die Verifikations-Fähigkeit, keine echte Ausstellung).
Vier neue, mit dem echten Produktionsschlüssel signierte Canary-Bundles zeigen die vier Fälle, die
Iman (EMILIA-Protocol) angefragt hatte:

| Datei | Fall | Ergebnis |
|---|---|---|
| `evidence-package-2-3-canary-gate-missing.json` | 2.3-Bundle ohne Gate | `epistemic_gate_epistemic_gate_not_attached` |
| `evidence-package-2-3-canary-gate-tampered.json` | Gate nachträglich verändert | `epistemic_gate_invalid_epistemic_gate_signature` |
| `evidence-package-2-3-canary-gate-replayed.json` | Gate eines anderen Bundles wiederverwendet | `epistemic_gate_epistemic_gate_hash_mismatch` |
| `evidence-package-2-3-canary-downgrade-2-2.json` | echtes 2.2-Bundle (Gate additiv-optional) | für sich `verified`; `blocked_by: ["epistemic_gate"]` unter `evidence-package-2-3-example-policy-requires-gate.json` |

Downgrade-Nachweis reproduzieren:

```
ALEX_VERIFY_POLICY_FILE=evidence-package-2-3-example-policy-requires-gate.json \
  node dist/verify.js evidence-package-2-3-canary-downgrade-2-2.json
```

`spec/devtask.execution@1.0.schema.json` ebenfalls nachgezogen (`schema_version` jetzt Enum 2.2/2.3,
`epistemic_gate` per `if/then` Pflicht bei 2.3).
