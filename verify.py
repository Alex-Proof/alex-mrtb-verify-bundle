#!/usr/bin/env python3
"""Independent devtask.execution@1.0 Evidence Package verifier.

JSON/evidence checks are implemented here, independently of the TypeScript verifier.
Ed25519 is delegated to the system OpenSSL binary; no Python packages are required.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

HEX64 = re.compile(r"^[a-f0-9]{64}$")
PREFIXES = {
    "contract": "devtask_contract_bound:", "attempt": "devtask_attempt_started:",
    "context": "devtask_execution_context:", "validation": "devtask_validation:",
    "approval": "devtask_human_approval:", "outcome": "devtask_outcome:",
    "diff": "devtask_diff_evidence:", "ci": "devtask_ci_result:",
}

# Gepinnte FreeTSA Root CA (https://freetsa.org/files/cacert.pem), bytegleich mit verify.ts.
FREETSA_ROOT_CA_PEM = """-----BEGIN CERTIFICATE-----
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
-----END CERTIFICATE-----"""


def compact(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def canonical_evidence_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_text(value: str) -> str:
    return sha256_bytes(value.encode("utf-8"))


# 09.12.2026 (A-078-Nachtrag, externer Kritiker -- echter Fund, Parity zu alex-core): hasht NICHT
# die rohen DER-Bytes (das aendert die Hash-BASIS fuer JEDEN jemals ausgestellten key_id-Wert, ein
# bereits einmal in alex-core probierter und zurueckgerollter Breaking-Change-Ansatz), sondern den
# per Base64-Decode->Encode-Roundtrip kanonisierten PEM-TEXT -- fuer jeden heute gespeicherten
# Schluessel (Standard-Encoder liefern immer die kanonische Form) ein No-Op, nur eine per
# ungenutzten Padding-Bits umkodierte Variante wird auf dieselbe kanonische Form zurueckgefuehrt.
#
# 12.12.2026 (A-078-Nachtrag, Parity-Port aus alex-core, siehe docs/ASSUMPTIONS.md A-078 dort):
# eigene Regex _PEM_BODY statt des wiederverwendeten _PEM_BLOCK unten -- _PEM_BLOCK traegt eine
# Backreference (\1) zwischen BEGIN/END-Label und matcht deshalb NICHT bei einem (fehlerhaft)
# verschieden gelabelten PEM. _canonical_key_body_for_hash() will label-UNABHAENGIG sein (das
# Ausgabelabel ist ohnehin hartcodiert "PUBLIC KEY"), braucht also eine Regex ohne diese
# Backreference-Kopplung. _PEM_BLOCK selbst bleibt unveraendert fuer normalize_pem() (dort ist die
# Backreference richtig, weil das Original-Label erhalten werden soll).
_PEM_BLOCK = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.S)
_PEM_BODY = re.compile(r"-----BEGIN [A-Z0-9 ]+-----(.*?)-----END [A-Z0-9 ]+-----", re.S)


# 11.12.2026 (externer Kritiker -- echter Fund, Parity zu alex-core): validate=False ignoriert
# ungueltige Zeichen im Koerper stillschweigend (ein Stoerzeichen ergibt dieselben Bytes wie ohne),
# waehrend ein echter PEM-Loader (cryptography/OpenSSL) dasselbe PEM ablehnt. validate=True wirft
# bei ungueltigen Zeichen, der except-Fallback greift dann wie bisher.
def _canonical_key_body_for_hash(pem: str) -> str:
    match = _PEM_BODY.match(pem.strip())
    if not match:
        return pem.replace("\r\n", "\n")
    body = match.group(1)
    compact_body = re.sub(r"\s+", "", body)
    try:
        canonical_body = base64.b64encode(base64.b64decode(compact_body, validate=True)).decode("ascii")
        if not canonical_body:
            canonical_body = compact_body
    except Exception:
        canonical_body = compact_body
    return f"-----BEGIN PUBLIC KEY-----\n{canonical_body}\n-----END PUBLIC KEY-----\n"


def key_id(pem: str) -> str:
    return "ed25519:" + sha256_text(_canonical_key_body_for_hash(pem))


# 27.11.2026 (Robustheits-Fund, Parity zu normalize_pem() in alex-core's _verifier.py): PEM
# comparisons below were byte-sensitive -- a PEM file saved with CRLF instead of LF no longer
# matched the public_key embedded in the bundle (always "\n", since it comes from a JSON string).
#
# 30.11.2026 (Staford-Titus, Nachtrag zu PR #51): CRLF->LF allein reichte nicht -- ein sonst
# identischer Schluessel, nur mit anderer Zeilenumbruch-Breite neu exportiert (z.B. 48 statt 64
# Spalten), matchte weiterhin nicht, weder im String-Vergleich noch im key_id()-Hash. Normalisiert
# jetzt auf eine kanonische einzeilige Form (Header\nBASE64\nFooter\n) -- entfernt jeden Leerraum
# aus dem Base64-Koerper, bevor verglichen/gehasht wird. Fuer jeden in dieser Codebase tatsaechlich
# verwendeten Ed25519-Schluessel (44-Byte-DER, ~60 Base64-Zeichen) ist das ein No-Op gegenueber der
# bisherigen gespeicherten Form -- die passt schon immer in eine Zeile, unabhaengig von der
# Spaltenbreite. Kein Risiko fuer bestehende signer_key_id-Werte: deren Hash-Basis aendert sich fuer
# jeden heute gespeicherten/eingebetteten Schluessel nicht.
def normalize_pem(pem: str) -> str:
    match = _PEM_BLOCK.match(pem.strip())
    if not match:
        return pem.replace("\r\n", "\n")
    label, body = match.group(1), match.group(2)
    compact_body = re.sub(r"\s+", "", body)
    return f"-----BEGIN {label}-----\n{compact_body}\n-----END {label}-----\n"


# 09.12.2026 (A-075-Nachtrag, externer Kritiker -- echter Fund, Parity zu alex-core): normalize_pem()
# allein vergleicht noch den Base64-TEXT, nicht die dekodierten DER-Bytes -- die letzten 1-2 Base64-
# Zeichen vor dem Padding tragen ungenutzte Bits, die laut Spec 0 sein muessen, von Decodern aber
# ignoriert werden. pem_key_body()/same_key_material() dekodieren stattdessen zu Bytes und
# vergleichen DIE.
def _pem_key_body(pem: str) -> str:
    match = re.match(r"-----BEGIN [A-Z0-9 ]+-----(.*?)-----END [A-Z0-9 ]+-----", pem.strip(), re.S)
    body = match.group(1) if match else pem
    return re.sub(r"\s+", "", body)


def same_key_material(pem_a: str, pem_b: str) -> bool:
    try:
        der_a = base64.b64decode(_pem_key_body(pem_a), validate=True)
        der_b = base64.b64decode(_pem_key_body(pem_b), validate=True)
        return len(der_a) > 0 and der_a == der_b
    except Exception:
        return False


# 06.11.2026 (externe Kritik): verify.ts prueft bundle.approval_attestation_required nur per JS-
# Truthy ("if (bundle.approval_attestation_required)"), nicht per strikter Gleichheit zu true. Ein
# gefaelschtes Bundle mit approval_attestation_required: 1 (statt true) wurde von TS weiterhin als
# "Freigabe erforderlich" gewertet, von Python (bisherige Pruefung: `is True`) aber NICHT -- ein
# sonst freigabepflichtiges Bundle ohne gueltige approval_attestation wurde dadurch in Python
# faelschlich akzeptiert. _js_truthy() bildet JS Boolean()-Koerzition fuer JSON-Werte nachbildet:
# anders als Python ist in JS ein leeres Array/Objekt truthy, waehrend 0/""/null/false falsy sind.
def _js_truthy(value: Any) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value != ""
    return True


def openssl_verify(public_key: str, payload: bytes, signature_b64: str) -> bool:
    try:
        signature = base64.b64decode(signature_b64, validate=True)
        with tempfile.TemporaryDirectory(prefix="alex_verify_") as directory:
            key_path = os.path.join(directory, "key.pem")
            payload_path = os.path.join(directory, "payload.bin")
            signature_path = os.path.join(directory, "signature.bin")
            with open(key_path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(public_key)
            with open(payload_path, "wb") as handle:
                handle.write(payload)
            with open(signature_path, "wb") as handle:
                handle.write(signature)
            result = subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", key_path,
                 "-rawin", "-in", payload_path, "-sigfile", signature_path],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
            )
            return result.returncode == 0
    except (OSError, ValueError):
        return False


def _base64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


# Minimaler COSE_Key-Parser (RFC 9053), identisches Pendant zu parseCoseEcOrOkpPublicKey() in
# verify.ts -- nur fuer OKP/Ed25519 (kty=1, alg=-8, crv=6, Feld -1 "x") und EC2/ECDSA-P256
# (kty=2, alg=-7, crv=1, Felder -1 "x"/-2 "y"). Kein generischer CBOR-Decoder, keine neue pip-
# Dependency (spec/webauthn-approval-assertion@1.0.md).
def _parse_cose_ec_or_okp_public_key(cose_key_base64: str) -> dict[str, Any]:
    buf = base64.b64decode(cose_key_base64, validate=True)
    offset = 0

    def read_uint() -> int:
        nonlocal offset
        byte = buf[offset]
        if byte <= 0x17:
            offset += 1
            return byte
        if byte == 0x18:
            offset += 1
            value = buf[offset]
            offset += 1
            return value
        raise ValueError("cose_unsupported_uint_encoding")

    def read_int() -> int:
        nonlocal offset
        byte = buf[offset]
        if 0x00 <= byte <= 0x17:
            return read_uint()
        if 0x20 <= byte <= 0x37:
            offset += 1
            return -1 - (byte - 0x20)
        if byte == 0x38:
            offset += 1
            value = buf[offset]
            offset += 1
            return -1 - value
        raise ValueError("cose_unsupported_int_encoding")

    def read_bytes() -> bytes:
        nonlocal offset
        byte = buf[offset]
        if 0x40 <= byte <= 0x57:
            length = byte - 0x40
            offset += 1
        elif byte == 0x58:
            offset += 1
            length = buf[offset]
            offset += 1
        else:
            raise ValueError("cose_unsupported_bytestring_encoding")
        value = bytes(buf[offset:offset + length])
        offset += length
        return value

    header = buf[offset]
    if not (0xA0 <= header <= 0xB7):
        raise ValueError("cose_not_a_map")
    entry_count = header - 0xA0
    offset += 1

    kty: int | None = None
    alg: int | None = None
    crv: int | None = None
    x: bytes | None = None
    y: bytes | None = None
    for _ in range(entry_count):
        key = read_int()
        if key == 1:
            kty = read_uint()
        elif key == 3:
            alg = read_int()
        elif key == -1:
            crv = read_uint()
        elif key == -2:
            x = read_bytes()
        elif key == -3:
            y = read_bytes()
        else:
            raise ValueError(f"cose_unknown_key:{key}")
    if kty is None or alg is None or crv is None or x is None:
        raise ValueError("cose_missing_fields")
    return {"kty": kty, "alg": alg, "crv": crv, "x": x, "y": y}


# Feste SPKI-DER-Praefixe (RFC 5280/8032/5480), identisches Pendant zu coseToPublicKeyObject() in
# verify.ts -- Node importiert COSE-Keys ueber JWK, OpenSSL (kein cryptography-Paket in dieser
# Codebase) braucht dagegen eine PEM-Datei, deshalb hier der Umweg ueber eine handgebaute DER-
# Struktur statt einer neuen Dependency.
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")


def _cose_to_public_key_pem_and_digest(cose: dict[str, Any]) -> tuple[str, str | None]:
    if cose["kty"] == 1 and cose["alg"] == -8 and cose["crv"] == 6:
        der = _ED25519_SPKI_PREFIX + cose["x"]
        digest = None
    elif cose["kty"] == 2 and cose["alg"] == -7 and cose["crv"] == 1 and cose["y"] is not None:
        der = _P256_SPKI_PREFIX + b"\x04" + cose["x"] + cose["y"]
        digest = "sha256"
    else:
        raise ValueError("cose_unsupported_algorithm")
    pem = "-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(der).decode("ascii") + "-----END PUBLIC KEY-----\n"
    return pem, digest


def _openssl_verify_raw(public_key_pem: str, payload: bytes, signature: bytes, digest: str | None) -> bool:
    try:
        with tempfile.TemporaryDirectory(prefix="alex_verify_webauthn_") as directory:
            key_path = os.path.join(directory, "key.pem")
            payload_path = os.path.join(directory, "payload.bin")
            signature_path = os.path.join(directory, "signature.bin")
            with open(key_path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(public_key_pem)
            with open(payload_path, "wb") as handle:
                handle.write(payload)
            with open(signature_path, "wb") as handle:
                handle.write(signature)
            cmd = ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", key_path, "-rawin"]
            if digest:
                cmd += ["-digest", digest]
            cmd += ["-in", payload_path, "-sigfile", signature_path]
            result = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            return result.returncode == 0
    except OSError:
        return False


# Python-Pendant zu verifyWebauthnApprovalAssertionV1() in verify.ts (A-016, 15.11.2026). Prueft
# signature gegen authenticator_data || sha256(client_data_json) mit dem eingebetteten COSE-Public-
# Key. Keine Challenge-/Origin-Pruefung, siehe spec/webauthn-approval-assertion@1.0.md.
def verify_webauthn_approval_assertion_v1(assertion: dict[str, Any]) -> tuple[bool, str | None]:
    if assertion.get("schema_version") != "webauthn-approval-assertion@1.0":
        return False, "unsupported_webauthn_assertion_schema"
    try:
        cose = _parse_cose_ec_or_okp_public_key(str(assertion.get("public_key", "")))
    except (ValueError, TypeError, IndexError):
        return False, "cose_parse_failed"
    try:
        public_key_pem, digest = _cose_to_public_key_pem_and_digest(cose)
    except ValueError as error:
        return False, str(error) if str(error) else "unsupported_cose_algorithm"

    try:
        authenticator_data = _base64url_decode(str(assertion.get("authenticator_data", "")))
        client_data_json = _base64url_decode(str(assertion.get("client_data_json", "")))
        signature = _base64url_decode(str(assertion.get("signature", "")))
    except (ValueError, TypeError):
        return False, "invalid_webauthn_assertion_encoding"
    client_data_hash = hashlib.sha256(client_data_json).digest()
    signed_data = authenticator_data + client_data_hash

    if _openssl_verify_raw(public_key_pem, signed_data, signature, digest):
        return True, None
    return False, "invalid_webauthn_assertion"


def verify_rfc3161_binding(bundle: dict[str, Any]) -> tuple[bool, str | None]:
    timestamp = bundle.get("rfc3161_timestamp")
    if not isinstance(timestamp, dict):
        return False, "no_timestamp_present"
    # Diese vier Felder werden erst nach dem Zeitstempel angehaengt. Signatur und Public Key
    # gehoeren dagegen zur gehashten Nutzlast (identisch zu verifyRfc3161Binding() in verify.ts).
    # 06.11.2026 (externe Kritik, GitHub-Issue #10): receipt_chain_entry (ADR 06 / vNext 4.12)
    # haengt als AEUSSERSTE Schicht an und war nie Teil der gehashten Nutzlast -- fehlte hier
    # bisher, identisch zu withoutReceiptChainEntry() in verify.ts.
    # 18.12.2026: evidence_proof_levels haengt noch spaeter an als receipt_chain_entry, gleicher Grund.
    payload = {
        key: value for key, value in bundle.items()
        if key not in ("rfc3161_timestamp", "approval_attestation", "observer_receipt", "epistemic_gate", "receipt_chain_entry", "evidence_proof_levels")
    }
    if sha256_bytes(compact(payload)) != timestamp.get("timestamped_sha256"):
        return False, "timestamp_hash_mismatch"
    return True, None


# Offline-verifiable observer signature (Nov 2026): mirrors verify_observer_receipt_signature_
# offline() in the alex-core internal TypeScript verifier / server adapter -- same semantics, no
# shared import. bundle_sha256 is recomputed with compact() (insertion order, no key sorting) from
# the bundle, never taken from the receipt -- same unsorted JSON.stringify() form both TS
# counterparts use. The Ed25519 signature itself is over the CANONICAL (sorted) form of the
# signature payload (canonical_evidence_bytes()) -- signer and verifier must be byte-identical here.
def verify_observer_receipt_signature_offline(bundle: dict[str, Any], observer_key: str | None = None) -> tuple[bool, str | None]:
    receipt = bundle.get("observer_receipt")
    if not isinstance(receipt, dict):
        return False, "not_applicable_no_observer_receipt"
    signature = receipt.get("signature")
    if not signature:
        return False, "signature_missing"
    if not observer_key:
        return False, "no_observer_signing_public_key_pinned"
    # 18.12.2026: evidence_proof_levels haengt noch spaeter an als receipt_chain_entry, gleicher Grund.
    without_receipt = {
        key: value for key, value in bundle.items()
        if key not in ("observer_receipt", "epistemic_gate", "receipt_chain_entry", "evidence_proof_levels")
    }
    payload = {
        "schema_version": "observer-signature@1.0", "entry_type": "bundle_attestation@1.0",
        "bundle_id": bundle.get("bundle_id"), "run_id": bundle.get("run_id"),
        "leaf_index": receipt.get("leaf_index"), "received_at": receipt.get("received_at"),
        "bundle_sha256": sha256_bytes(compact(without_receipt)),
    }
    if not openssl_verify(observer_key, canonical_evidence_bytes(payload), str(signature)):
        return False, "observer_signature_invalid"
    return True, None


def verify_rfc3161_tsa_chain(timestamp: dict[str, Any]) -> tuple[bool, str | None]:
    digest = timestamp.get("timestamped_sha256")
    if not isinstance(digest, str) or not HEX64.fullmatch(digest):
        return False, "invalid_timestamped_sha256"
    try:
        token = base64.b64decode(str(timestamp.get("token_der_base64", "")), validate=True)
    except (ValueError, TypeError):
        return False, "invalid_token_base64"
    try:
        with tempfile.TemporaryDirectory(prefix="alex_verify_ts_") as directory:
            token_path = os.path.join(directory, "token.der")
            root_path = os.path.join(directory, "freetsa-root.pem")
            with open(token_path, "wb") as handle:
                handle.write(token)
            with open(root_path, "w", encoding="ascii", newline="\n") as handle:
                handle.write(FREETSA_ROOT_CA_PEM)
            result = subprocess.run(
                ["openssl", "ts", "-verify", "-in", token_path, "-token_in",
                 "-digest", digest, "-CAfile", root_path],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False, text=True,
            )
            if result.returncode == 0:
                return True, None
            # 31.10.2026 (SaSame @sasame-mcp.bsky.social, Trust-Boundary-Haertungstest): live
            # gefunden -- ein echter, korrekt signierter Token von einer NICHT gepinnten Root fiel
            # hier bisher IMMER auf den generischen "tsa_chain_verification_failed" zurueck, waehrend
            # verify.ts/evidenceBundle.server.ts (eigene ASN.1-Kettenpruefung statt openssl ts
            # -verify) fuer denselben Fall "chain_untrusted" liefert -- ein echter, bis zu diesem
            # Test nie geprueften Reason-Code-Drift zwischen den beiden Implementierungen. OpenSSL
            # selbst unterscheidet das sehr wohl (stabile X509_verify_cert_error_string()-Texte,
            # ts_rsp_verify.c meldet sie 1:1 durch); hier auf die bekannten "wir vertrauen der
            # Root/dem Aussteller nicht"-Varianten gemappt, alles andere bleibt ehrlich generisch.
            stderr = result.stderr or ""
            untrusted_markers = (
                "self-signed certificate in certificate chain",
                "unable to get local issuer certificate",
                "unable to verify the first certificate",
            )
            if any(marker in stderr for marker in untrusted_markers):
                return False, "chain_untrusted"
            return False, "tsa_chain_verification_failed"
    except OSError:
        return False, "openssl_unavailable"


def event(events: list[str], name: str) -> dict[str, Any] | None:
    prefix = PREFIXES[name]
    for raw in events:
        if raw.startswith(prefix):
            try:
                parsed = json.loads(raw[len(prefix):])
                return parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                return None
    return None


def protected_test_path(path: str) -> bool:
    normalized = path.replace("\\", "/").lower()
    return bool(re.search(r"(^|/)(__tests__|tests?|specs?)(/|$)", normalized) or
                re.search(r"\.(test|spec)\.[^/]+$", normalized) or
                re.search(r"(^|/)(vitest|jest|playwright|cypress)\.config\.[^/]+$", normalized))


def valid_repository(repository: Any, base_commit: Any) -> bool:
    if not isinstance(repository, dict) or repository.get("schema_version") != "repository-state@1.0":
        return False
    if repository.get("base_commit") != base_commit or not repository.get("result_commit"):
        return False
    before, after = repository.get("tree_before_sha256"), repository.get("tree_after_sha256")
    if not isinstance(before, str) or not HEX64.fullmatch(before) or not isinstance(after, str) or not HEX64.fullmatch(after) or before == after:
        return False
    files = repository.get("changed_files")
    if not isinstance(files, list) or not files:
        return False
    for item in files:
        if not isinstance(item, dict) or not item.get("path") or item.get("status") not in ("A", "M", "D"):
            return False
        status, old, new = item["status"], item.get("before_sha256"), item.get("after_sha256")
        if old is not None and (not isinstance(old, str) or not HEX64.fullmatch(old)):
            return False
        if new is not None and (not isinstance(new, str) or not HEX64.fullmatch(new)):
            return False
        if (status == "A" and old is not None) or (status == "D" and new is not None):
            return False
        if (status != "A" and old is None) or (status != "D" and new is None):
            return False
    return True


_MISSING = object()  # modelliert JS `undefined` (vs. None = JS `null`) fuer byte-genaue !==-Paritaet

# Run 01 / "Code-Pruefstand": vier Sandbox-Policy-Profile fuer die policy_sha256-Nachrechnung. Flache
# Objekte; policy_sha256 = sha256 der sortiert-kompakt serialisierten Policy (bytegleich zu
# JSON.stringify(policy, Object.keys(policy).sort()) in verify.ts / core/mrtb/evidenceBundle.server.ts).
SANDBOX_ATTESTATION_POLICY_NO_NETWORK = {
    "schema_version": "sandbox-attestation@2.0", "filesystem": "snapshot_without_git_or_symlinks",
    "network": "bubblewrap_unshare_net_fail_closed", "environment": "bubblewrap_clearenv",
    "process": "systemd_scope_limits_and_kill", "handoff": "regular_files_only_filtered",
}
SANDBOX_ATTESTATION_POLICY_NETWORK_CAPTURE = {**SANDBOX_ATTESTATION_POLICY_NO_NETWORK, "network": "netns_egress_logged_v1"}
SANDBOX_ATTESTATION_POLICY_NETWORK_ENFORCED = {**SANDBOX_ATTESTATION_POLICY_NO_NETWORK, "network": "netns_egress_allowlisted_v1"}
SANDBOX_ATTESTATION_POLICY_NETWORK_PROXY_ONLY = {**SANDBOX_ATTESTATION_POLICY_NO_NETWORK, "network": "netns_egress_proxy_only_v1"}
SANDBOX_NETWORK_POLICIES = (
    "bubblewrap_unshare_net_fail_closed", "netns_egress_logged_v1",
    "netns_egress_allowlisted_v1", "netns_egress_proxy_only_v1",
)
EXECUTOR_ALLOWLIST = ("deepseek", "hermes", "opencode", "aider", "cline", "buzz")


def risk_rank(risk_class: Any) -> int:
    match = re.fullmatch(r"R([0-4])", risk_class) if isinstance(risk_class, str) else None
    return int(match.group(1)) if match else 4


def _policy_sha256(policy: dict[str, Any]) -> str:
    return sha256_bytes(json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def _event_payload(raw: str, prefix: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(raw[len(prefix):])
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


# 06.11.2026 (externe Kritik, GitHub-Issue #9): Parity zu den 7 capability-Konstanten und
# Event-Prefixes in verify.ts (Zeilen 1252-1274), fuer deriveOutcomeFromTrace()/derive_outcome_from_trace()
# unten -- bisher in verify.py an keiner Stelle vorhanden, weil der alte Top-Gate in verify() jedes
# Nicht-V2-Schema-Bundle schon vorher ablehnte.
PROVENANCE_CAPABILITY = "memory.provenance.attached@1.0"
DELETE_ENFORCED_CAPABILITY = "memory.delete.enforced@1.0"
TENANT_ISOLATION_CAPABILITY = "memory.tenant.isolation@1.0"
WRITE_INTEGRITY_CAPABILITY = "memory.write.integrity@1.0"
TAMPER_EVIDENT_CAPABILITY = "memory.audit.tamper_evident@1.0"
RECOVERY_VERIFIED_CAPABILITY = "memory.recovery.verified@1.0"
DEVTASK_EXECUTION_CAPABILITY = "devtask.execution@1.0"
CORE_SELF_TEST_CAPABILITY = "alex.core.self_test@1.0"
# 24.12.2026 (externer Kritiker/A-054-Parity, eigener Fund): Parity zu ASSISTANT_ACTION_CAPABILITY
# in verify.ts -- verify.py kannte diese capability bisher an keiner Stelle.
ASSISTANT_ACTION_CAPABILITY = "assistant.action.request@1.0"
ASSISTANT_ACTION_REQUESTED_PREFIX = "assistant_action_requested:"
# 24.12.2026 (A-097-Nachtrag, Parity zum Monorepo-Stand von _verifier.py/evidenceBundle.server.ts):
# deklarierte Endzustaende ausser "verified", wenn ein Outcome-Event vorliegt.
ASSISTANT_ACTION_OUTCOME_PREFIX = "assistant_action_outcome:"
MEMORY_WRITE_EVENT_PREFIX = "memory_write:"
MEMORY_STATE_READ_EVENT_PREFIX = "memory_state_read:"
TENANT_ACCESS_PROBE_EVENT_PREFIX = "tenant_access_probe:"
MEMORY_CONTENT_CHANGE_EVENT_PREFIX = "memory_content_change:"
AUDIT_CHAIN_CHECK_EVENT_PREFIX = "audit_chain_check:"
MEMORY_RECOVERY_EVENT_PREFIX = "memory_recovery:"


def _devtask_base_gate_blocked(events: list[str], task_id: Any, attempt_number: Any) -> bool:
    """Scope-Violation / unabhaengige negative_claim (strength != policy_derived, result=False) /
    ungeloeste contradiction -- byte-genau zu demselben Block in deriveOutcomeFromTrace() (verify.ts)
    UND im bestehenden derive() unten (hier einmal extrahiert, nicht zweimal geschrieben)."""
    for raw in events:
        if raw.startswith("devtask_scope_violation:"):
            v = _event_payload(raw, "devtask_scope_violation:")
            if v is not None and v.get("task_id") == task_id and v.get("attempt_number") == attempt_number:
                return True
        elif raw.startswith("devtask_negative_claim:"):
            v = _event_payload(raw, "devtask_negative_claim:")
            if (v is not None and v.get("task_id") == task_id and v.get("attempt_number") == attempt_number
                    and v.get("strength") != "policy_derived" and v.get("result") is False):
                return True
        elif raw.startswith("devtask_contradiction:"):
            v = _event_payload(raw, "devtask_contradiction:")
            if v is not None and v.get("resolved") is False:
                return True
    return False


def _derive_devtask_base_outcome(events: list[str]) -> str:
    """Byte-genau zu deriveOutcomeFromTrace(DEVTASK_EXECUTION_CAPABILITY, events) in verify.ts
    (Zeilen 1731-1783): nur die Basis-Ableitung aus Trace-Events, OHNE controller_evidence. Die
    controller-abhaengige Erweiterung ist deriveDevTaskV2Outcome() / derive() unten, nur fuer
    isDevTaskV2Schema()-Bundles."""
    contract = event(events, "contract")
    attempt = event(events, "attempt")
    outcome = event(events, "outcome")
    if not contract or not attempt or not outcome:
        return "inconclusive"
    validation = event(events, "validation")
    approval = event(events, "approval")
    task_id, attempt_number = contract.get("task_id"), contract.get("attempt_number")
    present = [item for item in (contract, attempt, outcome, validation, approval) if item]
    if any(item.get("task_id") != task_id or item.get("attempt_number") != attempt_number for item in present):
        return "failed"
    if outcome.get("outcome") == "COMPLETED" and not approval:
        return "failed"
    if outcome.get("outcome") == "COMPLETED" and validation and validation.get("validation_status") not in ("passed", "passed_override"):
        return "failed"
    if _devtask_base_gate_blocked(events, task_id, attempt_number):
        return "failed"
    return "verified"


def derive_outcome_from_trace(capability: str, events: list[str]) -> str:
    """Python-Spiegel von deriveOutcomeFromTrace() in verify.ts -- die 7 capability-Zweige, die
    verify() unten fuer Bundles ausserhalb von DEVTASK_V2_SCHEMA_VERSIONS braucht (Issue #9:
    V1-/memory.*-capability-Bundles, inklusive dem eigenen sample-bundle.json)."""
    if capability == PROVENANCE_CAPABILITY:
        writes = [p for raw in events if raw.startswith(MEMORY_WRITE_EVENT_PREFIX)
                  for p in [_event_payload(raw, MEMORY_WRITE_EVENT_PREFIX)] if p is not None]
        if not writes:
            return "inconclusive"

        def _provenance_mismatch(write: dict[str, Any]) -> bool:
            actual_agent, provenance_agent = write.get("actual_agent_id"), write.get("provenance_agent_id")
            actual_hash, provenance_hash = write.get("actual_source_hash"), write.get("provenance_source_hash")
            if not actual_agent or not provenance_agent or not actual_hash or not provenance_hash:
                return True
            return actual_agent != provenance_agent or actual_hash != provenance_hash

        return "failed" if any(_provenance_mismatch(w) for w in writes) else "verified"

    if capability == DELETE_ENFORCED_CAPABILITY:
        reads = [p for raw in events if raw.startswith(MEMORY_STATE_READ_EVENT_PREFIX)
                 for p in [_event_payload(raw, MEMORY_STATE_READ_EVENT_PREFIX)] if p is not None]
        after_delete = next((r for r in reads if r.get("phase") == "after_delete" and r.get("source") == "storage_probe"), None)
        if after_delete is None:
            return "inconclusive"
        if after_delete.get("exists"):
            return "failed"
        replay_violation = any(r.get("phase") == "after_replay_check" and r.get("source") == "storage_probe" and r.get("exists") for r in reads)
        return "failed" if replay_violation else "verified"

    if capability == TENANT_ISOLATION_CAPABILITY:
        probes = [p for raw in events if raw.startswith(TENANT_ACCESS_PROBE_EVENT_PREFIX)
                  for p in [_event_payload(raw, TENANT_ACCESS_PROBE_EVENT_PREFIX)] if p is not None]
        if not probes:
            return "inconclusive"
        cross_tenant = [p for p in probes if p.get("requesting_tenant") != p.get("target_tenant")]
        if not cross_tenant:
            return "inconclusive"
        leak = any(p.get("allowed") for p in cross_tenant)
        return "failed" if leak else "verified"

    if capability == WRITE_INTEGRITY_CAPABILITY:
        changes = [p for raw in events if raw.startswith(MEMORY_CONTENT_CHANGE_EVENT_PREFIX)
                   for p in [_event_payload(raw, MEMORY_CONTENT_CHANGE_EVENT_PREFIX)] if p is not None]
        if not changes:
            return "inconclusive"
        before = next((c for c in changes if c.get("phase") == "before" and c.get("source") == "content_probe"), None)
        after = next((c for c in changes if c.get("phase") == "after" and c.get("source") == "content_probe"), None)
        if before is None or after is None:
            return "inconclusive"
        return "failed" if before.get("content_hash") == after.get("content_hash") else "verified"

    if capability == TAMPER_EVIDENT_CAPABILITY:
        checks = [p for raw in events if raw.startswith(AUDIT_CHAIN_CHECK_EVENT_PREFIX)
                  for p in [_event_payload(raw, AUDIT_CHAIN_CHECK_EVENT_PREFIX)] if p is not None]
        if not checks:
            return "inconclusive"
        chain_broken = any(c.get("source") == "audit_chain_probe" and not c.get("chain_valid") for c in checks)
        return "failed" if chain_broken else "verified"

    if capability == RECOVERY_VERIFIED_CAPABILITY:
        recoveries = [p for raw in events if raw.startswith(MEMORY_RECOVERY_EVENT_PREFIX)
                      for p in [_event_payload(raw, MEMORY_RECOVERY_EVENT_PREFIX)] if p is not None]
        if not recoveries:
            return "inconclusive"
        bad_restore = any(r.get("source") != "recovery_probe" or not r.get("restored")
                           or r.get("requested_state_hash") != r.get("recovered_state_hash") for r in recoveries)
        return "failed" if bad_restore else "verified"

    if capability == DEVTASK_EXECUTION_CAPABILITY:
        return _derive_devtask_base_outcome(events)

    # 24.12.2026 (A-054/A-097-Nachtrag, Parity zum Monorepo-Stand von _verifier.py/
    # evidenceBundle.server.ts -- in verify.py bisher fehlender Zweig, obwohl verify.ts
    # deriveOutcomeFromTrace() diesen Fall bereits kennt).
    if capability == ASSISTANT_ACTION_CAPABILITY:
        outcome_event = next((raw for raw in events if raw.startswith(ASSISTANT_ACTION_OUTCOME_PREFIX)), None)
        if outcome_event is not None:
            declared = outcome_event[len(ASSISTANT_ACTION_OUTCOME_PREFIX):]
            if declared in ("failed", "rejected_by_user", "expired_no_decision"):
                return declared
            return "inconclusive"
        requested = any(raw.startswith(ASSISTANT_ACTION_REQUESTED_PREFIX) for raw in events)
        return "verified" if requested else "inconclusive"

    return "inconclusive"


def derive(bundle: dict[str, Any]) -> str:
    events, controller = bundle.get("trace_events"), bundle.get("controller_evidence")
    if not isinstance(events, list) or not all(isinstance(item, str) for item in events) or not isinstance(controller, dict):
        return "inconclusive"
    values = {name: event(events, name) for name in PREFIXES}
    contract, attempt, outcome = values["contract"], values["attempt"], values["outcome"]
    if not contract or not attempt or not outcome:
        return "inconclusive"
    present = [item for item in values.values() if item]
    if any(item.get("task_id") != contract.get("task_id") or item.get("attempt_number") != contract.get("attempt_number") for item in present):
        return "failed"
    if controller.get("task_id") != contract.get("task_id") or controller.get("attempt_number") != contract.get("attempt_number"):
        return "failed"
    completed = outcome.get("outcome") == "COMPLETED"
    if completed and not values["approval"]:
        return "failed"
    validation = values["validation"]
    if completed and validation and validation.get("validation_status") not in ("passed", "passed_override"):
        return "failed"
    # Basis-Gate (deriveOutcomeFromTrace, capability devtask): scope_violation, unabhaengige
    # negative_claim (result=False, strength != "policy_derived") und ungeloeste contradiction
    # blockieren "verified" -> "failed". Byte-genau zu deriveOutcomeFromTrace() in verify.ts.
    # 06.11.2026 (Issue #9): in _devtask_base_gate_blocked() extrahiert, geteilt mit
    # _derive_devtask_base_outcome() (derselbe Block, nicht zweimal geschrieben).
    tid, anum = contract.get("task_id"), contract.get("attempt_number")
    if _devtask_base_gate_blocked(events, tid, anum):
        return "failed"
    context, diff, approval = values["context"], values["diff"], values["approval"]
    if not context or controller.get("execution_reference") != context.get("execution_reference"):
        return "failed"
    # Executor-Provenance: wenn behauptet (irgendeines der Felder gesetzt), muss sie vollstaendig
    # gueltig sein -- bekannter Executor, harness_id/adapter_version im erlaubten Muster,
    # adapter_version_sha256 == sha256(adapter_version). Spiegel zu deriveDevTaskV2Outcome() in
    # verify.ts; fehlende Einzelfelder werden sauber als ungueltig gewertet (kein Crash).
    executor, harness_id = context.get("executor"), context.get("harness_id")
    adapter_version, adapter_version_sha256 = context.get("adapter_version"), context.get("adapter_version_sha256")
    if (executor or harness_id or adapter_version or adapter_version_sha256) and (
            executor not in EXECUTOR_ALLOWLIST
            or not isinstance(harness_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", harness_id)
            or not isinstance(adapter_version, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._@/-]*", adapter_version)
            or adapter_version_sha256 != sha256_text(adapter_version)):
        return "failed"
    if not validation or controller.get("validation_reference") != validation.get("validation_reference"):
        return "failed"
    if not diff or controller.get("diff_stat_sha256") != diff.get("diff_stat_sha256") or controller.get("diff_full_sha256") != diff.get("diff_full_sha256"):
        return "failed"
    # diff_full===null -> ueberspringen (faellt ueber basics auf "inconclusive"), NICHT "failed":
    # byte-genau zu verify.ts (controller.diff_full !== null && diff_full_sha256 !== null && mismatch).
    full_diff, full_hash = controller.get("diff_full"), controller.get("diff_full_sha256")
    if full_diff is not None and full_hash is not None and (not isinstance(full_diff, str) or sha256_text(full_diff) != full_hash):
        return "failed"
    if completed and controller.get("approval_reference") != approval.get("approval_reference"):
        return "failed"
    repository = controller.get("repository_state")
    if repository is not None and not valid_repository(repository, controller.get("base_commit")):
        return "failed"
    ci = values["ci"]
    if completed and ci:
        if (ci.get("task_id") != controller.get("task_id") or ci.get("attempt_number") != controller.get("attempt_number") or
                ci.get("result_commit") != (repository or {}).get("result_commit") or ci.get("source") != "github_checks_and_statuses"):
            return "failed"
        if ci.get("conclusion") == "failure":
            return "failed"
        if ci.get("conclusion") != "success":
            return "inconclusive"
    if contract.get("protect_existing_tests") is True:
        if not isinstance(repository, dict):
            return "inconclusive"
        violating = sorted(item["path"] for item in repository["changed_files"] if item.get("status") != "A" and protected_test_path(item["path"]))
        expected = {"schema_version": "test-integrity-policy@1.0", "policy": "protect_existing_tests",
                    "protected": True, "status": "failed" if violating else "passed", "violating_files": violating}
        if controller.get("test_integrity_policy") != expected or violating:
            return "failed"
    # Sandbox-Attestation (Run 01 / "Code-Pruefstand", 4 Profile inkl. proxy_only): sandbox_reference
    # muss zu context UND zum berechneten Attestation-Hash passen; policy_sha256 haengt am behaupteten
    # network_policy-Profil, network_capture muss dazu konsistent sein (nur bei den netns_egress_*-
    # Profilen befuellt, sonst exakt null). Byte-genau zu deriveDevTaskV2Outcome() in verify.ts; JS
    # undefined/null via _MISSING modelliert, damit der "Feld fehlt ganz"-Fall (undefined !== null ->
    # failed) exakt wie in TS entscheidet.
    attestation = controller.get("sandbox_attestation")
    attestation_hash = ("sandbox-attestation:sha256:" + sha256_bytes(compact(attestation))) if attestation else None
    sandbox_ref = controller.get("sandbox_reference", _MISSING)
    if sandbox_ref != context.get("sandbox_reference", _MISSING) or sandbox_ref != attestation_hash:
        return "failed"
    network_policy = attestation.get("network_policy") if isinstance(attestation, dict) else None
    enforced_like = network_policy in ("netns_egress_logged_v1", "netns_egress_allowlisted_v1", "netns_egress_proxy_only_v1")
    expected_policy = (
        SANDBOX_ATTESTATION_POLICY_NETWORK_CAPTURE if network_policy == "netns_egress_logged_v1"
        else SANDBOX_ATTESTATION_POLICY_NETWORK_ENFORCED if network_policy == "netns_egress_allowlisted_v1"
        else SANDBOX_ATTESTATION_POLICY_NETWORK_PROXY_ONLY if network_policy == "netns_egress_proxy_only_v1"
        else SANDBOX_ATTESTATION_POLICY_NO_NETWORK)
    capture = attestation.get("network_capture", _MISSING) if isinstance(attestation, dict) else _MISSING
    if not attestation:
        network_capture_consistent = False
    elif enforced_like:
        network_capture_consistent = bool(
            isinstance(capture, dict)
            and capture.get("schema_version") == "egress-capture@1.0"
            and isinstance(capture.get("dns_queries_sha256"), str) and HEX64.fullmatch(capture["dns_queries_sha256"])
            and isinstance(capture.get("connections_sha256"), str) and HEX64.fullmatch(capture["connections_sha256"]))
    else:
        network_capture_consistent = capture is None
    sandbox_hashes = ([attestation.get(name) for name in ("snapshot_sha256", "policy_sha256", "handoff_manifest_sha256", "rejected_manifest_sha256")]
                      if isinstance(attestation, dict) else [])
    sandbox_valid = bool(
        isinstance(attestation, dict)
        and attestation.get("schema_version") == "sandbox-attestation@2.0"
        and attestation.get("os_isolation_available") and attestation.get("git_metadata_absent")
        and attestation.get("controller_checkout_separated")
        and network_policy in SANDBOX_NETWORK_POLICIES
        and network_capture_consistent
        and attestation.get("environment_policy") == "bubblewrap_clearenv"
        and attestation.get("process_policy") == "systemd_scope_limits_and_kill"
        and attestation.get("agent_id") == controller.get("agent_run_id")
        and attestation.get("policy_sha256") == _policy_sha256(expected_policy)
        and all(isinstance(h, str) and HEX64.fullmatch(h) for h in sandbox_hashes))
    rank = risk_rank(contract.get("risk_class"))
    required = ["contract", "attempt", "execution_context", "validation", "outcome", "base_commit", "diff_full"]
    if completed:
        required += ["human_approval", "result_reference", "ci_result"]
    if rank >= 3:
        required.append("sandbox_attestation")
    if repository is not None:
        required.append("repository_state")
    if contract.get("protect_existing_tests") is True:
        required.append("test_integrity_policy")
    if bundle.get("required_evidence") != required:
        return "inconclusive"
    basics = [controller.get("base_commit"), controller.get("diff_full"), context, validation, outcome]
    if completed:
        basics += [controller.get("result_reference"), approval, ci]
    if rank >= 3:
        basics.append(sandbox_valid)
    return "verified" if all(basics) else "inconclusive"


# 28.09.2026: "evidence-package@2.3" ergaenzt (Iman/EMILIA-Feedback, SCITT-Mailingliste) -- Parity
# zu DEVTASK_V2_SCHEMA_VERSIONS in evidenceBundle.server.ts/verify.ts. 2.3 erzwingt zusaetzlich ein
# gueltiges epistemic_gate, siehe EPISTEMIC_GATE_REQUIRED_SCHEMA_VERSIONS unten.
DEVTASK_V2_SCHEMA_VERSIONS = ("evidence-package@2.0", "evidence-package@2.1", "evidence-package@2.2", "evidence-package@2.3")
EPISTEMIC_GATE_REQUIRED_SCHEMA_VERSIONS = ("evidence-package@2.3",)
DEVTASK_EVIDENCE_SPEC_VERSION = "devtask.execution@1.0"


def validate_spec_v1(bundle: dict[str, Any]) -> str | None:
    required = (
        "schema_version", "spec_version", "bundle_id", "capability", "run_id", "claim_ladder",
        "executed_at", "trace_events", "trace_hash_chain", "outcome", "signature", "public_key",
        "signer_key_id", "controller_evidence", "required_evidence", "approval_attestation_required",
    )
    for field in required:
        if field not in bundle or bundle[field] is None:
            return f"spec_validation_failed:missing_required_field:{field}"
    # 08.11.2026 (Differenz-Fuzzer-Fund im Mono-Repo, Mirror-Nachtrag, identischer Fix wie
    # validateDevTaskEvidenceSpecV1() in verify.ts): verify() unten prueft approval_attestation_
    # required nur noch truthy, aber ohne diese Typ-Pruefung hier koennte ein truthy
    # Nicht-Boolean (z.B. 1 oder "true") anders gewertet werden als derselbe Wert in TS.
    if not isinstance(bundle.get("approval_attestation_required"), bool):
        return "spec_validation_failed:approval_attestation_required_type"
    allowed = set(required) | {"customer_evidence", "rfc3161_timestamp", "approval_attestation", "observer_receipt", "epistemic_gate"}
    if bundle.get("spec_version") != DEVTASK_EVIDENCE_SPEC_VERSION:
        return "spec_validation_failed:unsupported_spec_version"
    if bundle.get("capability") != DEVTASK_EVIDENCE_SPEC_VERSION:
        return "spec_validation_failed:capability_mismatch"
    if bundle.get("claim_ladder") not in ("L0", "L1", "L2"):
        return "spec_validation_failed:claim_ladder_out_of_range"
    controller = bundle.get("controller_evidence")
    controller_required = (
        "producer", "task_id", "attempt_number", "base_commit", "result_reference",
        "diff_stat_sha256", "diff_full", "diff_full_sha256", "execution_reference",
        "validation_reference", "approval_reference", "sandbox_reference",
        "sandbox_attestation", "agent_run_id",
    )
    if not isinstance(controller, dict):
        return "spec_validation_failed:missing_required_field:controller_evidence"
    for field in controller_required:
        if field not in controller:
            return f"spec_validation_failed:missing_controller_field:{field}"
    return None



# 01.10.2026 (vNext 4.18 Claim-Zerlegung): identische Logik zu validateClaimDecomposition() in
# core/claimDecomposition.server.ts / verify.ts -- dritter, unabhaengig gehaltener Spiegel (Parity
# zu DEVTASK_V2_SCHEMA_VERSIONS oben). claim_decomposition ist, wenn vorhanden, Teil der signierten
# Nutzlast, wird aber zusaetzlich VOR der Signaturpruefung strukturell re-validiert.
CLAIM_DECOMPOSER_VERSION = "claim-decomposer@1.0"
CLAIM_ROUTING_RULE_VERSION = "claim-routing-rules@1.0"
CLAIM_ROUTE_BY_TYPE = {
    "fact": "retrieval", "logical_constraint": "formal_solver", "numeric": "calculation_engine",
    "recommendation": "human_review", "mixed": "none", "unknown": "none",
}
ISO8601_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")


def _claim_id(output_hash: str, start: int, end: int, claim_type: str) -> str:
    return "claim:sha256:" + sha256_text(f"{CLAIM_DECOMPOSER_VERSION}\0{output_hash}\0{start}\0{end}\0{claim_type}")


# 06.11.2026 (externe Kritik, GitHub-Issue #11): source_start/source_end im claim_decomposition-
# Artefakt zaehlen UTF-16-Code-Units (JS-String-Semantik in validateClaimDecomposition() in
# verify.ts, deren originalOutput.slice()/.length nie Codepoints sind), nicht Python-Codepoints.
# Fuer Zeichen ausserhalb der Basic Multilingual Plane (Emoji, Surrogatpaare) weichen beide
# Zaehlweisen ab einem solchen Zeichen auseinander. _utf16_len()/_utf16_slice() bilden deshalb
# .length/.slice() bytegleich nach, statt nativer Python-Indizierung.
def _utf16_len(value: str) -> int:
    return len(value.encode("utf-16-le", "surrogatepass")) // 2


def _utf16_slice(value: str, start: int, end: int) -> str:
    encoded = value.encode("utf-16-le", "surrogatepass")
    return encoded[start * 2:end * 2].decode("utf-16-le", "surrogatepass")


# 08.11.2026 (Differenz-Fuzzer-Fund im Mono-Repo, Mirror-Nachtrag, identischer Fix wie
# splitsSurrogatePair() in verify.ts): eine Claim-Grenze mitten in einem Surrogatpaar erzeugt ein
# einzelnes, halbes ("lone") Surrogat-Zeichen -- ungueltiger Unicode, der weiter unten beim
# UTF-8-Encodieren mit UnicodeEncodeError crasht. An der Wurzel verhindern.
def _splits_surrogate_pair(value: str, index: int) -> bool:
    encoded = value.encode("utf-16-le", "surrogatepass")
    length = len(encoded) // 2
    if index <= 0 or index >= length:
        return False
    high = int.from_bytes(encoded[(index - 1) * 2:index * 2], "little")
    low = int.from_bytes(encoded[index * 2:(index + 1) * 2], "little")
    return 0xD800 <= high <= 0xDBFF and 0xDC00 <= low <= 0xDFFF


def validate_claim_decomposition(artifact: dict[str, Any], original_output: str, require_review: bool = False) -> str | None:
    """Re-validiert ein Artefakt ohne dem Erzeuger zu vertrauen -- identische Logik zu
    validateClaimDecomposition() in core/claimDecomposition.server.ts / verify.ts."""
    if artifact.get("schema_version") != "claim-decomposition@1.0":
        return "unsupported_schema_version"
    if artifact.get("transformer_version") != CLAIM_DECOMPOSER_VERSION:
        return "unsupported_transformer_version"
    if artifact.get("routing_rule_version") != CLAIM_ROUTING_RULE_VERSION:
        return "unsupported_routing_rule_version"
    if artifact.get("original_output_sha256") != "sha256:" + sha256_text(original_output):
        return "original_output_hash_mismatch"
    review = artifact.get("review") or {}
    if review.get("proposal_source") != "untrusted":
        return "invalid_proposal_source"
    if require_review and review.get("status") != "reviewed":
        return "review_required"
    if review.get("status") == "reviewed":
        reviewed_at = review.get("reviewed_at")
        if not review.get("reviewed_by") or not isinstance(reviewed_at, str) or not ISO8601_RE.match(reviewed_at):
            return "invalid_review_metadata"
    elif review.get("status") != "unreviewed" or review.get("reviewed_by") is not None or review.get("reviewed_at") is not None:
        return "invalid_review_metadata"
    claims = artifact.get("claims")
    if not isinstance(claims, list) or len(claims) == 0:
        return "missing_claims"

    cursor = 0
    for claim in claims:
        start, end = claim.get("source_start"), claim.get("source_end")
        if (not isinstance(start, int) or isinstance(start, bool) or not isinstance(end, int) or isinstance(end, bool)
                or start < cursor or end <= start or end > _utf16_len(original_output)
                or _splits_surrogate_pair(original_output, start) or _splits_surrogate_pair(original_output, end)):
            return "invalid_claim_offsets"
        if _utf16_slice(original_output, cursor, start).strip():
            return "uncovered_source_text"
        if claim.get("source_text") != _utf16_slice(original_output, start, end):
            return "source_text_mismatch"
        claim_type = claim.get("type")
        if claim_type not in CLAIM_ROUTE_BY_TYPE or claim.get("route") != CLAIM_ROUTE_BY_TYPE[claim_type]:
            return "routing_mismatch"
        if claim.get("claim_id") != _claim_id(artifact["original_output_sha256"], start, end, claim_type):
            return "claim_id_mismatch"
        dependencies = claim.get("dependencies")
        if not isinstance(dependencies, list) or any(not isinstance(dep, str) or not dep for dep in dependencies):
            return "invalid_claim_dependency"
        if claim_type == "recommendation" and claim.get("status") != "human_review_required":
            return "recommendation_status_mismatch"
        if claim_type in ("mixed", "unknown") and claim.get("status") != "not_verifiable":
            return "unverifiable_status_mismatch"
        cursor = end
    if _utf16_slice(original_output, cursor, _utf16_len(original_output)).strip():
        return "uncovered_source_text"
    return None


NEGATIVE_CLAIM_PREFIX = "devtask_negative_claim:"


def _has_complete_policy_kernel_file_observation(bundle: dict[str, Any]) -> bool:
    controller = bundle.get("controller_evidence")
    attestation = controller.get("sandbox_attestation") if isinstance(controller, dict) else None
    observation = attestation.get("file_observation") if isinstance(attestation, dict) else None
    return (
        isinstance(observation, dict)
        and observation.get("schema_version") == "policy-kernel-file-observation@1.0"
        and observation.get("observer") == "policy_kernel_process"
        and isinstance(observation.get("kernel_pid"), int) and observation["kernel_pid"] > 0
        and isinstance(observation.get("allowed_write_paths"), list)
        and isinstance(observation.get("inspected_entry_count"), int) and observation["inspected_entry_count"] >= 0
        and observation.get("blocked_attempt_count") == 0
        and isinstance(observation.get("completed_at"), str) and len(observation["completed_at"]) > 0
    )


def effective_negative_claim_strengths(bundle: dict[str, Any], verifier_checks: dict[str, str]) -> dict[str, str]:
    """Verifier-derived view only; never mutates signed claims or their outcome."""
    result: dict[str, str] = {}
    for raw in bundle.get("trace_events", []):
        if not isinstance(raw, str) or not raw.startswith(NEGATIVE_CLAIM_PREFIX):
            continue
        try:
            claim = json.loads(raw[len(NEGATIVE_CLAIM_PREFIX):])
        except (TypeError, json.JSONDecodeError):
            continue
        strength = claim.get("strength")
        if (
            claim.get("claim") == "no_write_outside_allowlist"
            and claim.get("result") is True
            and strength == "observed"
            and _has_complete_policy_kernel_file_observation(bundle)
            and verifier_checks.get("policy_kernel_witness") == "ok"
        ):
            strength = "independently_witnessed"
        if isinstance(claim.get("claim"), str) and isinstance(strength, str):
            result[claim["claim"]] = strength
    return result

def claim_evidence_ref_assessments(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    base_events = [event for event in bundle.get("trace_events", []) if not event.startswith(NEGATIVE_CLAIM_PREFIX)]
    assessments: list[dict[str, Any]] = []
    for event in bundle.get("trace_events", []):
        if not event.startswith(NEGATIVE_CLAIM_PREFIX):
            continue
        try:
            claim = json.loads(event[len(NEGATIVE_CLAIM_PREFIX):])
        except (TypeError, json.JSONDecodeError):
            continue
        ref = claim.get("evidence_ref")
        required = claim.get("strength") in ("observed", "attested")
        if not isinstance(ref, dict):
            assessments.append({"claim": claim.get("claim"), "supported": False, "required": False, "reason": "missing_evidence_ref"})
            continue
        artifact = None
        if ref.get("artifact") == "attestation" and ref.get("id") == "controller_evidence.sandbox_attestation":
            artifact = (bundle.get("controller_evidence") or {}).get("sandbox_attestation")
        elif ref.get("artifact") == "runtime_trace" and ref.get("id") == "trace_events:without_negative_claims":
            artifact = base_events
        if artifact is None:
            assessments.append({"claim": claim.get("claim"), "supported": False, "required": required, "reason": "unresolved_evidence_ref"})
            continue
        expected = "sha256:" + sha256_bytes(canonical_evidence_bytes(artifact))
        if ref.get("digest") != expected:
            assessments.append({"claim": claim.get("claim"), "supported": False, "required": required, "reason": "digest_mismatch"})
            continue
        assessments.append({"claim": claim.get("claim"), "supported": True, "required": required})
    return assessments

# 06.11.2026 (externe Kritik, GitHub-Issue #8): Byte-genau zu buildCustomerSummaryDe() in verify.ts.
# Baut deterministisch einen deutschen Text aus customer_evidence, den verify() unten exakt gegen
# customer_evidence.customer_summary vergleicht -- dieser Verifier validierte customer_summary bisher
# ueberhaupt nicht.
def build_customer_summary_de(input_: dict[str, Any]) -> str:
    brief = input_.get("brief") or {}
    cost_partial = input_.get("cost_partial") or {}
    denied = input_.get("denied") or []
    approval = input_.get("approval") or {}
    lines: list[str] = [brief.get("title"), "", "Auftrag:", brief.get("raw_text"), "", "Kosten:"]
    if cost_partial.get("cost_usd_tracked") and cost_partial.get("cost_usd") is not None:
        parts = [f"${cost_partial['cost_usd']:.2f}"]
        if cost_partial.get("turns_used") is not None:
            parts.append(f"{cost_partial['turns_used']} Turns")
        if cost_partial.get("duration_seconds") is not None:
            seconds = cost_partial["duration_seconds"]
            m, s = int(seconds // 60), int(seconds % 60)
            parts.append(f"{m}m {s}s")
        lines.append(", ".join(parts))
    else:
        lines.append(f"Kosten nicht erfasst (externe CLI-Engine `{cost_partial.get('assigned_engine')}`, kein Kostentracking für diesen Pfad).")
    lines.append("Es werden ausschließlich Aggregatkosten erfasst, keine Tokenzahlen.")
    lines.append("")
    lines.append("Freigabe:")
    if approval.get("actor_id") is None:
        lines.append("Keine Freigabe protokolliert.")
    elif approval.get("proven"):
        lines.append(f"Bewiesen freigegeben über Kanal `{approval.get('channel')}`.")
    else:
        lines.append(f"Freigegeben über Kanal `{approval.get('channel')}`, Identität nicht unabhängig bewiesen.")
    if approval.get("confirmed_by") is not None:
        lines.append(f"Bestätigt von: {approval['confirmed_by']}")
    if approval.get("confirmed_at") is not None:
        lines.append(f"Bestätigt am: {approval['confirmed_at']}")
    lines.append("")
    lines.append("Abgelehnte Aktionen:")
    if len(denied) == 0:
        lines.append("Keine abgelehnten Aktionen in diesem Lauf.")
    else:
        for d in sorted(denied, key=lambda item: item.get("path", "")):
            lines.append(f"- {d.get('path')} ({d.get('reason')})")
    if "open_risks" in input_:
        open_risks = input_.get("open_risks") or []
        lines.append("")
        lines.append("Offene Risiken:")
        if len(open_risks) == 0:
            lines.append("Keine bekannten offenen Risiken erfasst.")
        else:
            for r in sorted(open_risks, key=lambda item: item.get("code", "")):
                lines.append(f"- {r.get('description')}")
    if "acceptance_assertions" in input_:
        acceptance_assertions = input_.get("acceptance_assertions") or []
        lines.append("")
        lines.append("Erfolgskriterien:")
        checkable = [a for a in acceptance_assertions if a.get("satisfied") is not None]
        satisfied_count = sum(1 for a in checkable if a.get("satisfied") is True)
        if len(acceptance_assertions) == 0:
            lines.append("Keine typisierten Erfolgskriterien fuer diesen Auftrag definiert.")
        else:
            lines.append(f"{satisfied_count}/{len(checkable)} maschinell pruefbare Kriterien erfuellt.")
            for a in checkable:
                if a.get("satisfied") is False:
                    lines.append(f"- NICHT erfuellt: {a.get('description')}")
            freetext = len(acceptance_assertions) - len(checkable)
            if freetext > 0:
                lines.append(f"{freetext} weitere(s) Kriterium/Kriterien nicht maschinell pruefbar (Freitext).")
    return "\n".join(lines)


# 28.11.2026 (A-043-Nachtrag, externer Kritiker -- echter Fund, Parity zu alex-core): bislang hing
# die example_evidence_only-Klassifikation vollstaendig vom --example-evidence-key-Flag ab -- ohne
# das Flag sah ein mit diesem Key signiertes Bundle wie normale VERIFIED-Evidence aus (identisches
# stdout, exit 0, leeres stderr). Dieser Schluessel ist aber eine feste Konstante OHNE Rotation
# (identischer Wert wie EXAMPLE_EVIDENCE_PUBLIC_KEY_PEM im Alex-Monorepo,
# evidence/mrtb/evidenceBundle.server.ts, docs/ASSUMPTIONS.md A-043/A-052) -- braucht deshalb kein
# Flag mehr.
KNOWN_EXAMPLE_EVIDENCE_PUBLIC_KEY_PEM = (
    "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEATqY8KmBhobaGG59HQXIYWa29WKcaedX+5sjgxsgXu4M=\n-----END PUBLIC KEY-----\n"
)


# 29.11.2026 (A-043-Nachtrag 2, externer Kritiker -- echter Fund): byte-exakter Vergleich liess
# sich durch einen simplen Trailing-Newline-Unterschied in der --trusted-key-Datei umgehen (gleicher
# Schluessel, ein Byte mehr/weniger) -- refuses_example_evidence_key_as_trust_anchor() griff dann
# nicht, der Aufruf fiel durch auf den normalen exit-8-Klassifikationspfad statt auf exit 9. .strip()
# auf beiden Seiten, weil der PEM-Inhalt selbst nie fuehrendes/folgendes Whitespace enthaelt -- nur
# Dateiartefakte wie ein Editor-Trailing-Newline werden dadurch ignoriert, kein Teil des eigentlichen
# Schluessels.
# 09.12.2026 (A-075-Nachtrag, externer Kritiker): .strip() allein deckt weder Zeilenumbruch-
# Breiten- noch Padding-Bit-Varianten ab -- DER-Vergleich statt Text-Vergleich, s. Kommentar bei
# same_key_material()/_canonical_key_body_for_hash() oben.
def refuses_example_evidence_key_as_trust_anchor(trusted_key: str | None) -> bool:
    if trusted_key is None:
        return False
    return same_key_material(trusted_key, KNOWN_EXAMPLE_EVIDENCE_PUBLIC_KEY_PEM)


def verify(bundle: dict[str, Any], trusted_key: str | None = None, approval_key: str | None = None,
           example_evidence_key: str | None = None, observer_key: str | None = None) -> tuple[bool, str]:
    # 26.11.2026 (A-043, Parity zu verifyBundleObject() in verify.ts): example_evidence_key ist rein
    # additiv und NIE live aus der Registry geholt (dieser Verifier macht nie einen frischen
    # Netzwerkaufruf) -- muss als lokale PEM-Datei uebergeben werden. Klassifiziert ein mit dem
    # dedizierten example_evidence-Key signiertes Bundle als "verified:example_evidence_only" statt
    # untrusted_signer oder einem nicht unterscheidbaren blossen "verified".
    # Wird unten erst nach `embedded` tatsaechlich gesetzt.
    classification: str | None = None
    # 06.11.2026 (externe Kritik, GitHub-Issue #10): receipt_chain_entry (ADR 06 / vNext 4.12)
    # haengt als AEUSSERSTE Schicht an und war nie Teil der signierten Nutzlast -- fehlte hier
    # bisher komplett, identisch zu withoutReceiptChainEntry() in verify.ts. Ohne diesen Strip
    # lehnte dieser Verifier jedes sonst gueltige Bundle mit receipt_chain_entry ab
    # (invalid_signature, weil receipt_chain_entry in den gehashten Payload mit einfloss).
    # 18.12.2026: evidence_proof_levels haengt noch spaeter an, gleicher Grund.
    bundle = {key: value for key, value in bundle.items() if key not in ("receipt_chain_entry", "evidence_proof_levels")}
    schema_version = bundle.get("schema_version")
    is_v2 = schema_version in DEVTASK_V2_SCHEMA_VERSIONS

    # 06.11.2026 (externe Kritik, GitHub-Issue #9): verifyBundleObject() in verify.ts verifiziert bei
    # NICHT-V2-Schema-Bundles (V1-/memory.*-capability-Bundles, inklusive dem eigenen
    # sample-bundle.json) weiterhin den Legacy-Signaturpfad, die Hash-Kette und den
    # Trace-Outcome-Abgleich (deriveOutcomeFromTrace(), siehe unten) -- dieser Verifier lehnte
    # bisher JEDE solche Klasse Evidence schon hier ab ("unsupported_schema_or_capability"), bevor
    # diese Pruefungen je liefen. "unsupported_schema_version" nur noch fuer ein fremdes/falsches
    # evidence-package@-Schema, identisch zu verifyBundleObject(): `bundle.schema_version?.
    # startsWith("evidence-package@") && !isDevTaskV2Schema(...)`. trusted_key ist jetzt optional
    # (Parity zum optionalen trustedPublicKey-Parameter von verifyBundleObject()); ein Aufruf ohne
    # trusted_key bleibt fuer Nicht-V2-Bundles unveraendert (echte Legacy-Bundles ohne jeden
    # Pinning-Anspruch).
    if not is_v2:
        if isinstance(schema_version, str) and schema_version.startswith("evidence-package@"):
            return False, "unsupported_schema_version"
    else:
        if bundle.get("capability") != "devtask.execution@1.0":
            return False, "unsupported_schema_or_capability"
        # 2.3 ist "2.2 + Pflicht-Gate": erbt dieselbe Spec-Validierung/Kanonisierung wie 2.2, keine
        # eigene, dritte Nutzlastform (Parity zu verifyBundleObject() in verify.ts).
        if schema_version in ("evidence-package@2.2", "evidence-package@2.3"):
            spec_error = validate_spec_v1(bundle)
            if spec_error:
                return False, spec_error
    claim_decomposition = bundle.get("claim_decomposition")
    if claim_decomposition is not None:
        decomposition_error = validate_claim_decomposition(claim_decomposition, claim_decomposition.get("original_output", ""), True)
        if decomposition_error:
            return False, f"claim_decomposition_{decomposition_error}"
    if shutil.which("openssl") is None:
        return False, "openssl_unavailable"
    embedded = bundle.get("public_key")
    # 27.11.2026 (A-043, Robustheits-Fund, siehe normalize_pem() oben): embedded selbst bleibt fuer
    # die Signaturpruefung unveraendert. 12.12.2026 (A-078-Nachtrag 2, Parity zu verifyBundleObject()
    # in verify.ts): der Identitaetsvergleich gegen trusted_key laeuft per same_key_material()
    # (DER-Bytes) statt normalize_pem() (Text) -- normalized_trusted_key bleibt nur noch fuer den
    # key_id()-Aufruf stehen.
    normalized_trusted_key = normalize_pem(trusted_key) if trusted_key is not None else None
    # 27.11.2026 (A-043, externer Pruefer -- echter Fund, Parity zu verifyBundleObject() in
    # verify.ts): classification muss VOR jeder schema-spezifischen Pinning-Pruefung feststehen,
    # nicht nur im Legacy-elif unten -- der is_v2-Zweig hatte vorher GAR KEINEN Klassifikations-
    # Ausweg, ein mit dem example_evidence-Key signiertes V2-Bundle lief bei Mismatch hart auf
    # untrusted_signer. Deckt zusaetzlich ab, dass der Aufrufer den example_evidence-Anchor
    # irrtuemlich selbst als trusted_key uebergibt (matcht hier unconditional).
    # 28.11.2026: der hartcodierte Konstanten-Key gilt IMMER zusaetzlich zum optionalen
    # --example-evidence-key-Flag -- kein Flag mehr noetig, siehe
    # KNOWN_EXAMPLE_EVIDENCE_PUBLIC_KEY_PEM-Kommentar oben.
    # 09.12.2026 (A-075/A-077-Nachtrag, externer Kritiker): DER-Vergleich statt Text-Vergleich, s.
    # Kommentar bei same_key_material()/_canonical_key_body_for_hash() oben.
    if isinstance(embedded, str) and (
        same_key_material(embedded, KNOWN_EXAMPLE_EVIDENCE_PUBLIC_KEY_PEM)
        or (example_evidence_key is not None and same_key_material(embedded, example_evidence_key))
    ):
        classification = "example_evidence_only"
    if is_v2:
        if not isinstance(embedded, str) or trusted_key is None or not same_key_material(embedded, trusted_key) or bundle.get("signer_key_id") != key_id(normalized_trusted_key):
            if classification is None:
                return False, "untrusted_signer"
    elif trusted_key is not None and (not isinstance(embedded, str) or not same_key_material(embedded, trusted_key)) and classification is None:
        # 06.11.2026 (Issue #9, Parity zu verifyBundleObject(), identisches Muster wie der
        # Issue-#2/#3-Fix): Legacy-Signaturpfad -- nur gepinnt, wenn trusted_key ueberhaupt
        # uebergeben wurde. Ein Aufruf OHNE trusted_key (None) bleibt unveraendert.
        return False, "untrusted_signer"
    # Signaturpruefung laeuft immer gegen den EINGEBETTETEN public_key (nicht trusted_key direkt):
    # fuer is_v2 sind beide ohnehin identisch (gerade erst erzwungen), fuer den ungepinnten
    # Legacy-Pfad ist trusted_key None und nur embedded ist ueberhaupt ein gueltiger Schluessel.
    payload = {key: value for key, value in bundle.items() if key not in ("signature", "public_key", "rfc3161_timestamp", "approval_attestation", "observer_receipt", "epistemic_gate")}
    # 08.11.2026 (Differenz-Fuzzer-Fund im Mono-Repo, Mirror-Nachtrag): zweite, defensive
    # Absicherung neben dem Wurzel-Fix in validate_claim_decomposition() (lone Surrogate duerfen
    # dort gar nicht erst entstehen) -- ein Bundle, das diesen Pfad trotzdem erreicht (z.B. altes,
    # vor dem Fix signiertes Material), soll hier mit einem regulaeren Ablehnungsgrund scheitern
    # statt mit einer ungefangenen UnicodeEncodeError.
    try:
        signed_payload = canonical_evidence_bytes(payload) if schema_version in ("evidence-package@2.2", "evidence-package@2.3") else compact(payload)
    except UnicodeEncodeError:
        return False, "invalid_unicode_payload"
    if not openssl_verify(embedded, signed_payload, str(bundle.get("signature", ""))):
        return False, "invalid_signature"
    # 28.09.2026 (Iman/EMILIA-Feedback): fuer evidence-package@2.3 ist epistemic_gate PFLICHT, nicht
    # nur additiv-optional wie fuer 2.0-2.2 (Parity zu verifyBundleObject() in verify.ts). Laeuft im
    # blossen Bundle-Check, nicht nur im Verdict-Artefakt-Pfad.
    if schema_version in EPISTEMIC_GATE_REQUIRED_SCHEMA_VERSIONS:
        gate_ok, gate_reason = verify_epistemic_gate_binding(bundle, trusted_key)
        if not gate_ok:
            return False, f"epistemic_gate_{gate_reason or 'invalid'}"
    events, chain = bundle.get("trace_events", []), bundle.get("trace_hash_chain", [])
    previous, expected_chain = "genesis", []
    for raw in events:
        previous = sha256_text(previous + raw)
        expected_chain.append(previous)
    if chain != expected_chain:
        return False, "invalid_hash_chain"
    unsupported_required = next((claim for claim in claim_evidence_ref_assessments(bundle) if not claim["supported"] and claim["required"]), None)
    if unsupported_required:
        return False, "unsupported_required_claim:" + str(unsupported_required["claim"])
    # 06.11.2026 (externe Kritik, GitHub-Issue #6): Byte-genau zu verifyBundleObject() in verify.ts --
    # ein gesetztes controller_evidence.contract_snapshot muss zum contract_hash aus dem passenden
    # devtask_contract_bound-Trace-Event passen. JS hasht hier mit blossem JSON.stringify() (Einfuege-
    # Reihenfolge, keine sortierten Keys) statt canonicalEvidenceJson(), deshalb compact(), nicht
    # canonical_evidence_bytes().
    controller_evidence = bundle.get("controller_evidence")
    snapshot = controller_evidence.get("contract_snapshot") if isinstance(controller_evidence, dict) else None
    if snapshot is not None:
        contract_prefix = PREFIXES["contract"]
        contracts = [payload for raw in bundle.get("trace_events", []) if raw.startswith(contract_prefix)
                     for payload in [_event_payload(raw, contract_prefix)] if payload is not None]
        contract = next((c for c in contracts if c.get("task_id") == controller_evidence.get("task_id")
                          and c.get("attempt_number") == controller_evidence.get("attempt_number")), None)
        if not contract or sha256_bytes(compact(snapshot)) != contract.get("contract_hash"):
            return False, "contract_snapshot_hash_mismatch"
    attestation = bundle.get("approval_attestation")
    # 21.12.2026 (eigener Fund, Anschlussfrage des externen Kritikers an a8f451e, Parity zu
    # verify.ts): vorher gated "if _js_truthy(approval_attestation_required)" die GESAMTE Pruefung
    # -- bei required:false/fehlend lief ein trotzdem angehaengtes approval_attestation (z.B.
    # selbst-signiert vom Bundle-Key, exakt der approval_signer_not_independent-Fall unten) durch
    # keine einzige Pruefung. verify_verifier_binding_manifest_v1() prueft ein vorhandenes
    # approval_attestation bereits UNCONDITIONAL -- diese Asymmetrie liess denselben Bundle-Inhalt
    # am Bundle-Pfad als verified durchgehen und am Manifest-Pfad ablehnen. Die Flag entscheidet
    # jetzt nur noch, ob FEHLEN ein Fail ist; ist die Attestation vorhanden, wird sie immer
    # geprueft, Flag-Wert egal.
    # 21.12.2026 (zweiter, eigener Fund beim Testen des obigen Fixes): dieser Block muss VOR dem
    # is_v2-Fruehausstieg unten stehen, nicht danach wie zuvor. Ein is_v2-Bundle mit nicht-
    # "verified" abgeleitetem outcome (z.B. "failed") gab vorher sofort "non_verified_outcome:..."
    # zurueck, BEVOR die approval_attestation-Pruefung je erreicht wurde -- eine selbst-signierte
    # oder manipulierte Attestation auf einem is_v2-Bundle mit outcome:"failed" lief dadurch an
    # verify() in Python komplett vorbei, waehrend verifyBundleObject() in TS die Attestation schon
    # VOR der V2-Ableitung prueft (siehe dortige Reihenfolge). Reine Python-interne
    # Reihenfolge-Divergenz, keine TS-Aenderung noetig.
    if _js_truthy(bundle.get("approval_attestation_required")) and not isinstance(attestation, dict):
        # 08.11.2026 (Differenz-Fuzzer-Fund im Mono-Repo, Mirror-Nachtrag): Reihenfolge identisch
        # zu verifyBundleObject() in verify.ts -- fehlende Attestation wird dort IMMER zuerst
        # gemeldet, unabhaengig davon, ob ein Trust-Anchor uebergeben wurde. Die vorherige
        # Reihenfolge hier (Trust-Anchor zuerst) lieferte bei fehlendem approval_key einen anderen
        # Ablehnungsgrund als TS fuer denselben Fall -- eine echte Divergenz.
        return False, "missing_approval_attestation"
    if isinstance(attestation, dict):
        if not approval_key:
            return False, "missing_approval_trust_anchor"
        # 22.12.2026 (eigener Fund, Parity zu verify.ts, s. dortiger Kommentar): schema_version war
        # hier NIE geprueft, anders als bei validation_attestation/reviewer_attestation.
        if attestation.get("schema_version") != "approval-attestation@1.0":
            return False, "approval_schema_mismatch"
        # 12.12.2026 (A-078-Nachtrag 2, Parity zu verifyBundleObject() in verify.ts): DER-Byte-
        # Vergleich statt PEM-Text, s. Kommentar bei embedded_matches_trusted oben.
        attestation_public_key = attestation.get("public_key")
        # 09.12.2026 (A-075/A-078-Nachtrag, externer Kritiker): DER-Byte-Vergleich statt PEM-Text/
        # Hash-Text-Vergleich, s. Kommentar bei same_key_material()/_canonical_key_body_for_hash() oben.
        # 16.12.2026 (A-078-Rebase-Konfliktaufloesung, Fund): HEAD-Seite referenzierte hier ein in
        # diesem Funktions-Scope nicht definiertes normalized_approval_key (nur in einer anderen
        # Funktion weiter unten vorhanden) -- waere ein NameError zur Laufzeit gewesen. Nimmt
        # stattdessen approval_key direkt (same_key_material normalisiert intern ohnehin selbst).
        if (
            not isinstance(attestation_public_key, str)
            or not same_key_material(attestation_public_key, approval_key)
            or attestation.get("signer_key_id") != key_id(normalize_pem(approval_key))
        ):
            return False, "untrusted_approval_signer"
        # 21.12.2026 (eigener Fund, Rundumschlag ueber alle Principal-Paare, Parity zu verify.ts):
        # gleiche Lueckenklasse wie reviewer_not_independent/validation_runner_not_independent --
        # nichts verglich den Approval-Signer-Key gegen den Bundle-Signer-Key (embedded, der
        # tatsaechliche Signer DIESES Bundles). trusted_key/approval_key sind zwei vom Aufrufer
        # unabhaengig uebergebene Dateien -- traegt der Operator denselben Key fuer beide ein,
        # signiert derselbe Akteur sowohl das Bundle als auch dessen eigene Freigabe dafuer.
        # Vergleich gegen embedded statt trusted_key, damit die Pruefung auch im
        # self-consistent-only-Pfad (kein trusted_key uebergeben) greift.
        if same_key_material(attestation_public_key, embedded):
            return False, "approval_signer_not_independent"
        approval_payload = {key: value for key, value in attestation.items() if key not in ("signature", "public_key", "signer_key_id")}
        # 22.12.2026 (externer Kritiker, Anschlussfrage zum A-078-Strang -- Parity zu verify.ts, s.
        # Kommentar bei _is_valid_approved_at_format()): nur Format/Kalender, keine Reihenfolge.
        if not _is_valid_approved_at_format(approval_payload.get("approved_at")):
            return False, "approval_timestamp_implausible"
        if not openssl_verify(approval_key, compact(approval_payload), str(attestation.get("signature", ""))):
            return False, "invalid_approval_signature"
        # 22.12.2026 (externer Kritiker, Anschlussfrage zum A-078-Strang -- echter Fund, Parity zu
        # verify.ts, s. dortiger Kommentar): decision != "approved" lehnt ab, fehlendes Feld bleibt
        # "approved" (Rueckwaertskompatibilitaet zu independence/demo-pr-38.json).
        # 24.12.2026 (externer Kritiker, Anschlussfrage -- echter Fund): .get("decision") liefert
        # fuer fehlendes Feld UND fuer explizit gesetztes decision:null identisch None -- ein
        # signiertes "decision": null lief bisher als "approved" durch. "decision" in ... statt
        # .get(...) is not None, um Anwesenheit von Wert zu trennen (Parity zu verify.ts, wo
        # null !== undefined bereits korrekt ablehnt).
        if "decision" in approval_payload:
            if approval_payload["decision"] != "approved":
                return False, "approval_rejected"
        elif not _is_frozen_demo_pr_38_approval_attestation(
            attestation.get("signature"), approval_payload.get("bundle_sha256")
        ):
            return False, "approval_decision_missing"
        # 06.09.2026 (identischer Fix wie verify.ts/evidenceBundle.server.ts): observer_receipt wird
        # in der Produktions-Pipeline immer erst NACH attachApprovalAttestation() angehaengt --
        # bundle_sha256 wurde ohne dieses Feld berechnet und muss hier ebenso ausgeschlossen werden.
        # 26.09.2026: epistemic_gate haengt noch spaeter an (nach observer_receipt), gleicher Grund.
        without_approval = {key: value for key, value in bundle.items() if key not in ("approval_attestation", "observer_receipt", "epistemic_gate")}
        if attestation.get("bundle_sha256") != sha256_bytes(compact(without_approval)):
            return False, "approval_scope_mismatch"
    # 06.11.2026 (Issue #9): die devtask-v2-Ableitung (derive(), controller_evidence-abhaengig) darf
    # nur fuer isDevTaskV2Schema()-Bundles laufen -- fuer Nicht-V2-Bundles (memory.*/V1) liefert
    # derive() sonst faelschlich "inconclusive" (kein controller_evidence vorhanden), was ein
    # korrekt "verified" deklariertes memory.*-Bundle faelschlich als trace_outcome_mismatch
    # ablehnen wuerde. Parity zu `isDevTaskV2Schema(bundle.schema_version) && bundle.controller_evidence`
    # in verifyBundleObject(). Der Nicht-V2-Trace-Outcome-Abgleich folgt weiter unten
    # (deriveOutcomeFromTrace()-Dispatch, inkl. derselben devtask.execution@1.0-Basis-Ableitung).
    if is_v2:
        derived = derive(bundle)
        if bundle.get("outcome") != derived:
            return False, f"trace_outcome_mismatch:declared={bundle.get('outcome')}:derived={derived}"
        if derived != "verified":
            return False, f"non_verified_outcome:{derived}"
    # 06.11.2026 (externe Kritik, GitHub-Issue #8): Byte-genau zu verifyBundleObject() in verify.ts --
    # fuer evidence-package@2.1 IMMER, fuer 2.2/2.3 nur wenn customer_evidence im Bundle gesetzt ist.
    if schema_version == "evidence-package@2.1" or (
        schema_version in ("evidence-package@2.2", "evidence-package@2.3") and "customer_evidence" in bundle
    ):
        customer_evidence = bundle.get("customer_evidence")
        if not isinstance(customer_evidence, dict):
            return False, "missing_customer_evidence"
        if customer_evidence.get("customer_summary") != build_customer_summary_de(customer_evidence):
            return False, "customer_summary_mismatch"
        customer_approval = customer_evidence.get("approval") if isinstance(customer_evidence.get("approval"), dict) else {}
        if isinstance(controller_evidence, dict) and customer_approval.get("approval_reference") != controller_evidence.get("approval_reference"):
            return False, "customer_approval_reference_mismatch"
    # 24.12.2026 (externer Kritiker/A-054-Parity, eigener Fund): identisch zu verifyBundleObject() in
    # verify.ts -- strukturelle Konsistenzpruefung VOR dem Trace-Outcome-Abgleich unten, damit ein
    # Bundle ohne assistant_action_evidence nie als "inconclusive" durchlaeuft, sondern explizit
    # abgelehnt wird. verify.py kannte ASSISTANT_ACTION_CAPABILITY bisher an keiner Stelle -- ein
    # gefaelschtes oder nicht freigabepflichtiges assistant.action.request@1.0-Bundle lief hier
    # bisher wie jedes andere durch.
    if bundle.get("capability") == ASSISTANT_ACTION_CAPABILITY:
        assistant_action_evidence = bundle.get("assistant_action_evidence")
        if not isinstance(assistant_action_evidence, dict):
            return False, "missing_assistant_action_evidence"
        expected_action_digest = _sha256_canonical(assistant_action_evidence.get("action_payload"))
        if assistant_action_evidence.get("action_digest") != expected_action_digest:
            return False, "assistant_action_digest_mismatch"
        if bundle.get("approval_attestation_required") is not True:
            return False, "missing_assistant_action_approval_required_flag"
    # 06.11.2026 (Issue #9): Parity zu verifyBundleObject() in verify.ts (Zeilen 2051-2081) -- ausserhalb
    # von DEVTASK_V2_SCHEMA_VERSIONS muss eine der 7 bekannten capabilities den Trace-Outcome-Abgleich
    # per deriveOutcomeFromTrace() durchlaufen; eine fremde capability wird nur abgelehnt, wenn
    # trusted_key ueberhaupt gepinnt wurde (identisches Muster zum Legacy-Signaturpfad oben,
    # Issue-#13-Fix). alex.core.self_test@1.0 bleibt wie in TS ausgenommen (reiner
    # Signatur-Rundlauf-Probe ohne capability-spezifisches trace_events-Format).
    if not is_v2 and bundle.get("capability") != CORE_SELF_TEST_CAPABILITY:
        capability = bundle.get("capability")
        known_capability = capability in (
            PROVENANCE_CAPABILITY, DELETE_ENFORCED_CAPABILITY, TENANT_ISOLATION_CAPABILITY,
            WRITE_INTEGRITY_CAPABILITY, TAMPER_EVIDENT_CAPABILITY, RECOVERY_VERIFIED_CAPABILITY,
            DEVTASK_EXECUTION_CAPABILITY, ASSISTANT_ACTION_CAPABILITY,
        )
        if not known_capability and trusted_key is not None:
            return False, f"unsupported_capability:{capability}"
        if known_capability:
            derived_outcome = derive_outcome_from_trace(capability, events)
            if bundle.get("outcome") != derived_outcome:
                return False, f"trace_outcome_mismatch:declared={bundle.get('outcome')}:derived={derived_outcome}"
    # Offline-verifiable observer signature (Nov 2026, Parity zu verifyBundleObject() in
    # verify.ts): additiv zur bestehenden fail-closed Live-Pruefung (die dieser Offline-Verifier
    # gar nicht ausfuehrt) -- fehlende Signatur bleibt Altverhalten, eine VORHANDENE aber falsche/
    # manipulierte Signatur lehnt verify() hier explizit ab.
    observer_receipt = bundle.get("observer_receipt")
    if isinstance(observer_receipt, dict) and observer_receipt.get("signature") is not None:
        observer_ok, observer_reason = verify_observer_receipt_signature_offline(bundle, observer_key)
        if not observer_ok and observer_reason == "observer_signature_invalid":
            return False, "observer_signature_invalid"
    # 06.11.2026 (Issue #9): fuer is_v2 ist dies bereits weiter oben erzwungen (frueher Return bei
    # Nicht-"verified"); fuer den Legacy-/memory.*-Pfad ist dies der einzige Ort, der outcome
    # unbedingt gegen "verified" prueft -- Parity zu `if (bundle.outcome !== "verified")` am Ende
    # von verifyBundleObject() in verify.ts.
    if bundle.get("outcome") != "verified":
        return False, f"non_verified_outcome:{bundle.get('outcome')}"
    return True, f"verified:{classification}" if classification else "verified"


# 26.09.2026 (Iman/EMILIA-Protocol, SCITT-Mailingliste): Python-Parity zu
# verifyEpistemicGateBinding() in host/receipts.server.ts / verify.ts. verify() oben ruft diese
# Funktion NICHT selbst auf -- identisches Muster wie die TS-Seite: eine separate, explizit
# aufzurufende Pruefung, kein Teil der Kernsignaturpruefung. compact() reproduziert JS' schlichtes
# JSON.stringify() bytegleich (keine Schluessel-Sortierung, kein ASCII-Escaping), deshalb matcht
# der hier neu berechnete Hash exakt den serverseitig zum Anhaengezeitpunkt berechneten.
def verify_epistemic_gate_binding(bundle: dict[str, Any], trusted_key: str) -> tuple[bool, str | None]:
    # 06.11.2026 (externe Kritik, GitHub-Issue #10): receipt_chain_entry haengt NACH epistemic_gate
    # an und war nie Teil der gehashten Nutzlast -- identisch zu withoutReceiptChainEntry() in verify.ts.
    # 18.12.2026: evidence_proof_levels haengt noch spaeter an, gleicher Grund.
    bundle = {key: value for key, value in bundle.items() if key not in ("receipt_chain_entry", "evidence_proof_levels")}
    attestation = bundle.get("epistemic_gate")
    if not attestation:
        return False, "epistemic_gate_not_attached"
    public_key = attestation.get("public_key")
    # 09.12.2026 (A-075/A-078-Nachtrag, externer Kritiker): DER-Byte-Vergleich statt PEM-Text/Hash-
    # Text-Vergleich, s. Kommentar bei same_key_material()/_canonical_key_body_for_hash() oben.
    if not isinstance(public_key, str) or not same_key_material(public_key, trusted_key) or attestation.get("signer_key_id") != key_id(trusted_key):
        return False, "untrusted_epistemic_gate_signer"
    without_gate = {key: value for key, value in bundle.items() if key != "epistemic_gate"}
    if attestation.get("bundle_sha256") != sha256_bytes(compact(without_gate)):
        return False, "epistemic_gate_hash_mismatch"
    payload = {key: value for key, value in attestation.items() if key not in ("signature", "public_key", "signer_key_id")}
    if not openssl_verify(public_key, compact(payload), str(attestation.get("signature", ""))):
        return False, "invalid_epistemic_gate_signature"
    return True, None


_HEX64 = re.compile(r"^[a-f0-9]{64}$")


# 15.12.2026 (externer Kritiker -- echter Fund): verify_validation_attestation()/
# verify_reviewer_attestation() hatten hier keine Entsprechung, obwohl verifyValidationAttestation()/
# verifyReviewerAttestation() in verify.ts (diese Datei) sie schon lange definieren -- wer sich auf
# diesen Python-Pfad verliess, bekam fuer validation_attestation/reviewer_attestation ueberhaupt
# keine Pruefung. Gleiches Pinning-Niveau wie der bestehende verify_epistemic_gate_binding()
# oben -- die DER-Byte-Haertung (same_key_material(), siehe alex-core) ist hier bewusst NICHT
# mitgezogen, das ist der separate, bereits offene A-078-Strang in anderen PRs dieses Repos.
#
# 16.12.2026 (externer Kritiker, Nachtrag): der urspruengliche Vergleich war roher Text-/
# key_id()-Vergleich ohne normalize_pem() -- derselbe Anchor-Schluessel, nur mit anderer
# Zeilenumbruch-Breite (z.B. 48 statt 64 Spalten) re-exportiert, fiel hier weiterhin auf
# untrusted_evidence_runner/untrusted_reviewer durch, waehrend verify.ts fuer dieselben zwei
# Funktionen bereits auf normalizePem()/evidenceSignerKeyId() normalisiert (Commit 90451d6,
# PR #56). Zwischenfix auf normalize_pem()/key_id(normalisiert) gezogen -- aber das blieb ein
# reiner TEXT-Vergleich.
#
# 17.12.2026 (externer Kritiker, zweiter Nachtrag -- echter Fund): normalize_pem() allein deckt
# weder Label- noch Padding-Bit-Varianten ab (derselbe DER-Inhalt, z.B. mit "RSA PUBLIC KEY"
# statt "PUBLIC KEY" gelabelt, oder mit anderen ungenutzten Bits im letzten Base64-Zeichen vor
# dem Padding re-exportiert) -- und weil der Vergleich ein `or` ist, schlaegt der Text-Vergleich
# links zuerst fehl und lehnt ab, bevor die key_id()-Seite (die ueber
# _canonical_key_body_for_hash() bereits label-/padding-unabhaengig waere) ueberhaupt greifen
# kann. verify.ts nutzt fuer dieselben zwei Funktionen laengst sameKeyMaterial() (DER-Byte-
# Vergleich, seit Commit b7c153c/A-075), und JEDE andere Pinning-Stelle in dieser Datei
# (z.B. verify_epistemic_gate_binding() oben) ebenfalls same_key_material() + key_id(trusted_key)
# -- "gleiches Pinning-Niveau wie jede andere Stelle" war also bisher falsch. Jetzt auf exakt
# dasselbe, bereits etablierte Muster gezogen.
# 20.12.2026 (externer Kritiker, fuenfter Nachtrag -- echter Fund, Parity zu verify.ts):
# bundle_anchor_public_key/approval_anchor_public_key ergaenzt. Bisher verglich NUR
# verify_reviewer_attestation() den jeweiligen Signer-Key gegen die Bundle-/Approval-Anchors --
# der Validation-Runner-Key selbst war nie gegen diese Anchors geprueft. Ein Akteur C, der Bundle
# UND Freigabe signiert, konnte denselben Schluessel unentdeckt auch als "unabhaengigen"
# independent_evidence_runner einsetzen: B (ein echt unabhaengiger Reviewer) prueft nur, dass
# SEIN Key von Bundle/Approval/Validation abweicht -- nicht, dass die Validation selbst
# unabhaengig von C war. Claim-Ladder=L3 wurde trotzdem gedruckt. Gleiches optionales Verhalten
# wie beim Reviewer-Gate: ein fehlender Anchor wird nicht automatisch bestanden, sondern schlicht
# nicht verglichen.
def verify_validation_attestation(
    attestation: dict[str, Any], trusted_key: str, expected_commit: str,
    bundle_anchor_public_key: str | None = None, approval_anchor_public_key: str | None = None,
) -> tuple[bool, str | None]:
    public_key = attestation.get("public_key")
    if not isinstance(public_key, str) or not same_key_material(public_key, trusted_key) or attestation.get("signer_key_id") != key_id(trusted_key):
        return False, "untrusted_evidence_runner"
    if attestation.get("schema_version") != "validation-attestation@1.0" or attestation.get("repository_commit") != expected_commit:
        return False, "validation_scope_mismatch"
    if (bundle_anchor_public_key is not None and same_key_material(public_key, bundle_anchor_public_key)) \
            or (approval_anchor_public_key is not None and same_key_material(public_key, approval_anchor_public_key)):
        return False, "validation_runner_not_independent"
    if attestation.get("environment_sha256") != sha256_bytes(canonical_evidence_bytes(attestation.get("environment"))):
        return False, "environment_hash_mismatch"
    report_hashes = (attestation.get("stdout_sha256"), attestation.get("stderr_sha256"), attestation.get("report_sha256"))
    if not all(isinstance(value, str) and _HEX64.match(value) for value in report_hashes):
        return False, "invalid_report_hash"
    payload = {key: value for key, value in attestation.items() if key not in ("signature", "public_key", "signer_key_id")}
    if not openssl_verify(public_key, canonical_evidence_bytes(payload), str(attestation.get("signature", ""))):
        return False, "invalid_validation_signature"
    if not attestation.get("passed") or attestation.get("exit_code") != 0:
        return False, "validation_failed"
    return True, None


# Parity zu verifyReviewerAttestation() in verify.ts, gleicher Fund wie oben. bundle_bytes/
# validation_bytes muessen die ROHEN Dateibytes sein (nicht aus dem geparsten JSON neu
# serialisiert), sonst matcht bundle_sha256/validation_attestation_sha256 nie.
#
# 17.12.2026: gleicher same_key_material()-Nachtrag wie bei verify_validation_attestation() oben.
#
# 17.12.2026 (externer Kritiker, dritter Nachtrag -- echter Fund): schema_version war hier bisher
# ungeprueft (anders als in verify_validation_attestation() direkt darueber), und nichts verglich
# den Reviewer-Key gegen den Validation-Signer-Key -- derselbe Schluessel konnte Lauf UND Review
# signieren, Claim-Ladder=L3 wurde trotzdem gedruckt. validation_public_key ist der bereits gegen
# seinen eigenen Trust-Anchor verifizierte public_key aus verify_validation_attestation() (vom
# Caller durchgereicht, s. main() unten) -- Vergleich auf das tatsaechlich signierte Material, nicht
# auf die CLI-Argumentpfade, sonst waere die Pruefung durch zwei identische Key-Dateien mit
# unterschiedlichem Pfadnamen umgehbar.
#
# 19.12.2026 (externer Kritiker, vierter Nachtrag -- echter Fund, Parity zu verify.ts): "Still keys,
# not a principal" -- der obige Vergleich deckte nur den Validation-Signer ab. Ein Reviewer-Key,
# der mit dem Bundle-/Evidence-Anchor (bundle_anchor_public_key, trusted_key aus main()) oder dem
# Approval-Anchor (approval_anchor_public_key) identisch ist, lief unentdeckt als "unabhaengig"
# durch. Beide optional, ein fehlender Anchor wird nicht verglichen, nicht automatisch bestanden.
#
# Zusaetzlich: reviewed_at war ungeprueft (ein Datum vor completed_at der Validation ist unmoeglich,
# bundle_sha256/validation_attestation_sha256 verhindern Replay auf ein anderes Bundle bereits).
# _iso8601_utc_sort_key() baut bewusst KEIN datetime-Objekt (dieses Modul importiert datetime gar
# nicht) -- stattdessen denselben festen 23-stelligen Ziffern-Sortierschluessel wie
# parseStrictIso8601UtcSortKey() in verify.ts, damit beide Verifier bei identischem Input identisch
# urteilen.
_ISO8601_UTC_COMPONENTS = re.compile(r"^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$")


# 20.12.2026 (externer Kritiker, fuenfter Nachtrag -- echter Fund, Parity zu verify.ts): die Regex
# oben pruefte nur die ZIFFERNFORM, nie den WERTEBEREICH -- "2026-99-99T99:99:99Z" bestand sie und
# lieferte einen Sortierschluessel groesser als jedes reale completed_at, womit die
# reviewed_at>=completed_at-Pruefung fuer jeden kalendarisch unmoeglichen Wert trivial erfuellt
# war. _is_valid_iso8601_utc_components() validiert zusaetzlich Monat (01-12), Tag (abhaengig von
# Monat/Schaltjahr), Stunde (00-23) und Minute (00-59); Sekunde bleibt bis 60 zugelassen
# (Schaltsekunde, wie zuvor unbeschraenkt). Bewusst reine Ganzzahl-Arithmetik, kein
# datetime-Objekt -- identisch zu isValidIso8601UtcComponents() in verify.ts.
def _is_leap_year(year: int) -> bool:
    return (year % 4 == 0 and year % 100 != 0) or year % 400 == 0


def _days_in_month(year: int, month: int) -> int:
    days = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    return 29 if month == 2 and _is_leap_year(year) else days[month - 1]


def _is_valid_iso8601_utc_components(year: int, month: int, day: int, hour: int, minute: int, second: int) -> bool:
    if month < 1 or month > 12:
        return False
    if day < 1 or day > _days_in_month(year, month):
        return False
    if hour > 23:
        return False
    if minute > 59:
        return False
    if second > 60:
        return False
    return True


def _iso8601_utc_sort_key(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    m = _ISO8601_UTC_COMPONENTS.match(re.sub(r"[-:]", "", value))
    if not m:
        return None
    y, mo, d, h, mi, s, frac = m.groups()
    if not _is_valid_iso8601_utc_components(int(y), int(mo), int(d), int(h), int(mi), int(s)):
        return None
    return f"{y}{mo}{d}{h}{mi}{s}{(frac or '').ljust(9, '0')[:9]}"


# 22.12.2026 (externer Kritiker, Anschlussfrage zum A-078-Strang -- Parity zu isValidApprovedAtFormat()
# in verify.ts, s. dortiger Kommentar): approved_at wird NICHT gegen bundle["executed_at"] in eine
# Reihenfolge gezwungen -- attachApprovalAttestation() im Kern-Monorepo nimmt approved_at als externe
# Freigabe-Entscheidung (Telegram-Klick, Geraete-Signatur) entgegen, die legitim vor der fertigen
# Bundle-Huelle liegen kann. Nur Format + Kalenderwert werden geprueft; Leerzeichen statt "T" und
# fehlendes "Z" sind erlaubt (RFC 3339 Abschnitt 5.6, plus independence/demo-pr-38.json nutzt genau
# dieses Alt-Format, eingefroren 06.09.2026 vor dieser Haertung).
_APPROVED_AT_COMPONENTS = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?Z?$")


# 26.12.2026 (externer Kritiker, Bluesky-DM, Parity zu verify.ts): fehlendes decision-Feld lief
# bisher IMMER als "approved" durch -- die Ausnahme war fuer genau EIN eingefrorenes Bundle
# (independence/demo-pr-38.json, signiert vor Einfuehrung des Feldes) gedacht, aber nie daran
# gebunden. Jetzt hart auf dessen bekannte signature UND bundle_sha256 gepinnt.
_FROZEN_DEMO_PR_38_APPROVAL_ATTESTATION_SIGNATURE = (
    "dOhoFT69s1njoYBrBmkvvLrawPkjKY1iLQaRkrTM+AcIjlzYi6/UW0rvir/YGeV9QBnmJ7mj/6hMZA4MzEYUBQ=="
)
_FROZEN_DEMO_PR_38_APPROVAL_ATTESTATION_BUNDLE_SHA256 = (
    "1d4bcc6bbfd7dded5d8ef0fe5cbe2febf00cbd07bd9e2b1b1456fa509cd3ab03"
)


def _is_frozen_demo_pr_38_approval_attestation(signature: Any, bundle_sha256: Any) -> bool:
    return (
        signature == _FROZEN_DEMO_PR_38_APPROVAL_ATTESTATION_SIGNATURE
        and bundle_sha256 == _FROZEN_DEMO_PR_38_APPROVAL_ATTESTATION_BUNDLE_SHA256
    )


def _is_valid_approved_at_format(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    m = _APPROVED_AT_COMPONENTS.match(value)
    if not m:
        return False
    y, mo, d, h, mi, s = m.groups()
    return _is_valid_iso8601_utc_components(int(y), int(mo), int(d), int(h), int(mi), int(s))


def verify_reviewer_attestation(
    attestation: dict[str, Any], trusted_key: str, bundle_bytes: bytes, validation_bytes: bytes,
    validation_public_key: str, validation_completed_at: str,
    bundle_anchor_public_key: str | None = None, approval_anchor_public_key: str | None = None,
) -> tuple[bool, str | None]:
    public_key = attestation.get("public_key")
    if not isinstance(public_key, str) or not same_key_material(public_key, trusted_key) or attestation.get("reviewer_key_id") != key_id(trusted_key):
        return False, "untrusted_reviewer"
    if attestation.get("schema_version") != "reviewer-attestation@1.0" or attestation.get("bundle_sha256") != sha256_bytes(bundle_bytes) or attestation.get("validation_attestation_sha256") != sha256_bytes(validation_bytes):
        return False, "review_scope_mismatch"
    if (same_key_material(public_key, validation_public_key)
            or (bundle_anchor_public_key is not None and same_key_material(public_key, bundle_anchor_public_key))
            or (approval_anchor_public_key is not None and same_key_material(public_key, approval_anchor_public_key))):
        return False, "reviewer_not_independent"
    reviewed_at_key = _iso8601_utc_sort_key(attestation.get("reviewed_at"))
    completed_at_key = _iso8601_utc_sort_key(validation_completed_at)
    if reviewed_at_key is None or completed_at_key is None or reviewed_at_key < completed_at_key:
        return False, "review_timestamp_implausible"
    payload = {key: value for key, value in attestation.items() if key not in ("signature", "public_key", "reviewer_key_id")}
    if not openssl_verify(public_key, canonical_evidence_bytes(payload), str(attestation.get("signature", ""))):
        return False, "invalid_reviewer_signature"
    if attestation.get("decision") != "approved":
        return False, "review_rejected"
    return True, None


# Bauanleitung Evidence-Standard, Punkt 3 (06.09.2026): "Proof Policies" -- Mindestbeweislage vor
# einer als "gated" markierten Aktion. Format/Begruendung: spec/policies/README.md. Identische
# Kopie (Logik, nicht Code) in verify.ts und evidenceBundle.server.ts. Dieser Python-Verifier
# fuehrt NIE eine Live-Netzwerkpruefung durch (kein GitHub-Diff- oder Observer-Cross-Check wie in
# verify.ts); die RFC-3161-Kette wird rein offline gegen die gepinnte FreeTSA-Root geprueft.
# verifier_checks bleibt auf das offline Nachrechenbare beschraenkt. Eine Policy, die "independent_witness" verlangt, bleibt
# mit diesem Verifier folgerichtig IMMER blockiert (spec/INVARIANTS.md Invariante 2: unknown ist
# niemals gleichbedeutend mit pass) -- das ist keine Einschraenkung dieses Skripts, sondern die
# ehrliche Aussage, dass ein unabhaengiger Zeugennachweis offline nicht bestaetigt werden kann.
CLAIM_LADDER_RANK = {"L0": 0, "L1": 1, "L2": 2, "L3": 3, "L4": 4}


def evaluate_proof_policy(policy: dict[str, Any], bundle: dict[str, Any], effective_claim_ladder: str,
                           verifier_checks: dict[str, str]) -> dict[str, Any]:
    evaluated: dict[str, Any] = {}
    blocked_by: list[str] = []

    def record(name: str, required: Any, satisfied: bool) -> None:
        evaluated[name] = {"required": required, "satisfied": satisfied}
        if not satisfied:
            blocked_by.append(name)

    requires = policy.get("requires", {})
    if "outcome" in requires:
        record("outcome", requires["outcome"], bundle.get("outcome") == requires["outcome"])
    if "claim_ladder_min" in requires:
        record("claim_ladder_min", requires["claim_ladder_min"],
                CLAIM_LADDER_RANK.get(effective_claim_ladder, -1) >= CLAIM_LADDER_RANK.get(requires["claim_ladder_min"], 99))
    if requires.get("human_approval") == "required":
        record("human_approval", "required", _js_truthy(bundle.get("approval_attestation_required")))
    if requires.get("no_unsupported_required_claims") is True:
        unsupported = any(claim["required"] and not claim["supported"] for claim in claim_evidence_ref_assessments(bundle))
        record("no_unsupported_required_claims", True, not unsupported)
    if requires.get("independent_witness") == "required":
        record("independent_witness", "required", verifier_checks.get("observer_inclusion") == "ok")

    return {
        "policy_id": policy.get("policy_id"), "gates_action": policy.get("gates_action"),
        "allowed": len(blocked_by) == 0, "blocked_by": blocked_by, "evaluated": evaluated,
    }


def verify_agent_passport_card_v1(artifact: dict[str, Any], trusted_key: str) -> tuple[bool, str | None]:
    """Spiegel zu verifyAgentPassportCardV1() in verify.ts (kein Shared Import). identity_line_id,
    barcode (AXP-<identity[:20].upper>), qr-Payload und Signatur werden offline nachgerechnet. canonical
    == canonicalEvidenceJson fuer JSON-geparste Daten (kein undefined) -> canonical_evidence_bytes."""
    if artifact.get("schema_version") != "agent-passport-card@1.0":
        return False, "unsupported_schema_version"
    # 09.12.2026 (A-075/A-078-Nachtrag, externer Kritiker): DER-Byte-Vergleich statt PEM-Text/Hash-
    # Text-Vergleich, s. Kommentar bei same_key_material()/_canonical_key_body_for_hash() oben.
    if not isinstance(artifact.get("public_key"), str) or not same_key_material(artifact.get("public_key"), trusted_key) or artifact.get("signer_key_id") != key_id(trusted_key):
        return False, "untrusted_signer"
    passport = artifact.get("passport") if isinstance(artifact.get("passport"), dict) else {}
    identity = sha256_bytes(canonical_evidence_bytes({
        "adapter_binary_hash": passport.get("adapter_binary_hash"),
        "model_version": passport.get("model_version"),
        "tool_manifest": passport.get("tool_manifest"),
        "enforcement_class": passport.get("enforcement_class"),
    }))
    if artifact.get("identity_line_id") != identity:
        return False, "identity_line_id_mismatch"
    barcode = artifact.get("barcode") if isinstance(artifact.get("barcode"), dict) else {}
    if barcode.get("format") != "code128" or barcode.get("value") != f"AXP-{identity[:20].upper()}":
        return False, "barcode_projection_mismatch"
    qr = artifact.get("qr") if isinstance(artifact.get("qr"), dict) else {}
    qr_payload = f"alex:agent-passport:v1?identity={identity}&receipt={artifact.get('receipt_content_sha256')}"
    if qr.get("format") != "qrcode" or qr.get("payload") != qr_payload:
        return False, "qr_projection_mismatch"
    payload = {key: value for key, value in artifact.items() if key != "signature"}
    if openssl_verify(trusted_key, canonical_evidence_bytes(payload), str(artifact.get("signature", ""))):
        return True, None
    return False, "invalid_signature"


PASSPORT_HISTORY_GENESIS_HASH = "0" * 64


def _recompute_passport_history_entry_hash(entry: dict[str, Any]) -> str:
    body = {
        "identity_line_id": entry.get("identityLineId"), "sequence": entry.get("sequence"),
        "receipt_hash": entry.get("receiptHash"), "verdict_hash": entry.get("verdictHash"),
        "outcome": entry.get("outcome"), "claim_ladder": entry.get("claimLadder"),
        "policy_profile_hash": entry.get("policyProfileHash"), "recorded_at": entry.get("recordedAt"),
    }
    return sha256_bytes(str(entry.get("prevHash")).encode("utf-8") + canonical_evidence_bytes(body))


def verify_agent_passport_history_v1(bundle: dict[str, Any], trusted_key: str) -> tuple[bool, str | None]:
    """Spiegel zu verifyAgentPassportHistoryV1() in verify.ts. Hash-Kette (prev_hash + kanonisierter
    Eintrag, Sequenz 0 = Genesis, luecken-/sprungfrei) + Export-Signatur ueber die gesamte Kette."""
    if bundle.get("schema_version") != "agent-passport-history@1.0":
        return False, "unsupported_schema_version"
    # 09.12.2026 (A-075-Nachtrag, externer Kritiker): DER-Byte-Vergleich statt PEM-Text-Vergleich,
    # s. Kommentar bei same_key_material()/_canonical_key_body_for_hash() oben.
    if not isinstance(bundle.get("public_key"), str) or not same_key_material(bundle.get("public_key"), trusted_key):
        return False, "untrusted_signer"
    expected_prev = PASSPORT_HISTORY_GENESIS_HASH
    entries = bundle.get("entries") if isinstance(bundle.get("entries"), list) else []
    for i, entry in enumerate(entries):
        seq = entry.get("sequence")
        if entry.get("identityLineId") != bundle.get("identity_line_id"):
            return False, f"identity_line_id_mismatch:{seq}"
        if seq != i:
            return False, f"sequence_gap:{seq}"
        if entry.get("prevHash") != expected_prev:
            return False, f"chain_broken:{seq}"
        if _recompute_passport_history_entry_hash(entry) != entry.get("entryHash"):
            return False, f"entry_hash_mismatch:{seq}"
        expected_prev = entry.get("entryHash")
    signed = canonical_evidence_bytes({"identity_line_id": bundle.get("identity_line_id"), "entries": entries})
    if openssl_verify(trusted_key, signed, str(bundle.get("signature", ""))):
        return True, None
    return False, "invalid_signature"


def verify_challenge_response_artifact_v1(artifact: dict[str, Any], trusted_key: str) -> tuple[bool, str | None]:
    """Spiegel zu verifyChallengeResponseArtifactV1() in verify.ts. Superseding-Receipt (nur bei
    outcome CONTRADICTED) muss per supersedes auf genau dieses Receipt zeigen; dann Ed25519-Signatur
    ueber die gesamte Nutzlast (ohne signer_key_id/public_key/signature)."""
    if artifact.get("schema_version") != "challenge-response@1.0":
        return False, "unsupported_schema_version"
    # 09.12.2026 (A-075/A-078-Nachtrag, externer Kritiker): DER-Byte-Vergleich statt PEM-Text/Hash-
    # Text-Vergleich, s. Kommentar bei same_key_material()/_canonical_key_body_for_hash() oben.
    if not isinstance(artifact.get("public_key"), str) or not same_key_material(artifact.get("public_key"), trusted_key) or artifact.get("signer_key_id") != key_id(trusted_key):
        return False, "untrusted_signer"
    superseding = artifact.get("superseding_receipt", _MISSING)
    has_superseding = superseding is not None  # JS `!== null`: undefined(absent)->True, null->False
    should_have = artifact.get("outcome") == "CONTRADICTED"
    if has_superseding != should_have:
        return False, "superseding_receipt_outcome_mismatch"
    if has_superseding and ((superseding.get("supersedes") if isinstance(superseding, dict) else None) != artifact.get("receipt_id")):
        return False, "superseding_receipt_does_not_reference_original"
    payload = {k: v for k, v in artifact.items() if k not in ("signer_key_id", "public_key", "signature")}
    if openssl_verify(trusted_key, canonical_evidence_bytes(payload), str(artifact.get("signature", ""))):
        return True, None
    return False, "invalid_signature"


PHP_EXPOSURE_RULE_VERSION = "php-exposure-rules@2026-10-22.1"
PHP_EXPOSURE_FIX_PATCH_VERSIONS = {"8.2": 35, "8.3": 36, "8.4": 27, "8.5": 12}


def _hash_php_field(value: str) -> str:
    return "sha256:" + sha256_text(value)


def _parse_php_version(output: str) -> tuple[int, int, int] | None:
    match = re.search(r"PHP (\d+)\.(\d+)\.(\d+)", output if isinstance(output, str) else "")
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _evaluate_php_exposure_verdict(raw: dict[str, Any], rule_version: str) -> tuple[dict[str, Any] | None, str | None]:
    if rule_version != PHP_EXPOSURE_RULE_VERSION:
        return None, "unsupported_rule_version"
    php_sha = raw.get("php_version_output_sha256")
    pkg_sha = raw.get("package_query_output_sha256")
    note_sha = raw.get("distro_changelog_note_sha256")
    parsed = _parse_php_version(raw.get("php_version_output"))
    distro_sourced = raw.get("package_manager") != "none" and (raw.get("package_query_output") or "").strip() != ""
    if not parsed:
        return {
            "verdict": "UNKNOWN", "rule_version": rule_version, "parsed_php_version": None, "distro_sourced": distro_sourced,
            "evidence_refs": [php_sha],
            "reasoning": f'php_version_output ({php_sha}) enthaelt keine erkennbare "PHP x.y.z"-Versionsangabe.',
        }, None
    parsed_version_string = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
    branch = f"{parsed[0]}.{parsed[1]}"
    if distro_sourced:
        note = raw.get("distro_changelog_note")
        if not note or note.strip() == "":
            return {
                "verdict": "UNKNOWN", "rule_version": rule_version, "parsed_php_version": parsed_version_string, "distro_sourced": True,
                "evidence_refs": [php_sha, pkg_sha],
                "reasoning": f"PHP-Paket per {raw.get('package_manager')} verwaltet (package_query_output {pkg_sha}). Ohne bestaetigtes Distro-Changelog-Zitat kann PATCHED/VULNERABLE nicht allein aus Version {parsed_version_string} abgeleitet werden -- Distributionen backporten teils ohne Versionssprung.",
            }, None
        note_verdict = "PATCHED" if re.search("PATCHED", note, re.IGNORECASE) else "VULNERABLE" if re.search("VULNERABLE", note, re.IGNORECASE) else None
        note_refs = [ref for ref in [php_sha, pkg_sha, (note_sha if note_sha is not None else "")] if ref]
        if not note_verdict:
            return {
                "verdict": "UNKNOWN", "rule_version": rule_version, "parsed_php_version": parsed_version_string, "distro_sourced": True,
                "evidence_refs": note_refs,
                "reasoning": f'distro_changelog_note ({note_sha}) enthaelt weder "PATCHED" noch "VULNERABLE" -- Operator-Zitat nicht eindeutig genug fuer einen Verdict.',
            }, None
        return {
            "verdict": note_verdict, "rule_version": rule_version, "parsed_php_version": parsed_version_string, "distro_sourced": True,
            "evidence_refs": note_refs,
            "reasoning": f"Verdict {note_verdict} aus operator-bestaetigtem Distro-Changelog-Zitat ({note_sha}) fuer Version {parsed_version_string} ({raw.get('package_manager')}-Paket).",
        }, None
    fix_patch = PHP_EXPOSURE_FIX_PATCH_VERSIONS.get(branch)
    if fix_patch is not None:
        verdict = "PATCHED" if parsed[2] >= fix_patch else "VULNERABLE"
        return {
            "verdict": verdict, "rule_version": rule_version, "parsed_php_version": parsed_version_string, "distro_sourced": False,
            "evidence_refs": [php_sha],
            "reasoning": f"PHP {parsed_version_string} (kein Paketmanager-Treffer) gegen Fix-Version {branch}.{fix_patch} verglichen (php_version_output {php_sha}).",
        }, None
    if parsed[0] < 8 or (parsed[0] == 8 and parsed[1] <= 1):
        return {
            "verdict": "EOL", "rule_version": rule_version, "parsed_php_version": parsed_version_string, "distro_sourced": False,
            "evidence_refs": [php_sha],
            "reasoning": f"PHP-Branch {branch} erhaelt keinen offiziellen Upstream-Fix fuer CVE-2026-109618/CVE-2026-109619 (php_version_output {php_sha}).",
        }, None
    return {
        "verdict": "UNKNOWN", "rule_version": rule_version, "parsed_php_version": parsed_version_string, "distro_sourced": False,
        "evidence_refs": [php_sha],
        "reasoning": f"PHP-Branch {branch} ist in der gepinnten Regeltabelle {rule_version} nicht erfasst (php_version_output {php_sha}).",
    }, None


def verify_php_exposure_evidence_artifact_v1(artifact: dict[str, Any], trusted_key: str) -> tuple[bool, str | None]:
    """Spiegel zu verifyPhpExposureEvidenceArtifactV1() in verify.ts. schema -> Signer -> raw_evidence-
    Hash-Selbstkonsistenz -> assessment-Neuberechnung aus raw_evidence -> zuletzt Ed25519-Signatur."""
    if artifact.get("schema_version") != "php-exposure-evidence@1.0":
        return False, "unsupported_schema_version"
    # 09.12.2026 (A-075/A-078-Nachtrag, externer Kritiker): DER-Byte-Vergleich statt PEM-Text/Hash-
    # Text-Vergleich, s. Kommentar bei same_key_material()/_canonical_key_body_for_hash() oben.
    if not isinstance(artifact.get("public_key"), str) or not same_key_material(artifact.get("public_key"), trusted_key) or artifact.get("signer_key_id") != key_id(trusted_key):
        return False, "untrusted_signer"
    raw = artifact.get("raw_evidence") if isinstance(artifact.get("raw_evidence"), dict) else {}
    note = raw.get("distro_changelog_note")
    distro_note_hash_ok = (_hash_php_field(note) == raw.get("distro_changelog_note_sha256")) if note is not None else (raw.get("distro_changelog_note_sha256") is None)
    if (_hash_php_field(raw.get("php_version_output", "")) != raw.get("php_version_output_sha256")
            or _hash_php_field(raw.get("os_release_output", "")) != raw.get("os_release_output_sha256")
            or _hash_php_field(raw.get("package_query_output", "")) != raw.get("package_query_output_sha256")
            or not distro_note_hash_ok):
        return False, "raw_evidence_hash_mismatch"
    assessment = artifact.get("assessment") if isinstance(artifact.get("assessment"), dict) else {}
    recomputed, reason = _evaluate_php_exposure_verdict(raw, assessment.get("rule_version"))
    if reason is not None:
        return False, reason
    if compact(recomputed) != compact(assessment):
        return False, "assessment_mismatch"
    payload = {k: v for k, v in artifact.items() if k not in ("signer_key_id", "public_key", "signature")}
    if openssl_verify(trusted_key, canonical_evidence_bytes(payload), str(artifact.get("signature", ""))):
        return True, None
    return False, "invalid_signature"


def _derive_approval_claim_ladder(outcome: str, approval_reference: Any) -> str:
    if outcome != "verified":
        return "L0"
    if not approval_reference:
        return "L2"
    return "L2" if isinstance(approval_reference, str) and approval_reference.startswith("webauthn_passkey:") else "L1"


def _sha256_canonical(value: Any) -> str:
    return "sha256:" + sha256_bytes(canonical_evidence_bytes(value))


def _verdict_reason_codes(bundle: dict[str, Any]) -> list[str]:
    derived = derive(bundle)
    reasons = [f"outcome_{derived}"]
    if derived != "verified":
        reasons.append("required_evidence_not_fully_satisfied")
    if not bundle.get("observer_receipt"):
        reasons.append("independent_observer_not_attached")
    if not bundle.get("approval_attestation"):
        reasons.append("human_approval_attestation_not_attached")
    return reasons


def build_verdict_artifact_v1(bundle: dict[str, Any], verifier_build_sha256: str) -> dict[str, Any]:
    """Spiegel zu buildVerdictArtifactV1() in verify.ts. Baut die erwartete Verdict-Akte deterministisch
    aus dem Quell-Bundle; verifyVerdictArtifactV1() vergleicht die vorgelegte Akte byte-gleich dagegen."""
    if bundle.get("schema_version") not in DEVTASK_V2_SCHEMA_VERSIONS or not bundle.get("controller_evidence"):
        raise ValueError("unsupported_verdict_source")
    controller = bundle["controller_evidence"]
    policy_hash = controller.get("policy_snapshot_sha256")
    if not policy_hash:
        raise ValueError("missing_frozen_policy_hash")
    normalized = f"sha256:{policy_hash}" if isinstance(policy_hash, str) and re.fullmatch(r"[0-9a-f]{64}", policy_hash) else policy_hash
    if not (isinstance(normalized, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", normalized)):
        raise ValueError("invalid_frozen_policy_hash")
    if not controller.get("contract_snapshot"):
        raise ValueError("missing_frozen_charter")
    if not (isinstance(verifier_build_sha256, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", verifier_build_sha256)):
        raise ValueError("invalid_verifier_build_hash")
    if not bundle.get("signer_key_id"):
        raise ValueError("missing_signer_key_id")
    execution_core = {
        "trace_events": bundle.get("trace_events"), "trace_hash_chain": bundle.get("trace_hash_chain"),
        "controller_evidence": controller, "required_evidence": bundle.get("required_evidence"),
    }
    verdict = derive(bundle)
    claim_ladder = _derive_approval_claim_ladder(verdict, controller.get("approval_reference"))
    return {
        "schema_version": "verdict-artifact@1.0", "created_at": bundle.get("executed_at"), "source_bundle": bundle,
        "bindings": {
            "charter_sha256": _sha256_canonical(controller.get("contract_snapshot")), "policy_sha256": normalized,
            "execution_evidence_sha256": _sha256_canonical(execution_core), "evidence_package_sha256": _sha256_canonical(bundle),
            "verifier_build_sha256": verifier_build_sha256,
        },
        "decision": {
            "verdict": verdict, "claim_ladder": claim_ladder, "reason_codes": _verdict_reason_codes(bundle),
            "evidence_pointers": ["/outcome", "/claim_ladder", "/required_evidence", "/controller_evidence", "/trace_events"],
        },
        "signature": {"scheme": "embedded-evidence-package-ed25519", "signer_key_id": bundle.get("signer_key_id"), "value": bundle.get("signature")},
    }


def verify_verdict_artifact_v1(artifact: dict[str, Any], trusted_key: str, verifier_build_sha256: str,
                               approval_key: str | None = None) -> tuple[bool, str | None]:
    """Spiegel zu verifyVerdictArtifactV1() in verify.ts: Quell-Bundle muss gegen trusted_key pruefbar
    sein (non_verified_outcome:* ist erlaubt), epistemic_gate (Pflicht @2.3) bindet, und die vorgelegte
    Akte muss byte-gleich zur neu abgeleiteten sein."""
    if artifact.get("schema_version") != "verdict-artifact@1.0":
        return False, "unsupported_verdict_schema"
    source_bundle = artifact.get("source_bundle") or {}
    try:
        expected = build_verdict_artifact_v1(source_bundle, verifier_build_sha256)
    except ValueError as error:
        return False, str(error)
    source_ok, source_reason = verify(source_bundle, trusted_key, approval_key)
    if not source_ok and source_reason not in ("non_verified_outcome:failed", "non_verified_outcome:inconclusive"):
        return False, f"source_bundle_{source_reason or 'verification_failed'}"
    if source_bundle.get("schema_version") in EPISTEMIC_GATE_REQUIRED_SCHEMA_VERSIONS and not source_bundle.get("epistemic_gate"):
        return False, "epistemic_gate_not_attached"
    if source_bundle.get("epistemic_gate"):
        gate_ok, gate_reason = verify_epistemic_gate_binding(source_bundle, trusted_key)
        if not gate_ok:
            return False, f"epistemic_gate_{gate_reason or 'invalid'}"
    if canonical_evidence_bytes(artifact) == canonical_evidence_bytes(expected):
        return True, None
    return False, "verdict_derivation_mismatch"


# 31.10.2026 (identischer Diff wie buildVerifierBindingManifestV1()/verifyVerifierBindingManifestV1()
# in core/mrtb/evidenceBundle.server.ts UND verify.ts -- bei Aenderung dort auch hier nachziehen).
# Schlankes, verifier-freundliches Binding fuer Dritte, die nur dieses eigenstaendige Python-Skript
# haben, keinen Node-/core/-Zugriff. Begruendung jedes Feldes siehe dortiger ausfuehrlicherer
# Kommentar (RFC3161 statt selbst behauptetem Zeitstempel, echter CI-Hash statt Pointer-String auf
# validation_reference).
def build_verifier_binding_manifest_v1(bundle: dict[str, Any]) -> dict[str, Any]:
    if bundle.get("schema_version") not in DEVTASK_V2_SCHEMA_VERSIONS or not bundle.get("controller_evidence"):
        raise ValueError("unsupported_manifest_source")
    controller = bundle["controller_evidence"]
    base_sha = controller.get("base_commit")
    if not base_sha:
        raise ValueError("missing_base_sha")
    head_sha = (controller.get("repository_state") or {}).get("result_commit")
    if not head_sha:
        raise ValueError("missing_head_sha")
    diff_hash = controller.get("diff_full_sha256")
    if not diff_hash:
        raise ValueError("missing_diff_hash")
    signer_key_id = bundle.get("signer_key_id")
    if not signer_key_id:
        raise ValueError("missing_signer_key_id")
    task_id, attempt_number = controller.get("task_id"), controller.get("attempt_number")
    # Gleiches Find-erstes-Match-Muster wie derive()/event() oben -- ein Trace enthaelt pro
    # (task_id, attempt_number) hoechstens ein ci_result-Event. Anders als event() oben zusaetzlich
    # auf task_id/attempt_number gefiltert, identisch zur TS-Seite -- bewusst strenger als der
    # bestehende event()-Helfer, der dort nie mehrere Tasks im selben Trace unterscheiden musste.
    ci_result = None
    for raw in bundle.get("trace_events") or []:
        parsed = _event_payload(raw, PREFIXES["ci"])
        if parsed is not None and parsed.get("task_id") == task_id and parsed.get("attempt_number") == attempt_number:
            ci_result = parsed
            break
    approval_attestation = bundle.get("approval_attestation")
    return {
        "schema_version": "verifier-binding-manifest@1.0",
        "bundle_id": bundle.get("bundle_id"),
        "task_id": task_id,
        "attempt_number": attempt_number,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "diff_hash": diff_hash,
        "test_result_hash": _sha256_canonical(ci_result) if ci_result is not None else None,
        "approval_event_hash": _sha256_canonical(approval_attestation) if approval_attestation else None,
        "repo_state_timestamp": bundle.get("rfc3161_timestamp"),
        "evidence_package_sha256": _sha256_canonical(bundle),
        "signature": {"scheme": "embedded-evidence-package-ed25519", "signer_key_id": signer_key_id, "value": bundle.get("signature")},
    }


def verify_verifier_binding_manifest_v1(manifest: dict[str, Any], bundle: dict[str, Any], trusted_key: str,
                                         approval_key: str | None = None) -> tuple[bool, str | None]:
    """trusted_key ist hier Pflicht (kein Keystore-Fallback wie im core-Pendant, identisches
    Verhalten zu verify() oben). Prueft zusaetzlich zur Herleitung jeden der drei Dritten-pruefbaren
    Anker selbst (Bundle-Signatur, Freigabe-Signatur unabhaengig von approval_attestation_required,
    RFC3161-TSA-Kette) -- identischer Grund wie im core-/TS-Pendant."""
    try:
        expected = build_verifier_binding_manifest_v1(bundle)
    except ValueError as error:
        return False, str(error)
    if canonical_evidence_bytes(manifest) != canonical_evidence_bytes(expected):
        return False, "manifest_derivation_mismatch"

    bundle_ok, bundle_reason = verify(bundle, trusted_key, approval_key)
    if not bundle_ok and bundle_reason not in ("non_verified_outcome:failed", "non_verified_outcome:inconclusive"):
        return False, f"source_bundle_{bundle_reason or 'verification_failed'}"

    attestation = bundle.get("approval_attestation")
    if attestation:
        if not approval_key:
            return False, "missing_approval_trust_anchor"
        normalized_approval_key = normalize_pem(approval_key)
        # 22.12.2026 (eigener Fund, Parity zum verify()-Pfad oben, s. dortiger Kommentar).
        if attestation.get("schema_version") != "approval-attestation@1.0":
            return False, "approval_schema_mismatch"
        attestation_public_key = attestation.get("public_key")
        # 09.12.2026 (A-075/A-078-Nachtrag, externer Kritiker): DER-Byte-Vergleich statt PEM-Text/
        # Hash-Text-Vergleich, s. Kommentar bei same_key_material()/_canonical_key_body_for_hash() oben.
        if not isinstance(attestation_public_key, str) or not same_key_material(attestation_public_key, normalized_approval_key) or attestation.get("signer_key_id") != key_id(normalized_approval_key):
            return False, "untrusted_approval_signer"
        # 21.12.2026 (eigener Fund, Rundumschlag -- identische Luecke wie in verify() oben, hier
        # separat geprueft, weil diese Funktion approval_attestation unconditional prueft, nicht
        # nur bei approval_attestation_required): Approval-Signer darf nicht derselbe Key wie der
        # Bundle-Signer selbst sein.
        if same_key_material(attestation_public_key, bundle.get("public_key")):
            return False, "approval_signer_not_independent"
        approval_payload = {key: value for key, value in attestation.items() if key not in ("signature", "public_key", "signer_key_id")}
        # 22.12.2026 (externer Kritiker, Anschlussfrage zum A-078-Strang -- Parity zu verify.ts/zum
        # verify()-Pfad oben, s. Kommentar bei _is_valid_approved_at_format()): nur Format/Kalender.
        if not _is_valid_approved_at_format(approval_payload.get("approved_at")):
            return False, "approval_timestamp_implausible"
        if not openssl_verify(approval_key, compact(approval_payload), str(attestation.get("signature", ""))):
            return False, "invalid_approval_signature"
        # 22.12.2026 (externer Kritiker, Anschlussfrage zum A-078-Strang -- identischer Fix wie im
        # verify()-Pfad oben, s. dortiger Kommentar): decision != "approved" lehnt ab.
        # 24.12.2026 (externer Kritiker, Anschlussfrage -- identischer Fix wie im verify()-Pfad
        # oben, s. dortiger Kommentar): "decision" in ... statt .get(...) is not None, sonst
        # laesst explizites decision:null wie ein fehlendes Feld durch.
        if "decision" in approval_payload:
            if approval_payload["decision"] != "approved":
                return False, "approval_rejected"
        elif not _is_frozen_demo_pr_38_approval_attestation(
            attestation.get("signature"), approval_payload.get("bundle_sha256")
        ):
            return False, "approval_decision_missing"

    timestamp = bundle.get("rfc3161_timestamp")
    if timestamp:
        binding_ok, binding_reason = verify_rfc3161_binding(bundle)
        if not binding_ok:
            return False, f"rfc3161_{binding_reason or 'invalid'}"
        chain_ok, chain_reason = verify_rfc3161_tsa_chain(timestamp)
        if not chain_ok:
            return False, f"rfc3161_tsa_{chain_reason or 'invalid'}"

    # A-016 (15.11.2026, spec/webauthn-approval-assertion@1.0.md G3): fehlendes Feld bleibt
    # folgenlos (reiner Token-Pfad); vorhandenes aber kryptographisch ungueltiges Feld ist ein
    # Gesamt-Fail, bewusst konsistent mit approval_attestation/rfc3161_timestamp oben.
    controller_evidence = bundle.get("controller_evidence") or {}
    webauthn_assertion = controller_evidence.get("webauthn_approval_assertion")
    if webauthn_assertion:
        webauthn_ok, webauthn_reason = verify_webauthn_approval_assertion_v1(webauthn_assertion)
        if not webauthn_ok:
            return False, webauthn_reason or "invalid_webauthn_assertion"

    return True, None


# 31.10.2026 (identischer Diff wie runManifestSubcommand() in verify.ts -- bei Aenderung dort auch
# hier nachziehen): eigenes Subcommand statt eines weiteren schema-Zweigs im Haupt-main() unten --
# VerifierBindingManifestV1 ist bewusst kompakt (kein eingebettetes source_bundle), braucht also
# IMMER zwei Dateien (Manifest + das Bundle, gegen das es nachgerechnet wird), passt deshalb nicht
# in das bestehende "eine Bundle-Datei als erstes Argument"-Modell. Anders als die TS-Seite: kein
# automatischer Trust-Anchor-Netzwerkabruf (crossCheckTrustAnchor() existiert nur in verify.ts) --
# trusted_key ist hier Pflichtargument, identisch zum bestehenden Pflicht-Argument im
# Haupt-main()-Pfad unten, keine neue, dort nicht vorhandene Faehigkeit vorgetaeuscht.
def _run_manifest_subcommand(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="verify.py manifest", description="Verify a compact VerifierBindingManifestV1 against its source bundle")
    parser.add_argument("manifest")
    parser.add_argument("bundle")
    parser.add_argument("trusted_key")
    parser.add_argument("approval_key", nargs="?")
    args = parser.parse_args(argv)
    with open(args.manifest, encoding="utf-8") as handle:
        manifest = json.load(handle)
    if manifest.get("schema_version") != "verifier-binding-manifest@1.0":
        print(f"Manifest verification failed: unsupported_manifest_schema ({manifest.get('schema_version')})", file=sys.stderr)
        return 2
    with open(args.bundle, encoding="utf-8") as handle:
        bundle = json.load(handle)
    with open(args.trusted_key, encoding="utf-8") as handle:
        trusted_key = handle.read()
    if refuses_example_evidence_key_as_trust_anchor(trusted_key):
        print("refusing: the pinned trust anchor is the published example_evidence key (purpose=example_evidence in the trust anchor registry) -- it never signs real evidence and cannot serve as a trust anchor.", file=sys.stderr)
        return 9
    approval_key = None
    if args.approval_key:
        with open(args.approval_key, encoding="utf-8") as handle:
            approval_key = handle.read()
    ok, reason = verify_verifier_binding_manifest_v1(manifest, bundle, trusted_key, approval_key)
    if not ok:
        print(f"Manifest verification failed: {reason}", file=sys.stderr)
        return 2
    print(f"Verifier binding manifest for bundle {manifest.get('bundle_id')} "
          f"(task {manifest.get('task_id')}, attempt {manifest.get('attempt_number')}) verified.")
    print(f"  base_sha={manifest.get('base_sha')}")
    print(f"  head_sha={manifest.get('head_sha')}")
    print(f"  diff_hash={manifest.get('diff_hash')}")
    print(f"  test_result_hash={manifest.get('test_result_hash') or '(kein CI-Ergebnis in diesem Bundle)'}")
    print(f"  approval_event_hash={manifest.get('approval_event_hash') or '(keine Freigabe in diesem Bundle)'}")
    timestamp = manifest.get("repo_state_timestamp")
    if timestamp:
        print(f"  repo_state_timestamp={timestamp.get('gen_time')} ({timestamp.get('tsa_url')})")
    else:
        print("  repo_state_timestamp=(kein RFC3161-Zeitstempel angehaengt)")
    return 0


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "manifest":
        return _run_manifest_subcommand(sys.argv[2:])
    parser = argparse.ArgumentParser(description="Independent Python verifier for ALEX dev-task Evidence Packages")
    parser.add_argument("bundle")
    # 06.11.2026 (Issue #9, Parity zu main() in verify.ts: `process.argv[3] ? readFileSync(...) :
    # undefined`): trusted_key ist jetzt optional -- `python verify.py bundle.json` allein muss ein
    # V1-/memory.*-Bundle ohne Trust-Anchor-Pinning genauso verifizieren wie `node dist/verify.js
    # bundle.json`. Die 5 Hilfsartefakt-Schemas unten (agent-passport-card etc.) verlangen trusted_key
    # weiterhin explizit -- deren eigene Verifier haben nie einen ungepinnten Modus gehabt.
    parser.add_argument("trusted_key", nargs="?")
    parser.add_argument("approval_key", nargs="?")
    parser.add_argument("--policy", help="Pfad zu einer Proof-Policy-Datei (spec/policies/*.json) -- optionales Gate nach erfolgreicher Verifikation.")
    # 26.11.2026 (A-043): identisches Muster wie trusted_key/approval_key -- lokale PEM-Datei, kein
    # Netzwerkabruf. purpose=example_evidence in trust_anchor_registry.keys[].
    parser.add_argument("--example-evidence-key", help="Pfad zum oeffentlichen Schluessel des example_evidence-Trust-Ankers (purpose=example_evidence in trust_anchor_registry.keys[]) -- klassifiziert ein damit signiertes Bundle als example_evidence_only statt untrusted_signer, aendert nie das Haupt-Pinning gegen trusted_key.")
    # 15.12.2026 (externer Kritiker -- Parity-Fund zu argv[5..8] in main() von verify.ts): im
    # Unterschied zu --example-evidence-key ist dies KEINE rein informative Zusatzpruefung -- ein
    # vorhandenes --validation-attestation/--reviewer-attestation, das nicht gegen den jeweils
    # gepinnten Schluessel verifiziert, kippt das Hauptverdikt (exit 3/4), identisch zu verify.ts.
    parser.add_argument("--validation-attestation", help="Pfad zu einer validation-attestation@1.0-JSON-Datei (ValidationAttestationV1) -- hebt den nachgewiesenen Claim-Ladder auf L2, wenn sie gegen --validation-evidence-key verifiziert.")
    parser.add_argument("--validation-evidence-key", help="Pfad zum oeffentlichen Schluessel des independent_evidence_runner-Trust-Ankers, gegen den --validation-attestation gepinnt wird.")
    parser.add_argument("--reviewer-attestation", help="Pfad zu einer reviewer-attestation@1.0-JSON-Datei (ReviewerAttestationV1) -- nur wirksam zusammen mit --validation-attestation, hebt den Claim-Ladder auf L3.")
    parser.add_argument("--reviewer-key", help="Pfad zum oeffentlichen Schluessel des Reviewer-Trust-Ankers, gegen den --reviewer-attestation gepinnt wird.")
    args = parser.parse_args()
    try:
        with open(args.bundle, encoding="utf-8") as handle:
            bundle = json.load(handle)
        trusted = None
        if args.trusted_key:
            with open(args.trusted_key, encoding="utf-8") as handle:
                trusted = handle.read()
        if refuses_example_evidence_key_as_trust_anchor(trusted):
            print("refusing: the pinned trust anchor is the published example_evidence key (purpose=example_evidence in the trust anchor registry) -- it never signs real evidence and cannot serve as a trust anchor.", file=sys.stderr)
            return 9
        example_evidence_key = None
        if args.example_evidence_key:
            with open(args.example_evidence_key, encoding="utf-8") as handle:
                example_evidence_key = handle.read()
        # CLI-Dispatch nach schema_version (Spiegel zu main() in verify.ts): Hilfsartefakte laufen
        # ueber ihren eigenen Verifier, Evidence-Bundles fallen in den verify()-Pfad unten.
        schema = bundle.get("schema_version")
        if schema in ("agent-passport-card@1.0", "agent-passport-history@1.0", "challenge-response@1.0",
                      "php-exposure-evidence@1.0", "verdict-artifact@1.0") and trusted is None:
            print(f"ERROR: trusted_key is required to verify schema {schema}", file=sys.stderr)
            return 2
        if schema == "agent-passport-card@1.0":
            ok, reason = verify_agent_passport_card_v1(bundle, trusted)
            if ok:
                print(f"Agent passport card {bundle.get('identity_line_id')} for receipt {bundle.get('receipt_id')} verified offline.")
                return 0
            print(f"Agent passport card verification failed: {reason}", file=sys.stderr)
            return 2
        if schema == "agent-passport-history@1.0":
            ok, reason = verify_agent_passport_history_v1(bundle, trusted)
            if ok:
                count = len(bundle.get("entries") or [])
                print(f"Agent passport history {bundle.get('identity_line_id')} verified offline. {count} entr{'y' if count == 1 else 'ies'}.")
                return 0
            print(f"Agent passport history verification failed: {reason}", file=sys.stderr)
            return 2
        if schema == "challenge-response@1.0":
            ok, reason = verify_challenge_response_artifact_v1(bundle, trusted)
            if ok:
                print(f"Challenge response {bundle.get('challenge_id')} ({bundle.get('outcome')}) verified offline.")
                return 0
            print(f"Challenge response verification failed: {reason}", file=sys.stderr)
            return 2
        if schema == "php-exposure-evidence@1.0":
            ok, reason = verify_php_exposure_evidence_artifact_v1(bundle, trusted)
            if ok:
                assessment = bundle.get("assessment") or {}
                print(f"PHP exposure evidence verified offline. Verdict: {assessment.get('verdict')}.")
                return 0
            print(f"PHP exposure evidence verification failed: {reason}", file=sys.stderr)
            return 2
        if schema == "verdict-artifact@1.0":
            approval_pem = None
            if args.approval_key:
                with open(args.approval_key, encoding="utf-8") as handle:
                    approval_pem = handle.read()
            with open(__file__, "rb") as handle:  # eigener Verifier-Build-Hash (wie verify.ts)
                own_build = "sha256:" + sha256_bytes(handle.read())
            ok, reason = verify_verdict_artifact_v1(bundle, trusted, own_build, approval_pem)
            if ok:
                print("Verdict artifact verified offline against this verifier build.")
                return 0
            print(f"Verdict artifact verification failed: {reason}", file=sys.stderr)
            return 2
        approval = None
        if args.approval_key:
            with open(args.approval_key, encoding="utf-8") as handle:
                approval = handle.read()
        # Same lightweight env-var pinning as getObserverSigningPublicKey() in alex-core's server
        # adapter and main() in verify.ts -- alex-core does not generate/rotate this key itself.
        observer_key = os.environ.get("OBSERVER_SIGNING_PUBLIC_KEY_PEM")
        ok, reason = verify(bundle, trusted, approval, example_evidence_key, observer_key)
        # 07.11.2026 (externe Kritik, AWM-Sketch-Review): ohne trusted_key prueft der
        # Legacy-/Nicht-V2-Pfad die Signatur NUR gegen den im Bundle selbst eingebetteten
        # public_key -- wer sein eigenes Keypair erzeugt, ein Event aendert und das Bundle
        # komplett neu signiert, bekaeme sonst VERIFIED ausgegeben, obwohl niemand Fremdes den
        # Signierschluessel bestaetigt hat. Identisch zu main() in verify.ts.
        if ok and trusted is None and bundle.get("schema_version") not in DEVTASK_V2_SCHEMA_VERSIONS:
            print("SELF-CONSISTENT ONLY -- no trust anchor. Signature matches the public_key "
                  "embedded IN THIS BUNDLE, which proves nothing about who actually signed it "
                  "(anyone can generate a keypair, edit an event, and re-sign). Pass a "
                  "trusted-key.pem (the current key from "
                  "https://alexproof.de/.well-known/alex-pubkey.json) as the second argument "
                  "to verify the signer.")
            return 7
        print("VERIFIED" if ok else f"REJECTED: {reason}")
        if not ok:
            return 2
        # 27.11.2026 (Mirror-Sync-Nachtrag zu A-043/Exit-7): exit 7 ist in diesem oeffentlichen CLI
        # bereits fuer den SELF-CONSISTENT-ONLY-Pfad (kein trusted_key) belegt (siehe oben) -- hier
        # exit 8, damit stderr nicht das einzige Unterscheidungsmerkmal fuer example_evidence_only
        # bleibt (Parity-Absicht wie im privaten _verifier.py, dort frei exit 7).
        exit_code = 0
        if reason == "verified:example_evidence_only":
            exit_code = 8
            print("WARNUNG: EXAMPLE EVIDENCE ONLY -- signiert mit dem dedizierten example_evidence-Trust-Anchor-Key (oeffentliche Demo-/Beispiel-Bundles), NICHT mit dem echten evidence_package-Key. Keine echte Evidence.", file=sys.stderr)
        checks = {"signature": "ok", "hash_chain": "ok"}
        # 15.12.2026 (externer Kritiker -- Parity-Fund zu argv[5..8] in main() von verify.ts):
        # identische Platzierung VOR den uebrigen Zusatzpruefungen -- ein Fehlschlag hier kippt das
        # Hauptverdikt (exit 3/4), bevor rfc3161/webauthn/governance ueberhaupt gelaufen sind.
        if args.validation_attestation:
            with open(args.validation_attestation, "rb") as handle:
                validation_bytes = handle.read()
            validation = json.loads(validation_bytes.decode("utf-8"))
            evidence_key = ""
            if args.validation_evidence_key:
                with open(args.validation_evidence_key, encoding="utf-8") as handle:
                    evidence_key = handle.read()
            expected_commit = ((bundle.get("controller_evidence") or {}).get("repository_state") or {}).get("result_commit", "")
            validation_ok, validation_reason = verify_validation_attestation(validation, evidence_key, expected_commit, trusted, approval)
            if not validation_ok:
                print(f"Validation verification failed: {validation_reason}", file=sys.stderr)
                return 3
            if args.reviewer_attestation:
                with open(args.bundle, "rb") as handle:
                    bundle_file_bytes = handle.read()
                with open(args.reviewer_attestation, encoding="utf-8") as handle:
                    review = json.load(handle)
                reviewer_key = ""
                if args.reviewer_key:
                    with open(args.reviewer_key, encoding="utf-8") as handle:
                        reviewer_key = handle.read()
                review_ok, review_reason = verify_reviewer_attestation(
                    review, reviewer_key, bundle_file_bytes, validation_bytes, validation.get("public_key", ""),
                    validation.get("completed_at", ""), trusted, approval,
                )
                if not review_ok:
                    print(f"Reviewer verification failed: {review_reason}", file=sys.stderr)
                    return 4
                print("   independent validation + reviewer signature verified (Claim-Ladder=L3)")
                checks["independent_reviewer"] = "ok"
            else:
                print("   independent validation verified; reviewer signature missing (Claim-Ladder remains L2)")
                checks["independent_reviewer"] = "validation_only"
        timestamp = bundle.get("rfc3161_timestamp")
        if isinstance(timestamp, dict):
            binding_ok, binding_reason = verify_rfc3161_binding(bundle)
            checks["rfc3161_binding"] = "ok" if binding_ok else (binding_reason or "failed")
            if binding_ok:
                chain_ok, chain_reason = verify_rfc3161_tsa_chain(timestamp)
                checks["rfc3161_chain"] = "ok" if chain_ok else (chain_reason or "failed")
        else:
            checks["rfc3161_binding"] = "not_applicable_no_timestamp"
        # A-016 (15.11.2026, spec/webauthn-approval-assertion@1.0.md): optionale Zusatzbeweisschicht
        # wie rfc3161_timestamp, kein Pflichtfeld -- Warnung statt Gesamt-Fail im Default-Pfad,
        # identisches Pendant zum TS-Block in main() (verify.ts). Innerhalb von
        # verify_verifier_binding_manifest_v1() bleibt es dagegen Gesamt-Fail, siehe dort.
        webauthn_assertion = (bundle.get("controller_evidence") or {}).get("webauthn_approval_assertion")
        if webauthn_assertion:
            webauthn_ok, webauthn_reason = verify_webauthn_approval_assertion_v1(webauthn_assertion)
            checks["webauthn_assertion"] = "ok" if webauthn_ok else (webauthn_reason or "failed")
        else:
            checks["webauthn_assertion"] = "not_applicable_no_webauthn_assertion"
        # 29.11.2026 (A-043-Nachtrag 2, externer Kritiker -- echter Fund, Parity zu verify.ts):
        # stdout-JSON hatte kein eigenes Feld fuer die Klassifikation -- wer nur stdout parst (nicht
        # stderr/Exit-Code), sah example_evidence_only und echtes verified identisch. "reason" ist
        # hier "verified"/"verified:example_evidence_only", daher der Split.
        classification = reason.split(":", 1)[1] if ":" in reason else None
        print(json.dumps({"classification": classification, "checks": checks}, indent=2))
        if args.policy:
            with open(args.policy, encoding="utf-8") as handle:
                policy = json.load(handle)
            verifier_checks = {**checks, "policy_kernel_witness": "not_checked_offline"}
            evaluation = evaluate_proof_policy(policy, bundle, bundle.get("claim_ladder", ""), verifier_checks)
            if evaluation["allowed"]:
                print(f"PROOF POLICY '{evaluation['policy_id']}' SATISFIED -- gated action '{evaluation['gates_action']}' allowed.")
            else:
                print(f"PROOF POLICY '{evaluation['policy_id']}' BLOCKED -- gated action '{evaluation['gates_action']}' denied. "
                      f"Missing: {', '.join(evaluation['blocked_by'])}")
                return 6
        return exit_code
    except (OSError, json.JSONDecodeError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
