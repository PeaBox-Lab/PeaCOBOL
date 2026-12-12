from __future__ import annotations

import base64
import hashlib
import gzip
import hmac
import json
import os
import re
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .core import _safe_files


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sbom(root: Path) -> dict[str, Any]:
    root = root.resolve()
    pyproject = root / "pyproject.toml"
    files = []
    for path in _safe_files(root):
        rel = path.relative_to(root).as_posix()
        files.append({"path": rel, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "bytes": path.stat().st_size})
    components = [{"type": "file", "name": item["path"], "version": "sha256:" + item["sha256"], "hashes": [{"alg": "SHA-256", "content": item["sha256"]}], "properties": [{"name": "peacobol:bytes", "value": str(item["bytes"])}]} for item in files]
    serial_seed = root.name + ":" + ",".join(item["sha256"] for item in files)
    serial = hashlib.sha256(serial_seed.encode("utf-8")).hexdigest()[:32]
    serial = f"{serial[:8]}-{serial[8:12]}-{serial[12:16]}-{serial[16:20]}-{serial[20:32]}"
    payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:" + serial,
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "peacobol", "version": _version(pyproject)}, "properties": [{"name": "peacobol:file-count", "value": str(len(files))}]},
        "components": components,
    }
    payload["bom_hash"] = hashlib.sha256(_canonical(payload)).hexdigest()
    return payload


def _version(pyproject: Path) -> str:
    """Report the target project's version.

    PeaCOBOL's own pyproject declares a dynamic version, so when the
    target is this project the version is read from the package's
    single source of truth instead.
    """
    if not pyproject.exists():
        return "unknown"
    text = pyproject.read_text(encoding="utf-8")
    match = re.search(r'^\s*version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if match:
        return match.group(1)
    if 'name = "peacobol"' in text:
        try:
            from ._version import __version__ as package_version
            return package_version
        except Exception:
            pass
    return "unknown"


def attest(subject: Path, predicate_type: str = "https://slsa.dev/provenance/v1") -> dict[str, Any]:
    subject = subject.resolve()
    if subject.is_symlink() or not subject.is_file():
        raise FileNotFoundError(f"Attestation subject not found: {subject}")
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": subject.name, "digest": {"sha256": hashlib.sha256(subject.read_bytes()).hexdigest()}}],
        "predicateType": predicate_type,
        "predicate": {
            "builder": {"id": "peacobol-local"},
            "buildType": "peacobol/offline",
            "invocation": {"networkAccess": False},
            "buildDefinition": {
                "buildType": "peacobol/offline",
                "externalParameters": {},
                "resolvedDependencies": [{"uri": f"file://{subject.name}", "digest": {"sha256": hashlib.sha256(subject.read_bytes()).hexdigest()}}],
            },
            "runDetails": {"builder": {"id": "peacobol-local"}, "metadata": {"invocationId": hashlib.sha256(subject.read_bytes()).hexdigest()}},
        },
    }
    key = os.environ.get("PEACOBOL_ATTESTATION_KEY")
    envelope = {"schema": "peacobol-attestation-1", "statement": statement, "signature": None, "signature_algorithm": None}
    if key:
        if len(key.encode("utf-8")) < 32:
            raise ValueError("PEACOBOL_ATTESTATION_KEY must contain at least 32 bytes")
        envelope["signature"] = hmac.new(key.encode("utf-8"), _canonical(statement), hashlib.sha256).hexdigest()
        envelope["signature_algorithm"] = "HMAC-SHA256"
    envelope["attestation_hash"] = hashlib.sha256(_canonical(envelope)).hexdigest()
    return envelope


def verify_attestation(envelope: dict[str, Any]) -> dict[str, Any]:
    signature = envelope.get("signature"); algorithm = envelope.get("signature_algorithm"); key = os.environ.get("PEACOBOL_ATTESTATION_KEY")
    if not signature:
        return {"ok": False, "signed": False, "error": "Attestation is unsigned"}
    if algorithm != "HMAC-SHA256" or not key or len(key.encode("utf-8")) < 32:
        return {"ok": False, "signed": True, "error": "Matching strong HMAC verification key is unavailable"}
    expected = hmac.new(key.encode("utf-8"), _canonical(envelope["statement"]), hashlib.sha256).hexdigest()
    return {"ok": hmac.compare_digest(signature, expected), "signed": True, "algorithm": algorithm}


def immutable_export(files: list[Path], output: Path) -> dict[str, Any]:
    if not files:
        raise ValueError("At least one evidence file is required")
    output = Path(os.path.abspath(os.fspath(output)))
    resolved = []
    names: set[str] = set()
    for path in files:
        if path.is_symlink() or not path.resolve().is_file():
            raise FileNotFoundError(f"Evidence file not found: {path}")
        path = path.resolve()
        if path.name in names:
            raise ValueError(f"Duplicate evidence filename: {path.name}")
        names.add(path.name); resolved.append(path)
    manifest = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(resolved, key=lambda item: item.name)}
    export_id = hashlib.sha256(_canonical(manifest)).hexdigest()
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(descriptor, "wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w") as archive:
                    for path in sorted(resolved, key=lambda item: item.name):
                        info = archive.gettarinfo(str(path), arcname=f"evidence/{path.name}")
                        info.mtime = 0; info.uid = 0; info.gid = 0; info.uname = ""; info.gname = ""; info.mode = 0o600
                        with path.open("rb") as handle:
                            archive.addfile(info, handle)
                    manifest_bytes = (json.dumps({"export_id": export_id, "files": manifest}, sort_keys=True, indent=2) + "\n").encode("utf-8")
                    info = tarfile.TarInfo("manifest.json"); info.size = len(manifest_bytes); info.mtime = 0; info.uid = 0; info.gid = 0; info.mode = 0o600
                    import io
                    archive.addfile(info, io.BytesIO(manifest_bytes))
    except Exception:
        output.unlink(missing_ok=True)
        raise
    return {"schema": "peacobol-immutable-export-1", "output": output.name, "export_id": export_id, "sha256": hashlib.sha256(output.read_bytes()).hexdigest(), "files": manifest}


def _release_statement(export: dict[str, Any], output: Path, release_name: str) -> dict[str, Any]:
    """In-toto statement over an immutable export, with SLSA-style provenance.

    The legacy predicate keys (export_id, releaseName, buildType,
    invocation) are retained; buildDefinition/runDetails carry the
    resolved evidence dependencies and a deterministic invocation id
    (the export id), so the statement stays reproducible.
    """
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": export["output"], "digest": {"sha256": hashlib.sha256(output.read_bytes()).hexdigest()}}],
        "predicateType": "https://peacobol.local/release/v1",
        "predicate": {
            "export_id": export["export_id"],
            "releaseName": release_name,
            "buildType": "peacobol/offline",
            "invocation": {"networkAccess": False},
            "buildDefinition": {
                "buildType": "peacobol/offline",
                "externalParameters": {"releaseName": release_name},
                "resolvedDependencies": [{"uri": f"evidence/{name}", "digest": {"sha256": digest}} for name, digest in sorted(export["files"].items())],
            },
            "runDetails": {"builder": {"id": "peacobol-local"}, "metadata": {"invocationId": export["export_id"]}},
        },
    }


def sign_release(files: list[Path], output: Path, release_name: str) -> dict[str, Any]:
    """Create an immutable export and an HMAC-signed release attestation.

    Combines the existing offline archive with a signed in-toto statement
    over the export ID. Requires PEACOBOL_ATTESTATION_KEY (>= 32 bytes).
    """
    if not release_name or any(char.isspace() for char in release_name):
        raise ValueError("Release name must be non-empty without whitespace")
    export = immutable_export(files, output)
    statement = _release_statement(export, output, release_name)
    key = os.environ.get("PEACOBOL_ATTESTATION_KEY")
    if not key or len(key.encode("utf-8")) < 32:
        raise ValueError("PEACOBOL_ATTESTATION_KEY must contain at least 32 bytes to sign a release")
    envelope: dict[str, Any] = {"schema": "peacobol-release-1", "release": release_name, "statement": statement}
    envelope["signature"] = hmac.new(key.encode("utf-8"), _canonical(statement), hashlib.sha256).hexdigest()
    envelope["signature_algorithm"] = "HMAC-SHA256"
    envelope["release_hash"] = hashlib.sha256(_canonical(envelope)).hexdigest()
    return envelope


def _ed25519():
    """Lazy-import the optional Ed25519 backend (peacobol[signing] extra)."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
        return Ed25519PrivateKey, Ed25519PublicKey, serialization, InvalidSignature
    except ImportError as exc:
        raise RuntimeError("Ed25519 signing requires the optional 'signing' extra: pip install peacobol[signing]") from exc

def _public_key_id(public_key) -> str:
    _priv, _pub, serialization, _invalid = _ed25519()
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()[:32]

def generate_signing_keypair() -> tuple[bytes, bytes, str]:
    """Generate an Ed25519 keypair. Returns (private_pem, public_pem, key_id)."""
    Ed25519PrivateKey, _pub, serialization, _invalid = _ed25519()
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public_key = private_key.public_key()
    public_pem = public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return private_pem, public_pem, _public_key_id(public_key)

def _env_pem(prefix: str) -> bytes | None:
    path_value = os.environ.get(f"{prefix}_FILE")
    if path_value:
        path = Path(path_value)
        if path.is_symlink() or not path.is_file():
            raise FileNotFoundError(f"Signing key file not found: {path_value}")
        return path.read_bytes()
    value = os.environ.get(prefix)
    return value.encode("utf-8") if value else None

def _load_private_key():
    Ed25519PrivateKey, _pub, serialization, _invalid = _ed25519()
    pem = _env_pem("PEACOBOL_SIGNING_PRIVATE_KEY")
    if not pem:
        raise ValueError("PEACOBOL_SIGNING_PRIVATE_KEY (or PEACOBOL_SIGNING_PRIVATE_KEY_FILE) is not set")
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Signing private key is not an Ed25519 key")
    return key

def _load_public_key():
    _priv, Ed25519PublicKey, serialization, _invalid = _ed25519()
    pem = _env_pem("PEACOBOL_SIGNING_PUBLIC_KEY")
    if not pem:
        raise ValueError("PEACOBOL_SIGNING_PUBLIC_KEY (or PEACOBOL_SIGNING_PUBLIC_KEY_FILE) is not set")
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Verification key is not an Ed25519 public key")
    return key

def sign_release_ed25519(files: list[Path], output: Path, release_name: str) -> dict[str, Any]:
    """Create an immutable export and an Ed25519-signed release attestation.

    Uses PEACOBOL_SIGNING_PRIVATE_KEY / _FILE (PEM). The envelope carries
    the public key id (SHA-256 of the SPKI DER, truncated) so verifiers
    can pin which key must verify it. Requires peacobol[signing].
    """
    if not release_name or any(char.isspace() for char in release_name):
        raise ValueError("Release name must be non-empty without whitespace")
    _ed25519()
    private_key = _load_private_key()
    export = immutable_export(files, output)
    statement = _release_statement(export, output, release_name)
    envelope: dict[str, Any] = {"schema": "peacobol-release-1", "release": release_name, "statement": statement}
    envelope["signature"] = base64.b64encode(private_key.sign(_canonical(statement))).decode("ascii")
    envelope["signature_algorithm"] = "Ed25519"
    envelope["key_id"] = _public_key_id(private_key.public_key())
    envelope["release_hash"] = hashlib.sha256(_canonical(envelope)).hexdigest()
    return envelope

def validate_sbom(document: Any) -> dict[str, Any]:
    """Validate a CycloneDX 1.4-1.6 document shape and its bom_hash."""
    errors: list[str] = []
    if not isinstance(document, dict):
        return {"ok": False, "errors": ["SBOM must be a JSON object"], "components": 0}
    if document.get("bomFormat") != "CycloneDX":
        errors.append("bomFormat must be CycloneDX")
    if document.get("specVersion") not in ("1.4", "1.5", "1.6"):
        errors.append("specVersion must be one of 1.4, 1.5, 1.6")
    version = document.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        errors.append("version must be a positive integer")
    metadata = document.get("metadata") if isinstance(document.get("metadata"), dict) else {}
    component = metadata.get("component") if isinstance(metadata.get("component"), dict) else {}
    if not isinstance(component.get("type"), str) or not component.get("type"):
        errors.append("metadata.component.type is required")
    if not isinstance(component.get("name"), str) or not component.get("name"):
        errors.append("metadata.component.name is required")
    serial = document.get("serialNumber")
    if serial is not None and not (isinstance(serial, str) and serial.startswith("urn:uuid:")):
        errors.append("serialNumber must be a urn:uuid: when present")
    components = document.get("components")
    if not isinstance(components, list):
        errors.append("components must be a list")
        components = []
    for index, item in enumerate(components):
        if not isinstance(item, dict):
            errors.append(f"components[{index}] must be an object")
            continue
        if not item.get("type") or not item.get("name"):
            errors.append(f"components[{index}] requires type and name")
        hashes = item.get("hashes", [])
        if not isinstance(hashes, list):
            errors.append(f"components[{index}] hashes must be a list")
            continue
        for entry in hashes:
            if not isinstance(entry, dict) or not entry.get("alg") or not entry.get("content"):
                errors.append(f"components[{index}] hashes require alg and content")
            elif str(entry["alg"]).upper() == "SHA-256" and not re.fullmatch(r"[0-9a-fA-F]{64}", str(entry["content"])):
                errors.append(f"components[{index}] SHA-256 content must be 64 hex characters")
    if "bom_hash" in document:
        unsigned = {key: value for key, value in document.items() if key != "bom_hash"}
        if document.get("bom_hash") != hashlib.sha256(_canonical(unsigned)).hexdigest():
            errors.append("bom_hash does not match the document content")
    return {"ok": not errors, "errors": errors, "components": len(components)}


def verify_release(envelope: dict[str, Any], archive: Path) -> dict[str, Any]:
    """Verify a signed release envelope against the actual archive bytes."""
    if not isinstance(envelope, dict) or not envelope.get("signature"):
        return {"ok": False, "error": "Release is unsigned or malformed"}
    if not envelope.get("statement") or "releaseHashing" in envelope["statement"]:
        return {"ok": False, "error": "Envelope contains an unexpected statement shape"}
    archive = Path(archive).resolve()
    if archive.is_symlink() or not archive.is_file():
        return {"ok": False, "error": "Release archive not found"}
    statement = envelope["statement"]
    if envelope.get("signature_algorithm") == "Ed25519":
        try:
            public_key = _load_public_key()
        except Exception as exc:
            return {"ok": False, "signed": True, "error": str(exc)}
        expected_key_id = envelope.get("key_id")
        if expected_key_id and expected_key_id != _public_key_id(public_key):
            return {"ok": False, "signed": True, "error": "Envelope key_id does not match the verification key"}
        _priv, _pub, _ser, InvalidSignature = _ed25519()
        try:
            signature = base64.b64decode(envelope["signature"], validate=True)
        except Exception:
            return {"ok": False, "signed": True, "error": "Release signature is not valid base64"}
        try:
            public_key.verify(signature, _canonical(statement))
        except InvalidSignature:
            return {"ok": False, "signed": True, "error": "Release signature does not verify"}
    else:
        key = os.environ.get("PEACOBOL_ATTESTATION_KEY")
        if not key or len(key.encode("utf-8")) < 32:
            return {"ok": False, "error": "Matching release signing key is unavailable"}
        expected = hmac.new(key.encode("utf-8"), _canonical(statement), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(envelope["signature"], expected):
            return {"ok": False, "signed": True, "error": "Release signature does not verify"}
    subject = statement.get("subject", [{}])[0]
    archive_digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if subject.get("digest", {}).get("sha256") != archive_digest:
        return {"ok": False, "signed": True, "error": "Release archive bytes do not match the signed statement"}
    return {"ok": True, "signed": True, "algorithm": envelope.get("signature_algorithm"), "release": envelope.get("release")}


def retention_plan(directory: Path, days: int, now: datetime | None = None) -> dict[str, Any]:
    directory = directory.resolve()
    if days < 1:
        raise ValueError("Retention days must be positive")
    if not directory.is_dir():
        raise NotADirectoryError("Retention directory not found")
    current = now or datetime.now(timezone.utc)
    candidates = []
    for path in sorted(directory.iterdir()):
        if path.is_symlink() or not path.is_file():
            continue
        age = (current - datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)).days
        if age >= days:
            candidates.append({"file": path.name, "age_days": age, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    return {"schema": "peacobol-retention-plan-1", "mode": "dry-run-only", "retention_days": days, "candidates": candidates, "notice": "No files were deleted."}
