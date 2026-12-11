"""Detached Ed25519 bundle attestations with encrypted private keys and pinned trust."""
import base64
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .inventory import canonical, inventory, json_pairs
from .store import utcnow


def read_bounded(path, limit=65536):
    with Path(path).open("rb") as stream: data = stream.read(limit + 1)
    if len(data) > limit: raise ValueError("Signature/key input exceeds byte budget")
    return data


def write_exclusive(path, data, mode=0o600):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
    with os.fdopen(fd, "wb") as stream: stream.write(data)


def key_id(public):
    return hashlib.sha256(public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).hexdigest()


def require_signable(bundle):
    omitted = {"inspection-limit", "path-escape", "archive-unreadable", "special-file"}
    if not bundle["files"] or any(i["rule"] in omitted for i in bundle["issues"]):
        raise ValueError("Cannot attest an incomplete or unsafe inventory whose contents are not fully hashed")


def generate_keys(private_path, public_path, password):
    private_path, public_path = Path(private_path), Path(public_path)
    if private_path.resolve() == public_path.resolve() or private_path.exists() or public_path.exists(): raise ValueError("Key outputs must be distinct new files")
    if not isinstance(password, bytes) or len(password) < 16: raise ValueError("An encryption password of at least 16 bytes is required")
    private = Ed25519PrivateKey.generate()
    private_data = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(password))
    public = private.public_key()
    public_data = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    write_exclusive(private_path, private_data)
    try: write_exclusive(public_path, public_data, 0o644)
    except Exception:
        # Roll back only the private file this call created, never an existing key.
        private_path.unlink()
        raise
    return {"algorithm": "Ed25519", "key_id": key_id(public), "private_key": str(private_path.resolve()), "public_key": str(public_path.resolve()), "private_key_encrypted": True}


def sign_bundle(target, private_path, password, expires, output):
    root = Path(target).resolve(strict=True)
    if root.is_dir() and (Path(output).resolve().is_relative_to(root) or Path(private_path).resolve().is_relative_to(root)):
        raise ValueError("Detached signature and private key must be stored outside the signed bundle")
    private = serialization.load_pem_private_key(read_bounded(private_path), password=password)
    if not isinstance(private, Ed25519PrivateKey): raise ValueError("An Ed25519 private key is required")
    expiry = datetime.fromisoformat(expires)
    if expiry.tzinfo is None or expiry <= datetime.now(timezone.utc): raise ValueError("Future timezone-aware signature expiry required")
    bundle = inventory(target)
    require_signable(bundle)
    payload = {"type": "agentic-skill-bundle", "version": 1, "algorithm": "Ed25519", "key_id": key_id(private.public_key()), "sha256": bundle["sha256"], "blake3": bundle["blake3"], "issued": utcnow(), "expires": expiry.astimezone(timezone.utc).isoformat()}
    record = {"payload": payload, "signature": base64.b64encode(private.sign(canonical(payload))).decode()}
    write_exclusive(output, canonical(record), 0o644)
    return {"path": str(Path(output).resolve()), **payload}


def verify_signature(digest, blake3_digest, signature_path, public_path, trusted_key_id):
    if not isinstance(trusted_key_id, str) or len(trusted_key_id) != 64 or any(c not in "0123456789abcdef" for c in trusted_key_id):
        raise ValueError("An independently trusted public-key fingerprint is required")
    public = serialization.load_pem_public_key(read_bounded(public_path))
    if not isinstance(public, Ed25519PublicKey): raise ValueError("An Ed25519 public key is required")
    identity = key_id(public)
    if not secrets.compare_digest(identity, trusted_key_id): raise ValueError("Public key differs from the trusted fingerprint")
    record = json.loads(read_bounded(signature_path), object_pairs_hook=json_pairs)
    if set(record) != {"payload", "signature"} or not isinstance(record["payload"], dict): raise ValueError("Invalid detached signature envelope")
    payload = record["payload"]
    if set(payload) != {"type", "version", "algorithm", "key_id", "sha256", "blake3", "issued", "expires"} or payload["type"] != "agentic-skill-bundle" or payload["version"] != 1 or payload["algorithm"] != "Ed25519":
        raise ValueError("Unsupported bundle signature format")
    try:
        signature = base64.b64decode(record["signature"], validate=True)
        public.verify(signature, canonical(payload))
    except (InvalidSignature, ValueError, TypeError) as exc: raise ValueError("Detached signature verification failed") from exc
    if payload["key_id"] != identity or payload["sha256"] != digest or payload["blake3"] != blake3_digest:
        raise ValueError("Signed bundle identity differs from inspected content")
    issued, expiry = datetime.fromisoformat(payload["issued"]), datetime.fromisoformat(payload["expires"])
    now = datetime.now(timezone.utc)
    if issued.tzinfo is None or expiry.tzinfo is None or not issued <= now < expiry or expiry <= issued:
        raise ValueError("Signature is expired or has an invalid validity interval")
    return {"status": "verified", "algorithm": "Ed25519", "key_id": identity, "sha256": digest, "issued": payload["issued"], "expires": payload["expires"]}


def verify_bundle(target, signature_path, public_path, trusted_key_id):
    bundle = inventory(target)
    require_signable(bundle)
    return verify_signature(bundle["sha256"], bundle["blake3"], signature_path, public_path, trusted_key_id)
