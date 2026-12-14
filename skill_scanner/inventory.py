"""Bounded disk/archive inventory. Untrusted content is never extracted or executed."""
import hashlib
import io
import json
import os
import re
import stat
import tarfile
import tomllib
import unicodedata
import zipfile
from pathlib import Path, PurePosixPath

import blake3
import yaml

MAX_FILE = 4 * 1024 * 1024
PIPFILE_METADATA = "pipfile"
MAX_TOTAL = 64 * 1024 * 1024
MAX_FILES = 4000
MAX_ARCHIVE_DEPTH = 3
MANIFESTS = {"skill.md", "skill.yaml", "skill.yml", "skill.json", "plugin.json", "manifest.json", "manifest.yaml", "manifest.yml", "pyproject.toml", "package.json"}


class ManifestLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ValueError("YAML aliases are unsupported in security manifests")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, (str, int, float, bool)) or key in result:
                raise ValueError("Duplicate or unsupported manifest key")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def json_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise ValueError("Duplicate JSON manifest key")
        result[key] = value
    return result


def sha256_file(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def linklike(path):
    s = path.lstat()
    return path.is_symlink() or bool(getattr(s, "st_file_attributes", 0) & 0x400)


def unsafe_member(name):
    name = name.replace("\\", "/")
    return name.startswith("/") or ":" in name or ".." in PurePosixPath(name).parts


_DEVICE_NAME = re.compile(r"(?:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])", re.IGNORECASE)


class ArchivePaths:
    """Track portable archive names, including implicit parent directories."""

    def __init__(self):
        self.names = {}
        self.explicit = set()

    def accepts(self, name, directory):
        if unsafe_member(name):
            return False
        if directory and name in {".", "./"}:
            return True
        name = name.removeprefix("./")
        parts = name.removesuffix("/").split("/")
        if any(not part or part == "." or part.endswith((".", " "))
               or _DEVICE_NAME.fullmatch(part.split(".")[0].rstrip())
               or any(ord(char) < 32 or char in '<>"|?*' for char in part)
               for part in parts):
            return False
        entries = []
        for index in range(1, len(parts) + 1):
            spelling = "/".join(parts[:index])
            key = unicodedata.normalize("NFC", spelling.casefold())
            is_directory = index < len(parts) or directory
            known = self.names.get(key)
            if known is not None and known != (spelling, is_directory):
                return False
            entries.append((key, (spelling, is_directory)))
        if key in self.explicit:
            return False
        self.explicit.add(key)
        self.names.update(entries)
        return True


def discover(root):
    root = Path(root).resolve(strict=True)
    results = []
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and not linklike(Path(current) / d))
        if any(f.lower() in MANIFESTS - {"package.json", "pyproject.toml", "pipfile"} for f in files):
            results.append(str(Path(current)))
            dirs[:] = []
    return results


def inventory(target):
    original = Path(target).absolute()
    if linklike(original):
        raise ValueError("Bundle root cannot be a symlink or reparse point")
    root = original.resolve(strict=True)
    files, issues, bodies = [], [], {}
    container = None
    seen_files = set()
    total, members_seen = 0, 0

    def inspect_archive(source, prefix="", depth=0):
        nonlocal members_seen
        if depth > MAX_ARCHIVE_DEPTH:
            issue("inspection-limit", prefix, "Nested archive depth exceeds inspection limit")
            return
        try:
            if zipfile.is_zipfile(source):
                with zipfile.ZipFile(source) as archive:
                    seen = ArchivePaths()
                    for m in archive.infolist():
                        members_seen += 1
                        if members_seen > MAX_FILES:
                            issue("inspection-limit", prefix or root.name, "Too many aggregate archive members")
                            break
                        name = m.filename.replace("\\", "/")
                        virtual = prefix + name
                        if stat.S_ISLNK(m.external_attr >> 16) or not seen.accepts(name, m.is_dir()):
                            issue("path-escape", virtual, "Unsafe, linked, nonportable, or colliding archive member rejected")
                            continue
                        if m.is_dir(): continue
                        if m.flag_bits & 1:
                            issue("archive-unreadable", virtual, "Encrypted member cannot be inspected")
                            continue
                        add(virtual, m.file_size, lambda m=m: archive.read(m), depth)
            else:
                if hasattr(source, "seek"): source.seek(0)
                # Streaming iteration prevents eager expansion of the member table.
                kwargs = {"fileobj": source} if hasattr(source, "read") else {"name": str(source)}
                with tarfile.open(mode="r|*", **kwargs) as archive:
                    seen = ArchivePaths()
                    for m in archive:
                        members_seen += 1
                        if members_seen > MAX_FILES:
                            issue("inspection-limit", prefix or root.name, "Too many aggregate archive members")
                            break
                        name = m.name.replace("\\", "/")
                        virtual = prefix + name
                        # Do not stream past a huge compressed member just to reach the next header.
                        if m.size > MAX_FILE or total + m.size > MAX_TOTAL:
                            issue("inspection-limit", virtual, "Archive member exceeds bounded inspection limits")
                            break
                        if not (m.isfile() or m.isdir()) or not seen.accepts(name, m.isdir()):
                            issue("path-escape", virtual, "Unsafe, linked, nonportable, or colliding archive member rejected")
                            continue
                        if m.isdir(): continue
                        add(virtual, m.size, lambda m=m: archive.extractfile(m).read(MAX_FILE + 1), depth)
        except (zipfile.BadZipFile, tarfile.TarError, EOFError, RuntimeError, OSError, ValueError):
            issue("archive-unreadable", prefix or root.name, "Archive is corrupted, unsupported, or unreadable; inspection incomplete")

    def issue(rule, path, detail):
        issues.append({"rule": rule, "path": path, "detail": detail})

    def add(name, size, read, depth=0):
        nonlocal total
        if name in seen_files:
            issue("path-escape", name, "Duplicate virtual file path collides with previously inspected content")
            return
        seen_files.add(name)
        if len(files) >= MAX_FILES or size > MAX_FILE or total + size > MAX_TOTAL:
            issue("inspection-limit", name, "Content exceeds bounded inspection limits; coverage incomplete")
            return
        data = read()
        if len(data) != size:
            raise ValueError("Content changed while reading")
        total += len(data)
        kind = "text"
        if data.startswith((b"PK\x03\x04", b"\x1f\x8b")) or (len(data) > 262 and data[257:262] == b"ustar"):
            kind = "archive"
        elif data.startswith((b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa")):
            kind = "executable"
        elif b"\x00" in data[:8192]:
            kind = "binary"
        files.append({"path": name, "size": size, "sha256": hashlib.sha256(data).hexdigest(), "sha384": hashlib.sha384(data).hexdigest(), "sha512": hashlib.sha512(data).hexdigest(), "blake3": blake3.blake3(data).hexdigest(), "kind": kind})
        if kind == "archive":
            issue("nested-archive", name, "Nested archive inspected in memory; no filesystem extraction")
            inspect_archive(io.BytesIO(data), prefix=name + "!/", depth=depth + 1)
        elif kind != "text":
            issue("binary-content", name, "Non-text content requires explicit review")
        else:
            try:
                bodies[name] = data.decode("utf-8-sig")
            except UnicodeDecodeError:
                issue("unsupported-encoding", name, "Text is not valid UTF-8; inspection incomplete")

    if root.is_dir():
        def walk_error(error):
            raise error

        for current, dirs, names in os.walk(root, followlinks=False, onerror=walk_error):
            for name in sorted(dirs + names):
                p = Path(current) / name
                rel = p.relative_to(root).as_posix()
                if linklike(p):
                    issue("path-escape", rel, "Symlink or reparse point is not followed")
                    if name in dirs:
                        dirs.remove(name)
            for name in sorted(names):
                p = Path(current) / name
                if linklike(p):
                    continue
                if not p.is_file():
                    issue("special-file", p.relative_to(root).as_posix(), "Non-regular file rejected")
                    continue
                add(p.relative_to(root).as_posix(), p.stat().st_size, p.read_bytes)
            dirs.sort()
    elif zipfile.is_zipfile(root) or tarfile.is_tarfile(root):
        # Inspect and hash the same immutable compressed bytes, including standalone wheels.
        with root.open("rb") as stream:
            compressed = stream.read(MAX_TOTAL + 1)
        if len(compressed) > MAX_TOTAL:
            issue("inspection-limit", root.name, "Container exceeds bounded compressed input limit")
        else:
            container = {"path": root.name, "size": len(compressed),
                         "sha256": hashlib.sha256(compressed).hexdigest(),
                         "sha384": hashlib.sha384(compressed).hexdigest(),
                         "sha512": hashlib.sha512(compressed).hexdigest()}
            inspect_archive(io.BytesIO(compressed))
    else:
        raise ValueError("Expected a skill directory, ZIP, or TAR archive")
    files.sort(key=lambda f: f["path"])
    material = canonical({"files": files, "issues": sorted(issues, key=lambda x: (x["path"], x["rule"]))})
    return {"root": str(root), "files": files, "issues": issues, "bodies": bodies, "container": container, "sha256": hashlib.sha256(material).hexdigest(), "blake3": blake3.blake3(material).hexdigest()}


def parse_manifests(bodies):
    manifests, errors = {}, []
    for name, body in sorted(bodies.items()):
        p = Path(name)
        if p.name.lower() not in MANIFESTS | {PIPFILE_METADATA, "cargo.toml"}:
            continue
        try:
            if p.suffix.lower() == ".md":
                if not body.startswith("---"):
                    continue
                value = yaml.load(body.split("---", 2)[1], Loader=ManifestLoader)
            elif p.suffix.lower() == ".json":
                value = json.loads(body, object_pairs_hook=json_pairs)
            elif p.suffix.lower() == ".toml" or p.name.casefold() == PIPFILE_METADATA:
                value = tomllib.loads(body)
                if p.name.casefold() == PIPFILE_METADATA:
                    value = {"format": "Pipfile", "category_count": len(value)}
            else:
                value = yaml.load(body, Loader=ManifestLoader)
            if not isinstance(value, dict):
                raise ValueError("Manifest must be an object")
            for key in ("name", "version", "description"):
                if key in value and not isinstance(value[key], (str, int, float)):
                    raise ValueError("Invalid metadata field: " + key)
            manifests[name] = value
        except (ValueError, yaml.YAMLError, IndexError) as exc:
            errors.append((name, "Invalid manifest: " + type(exc).__name__))
    return manifests, errors
