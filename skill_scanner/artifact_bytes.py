"""Re-read bounded inventoried artifacts, checking every enclosing byte digest."""
import hashlib
import io
import tarfile
import zipfile
from pathlib import Path

from .inventory import MAX_FILE, MAX_FILES, MAX_TOTAL, MAX_ARCHIVE_DEPTH


def read_artifact(bundle, path, container=False):
    root = Path(bundle["root"])
    files = {f["path"]: f for f in bundle["files"]}

    def verify(data, expected):
        if expected is None or len(data) != expected["size"] or hashlib.sha256(data).hexdigest() != expected["sha256"]:
            raise ValueError("Inventoried artifact changed or is unavailable")
        return data

    def disk(file, expected, limit):
        with file.open("rb") as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("Artifact byte budget exceeded")
        return verify(data, expected)

    if container:
        expected = bundle.get("container")
        if not root.is_file() or not expected or path != expected["path"]:
            raise ValueError("Container identity mismatch")
        return disk(root, expected, MAX_TOTAL)
    if path not in files:
        raise ValueError("Artifact was not inventoried")
    parts = path.split("!/")
    if len(parts) > MAX_ARCHIVE_DEPTH + 1:
        raise ValueError("Artifact archive depth exceeded")
    if root.is_dir():
        target = (root / parts[0]).resolve()
        if not target.is_relative_to(root.resolve()) or target.is_symlink():
            raise ValueError("Artifact path escapes its bundle")
        current = parts.pop(0)
        data = disk(target, files.get(current), MAX_FILE)
    else:
        data = disk(root, bundle.get("container"), MAX_TOTAL)
        current = ""
    for member in parts:
        if zipfile.is_zipfile(io.BytesIO(data)):
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                entries = archive.infolist()
                if len(entries) > MAX_FILES or len({e.filename for e in entries}) != len(entries):
                    raise ValueError("Invalid archive member list")
                entry = archive.getinfo(member)
                if entry.file_size > MAX_FILE or entry.is_dir():
                    raise ValueError("Artifact member is not bounded file content")
                data = archive.read(entry)
        else:
            selected = None
            with tarfile.open(fileobj=io.BytesIO(data), mode="r|*") as archive:
                for index, entry in enumerate(archive):
                    if index >= MAX_FILES:
                        raise ValueError("Archive member budget exceeded")
                    if entry.name == member:
                        if selected is not None or not entry.isfile() or entry.size > MAX_FILE:
                            raise ValueError("Invalid artifact member")
                        selected = archive.extractfile(entry).read(MAX_FILE + 1)
            if selected is None:
                raise ValueError("Artifact member unavailable")
            data = selected
        current = current + "!/" + member if current else member
        verify(data, files.get(current))
    return data
