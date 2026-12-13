"""Read standardized PEP 723 script blocks without running or resolving scripts."""

import re
import tomllib

from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet

from .requirements import record_requirement


INLINE_BLOCKS = {"inline-script-invalid", "inline-script-limit", "inline-script-source-unresolved"}
START = re.compile(r"# /// ([A-Za-z0-9-]+)")


def inspect_inline_script(path, body, add, finding):
    lines, blocks, index = body.splitlines(), [], 0
    while index < len(lines):
        start = START.fullmatch(lines[index])
        if not start:
            index += 1
            continue
        end = index + 1
        endings, nested = [], False
        while end < len(lines) and (lines[end] == "#" or lines[end].startswith("# ")):
            if lines[end] == "# ///":
                endings.append(end)
            elif START.fullmatch(lines[end]):
                nested = True
            end += 1
        if start[1] == "script":
            if not endings:
                finding("inline-script-unclosed", path, "Unclosed inline metadata was ignored according to the script format.", "LOW", index + 1)
            elif nested:
                finding("inline-script-invalid", path, "Inline script metadata contains nested block declarations.", "HIGH", index + 1)
                return {"path": path, "line": index + 1, "valid": False}
            else:
                last = endings[-1]
                content = "\n".join(line[2:] if line.startswith("# ") else "" for line in lines[index + 1:last])
                blocks.append((index + 1, content))
        index = endings[-1] + 1 if endings else end
    if not blocks:
        return None
    line = blocks[0][0]
    if len(blocks) != 1:
        finding("inline-script-invalid", path, "Multiple inline script blocks are ambiguous.", "HIGH", line)
        return {"path": path, "line": line, "valid": False}
    try:
        if len(blocks[0][1]) > 65536:
            raise ValueError("Inline metadata exceeds its size bound")
        metadata = tomllib.loads(blocks[0][1])
        dependencies = metadata.get("dependencies", [])
        python = metadata.get("requires-python", "")
        if not isinstance(dependencies, list) or len(dependencies) > 1000 or not all(isinstance(value, str) for value in dependencies):
            raise ValueError("Invalid script dependencies")
        if not isinstance(python, str):
            raise ValueError("Invalid Python constraint")
        SpecifierSet(python)
        for value in dependencies:
            Requirement(value)
        tools = metadata.get("tool", {})
        if not isinstance(tools, dict):
            raise ValueError("Invalid script tool table")
        uv = tools.get("uv", {})
        if not isinstance(uv, dict):
            raise ValueError("Invalid uv script settings")
        if "no-build" in uv and not isinstance(uv["no-build"], bool):
            raise ValueError("Invalid uv build setting")
        if any(uv.get(key) for key in ("sources", "index", "index-url", "extra-index-url", "find-links")):
            finding("inline-script-source-unresolved", path, "Inline tool settings override package sources; these sources were not resolved.", "HIGH", line)
        if uv.get("allow-insecure-host"):
            finding("pip-trusted-host", path, "Inline script settings relax package-source TLS verification.", "HIGH", line)
        if uv.get("no-build") is False:
            finding("dependency-install-script", path, "Inline script settings explicitly permit source builds.", "HIGH", line)
        if set(tools) - {"uv"} or set(uv) - {"no-build", "exclude-newer", "sources", "index", "index-url", "extra-index-url", "find-links", "allow-insecure-host"}:
            finding("inline-script-tool-config", path, "Inline metadata includes additional tool-specific configuration requiring review.", "MEDIUM", line)
        def inline_add(*args, **kwargs):
            add(*args, **kwargs, origin="inline-script")
        for value in dependencies:
            record_requirement(value, path, line, inline_add, finding)
        return {"path": path, "line": line, "valid": True, "requires_python": python,
                "dependency_count": len(dependencies), "tool_tables": sorted(tools)}
    except (ValueError, TypeError, RecursionError):
        finding("inline-script-invalid", path, "Inline script TOML, requirements, or interpreter metadata could not be completely parsed.", "HIGH", line)
        return {"path": path, "line": line, "valid": False}
