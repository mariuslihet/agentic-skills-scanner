"""Local import/entrypoint graph built from actual source and manifest declarations."""
import ast
import posixpath
from pathlib import PurePosixPath

from tree_sitter import Language, Parser
import tree_sitter_javascript


def reference_graph(bundle, manifests):
    bodies = bundle["bodies"]
    paths = {f["path"] for f in bundle["files"]}
    edges, entrypoints, findings = [], [], []

    def context(path):
        parts = path.rsplit("!/", 1)
        return (parts[0] + "!/", parts[1]) if len(parts) == 2 else ("", path)

    def issue(rule, path, detail, line=1):
        findings.append({"rule": rule, "path": path, "line": line, "severity": "HIGH", "detail": detail})

    def local_file(path, spec, kind, line=1):
        prefix, relative = context(path)
        target = posixpath.normpath(posixpath.join(posixpath.dirname(relative), spec))
        if target == ".." or target.startswith("../") or target.startswith("/") or ":" in target:
            issue("reference-path-escape", path, "Local reference escapes bundle: " + spec, line)
            return None
        candidates = [prefix + target]
        if kind == "javascript":
            candidates += [prefix + target + ext for ext in (".js", ".mjs", ".cjs", ".json", "/index.js", "/index.mjs", "/index.cjs")]
        resolved = next((p for p in candidates if p in paths), None)
        if resolved is None: issue("reference-missing", path, "Missing local reference: " + spec, line)
        return resolved

    def python_module(prefix, module):
        rel = module.replace(".", "/")
        return next((prefix + p for p in (rel + ".py", rel + "/__init__.py") if prefix + p in paths), None)

    for path, body in sorted(bodies.items()):
        suffix = PurePosixPath(path).suffix
        prefix, rel = context(path)
        if suffix in {".py", ".pyw"}:
            try: tree = ast.parse(body)
            except SyntaxError: continue
            for n in ast.walk(tree):
                if isinstance(n, ast.Import):
                    for alias in n.names:
                        resolved = python_module(prefix, alias.name)
                        edges.append({"source": path, "specifier": alias.name, "target": resolved, "kind": "python-local" if resolved else "python-external", "line": n.lineno})
                elif isinstance(n, ast.ImportFrom):
                    module = n.module or ""
                    if n.level:
                        directory = posixpath.dirname(rel).split("/") if "/" in rel else []
                        if n.level > len(directory):
                            issue("reference-path-escape", path, "Relative Python import exceeds package boundary", n.lineno)
                            continue
                        base = directory[:len(directory) - n.level + 1]
                        module = ".".join([*base, module]).strip(".")
                    resolved = python_module(prefix, module)
                    # from . import submodule can name a directory containing namespace packages.
                    children = [python_module(prefix, ".".join(filter(None, [module, a.name]))) for a in n.names]
                    if n.level and not resolved and not any(children):
                        issue("reference-missing", path, "Missing relative Python module: " + module, n.lineno)
                    edges.append({"source": path, "specifier": "." * n.level + (n.module or ""), "target": resolved or next((p for p in children if p), None), "kind": "python-local" if resolved or any(children) else "python-external", "line": n.lineno})
        elif suffix in {".js", ".mjs", ".cjs"}:
            parser = Parser(Language(tree_sitter_javascript.language()))
            stack = [parser.parse(body.encode()).root_node]
            while stack:
                n = stack.pop()
                source = None
                if n.type in {"import_statement", "export_statement"}: source = n.child_by_field_name("source")
                elif n.type == "call_expression":
                    fn, args = n.child_by_field_name("function"), n.child_by_field_name("arguments")
                    if fn and fn.text in {b"require", b"import"} and args and args.named_children:
                        source = args.named_children[0]
                        if source.type != "string":
                            issue("dynamic-import-target", path, "Computed module target cannot be resolved statically", n.start_point.row + 1)
                            source = None
                if source:
                    try: spec = ast.literal_eval(source.text.decode())
                    except (ValueError, SyntaxError): spec = None
                    if isinstance(spec, str):
                        local = spec.startswith(("./", "../", "/"))
                        target = local_file(path, spec, "javascript", n.start_point.row + 1) if local else None
                        edges.append({"source": path, "specifier": spec, "target": target, "kind": "javascript-local" if local else "javascript-external", "line": n.start_point.row + 1})
                stack.extend(reversed(n.children))

    def entry_file(path, value, kind):
        if not isinstance(value, str):
            issue("entrypoint-invalid", path, "Entrypoint must be a local path string")
            return
        target = local_file(path, value, kind)
        entrypoints.append({"manifest": path, "declared": value, "target": target, "kind": kind})

    for path, manifest in sorted(manifests.items()):
        name = PurePosixPath(path).name
        if name == "package.json":
            for key in ("main", "module"):
                if key in manifest: entry_file(path, manifest[key], "javascript")
            bins = manifest.get("bin", {})
            if isinstance(bins, str): entry_file(path, bins, "javascript")
            elif isinstance(bins, dict):
                for value in bins.values(): entry_file(path, value, "javascript")
        if name == "pyproject.toml":
            prefix, rel = context(path)
            project_prefix = prefix + (posixpath.dirname(rel) + "/" if "/" in rel else "")
            for command, value in manifest.get("project", {}).get("scripts", {}).items():
                if not isinstance(value, str) or ":" not in value:
                    issue("entrypoint-invalid", path, "Invalid Python entrypoint: " + command)
                    continue
                module, function = value.split(":", 1)
                target = python_module(project_prefix, module) or python_module(project_prefix + "src/", module)
                if target is None: issue("entrypoint-missing", path, "Missing entrypoint module: " + module)
                elif function.isidentifier():
                    try:
                        symbols = {n.name for n in ast.walk(ast.parse(bodies.get(target, ""))) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
                        if function not in symbols: issue("entrypoint-missing", path, "Missing entrypoint symbol: " + value)
                    except SyntaxError: pass
                entrypoints.append({"manifest": path, "declared": value, "target": target, "kind": "python"})
        for key in ("entrypoint", "entrypoints"):
            if key not in manifest: continue
            values = manifest[key]
            values = list(values.values()) if isinstance(values, dict) else values if isinstance(values, list) else [values]
            for value in values: entry_file(path, value, "file")
    return {"edges": sorted(edges, key=lambda e: (e["source"], e["line"], e["specifier"])), "entrypoints": entrypoints, "findings": findings}
