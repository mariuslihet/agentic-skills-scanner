"""Bounded symbolic Python function summaries across locally resolved modules.

No input is imported or executed. Parameter dependencies are substituted at local
call sites until summaries stabilize; branch and collection handling is conservative.
"""
import ast
from pathlib import PurePosixPath

MAX_NODES = 120000
MAX_FUNCTIONS = 400
MAX_ROUNDS = 16


def interprocedural_flow(bundle):
    modules, functions, summaries, findings, traces = {}, {}, {}, [], {}
    nodes_seen = 0

    def limit(path, detail):
        return {"complete": False, "functions": len(functions), "flows": [], "findings": [{"rule": "flow-analysis-limit", "path": path, "line": 1, "severity": "HIGH", "detail": detail}]}

    for path, body in sorted(bundle["bodies"].items()):
        if PurePosixPath(path).suffix not in {".py", ".pyw"}: continue
        try: tree = ast.parse(body)
        except SyntaxError: continue
        for _ in ast.walk(tree):
            nodes_seen += 1
            if nodes_seen > MAX_NODES: return limit(path, "Python summary analysis exceeded its aggregate AST node budget")
        prefix, rel = (path.rsplit("!/", 1) if "!/" in path else ("", path))
        prefix = prefix + "!/" if prefix else ""
        module = prefix + (rel[:-4] + ".__pyw__" if rel.endswith(".pyw") else rel.removesuffix(".py")).replace("/", ".").removesuffix(".__init__")
        aliases = {}
        for n in tree.body:
            if isinstance(n, ast.Import):
                for a in n.names: aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(n, ast.ImportFrom):
                base = module.split(".") if rel.endswith("__init__.py") else module.split(".")[:-1]
                parent = ".".join(base[:len(base) - n.level + 1]) if n.level else prefix.rstrip("!/")
                if not n.level: parent = ""
                target = ".".join(filter(None, [parent, n.module or ""]))
                for a in n.names: aliases[a.asname or a.name] = ".".join(filter(None, [target, a.name]))
        modules[module] = {"path": path, "tree": tree, "aliases": aliases, "prefix": prefix}
        for n in tree.body:
            candidates = [(n.name, n)] if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) else [(n.name + "." + child.name, child) for child in n.body if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))] if isinstance(n, ast.ClassDef) else []
            for name, function in candidates:
                key = module + "." + name
                params = [a.arg for a in [*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs]]
                functions[key] = {"module": module, "node": function, "params": params, "class": name.rsplit(".", 1)[0] if "." in name else None}
                summaries[key] = {"returns": set(), "sinks": {}, "calls": set()}
                if len(functions) > MAX_FUNCTIONS: return limit(path, "Python summary analysis exceeded its function budget")

    def dotted(n):
        if isinstance(n, ast.Name): return n.id
        if isinstance(n, ast.Attribute): return dotted(n.value) + "." + n.attr
        return ""

    def evaluate(module, statements, key=None, global_env=None):
        data = modules[module]
        path, aliases = data["path"], data["aliases"]
        env = {k: set(v) for k, v in (global_env or {}).items()}
        output = {"returns": set(), "sinks": {}, "calls": set()}
        if key:
            for param in functions[key]["params"]: env[param] = {("parameter", key, param, 0)}

        def resolve(n):
            raw = dotted(n)
            first, _, tail = raw.partition(".")
            if first in aliases:
                target = aliases[first] + ("." + tail if tail else "")
                return data["prefix"] + target if data["prefix"] + target in functions else target
            if first in {"self", "cls"} and key and functions[key]["class"]:
                return module + "." + functions[key]["class"] + ("." + tail if tail else "")
            if module + "." + raw in functions: return module + "." + raw
            return raw

        def sink(name, n, labels, via=()):
            identity = (path, n.lineno, n.col_offset + 1, name)
            current = output["sinks"].setdefault(identity, {"labels": set(), "via": set()})
            current["labels"].update(labels)
            current["via"].update(via)

        def expr(n):
            if n is None: return set()
            if isinstance(n, ast.Name): return set(env.get(n.id, ()))
            if isinstance(n, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)): return set()
            if isinstance(n, ast.Attribute):
                name = resolve(n)
                if name.startswith(("os.environ", "sys.argv")): return {("source", path, name, n.lineno)}
                return expr(n.value)
            if isinstance(n, ast.Call):
                name = resolve(n.func)
                positional = [expr(a) for a in n.args]
                keywords = {a.arg: expr(a.value) for a in n.keywords}
                values = set().union(*positional, *keywords.values()) if positional or keywords else set()
                receiver = expr(n.func.value) if isinstance(n.func, ast.Attribute) else set()
                values.update(receiver)
                source = name in {"input", "open", "os.getenv", "getpass.getpass"} or name.startswith("os.environ.") or name.endswith((".read", ".read_text", ".read_bytes", ".readline"))
                if source: values.add(("source", path, name, n.lineno))
                executable = name in {"eval", "exec", "os.system", "os.popen"} or name.startswith("subprocess.")
                network = name.startswith(("requests.", "httpx.", "urllib.request.", "socket.", "http.client.")) and not name.endswith(".Request")
                if executable or network: sink(name, n, values)
                if name in functions:
                    called = functions[name]
                    bound_args = ([receiver, *positional] if called["class"] and isinstance(n.func, ast.Attribute) and dotted(n.func.value) in {"self", "cls"} else positional)
                    bound = {p: bound_args[i] if i < len(bound_args) else keywords.get(p, set()) for i, p in enumerate(called["params"])}
                    def substitute(labels):
                        mapped = set()
                        for label in labels:
                            if label[0] == "parameter" and label[1] == name: mapped.update(bound.get(label[2], ()))
                            else: mapped.add(label)
                        return mapped
                    summary = summaries[name]
                    call = (path, n.lineno, name)
                    output["calls"].add(call)
                    output["calls"].update(summary["calls"])
                    for location, flow in summary["sinks"].items():
                        current = output["sinks"].setdefault(location, {"labels": set(), "via": set()})
                        current["labels"].update(substitute(flow["labels"]))
                        current["via"].update(flow["via"] | {call})
                    return substitute(summary["returns"])
                return values
            result = set()
            for child in ast.iter_child_nodes(n):
                if isinstance(child, ast.expr): result.update(expr(child))
            return result

        def bind(target, labels):
            if isinstance(target, ast.Name): env[target.id] = env.get(target.id, set()) | labels
            elif isinstance(target, (ast.Tuple, ast.List)):
                for item in target.elts: bind(item, labels)

        def walk(block):
            for n in block:
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)): continue
                if isinstance(n, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                    labels = expr(n.value)
                    for target in n.targets if isinstance(n, ast.Assign) else [n.target]: bind(target, labels)
                elif isinstance(n, ast.Return): output["returns"].update(expr(n.value))
                elif isinstance(n, (ast.With, ast.AsyncWith)):
                    for item in n.items:
                        labels = expr(item.context_expr)
                        if item.optional_vars: bind(item.optional_vars, labels)
                    walk(n.body)
                elif isinstance(n, (ast.For, ast.AsyncFor)):
                    bind(n.target, expr(n.iter)); walk(n.body); walk(n.orelse)
                elif isinstance(n, (ast.If, ast.While)):
                    expr(n.test); walk(n.body); walk(n.orelse)
                elif isinstance(n, (ast.Try, ast.TryStar)):
                    walk(n.body)
                    for handler in n.handlers: walk(handler.body)
                    walk(n.orelse); walk(n.finalbody)
                else:
                    for child in ast.iter_child_nodes(n):
                        if isinstance(child, ast.expr): expr(child)
        walk(statements)
        return output, env

    stable = False
    module_results = {}
    for _ in range(MAX_ROUNDS):
        changed = False
        globals_by_module = {}
        for module, data in modules.items():
            result, env = evaluate(module, data["tree"].body)
            globals_by_module[module], module_results[module] = env, result
        for key, function in functions.items():
            result, _ = evaluate(function["module"], function["node"].body, key, globals_by_module[function["module"]])
            if result != summaries[key]: summaries[key] = result; changed = True
        cells = sum(len(s["calls"]) + len(s["returns"]) + sum(len(f["labels"]) + len(f["via"]) for f in s["sinks"].values()) for s in summaries.values())
        if cells > 24000: return limit("(bundle)", "Function summaries exceeded their aggregate dependency budget")
        if not changed: stable = True; break
    if not stable:
        findings.append({"rule": "flow-analysis-limit", "path": "(bundle)", "line": 1, "severity": "HIGH", "detail": "Local function summaries did not stabilize within the analysis round budget"})
    # Emit only concrete file/environment/input sources, never bare parameter assumptions.
    for summary in [*summaries.values(), *module_results.values()]:
        for location, flow in summary["sinks"].items():
            sources = {label for label in flow["labels"] if label[0] == "source"}
            if not sources: continue
            combined = traces.setdefault(location, {"sources": set(), "via": set()})
            combined["sources"].update(sources); combined["via"].update(flow["via"])
    flows = []
    for (path, line, column, symbol), flow in sorted(traces.items()):
        trace = [{"path": p, "line": n, "symbol": s, "reason": "File, environment, or input source"} for _, p, s, n in sorted(flow["sources"])]
        trace += [{"path": p, "line": n, "symbol": s, "reason": "Local call propagates parameter or return dependencies"} for p, n, s in sorted(flow["via"])]
        flows.append({"path": path, "line": line, "column": column, "sink": symbol, "trace": trace[:24], "cross_file": any(t["path"] != path for t in trace)})
    for flow in flows:
        if flow["cross_file"]:
            findings.append({"rule": "cross-file-tainted-sink", "path": flow["path"], "line": flow["line"], "column": flow["column"], "severity": "CRITICAL", "detail": "Concrete source propagates through local function summaries to " + flow["sink"], "trace": flow["trace"]})
    return {"complete": stable, "functions": len(functions), "flows": flows, "findings": findings}
