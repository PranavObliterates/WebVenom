"""Bounded, explicit interprocedural SQL evidence for local Python projects.

This deliberately small may-flow engine is separate from the existing heuristic
analyzers. It records actual call chains rooted in explicit request reads, not
arbitrary helper parameters. Unsupported constructs are not proof of safety.
No source code is imported or executed.
"""
import ast
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Tuple

from ..models.finding import Finding, Severity, VulnerabilityType

_MAX_DEPTH = 8
_MAX_STEPS = 20000
_SQL_METHODS = {"execute", "executemany", "executescript", "raw"}
_SQL_RECEIVERS = {"cursor", "cur", "conn", "connection", "db", "session", "engine", "objects"}
_REQUEST_FIELDS = {"args", "form", "values", "json", "data", "GET", "POST",
                   "query_params", "path_params", "cookies", "headers", "body", "get_json"}


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = dotted(node.value)
        return prefix + "." + node.attr if prefix else ""
    return ""


def module_name(root, path):
    parts = Path(path).relative_to(root).with_suffix("").parts
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


@dataclass
class Module:
    path: str
    tree: ast.Module
    functions: dict
    imports: dict


def index_modules(root, sources):
    modules = {}
    for path, source in sources.items():
        name = module_name(root, path)
        tree = ast.parse(source, filename=path)
        if name in modules:  # Ambiguous module layout: do not resolve it.
            modules[name] = None
            continue
        functions = {}
        imports = {}
        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions[stmt.name] = stmt if stmt.name not in functions else None
            elif isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    bound = alias.asname or alias.name.split(".")[0]
                    imports[bound] = alias.name if alias.asname else bound
            elif isinstance(stmt, ast.ImportFrom):
                package = name.split(".") if Path(path).name == "__init__.py" else name.split(".")[:-1]
                if stmt.level:
                    if stmt.level > len(package) + 1:
                        continue
                    package = package[:len(package) - stmt.level + 1]
                    prefix = ".".join(package + ([stmt.module] if stmt.module else []))
                else:
                    prefix = stmt.module or ""
                for alias in stmt.names:
                    if alias.name != "*":
                        imports[alias.asname or alias.name] = ".".join(filter(None, (prefix, alias.name)))
        # Ambiguous or overwritten names must not resolve to a trusted callee.
        bindings = {}
        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names = [stmt.name]
            elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
                names = [a.asname or (a.name.split(".")[0] if isinstance(stmt, ast.Import) else a.name) for a in stmt.names]
            else:
                names = [n.id for n in ast.walk(stmt) if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del))]
            for bound in names:
                bindings[bound] = bindings.get(bound, 0) + 1
        for bound, count in bindings.items():
            if count > 1:
                imports.pop(bound, None)
                functions.pop(bound, None)
        modules[name] = Module(path, tree, functions, imports)
    return {name: module for name, module in modules.items() if module is not None}


# Each value is a tuple of location strings, in origin-to-current order.
Trace = Tuple[str, ...]


class ProjectFlow:
    def __init__(self, modules):
        self.modules = modules
        self.findings = {}
        self.steps = 0
        self.exhausted = False
        self.unsupported = False

    def tick(self):
        self.steps += 1
        if self.steps > _MAX_STEPS:
            self.exhausted = True
            return False
        return True

    def location(self, module, line):
        return f"{self.modules[module].path}:{line}"

    def resolve(self, module, name, locals_):
        root, _, suffix = name.partition(".")
        if not root or root in locals_:
            return None
        current = self.modules[module]
        if not suffix and root in current.functions and current.functions[root] is not None:
            return module, root
        imported = current.imports.get(root)
        if not imported:
            return None
        qualified = imported + ("." + suffix if suffix else "")
        target_module, _, target_function = qualified.rpartition(".")
        target = self.modules.get(target_module)
        if target and target.functions.get(target_function) is not None:
            return target_module, target_function
        return None

    @staticmethod
    def choose(*traces):
        return next((trace for trace in traces if trace), ())

    def expression(self, node, module, env, chain, locals_) -> Trace:
        if node is None or not self.tick():
            return ()
        if isinstance(node, ast.Name):
            return env.get(node.id, ())
        if isinstance(node, ast.Constant):
            return ()
        if isinstance(node, ast.Attribute):
            name = dotted(node)
            parts = name.split(".")
            if len(parts) >= 2 and parts[0] == "request" and parts[1] in _REQUEST_FIELDS:
                return (self.location(module, node.lineno),)
            return self.expression(node.value, module, env, chain, locals_)
        if isinstance(node, ast.Subscript):
            return self.expression(node.value, module, env, chain, locals_)
        if isinstance(node, ast.Call):
            name = dotted(node.func)
            args = [self.expression(arg, module, env, chain, locals_) for arg in node.args]
            keywords = {kw.arg: self.expression(kw.value, module, env, chain, locals_) for kw in node.keywords}
            if isinstance(node.func, ast.Attribute):
                receiver = dotted(node.func.value).rsplit(".", 1)[-1]
                first = args[0] if args else self.choose(*(keywords.get(key, ()) for key in ("sql", "query", "statement", "operation")))
                if node.func.attr in _SQL_METHODS and receiver in _SQL_RECEIVERS and first:
                    origin = first[0]
                    sink = self.location(module, node.lineno)
                    if origin.rsplit(":", 1)[0] != self.modules[module].path:
                        trace = (*first, sink)
                        key = (sink, origin)
                        self.findings[key] = Finding(
                            VulnerabilityType.SQL_INJECTION, Severity.CRITICAL, "(project flow)",
                            self.modules[module].path, node.lineno, "SQL execution argument",
                            "Potential cross-file request-to-SQL data flow: " + " -> ".join(trace),
                            "Use parameterized queries and verify the resolved call chain.",
                            confidence="MEDIUM", status="potential", rule_id="WV-FLOW-SQL-001", cwe="CWE-89",
                        )
            if name in ("int", "float") and name not in locals_ and name not in self.modules[module].functions and name not in self.modules[module].imports:
                return ()
            target = self.resolve(module, name, locals_)
            if target and None not in keywords and not any(isinstance(arg, ast.Starred) for arg in node.args):
                callee = self.modules[target[0]].functions[target[1]]
                params = callee.args
                positional = [arg.arg for arg in (*params.posonlyargs, *params.args)]
                if len(args) > len(positional) or params.vararg or params.kwarg:
                    return ()
                passed = dict(zip(positional, args))
                valid = set(positional) | {arg.arg for arg in params.kwonlyargs}
                if set(keywords) - valid or set(keywords) & set(passed):
                    return ()
                passed.update(keywords)
                required = positional[:len(positional) - len(params.defaults)] + [
                    arg.arg for arg, default in zip(params.kwonlyargs, params.kw_defaults) if default is None
                ]
                if any(param not in passed for param in required):
                    return ()
                call = self.location(module, node.lineno)
                passed = {param: (*trace, call) if trace else () for param, trace in passed.items()}
                return self.function(*target, passed, chain)
            # Unknown calls do not establish a returned data flow. Explicit
            # request reads and common string transforms are supported.
            parts = name.split(".")
            if len(parts) >= 2 and parts[0] == "request" and parts[1] in _REQUEST_FIELDS:
                return (self.location(module, node.lineno),)
            if isinstance(node.func, ast.Attribute) and node.func.attr in ("strip", "lower", "upper", "replace", "format", "join"):
                return self.choose(self.expression(node.func.value, module, env, chain, locals_), *args, *keywords.values())
            return ()
        if isinstance(node, (ast.JoinedStr, ast.FormattedValue, ast.BinOp, ast.BoolOp, ast.IfExp,
                             ast.List, ast.Tuple, ast.Dict, ast.Set, ast.UnaryOp, ast.Await)):
            return self.choose(*(self.expression(child, module, env, chain, locals_) for child in ast.iter_child_nodes(node)
                                 if isinstance(child, ast.expr)))
        return ()

    def block(self, body, module, env, chain, locals_):
        returns = []
        for stmt in body:
            if not self.tick():
                break
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                value = self.expression(stmt.value, module, env, chain, locals_)
                for target in targets:
                    if isinstance(target, ast.Name):
                        env[target.id] = value
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                env[stmt.target.id] = self.choose(env.get(stmt.target.id, ()), self.expression(stmt.value, module, env, chain, locals_))
            elif isinstance(stmt, ast.Expr):
                self.expression(stmt.value, module, env, chain, locals_)
            elif isinstance(stmt, ast.Return):
                returns.append(self.expression(stmt.value, module, env, chain, locals_))
                return self.choose(*returns), True
            elif isinstance(stmt, ast.If):
                self.expression(stmt.test, module, env, chain, locals_)
                left, right = dict(env), dict(env)
                a, left_done = self.block(stmt.body, module, left, chain, locals_)
                b, right_done = self.block(stmt.orelse, module, right, chain, locals_)
                returns.extend((a, b))
                if left_done and right_done:
                    return self.choose(*returns), True
                for name in set(left) | set(right):
                    env[name] = self.choose(left.get(name, ()) if not left_done else (),
                                            right.get(name, ()) if not right_done else ())
            elif isinstance(stmt, (ast.Pass, ast.Import, ast.ImportFrom)):
                continue
            else:
                # Loops, exceptions, dynamic dispatch and unsupported control
                # flow are not followed; never invent a path after them.
                self.unsupported = True
                return self.choose(*returns), True
        return self.choose(*returns), False

    def function(self, module, name, env, chain):
        key = (module, name)
        if key in chain or len(chain) >= _MAX_DEPTH:
            self.unsupported = True
            return ()
        if not self.tick():
            return ()
        fn = self.modules[module].functions[name]
        if fn is None:
            return ()
        local_names = set(env)
        local_names.update(arg.arg for arg in ast.walk(fn) if isinstance(arg, ast.arg))
        local_names.update(node.id for node in ast.walk(fn) if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)))
        for node in ast.walk(fn):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                local_names.update(a.asname or a.name.split(".")[0] for a in node.names)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node is not fn:
                local_names.add(node.name)
        value, _ = self.block(fn.body, module, dict(env), (*chain, key), local_names)
        return value

    def run(self):
        for module, info in sorted(self.modules.items()):
            for name, fn in sorted(info.functions.items()):
                if fn is not None:
                    self.function(module, name, {}, ())
                if self.exhausted:
                    return list(self.findings.values()), True
        return list(self.findings.values()), self.exhausted or self.unsupported


def analyze_project_flow(root, sources: Dict[str, str]):
    """Return bounded, independently traceable SQL candidates and truncation flag."""
    return ProjectFlow(index_modules(root, sources)).run()
