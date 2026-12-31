"""Narrow evidence for clearing an HTML construction candidate.

This is a recognizer for simple, balanced HTML fragments, not a browser parser.
An unknown binding, expression, or output context leaves the candidate intact.
"""

import ast
import re
from string import Formatter

from .base import (
    _TAG_ANNASSIGN,
    _TAG_ASSIGN,
    _TAG_AUGASSIGN,
    _TAG_FUNC_ENTER,
    _TAG_FUNC_EXIT,
    _TAG_IMPORT,
    _TAG_IMPORTFROM,
    extract_const_str,
    extract_var_name,
)

# Placeholders are disjoint from accepted source literals.
_TEXT, _QUOTED = "\x01", "\x02"
_ENCODERS = frozenset({"html.escape", "markupsafe.escape", "django.utils.html.escape"})
_ELEMENTS = frozenset(
    """
    a abbr address article aside b bdi bdo blockquote body button caption cite
    code colgroup data dd del details dfn dialog div dl dt em fieldset figcaption
    figure footer form h1 h2 h3 h4 h5 h6 header hgroup html i ins kbd label legend
    li main mark menu nav ol optgroup option output p pre q rp rt ruby s samp
    section select small span strong sub summary sup table tbody td textarea tfoot
    th thead time title tr u ul var
""".split()
)
_VOID = frozenset({"br", "hr", "img", "input", "wbr"})
_TAG = re.compile(r"<(/?)([a-zA-Z][a-zA-Z0-9]*)")
_ATTRIBUTE = re.compile(
    r"""[ \t\r\n\f]+([a-zA-Z][a-zA-Z0-9._:-]*)[ \t\r\n\f]*=[ \t\r\n\f]*("[^"<>]*"|'[^'<>]*')"""
)
_END = re.compile(r"[ \t\r\n\f]*(/?)>")


def _contexts(fragment):
    """Require proof for every interpolation, including those before the target."""
    pos = 0
    stack = []
    while (pos := fragment.find("<", pos)) >= 0:
        match = _TAG.match(fragment, pos)
        if not match:
            return False
        closing, name = match.groups()
        name = name.lower()
        pos = match.end()
        if closing:
            if not stack or stack.pop() != name:
                return False
        else:
            if stack and stack[-1] in ("textarea", "title"):
                return False
            if name not in _VOID:
                if name not in _ELEMENTS:
                    return False
                stack.append(name)
            seen = set()
            while attr := _ATTRIBUTE.match(fragment, pos):
                key, value = attr.groups()
                key = key.lower()
                if key in seen or _TEXT in value:
                    return False
                if _QUOTED in value and key not in ("title", "alt", "aria-label"):
                    return False
                seen.add(key)
                pos = attr.end()
        end = _END.match(fragment, pos)
        if not end or (end[1] and (closing or name not in _VOID)):
            return False
        pos = end.end()
    return not stack


def _concat(node):
    pending = [node]
    while pending:
        value = pending.pop()
        if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add):
            pending.extend((value.right, value.left))
        elif isinstance(value, ast.JoinedStr):
            for part in value.values:
                if isinstance(part, ast.FormattedValue):
                    yield (
                        part.value
                        if part.conversion == -1 and part.format_spec is None
                        else None
                    )
                else:
                    yield part
        else:
            yield value


def _format_parts(node, fmt):
    if isinstance(node, ast.BinOp):
        # No mapping keys, alignment, conversions or arbitrary format specs.
        literals = fmt.split("%s")
        values = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        if len(literals) != len(values) + 1 or any("%" in s for s in literals):
            yield None
            return
        yield literals[0]
        for value, literal in zip(values, literals[1:]):
            yield value
            yield literal
        return
    keywords = {k.arg: k.value for k in node.keywords}
    if (
        None in keywords
        or len(keywords) != len(node.keywords)
        or any(isinstance(arg, ast.Starred) for arg in node.args)
    ):
        yield None
        return
    index = 0
    for literal, field, spec, conversion in Formatter().parse(fmt):
        yield literal
        if field is None:
            continue
        if (
            spec
            or conversion
            or (field and not field.isidentifier() and not field.isdecimal())
        ):
            yield None
            return
        if field == "":
            field = str(index)
            index += 1
        yield node.args[int(field)] if field.isdecimal() else keywords.get(field)


class HtmlEscapes:
    """Follow plain local assignments, with separate text and attribute evidence."""

    def __init__(self, parsed):
        self.parsed = parsed
        self.scope = set(parsed.tree.body)
        self.stack = []
        self.imported = set()
        self.values = {}
        # The event stream has no assignment events for destructuring, loop,
        # context manager, pattern, or assignment-expression targets.
        direct = {
            t
            for n in ast.walk(parsed.tree)
            if isinstance(n, (ast.Assign, ast.AnnAssign))
            for t in (n.targets if isinstance(n, ast.Assign) else [n.target])
        }
        self.uncertain = set()
        for node in ast.walk(parsed.tree):
            if (
                isinstance(node, ast.Name)
                and not isinstance(node.ctx, ast.Load)
                and node not in direct
            ):
                self.uncertain.add(node.id)
            if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
                self.uncertain.add(node.name)
            if isinstance(node, ast.MatchMapping):
                self.uncertain.add(node.rest)

    def event(self, tag, node, conditional):
        if tag == _TAG_FUNC_ENTER:
            self.stack.append((self.scope, self.imported, self.values))
            self.scope, self.imported, self.values = (
                set(node.body),
                self.imported.copy(),
                {},
            )
        elif tag == _TAG_FUNC_EXIT:
            self.scope, self.imported, self.values = self.stack.pop()
        elif tag in (_TAG_IMPORT, _TAG_IMPORTFROM) and node in self.scope:
            for item in node.names:
                self.imported.add(item.asname or item.name.split(".")[0])
        elif tag in (_TAG_ASSIGN, _TAG_ANNASSIGN, _TAG_AUGASSIGN):
            proof = None
            if tag != _TAG_AUGASSIGN and not conditional and node in self.scope:
                proof = self._encoding(node.value)
            for target in node.targets if tag == _TAG_ASSIGN else (node.target,):
                if isinstance(target, ast.Name):
                    self.values[target.id] = proof

    def _encoding(self, value):
        if isinstance(value, ast.Name):
            if value.id in self.uncertain or value.id in self.parsed.sanitizer_aliases:
                return None
            return self.values.get(value.id)
        if (
            not isinstance(value, ast.Call)
            or not value.args
            or isinstance(value.args[0], ast.Starred)
        ):
            return None
        root = value.func
        while isinstance(root, ast.Attribute):
            root = root.value
        if not isinstance(root, ast.Name):
            return None
        name = extract_var_name(value.func)
        if not self.parsed.sanitizer_allowed(name, _ENCODERS):
            return None
        # Route snippets can omit module imports. Preserve the earlier qualified
        # html.escape text convention, but require imports for attribute proof.
        if root.id not in self.imported:
            if name == "html.escape" and root.id not in self.parsed.sanitizer_aliases:
                return _TEXT
            return None
        module = self.parsed.sanitizer_aliases[root.id]
        qualified = module + name[len(root.id) :]
        if len(value.args) == 1 and not value.keywords:
            return _QUOTED
        if qualified != "html.escape":
            return None
        if len(value.args) == 2 and not value.keywords:
            quote = value.args[1]
        elif (
            len(value.args) == 1
            and len(value.keywords) == 1
            and value.keywords[0].arg == "quote"
        ):
            quote = value.keywords[0].value
        else:
            return None
        if isinstance(quote, ast.Constant) and type(quote.value) is bool:
            return _QUOTED if quote.value else _TEXT
        return None

    def covers(self, node, fmt=None):
        """A partial proof is insufficient even when the first hole was escaped."""
        parts = []
        try:
            for piece in _concat(node) if fmt is None else _format_parts(node, fmt):
                if isinstance(piece, ast.Constant):
                    piece = extract_const_str(piece)
                if isinstance(piece, str):
                    if any(c in piece for c in (_TEXT, _QUOTED, "\0")):
                        return False
                    parts.append(piece)
                else:
                    proof = self._encoding(piece)
                    if not proof:
                        return False
                    parts.append(proof)
        except (ValueError, IndexError, OverflowError):
            return False
        return _contexts("".join(parts))
