"""Bug 5203671 (#43): the CLI crashed with SyntaxError on Python 3.11, the advertised minimum.

Two f-strings used Python 3.12-only syntax (PEP 701): a backslash inside a replacement-field
expression (cli/main.py) and a nested string reusing the enclosing f-string's quote
(engines/police.py). Rule: no source file under src/ may use PEP 701-only f-string syntax while
pyproject.toml says ``requires-python >= 3.11``.

Note: ``ast.parse(src, feature_version=(3, 11))`` does NOT reject PEP 701 f-strings on Python
3.12+ (checked: it accepts the pre-fix files), so this scans the f-string token stream instead.
"""

from __future__ import annotations

import ast
import io
import sys
import tokenize
from pathlib import Path

import pytest

from .awd_prop_support import REPO_ROOT

# The scanner needs the f-string tokens of Python 3.12+; on 3.11 itself compiling is the check.
_HAS_FSTRING_TOKENS = sys.version_info >= (3, 12)

_PREFIX_CHARS = set("rRbBuUfFtT")


def _quote_of(literal: str) -> str:
    body = literal.lstrip("".join(_PREFIX_CHARS))
    return body[:3] if body[:3] in ('"""', "'''") else body[:1]


def _clashes(inner_quote: str, outer_quote: str) -> bool:
    # Before 3.12 the f-string's end was found with ordinary string rules, so a nested literal
    # may not contain the sequence that terminates the outer one.
    if len(outer_quote) == 1:
        return inner_quote[:1] == outer_quote
    return inner_quote == outer_quote


def pep701_only_constructs(source: str) -> list[tuple[int, str]]:
    """(line, reason) for every f-string construct that is a SyntaxError before Python 3.12."""
    found: list[tuple[int, str]] = []
    stack: list[list] = []  # [outer quote, replacement-field brace depth]
    for tok in tokenize.generate_tokens(io.StringIO(source).readline):
        if tok.type == tokenize.FSTRING_START:
            q = _quote_of(tok.string)
            if any(level[1] > 0 and _clashes(q, level[0]) for level in stack):
                found.append((tok.start[0], "nested f-string reuses the enclosing quote"))
            stack.append([q, 0])
            continue
        if tok.type == tokenize.FSTRING_END:
            if stack:
                stack.pop()
            continue
        if not stack:
            continue
        if tok.type == tokenize.FSTRING_MIDDLE:
            # Literal text of an f-string nested inside another f-string's expression is still
            # part of that outer expression, where a backslash was illegal before 3.12.
            if "\\" in tok.string and any(level[1] > 0 for level in stack[:-1]):
                found.append((tok.start[0], "backslash inside an f-string expression"))
            continue
        top = stack[-1]
        if tok.type == tokenize.OP and tok.string == "{":
            top[1] += 1
            continue
        if tok.type == tokenize.OP and tok.string == "}":
            top[1] -= 1
            continue
        if top[1] <= 0:
            continue
        if tok.type == tokenize.COMMENT:
            found.append((tok.start[0], "comment inside an f-string expression"))
        elif "\\" in tok.string:
            found.append((tok.start[0], "backslash inside an f-string expression"))
        elif tok.type == tokenize.STRING and any(_clashes(_quote_of(tok.string), level[0]) for level in stack):
            found.append((tok.start[0], "nested string reuses the enclosing f-string quote"))
    return found


@pytest.mark.skipif(not _HAS_FSTRING_TOKENS, reason="needs Python 3.12+ f-string tokens")
def test_checker_flags_the_two_pep701_patterns_of_the_bug() -> None:
    """Positive control: the scanner is not vacuous (patterns of 5203671^ main.py / police.py)."""
    backslash = 'x = f"{chr(10).join(rows)} {\'\\n\'.join(rows)}"\n'
    reused = 'x = f"{row["name"]} done"\n'
    nested = "x = f'{f'{y}'}'\n"
    nested_backslash = "x = f\"{f'a {y}\\n' if y else ''}\"\n"
    fine = 'x = f"{row[\'name\']} {y!r:>{w}} {{literal}}" + f\'\'\'{d["k"]}\'\'\'\n'
    assert [r for _, r in pep701_only_constructs(backslash)] == ["backslash inside an f-string expression"]
    assert [r for _, r in pep701_only_constructs(reused)] == ["nested string reuses the enclosing f-string quote"]
    assert pep701_only_constructs(nested)
    assert [r for _, r in pep701_only_constructs(nested_backslash)] == ["backslash inside an f-string expression"]
    assert pep701_only_constructs(fine) == []


def test_no_source_file_uses_python312_only_fstring_syntax() -> None:
    """5203671 (#43): every module under src/ must stay importable on Python 3.11."""
    offenders: list[str] = []
    for path in sorted((Path(REPO_ROOT) / "src").rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if not _HAS_FSTRING_TOKENS:
            try:
                ast.parse(source)
            except SyntaxError as exc:
                offenders.append(f"{path.relative_to(REPO_ROOT)}:{exc.lineno}: {exc.msg}")
            continue
        for line, reason in pep701_only_constructs(source):
            offenders.append(f"{path.relative_to(REPO_ROOT)}:{line}: {reason}")
    assert offenders == [], "\n".join(offenders)
