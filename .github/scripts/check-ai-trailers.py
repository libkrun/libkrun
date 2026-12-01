#!/usr/bin/env python3
"""Validate AI attribution trailers in PR commits.

- Co-authored-by for AI tools → error
- Non-standard AI junk attributions → error
- Malformed Assisted-by / Generated-by → error

Usage:  check-ai-trailers.py <base-ref>
        check-ai-trailers.py --test
"""

import re
import subprocess
import sys
from collections.abc import Iterator


def _re(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.I)

CO_AUTHOR_RE = _re(r"^co-authored-by:\s*(?P<name>.+?)\s*<(?P<email>.+?)>\s*$")


def co_authors(msg: str) -> Iterator[tuple[str, str]]:
    """Yield (name, email) for each Co-authored-by trailer in msg."""
    for line in msg.splitlines():
        m = CO_AUTHOR_RE.match(line)
        if m:
            yield m["name"], m["email"]


ASSISTED_BY_PREFIX_RE = _re(r"^(?P<key>Assisted-by|Generated-by):\s*")

# One entry of a trailer: NAME | AGENT:MODEL | AGENT: MODEL | AGENT / MODEL
# | AGENT (MODEL). ";" separates entries, "," separates models of one agent.
# A bare NAME may be an agent (e.g. "Claude Code") or a model ("Claude Opus 5.5").
AGENT_ENTRY_RE = _re(
    r"^(?P<agent>[A-Za-z][A-Za-z0-9 .-]*[A-Za-z0-9])"
    r"(?:"
    r":\s*(?P<colon>.+)"        # AGENT: MODEL or AGENT:MODEL
    r"| / (?P<slash>.+)"        # AGENT / MODEL
    r"| \((?P<paren>.+)\)"      # AGENT (MODEL)
    r")?$"
)


def split_outside_parens(text: str, separator: str) -> list[str]:
    """Split text on separator, ignoring separators inside parentheses."""
    parts = []
    depth = 0
    start = 0
    for i, ch in enumerate(text):
        if ch == "(":
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
        elif ch == separator and not depth:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return parts


def assisted_by(msg: str) -> Iterator[tuple[str, str | None, str | None]]:
    """Yield (key, agent, model) for each Assisted-by/Generated-by trailer.

    Model is None when an entry names only a bare agent or bare model.

    A trailer may list several entries separated by ";", and models of one
    agent may be separated by ",", e.g. "OpenCode: m1, m2; Cursor: m3" or
    "Agent1 (m1); Agent2 (m2)".

    Yields (key, None, None) for lines that have the trailer prefix but fail
    the format check, including empty entries or a separator with no model.
    A single trailing ";" or "," after a valid entry is ignored.
    """
    for line in msg.splitlines():
        prefix = ASSISTED_BY_PREFIX_RE.match(line)
        if not prefix:
            continue
        groups = [g.strip() for g in split_outside_parens(line[prefix.end():], ";")]
        if groups and groups[-1] == "":
            groups.pop()
        if not groups or any(not g for g in groups):
            yield prefix["key"], None, None
            continue
        parsed: list[tuple[str, str | None]] = []
        for group in groups:
            entry = AGENT_ENTRY_RE.match(group)
            if not entry:
                parsed = []
                break
            agent = entry["agent"]
            models = entry["colon"] or entry["slash"] or entry["paren"]
            if models is None:
                parsed.append((agent, None))
                continue
            items = [it.strip() for it in split_outside_parens(models, ",")]
            if items and items[-1] == "":
                items.pop()
            if not items or any(not it or it.endswith(":") for it in items):
                parsed = []
                break
            parsed.extend((agent, it) for it in items)
        if not parsed:
            yield prefix["key"], None, None
            continue
        for agent, model in parsed:
            yield prefix["key"], agent, model


BANNED_CO_AUTHOR_EMAILS = [
    _re(r"^noreply@anthropic\.com$"),
    _re(r"^(\d+\+)?copilot@(github\.com|users\.noreply\.github\.com)$"),
    _re(r"^cursoragent@cursor\.com$"),
]
NON_STANDARD_AI_ATRIBUTION = [
    _re(r"^[^\x00-\x7F]*\s*Generated with \[Claude Code\]"),
    _re(r"^Made-with:\s*Cursor"),
]

CLAUDE_MODEL_RE = _re(r"(?:Claude\s+)?(?P<variant>Opus|Sonnet|Haiku)\s+(?P<version>\d+(?:\.\d+)?)")


def suggest_assisted_by(name: str, email: str) -> str | None:
    """Given a banned Co-authored-by, suggest a corrected Assisted-by trailer."""
    if "anthropic" in email:
        m = CLAUDE_MODEL_RE.search(name)
        if m:
            model = f"claude-{m['variant'].lower()}-{m['version']}"
            return f"Assisted-by: Claude Code:{model}"
        return "Assisted-by: Claude Code:<model>"
    if "github" in email:
        return "Assisted-by: Copilot:<model>"
    if email.lower() == "cursoragent@cursor.com":
        return "Assisted-by: Cursor:<model>"
    return None


def check_message(msg: str) -> Iterator[tuple[str, str | None]]:
    """Yield (description, suggestion) for each problem found."""
    for name, email in co_authors(msg):
        for pat in BANNED_CO_AUTHOR_EMAILS:
            if pat.match(email):
                yield f"AI Co-authored-by: {name} <{email}>", suggest_assisted_by(name, email)
                break

    for key, agent, model in assisted_by(msg):
        if agent is None:
            yield f"Bad {key} format", None

    for line in msg.splitlines():
        for pat in NON_STANDARD_AI_ATRIBUTION:
            if pat.match(line):
                yield f"Non-standard AI attribution: {line}", None
                break


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], capture_output=True, text=True, check=True
    ).stdout


def main() -> None:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <base-ref>", file=sys.stderr)
        sys.exit(2)

    base = sys.argv[1]
    shas = git("rev-list", f"{base}..HEAD").split()
    errors: list[str] = []

    for sha in shas:
        msg = git("log", "-1", "--format=%B", sha)
        short = git("log", "-1", "--format=%h %s", sha).strip()
        for desc, suggestion in check_message(msg):
            print(f"::error title={desc}::{short}")
            detail = f"  commit: {short}\n  problem: {desc}"
            if suggestion:
                detail += f"\n  fix:     {suggestion}"
            errors.append(detail)

    if not errors:
        print("All AI trailers look good.")
        return

    print(f"\n{len(errors)} error(s):")
    for i, item in enumerate(errors):
        print(f"\n{item}")
        if i < len(errors) - 1:
            print("---")

    print()
    print("AI tools should use Assisted-by (not Co-authored-by).")
    print("Preferred format: Assisted-by: <agent>:<model>[, <model>...][; <agent>:<model>]")
    print("  (a bare model or agent name is also accepted)")
    print("  e.g.  Assisted-by: Claude Code:claude-opus-4.6")
    print("        Assisted-by: OpenCode: Deepseek-V4.1-flash, GPT-6.1-Sol")
    print("        Assisted-by: Claude Code")
    print("        Assisted-by: Claude Opus 5.5")
    print()
    print("Use `git rebase -i` to edit the commit message, then force-push.")
    print("See CONTRIBUTING.md for the full AI attribution policy.")

    sys.exit(1)


def tests() -> None:
    fail = 0

    def expect(label: str, msg: str, *, errors: int = 0) -> None:
        nonlocal fail
        got = sum(1 for _ in check_message(msg))
        if got != errors:
            print(f"  FAIL: {label}: {msg!r}  (errors={got}/{errors})")
            fail += 1

    def expect_parsed(line: str, exp_models: list[tuple[str, str | None]]) -> None:
        nonlocal fail
        got = [(agent, model) for _, agent, model in assisted_by(line)]
        if got != exp_models:
            print(f"  FAIL: parse {line!r}: got {got!r} (expected {exp_models!r})")
            fail += 1

    def expect_key(line: str, exp_key: str) -> None:
        nonlocal fail
        keys = {key for key, _, _ in assisted_by(line)}
        if keys != {exp_key}:
            print(f"  FAIL: key {line!r}: got {sorted(keys)!r} (expected {exp_key!r})")
            fail += 1

    # Valid Assisted-by — clean, with parsed agent/model assertions
    valid_cases = [
        ("Assisted-by: Cursor:claude-opus-4.6", [("Cursor", "claude-opus-4.6")]),
        ("Assisted-by: Claude Code:claude-opus-4.6", [("Claude Code", "claude-opus-4.6")]),
        ("Assisted-by: Claude Code: Claude Opus 4.7 (1M context)", [("Claude Code", "Claude Opus 4.7 (1M context)")]),
        ("Assisted-by: Claude Code / Claude Opus 4.7 (1M context)", [("Claude Code", "Claude Opus 4.7 (1M context)")]),
        ("Assisted-by: Copilot (GPT-5.4)", [("Copilot", "GPT-5.4")]),
        ("Assisted-by: Copilot (GPT 5.4)", [("Copilot", "GPT 5.4")]),
        ("Generated-by: OpenCode:claude-opus-4.6", [("OpenCode", "claude-opus-4.6")]),
        ("Assisted-by: Copilot:auto", [("Copilot", "auto")]),
        ("Assisted-by: Copilot:unknown", [("Copilot", "unknown")]),
        ("Assisted-by: LLM", [("LLM", None)]),
        ("Assisted-by: Claude Code", [("Claude Code", None)]),
        ("Assisted-by: Claude Opus 5.5", [("Claude Opus 5.5", None)]),
        ("Assisted-by: Claude Opus 5.5; GPT-6.2-Sol",
         [("Claude Opus 5.5", None), ("GPT-6.2-Sol", None)]),
        ("Assisted-by: llama.cpp: Qwen3", [("llama.cpp", "Qwen3")]),
        ("Assisted-by: OpenCode: Deepseek-V4.1-flash, GPT-6.1-Sol",
         [("OpenCode", "Deepseek-V4.1-flash"), ("OpenCode", "GPT-6.1-Sol")]),
        ("Assisted-by: Claude Code / claude-opus-5-5, claude-haiku-5-5",
         [("Claude Code", "claude-opus-5-5"), ("Claude Code", "claude-haiku-5-5")]),
        ("Assisted-by: Copilot (GPT-6.1-Sol, GPT-6.2-Sol)",
         [("Copilot", "GPT-6.1-Sol"), ("Copilot", "GPT-6.2-Sol")]),
        ("Assisted-by: OpenCode: Deepseek-V4.1-flash, GPT-6.1-Sol; Cursor: grok-4.6, claude-sonnet-5-5",
         [("OpenCode", "Deepseek-V4.1-flash"), ("OpenCode", "GPT-6.1-Sol"),
          ("Cursor", "grok-4.6"), ("Cursor", "claude-sonnet-5-5")]),
        ("Assisted-by: Agent1: m1; Agent2 / m2; Agent3 (m3)",
         [("Agent1", "m1"), ("Agent2", "m2"), ("Agent3", "m3")]),
        ("Assisted-by: Agent1 (m1); Agent2: m2; Agent3",
         [("Agent1", "m1"), ("Agent2", "m2"), ("Agent3", None)]),
        ("Assisted-by: OpenCode: gpt-4o:2024-08-06", [("OpenCode", "gpt-4o:2024-08-06")]),
        ("Assisted-by: OpenCode: Deepseek-V4.1-flash, Codex: GPT-6.1-Sol",
         [("OpenCode", "Deepseek-V4.1-flash"), ("OpenCode", "Codex: GPT-6.1-Sol")]),
        ("Assisted-by: Agent1 (m1; m2)", [("Agent1", "m1; m2")]),
        ("Assisted-by: OpenCode: model1,", [("OpenCode", "model1")]),
        ("Assisted-by: OpenCode: model1;", [("OpenCode", "model1")]),
    ]
    for line, exp_models in valid_cases:
        expect("valid assisted-by", line)
        expect_parsed(line, exp_models)

    expect_key("Generated-by: OpenCode:claude-opus-4.6", "Generated-by")
    expect_key("Assisted-by: OpenCode: model1, Cursor: model2", "Assisted-by")

    # Bad Assisted-by format — error
    for v in [
        "Assisted-by: <anthropic/claude-opus-4.6>",
        "Assisted-by: C",
        "Assisted-by: OpenCode:",
        "Assisted-by: OpenCode: ",
        "Assisted-by: OpenCode.",
        "Assisted-by: Copilot ( )",
        "Assisted-by: OpenCode: , ; ",
        "Assisted-by: OpenCode: model1, Cursor:",
        "Assisted-by: OpenCode, Cursor",
        "Assisted-by: Copilot (GPT-5.4",
        "Assisted-by: ; OpenCode",
        "Assisted-by: OpenCode; ; Cursor",
        "Assisted-by: OpenCode: , model1",
        "Assisted-by: OpenCode: model1, , model2",
        "Assisted-by: Agent/ model",
    ]:
        expect("bad assisted-by", v, errors=1)

    # Banned Co-authored-by - hard error
    for v in [
        "Co-authored-by: Claude <noreply@anthropic.com>",
        "Co-Authored-By: Claude 4.6 <noreply@anthropic.com>",
        "Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>",
        "Co-authored-by: Copilot <copilot@github.com>",
        "Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>",
        "Co-authored-by: Copilot <999999+Copilot@users.noreply.github.com>",
        "Co-authored-by: 🤖 Claude <noreply@anthropic.com>",
        "Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>",
        "Co-authored-by: Cursor <cursoragent@cursor.com>",
        "Co-Authored-By: Cursor <cursoragent@cursor.com>",
    ]:
        expect("banned co-author", v, errors=1)

    # Human Co-authored-by — clean
    for v in [
        "Co-authored-by: John Doe <john@example.com>",
        "Co-authored-by: Claude Bernard <claude.bernard@anthropic.com>",
        "Co-authored-by: Mike Copilot <mike.copilot@github.com>",
        "Co-authored-by: Alice Cursor <alice@cursor.com>",
    ]:
        expect("human co-author", v)

    # Junk AI lines — error
    for v in [
        "🤖 Generated with [Claude Code](https://claude.ai/code)",
        "Generated with [Claude Code](https://claude.ai/code)",
        "🤖 Generated with [Claude Code](https://claude.com/claude-code)",
        "Made-with: Cursor",
    ]:
        expect("junk", v, errors=1)

    # Normal line — clean
    expect("normal", "Some random commit message")

    # Suggestions for banned Co-authored-by
    suggestion_cases = [
        ("Claude", "noreply@anthropic.com", "Assisted-by: Claude Code:<model>"),
        ("Claude 4.6", "noreply@anthropic.com", "Assisted-by: Claude Code:<model>"),
        ("Claude Sonnet 4.6", "noreply@anthropic.com", "Assisted-by: Claude Code:claude-sonnet-4.6"),
        ("Claude Opus 4.7 (1M context)", "noreply@anthropic.com", "Assisted-by: Claude Code:claude-opus-4.7"),
        ("\N{ROBOT FACE} Claude", "noreply@anthropic.com", "Assisted-by: Claude Code:<model>"),
        ("Copilot", "copilot@github.com", "Assisted-by: Copilot:<model>"),
        ("Copilot", "223556219+Copilot@users.noreply.github.com", "Assisted-by: Copilot:<model>"),
        ("Cursor", "cursoragent@cursor.com", "Assisted-by: Cursor:<model>"),
    ]
    for name, email, expected in suggestion_cases:
        got = suggest_assisted_by(name, email)
        if got != expected:
            print(f"  FAIL: suggest({name!r}, {email!r}) = {got!r}, expected {expected!r}")
            fail += 1

    if fail:
        print(f"\n{fail} test(s) FAILED")
        sys.exit(1)
    print("All tests passed.")


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "--test":
        tests()
    else:
        main()
