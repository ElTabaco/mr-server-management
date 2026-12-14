"""I14 cycle 6: differential check of the allow-list for text the API writes into the owner's Server-Groups.md
(validate.refuse_active_markdown / check_api_markdown_cell). Seeded, bounded random values built from the
tokens of every earlier finding are judged by the rule; the accepted ones are placed in a section the way the
server_groups generator writes it (heading, blank, intro lines, blank, table) and rendered by markdown-it-py
(CommonMark + tables, link filter off) and python-markdown (default; and with extra, def_list, attr_list,
tables, abbr, footnotes). No rendering may hold a link or source other than http(s) / mailto, an image or an
event-handler attribute. Test-only dependencies: markdown, markdown-it-py (requirements/dev.txt)."""

from __future__ import annotations

import random
import re
from html.parser import HTMLParser

import markdown
import pytest
from markdown_it import MarkdownIt

from msm_inventory import validate

SEED = 20261213
SAMPLES = 4000
URL_ATTRS = {
    "href",
    "src",
    "srcset",
    "action",
    "formaction",
    "xlink:href",
    "data",
    "poster",
    "background",
    "cite",
}
# ASCII letter case only: a browser reads a scheme of ASCII letters (audit SEC-5, I14:r26)
SAFE_URL_RE = re.compile(r"(?i)(?:https?://|mailto:)", re.ASCII)

TOKENS = [
    # plain text
    "omega",
    "nodes",
    " ",
    " ",
    "\u00a0",
    "RAM > 16 GB",
    "R&D",
    " & ",
    ":",
    ": ",
    "(",
    ")",
    "!",
    "*",
    "_",
    "#",
    "|",
    "\\",
    "-",
    "1. ",
    "1234567890. ",
    "> ",
    '"',
    "'",
    "^1",
    "=",
    "~ ",
    "*",
    # link parts and exact links
    "[",
    "]",
    "](",
    "[a]",
    "[a]:",
    "[^1]",
    "[x](https://example.org)",
    "[x](HTTPS://example.org/x?a=1&b=2)",
    "[mail](mailto:a@b.c)",
    "[R&D](http://192.0.2.10:8080/a)",
    "https://example.org",
    "mailto:a@b.c",
    # hostile parts
    "javascript:alert(1)",
    "java",
    "script:alert(1)",
    "obsidian://open?vault=v",
    "data:text/html,x",
    "`",
    "` `",
    "{:",
    "{",
    "}",
    'href="javascript:alert(1)"',
    "onclick=alert(1)",
    "<",
    "<a href=x>",
    "&amp;",
    "&#106;",
    "&colon;",
    "&nbsp;",
    "\u200b",
    # letters that Unicode case folding takes for 's' and 'i' (audit SEC-5, I14:r26)
    "\u017f",
    "\u0131",
    "\u0130",
    "[x](http\u017f://example.org/a)",
    "[x](ma\u0131lto:a@b.c)",
    "[x](MA\u0130LTO:a@b.c)",
    "*[a]:",
    "[[a]]",
    "#fn:1",
]


class _Attrs(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.bad: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in ("img", "image", "svg", "script", "iframe", "object", "embed"):
            self.bad.append(tag)
        for name, value in attrs:
            name = name.lower()
            if name.startswith("on"):
                self.bad.append(name)
            elif name in URL_ATTRS and not SAFE_URL_RE.match((value or "").strip()):
                self.bad.append(f"{tag}.{name}")

    handle_startendtag = handle_starttag


def _bad(html: str) -> list[str]:
    parser = _Attrs()
    parser.feed(html)
    parser.close()
    return parser.bad


def _renderers():
    mdit = MarkdownIt("commonmark").enable("table")
    mdit.validateLink = lambda url: True  # see every target the parser makes, not only the filtered ones
    extensions = ["extra", "def_list", "attr_list", "tables", "abbr", "footnotes"]
    return {
        "markdown-it-py": mdit.render,
        "python-markdown": lambda text: markdown.markdown(text),
        "python-markdown+extra": lambda text: markdown.markdown(text, extensions=extensions),
    }


RENDERERS = _renderers()


def _section(heading: str, intro: list[str], cell: str) -> str:
    """A group section as generators/server_groups appends it, plus bare labels a definition could fill."""
    rows = ["| Host | Access |", "|---|---|", f"| [a] | {validate.escape_markdown_cell(cell)} |"]
    return "\n".join([heading, "", *intro, *([""] if intro else []), *rows, "", "[a] [x] [docs][a] [^1]", ""])


def _accepted(kind: str, value: str) -> bool:
    try:
        if kind == "markdown_cell":
            validate.check_api_markdown_cell(value)
        else:
            validate.refuse_active_markdown(kind, value)
    except validate.ValidationError:
        return False
    return True


# link-shaped pieces: prefix + '[' text ']' + opener + target + closer + suffix, so the fuzz reaches the link
# syntax of every renderer (definitions, containers, attribute lists, code spans, encoded schemes)
PREFIXES = ["", "", "1. ", "1234567890. ", ": ", ":   ", "> ", "- ", "!", "\\", "*", "*[a]", "x "]
TEXTS = ["x", "a", "docs", "R&D", "^1", "a]b", "`x`", ""]
OPENERS = ["(", "(", "]: ", ": ", "](", "[a]", "(<", "( ", "]("]
TARGETS = [
    "https://example.org",
    "HTTPS://example.org/x?a=1&b=2",
    "mailto:a@b.c",
    "http://192.0.2.10:8080/a",
    "javascript:alert(1)",
    "JavaScript:alert(1)",
    "` `javascript:alert(1)",
    "java` `script:alert(1)",
    "\u00a0javascript:alert(1)",
    "&#106;avascript:alert(1)",
    "javascript&colon;alert(1)",
    "obsidian://open?vault=v",
    "data:text/html,x",
    "#fn:1",
    "./x",
    "//evil.example/x",
    "http\u017f://example.org/a",
    "HTTP\u017f://example.org/a",
    "ma\u0131lto:a@b.c",
    "MA\u0130LTO:a@b.c",
    "",
]
CLOSERS = [")", ")", "", ' "t")', ">)", ")>", "))"]
SUFFIXES = ["", "", " more", '{href="javascript:alert(1)"}', "{: onclick=alert(1) }", "{#i .c}", "!"]


def _piece(rng: random.Random) -> str:
    if rng.random() < 0.5:
        return rng.choice(TOKENS)
    return "".join(
        rng.choice(part) for part in (PREFIXES, ["["], TEXTS, ["]"], OPENERS, TARGETS, CLOSERS, SUFFIXES)
    )


def _line(rng: random.Random) -> str:
    return "".join(_piece(rng) for _ in range(rng.randint(1, 4)))


def test_the_harness_finds_the_known_bypasses():
    """Controls: the unvalidated reproducers of audit cycles 3-5 and review r23 make a bad link in at least
    one renderer, so a pass of the fuzz below means something."""
    controls = [
        _section("## omega", ["see [x](javascript:alert(1))"], "x"),
        _section("## omega", ["Omega nodes."], "[docs](` `javascript:alert(1))"),
        _section("## omega", ["1234567890. [a]: javascript:alert(1)"], "x"),
        _section("## omega", ["Example omega nodes", ":   [a]: javascript:alert(1)"], "x"),
        _section("## omega", ['see [x](https://example.org){: href="javascript:alert(1)" }'], "x"),
        _section("## omega", ["see ![t](https://example.org/p.png)"], "x"),
        _section("## omega", ["[a]: obsidian://open?vault=v"], "x"),
    ]
    for doc in controls:
        assert any(_bad(render(doc)) for render in RENDERERS.values()), doc


def test_accepted_values_render_no_link_other_than_http_or_mailto():
    rng = random.Random(SEED)
    accepted = {"heading": 0, "intro": 0, "cell": 0}
    failures = []
    for _ in range(SAMPLES):
        heading = "## " + _line(rng)
        intro = [_line(rng) for _ in range(rng.randint(1, 3))]
        cell = _line(rng)
        if not _accepted("text", heading):
            heading = "## omega"
        else:
            accepted["heading"] += 1
        if not all(_accepted("text", line) for line in intro) or not _accepted("text", "\n".join(intro)):
            intro = ["Example omega nodes."]
        else:
            accepted["intro"] += 1
        if not _accepted("markdown_cell", cell) or cell != cell.strip():
            cell = "x"
        else:
            accepted["cell"] += 1
        doc = _section(heading, intro, cell)
        for name, render in RENDERERS.items():
            bad = _bad(render(doc))
            if bad:
                failures.append((name, bad, doc))
    assert failures == [], failures[:5]
    # the sample reaches the accepted side often enough to mean something (seeded, so stable)
    assert min(accepted.values()) > SAMPLES // 50, accepted


@pytest.mark.parametrize(
    "target",
    ["http\u017f://example.org/a", "HTTP\u017f://example.org/a", "ma\u0131lto:a@b.c", "MA\u0130LTO:a@b.c"],
)
def test_the_harness_reads_a_scheme_of_ascii_letters_only(target):
    """Audit SEC-5 / I14:r26: a target whose scheme holds U+017F / U+0131 / U+0130 is no http(s) / mailto URL
    (a relative reference in a browser); the harness flags it as python-markdown writes it and as
    markdown-it-py percent-encodes it, and every renderer makes such a target of the unvalidated value."""
    assert _bad(f'<a href="{target}">x</a>') == ["a.href"]
    doc = _section("## omega", [f"see [x]({target})"], "x")
    for name, render in RENDERERS.items():
        assert _bad(render(doc)) == ["a.href"], name


@pytest.mark.parametrize(
    "value",
    ["[x](https://example.org)", "[m](MAILTO:a@b.c)", "see [a](http://192.0.2.10/x?a=1&b=2) & more"],
)
def test_accepted_links_stay_links(value):
    """The allowed form is a real link in every renderer (the rule does not accept text that only looks like
    one)."""
    for render in RENDERERS.values():
        html = render(value)
        assert "<a href=" in html and not _bad(html), html
