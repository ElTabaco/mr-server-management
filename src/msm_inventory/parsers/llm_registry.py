"""LLM servers.yaml parser (plan 0 fact 5, 1.6 'LLM record contract', A1, c2-a1; T21).

PyYAML is imported lazily (only this parser, its generator and the server-registry wrapper need it); a
missing PyYAML raises YamlUnavailable naming requirements/cli-yaml.txt. Pipeline, with no split/rebuild logic
of its own:

    yaml.safe_load(text) -> yamltags.to_tagged(record) -> llm_record.split(record)   (per record, file order)

Layout (server-registry.py: `_HEADER` + `yaml.safe_dump(sort_keys=False, default_flow_style=False,
width=100)`): the header slot = the leading comment lines plus the blank lines right after them (B10-D2: the
live file has one blank line before `servers:`); the document root is a mapping with the single
key `servers` whose value maps record_name -> record. Fail closed (ParseError with a line number, never a
value): invalid YAML or an unsafe tag, a duplicate mapping key anywhere (safe_load would silently keep the
last one), another root key, a comment line after the header (a regeneration would drop it; a line that
continues a folded multi-line scalar is text even when it starts with '#', B11:g1/B11-D1), a bad record
name, a record that is not a mapping, a YAML-only value without a wire form (TagError) or a reserved key
(RecordError).

Hostile input (B4B5:r2/r3/y1): the event stream is checked BEFORE anything is composed - anchors and
aliases are refused outright (no alias can make the node graph cyclic or expand a billion-laughs bomb), so
are explicit document markers ('---', '...') and nesting deeper than MAX_DEPTH; merge keys ('<<') are
refused after composing.
Every other failure while composing or constructing (an impossible date, '!!int abc', an over-long integer,
recursion) becomes ParseError with the line of the offending node.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from msm_inventory import llm_record, validate, yamltags
from msm_inventory.parsers.errors import ParseError

__all__ = ["ROOT_KEY", "LlmRecord", "LlmRegistry", "YamlUnavailable", "parse"]

ROOT_KEY = "servers"
MAX_DEPTH = 64
MERGE_TAG = "tag:yaml.org,2002:merge"


class YamlUnavailable(RuntimeError):
    """PyYAML is not installed."""


@dataclass
class LlmRecord:
    record_name: str
    record: dict  # tagged form (yamltags)
    parts: dict  # llm_record.split(record)
    line_no: int = 0


@dataclass
class LlmRegistry:
    header: list[str] = field(default_factory=list)
    records: list[LlmRecord] = field(default_factory=list)


def _yaml():
    try:
        import yaml  # noqa: PLC0415 - lazy on purpose (stdlib CLI)
    except ImportError:
        raise YamlUnavailable(
            "PyYAML is required to read servers.yaml: pip install -r requirements/cli-yaml.txt"
        ) from None
    return yaml


def _mark_line(exc: Exception) -> int:
    mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
    return mark.line + 1 if mark is not None else 1


def _scalar_continuation_lines(yaml, text: str) -> set[int]:
    """1-based numbers of the lines that continue a multi-line scalar (B11:g1/B11-D1): safe_dump folds a long
    quoted string at a space, so a continuation line may start with '#' - that is text, not a comment. A
    scanner error gives the empty set (every '#' line then counts as a comment; the YAML error follows)."""
    inside: set[int] = set()
    try:
        for token in yaml.scan(text, Loader=yaml.SafeLoader):
            if isinstance(token, yaml.ScalarToken) and token.end_mark.line > token.start_mark.line:
                # B13:g1: a block scalar ('|', '>') ends at the start of the line AFTER it - not text
                last = token.end_mark.line + (1 if token.style in ("|", ">") else 2)
                inside.update(range(token.start_mark.line + 2, last))
    except yaml.YAMLError:
        return set()
    return inside


def _check_events(yaml, text: str) -> None:
    """Refuse anchors, aliases, explicit document markers and deep nesting from the event stream."""
    depth = 0
    try:
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            line = event.start_mark.line + 1
            if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None) is not None:
                raise ParseError(line, "YAML anchors/aliases are not supported")
            if isinstance(event, yaml.DocumentStartEvent | yaml.DocumentEndEvent) and event.explicit:
                raise ParseError(line, "explicit YAML document markers are not supported")
            if isinstance(event, yaml.CollectionStartEvent):
                depth += 1
                if depth > MAX_DEPTH:
                    raise ParseError(line, f"nesting deeper than {MAX_DEPTH} levels")
            elif isinstance(event, yaml.CollectionEndEvent):
                depth -= 1
    except yaml.YAMLError as exc:
        raise ParseError(_mark_line(exc), "invalid YAML or an unsafe tag") from None
    except RecursionError:
        raise ParseError(1, "YAML nesting too deep") from None


def _check_nodes(yaml, node) -> None:
    """Duplicate mapping keys and merge keys anywhere (the graph is a tree: aliases were refused)."""
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, yaml.MappingNode):
            seen: set = set()
            for key, value in current.value:
                if key.tag == MERGE_TAG:
                    raise ParseError(key.start_mark.line + 1, "YAML merge keys are not supported")
                ident = (key.tag, key.value) if isinstance(key, yaml.ScalarNode) else id(key)
                if ident in seen:
                    raise ParseError(key.start_mark.line + 1, "duplicate mapping key")
                seen.add(ident)
                stack.extend((key, value))
        elif isinstance(current, yaml.SequenceNode):
            stack.extend(current.value)


def _load(yaml, text: str):
    """(root node, data) through one SafeLoader; construction errors carry the node's line."""

    class _Loader(yaml.SafeLoader):
        def construct_object(self, node, deep=False):
            try:
                return super().construct_object(node, deep)
            except (ValueError, TypeError, OverflowError) as exc:
                if isinstance(exc, ParseError):
                    raise
                raise ParseError(node.start_mark.line + 1, "value cannot be constructed") from None

    loader = _Loader(text)
    try:
        root_node = loader.get_single_node()
        if root_node is None:
            return None, None
        _check_nodes(yaml, root_node)
        return root_node, loader.construct_document(root_node)
    except yaml.YAMLError as exc:
        raise ParseError(_mark_line(exc), "invalid YAML or an unsafe tag") from None
    except RecursionError:
        raise ParseError(1, "YAML nesting too deep") from None
    finally:
        loader.dispose()


def parse(text: str) -> LlmRegistry:
    yaml = _yaml()
    reg = LlmRegistry()
    lines = text.split("\n")
    in_header, in_blank = True, False
    hash_lines = []
    for line_no, line in enumerate(lines, 1):
        if in_header and not in_blank and line.startswith("#"):
            reg.header.append(line)
            continue
        if in_header and reg.header and line == "" and line_no < len(lines):
            in_blank = True
            reg.header.append(line)
            continue
        in_header = False
        if line.lstrip().startswith("#"):
            hash_lines.append(line_no)
    if hash_lines:
        inside = _scalar_continuation_lines(yaml, text)
        comment = next((n for n in hash_lines if n not in inside), None)
        if comment is not None:
            raise ParseError(comment, "comment line after the header (a regeneration would drop it)")
    _check_events(yaml, text)
    root_node, data = _load(yaml, text)
    if root_node is None or not isinstance(root_node, yaml.MappingNode) or not isinstance(data, dict):
        raise ParseError(len(reg.header) + 1, f"document root must be a mapping with the key '{ROOT_KEY}'")
    root_lines = {
        k.value: k.start_mark.line + 1 for k, _ in root_node.value if isinstance(k, yaml.ScalarNode)
    }
    if list(data) != [ROOT_KEY]:
        bad = next((k for k in data if k != ROOT_KEY), None)
        raise ParseError(root_lines.get(bad, 1), f"the root mapping must hold exactly the key '{ROOT_KEY}'")
    servers_node = next((v for k, v in root_node.value if k.value == ROOT_KEY), None)
    if servers_node is None:
        raise ParseError(1, f"the root mapping must hold exactly the key '{ROOT_KEY}'")
    servers = data[ROOT_KEY]
    if servers is None:
        return reg
    if not isinstance(servers, dict) or not isinstance(servers_node, yaml.MappingNode):
        raise ParseError(root_lines[ROOT_KEY], f"'{ROOT_KEY}' must map record names to records")
    record_lines = {
        k.value: k.start_mark.line + 1 for k, _ in servers_node.value if isinstance(k, yaml.ScalarNode)
    }
    for name, raw in servers.items():
        line_no = record_lines.get(name, root_lines[ROOT_KEY]) if isinstance(name, str) else 1
        try:
            validate.check_record_name(name)
        except validate.ValidationError:
            raise ParseError(line_no, "record name must match ^[a-z0-9][a-z0-9._-]{0,62}$") from None
        if not isinstance(raw, dict):
            raise ParseError(line_no, "a record must be a mapping")
        try:
            record = yamltags.to_tagged(raw)
            parts = llm_record.split(record)
        except yamltags.TagError as exc:
            raise ParseError(line_no, f"value without a JSON wire form ({exc})") from None
        except llm_record.RecordError as exc:
            raise ParseError(line_no, f"record cannot be split ({exc})") from None
        except (ValueError, RecursionError):
            raise ParseError(line_no, "record cannot be converted") from None
        reg.records.append(LlmRecord(name, record, parts, line_no))
    return reg
