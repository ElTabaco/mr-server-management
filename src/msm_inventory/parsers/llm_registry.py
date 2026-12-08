"""LLM servers.yaml parser (plan 0 fact 5, 1.6 'LLM record contract', A1, c2-a1; T21).

PyYAML is imported lazily (only this parser, its generator and the server-registry wrapper need it); a
missing PyYAML raises YamlUnavailable naming requirements/cli-yaml.txt. Pipeline, with no split/rebuild logic
of its own:

    yaml.safe_load(text) -> yamltags.to_tagged(record) -> llm_record.split(record)   (per record, file order)

Layout (server-registry.py: `_HEADER` + `yaml.safe_dump(sort_keys=False, default_flow_style=False,
width=100)`): the header slot = the leading comment lines; the document root is a mapping with the single
key `servers` whose value maps record_name -> record. Fail closed (ParseError with a line number, never a
value): invalid YAML or an unsafe tag, a duplicate mapping key anywhere (safe_load would silently keep the
last one), another root key, a comment line after the header (a regeneration would drop it), a bad record
name, a record that is not a mapping, a YAML-only value without a wire form (TagError) or a reserved key
(RecordError).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from msm_inventory import llm_record, validate, yamltags
from msm_inventory.parsers.errors import ParseError

__all__ = ["ROOT_KEY", "LlmRecord", "LlmRegistry", "YamlUnavailable", "parse"]

ROOT_KEY = "servers"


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


def _check_duplicate_keys(yaml, node) -> None:
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, yaml.MappingNode):
            seen: set = set()
            for key, value in current.value:
                ident = (key.tag, key.value) if isinstance(key, yaml.ScalarNode) else id(key)
                if ident in seen:
                    raise ParseError(key.start_mark.line + 1, "duplicate mapping key")
                seen.add(ident)
                stack.extend((key, value))
        elif isinstance(current, yaml.SequenceNode):
            stack.extend(current.value)


def parse(text: str) -> LlmRegistry:
    yaml = _yaml()
    reg = LlmRegistry()
    lines = text.split("\n")
    in_header = True
    for line_no, line in enumerate(lines, 1):
        if in_header and line.startswith("#"):
            reg.header.append(line)
            continue
        in_header = False
        if line.lstrip().startswith("#"):
            raise ParseError(line_no, "comment line after the header (a regeneration would drop it)")
    try:
        root_node = yaml.compose(text, Loader=yaml.SafeLoader)
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ParseError(_mark_line(exc), "invalid YAML or an unsafe tag") from None
    if root_node is None or not isinstance(root_node, yaml.MappingNode) or not isinstance(data, dict):
        raise ParseError(len(reg.header) + 1, f"document root must be a mapping with the key '{ROOT_KEY}'")
    _check_duplicate_keys(yaml, root_node)
    root_lines = {
        k.value: k.start_mark.line + 1 for k, _ in root_node.value if isinstance(k, yaml.ScalarNode)
    }
    if list(data) != [ROOT_KEY]:
        bad = next((k for k in data if k != ROOT_KEY), None)
        raise ParseError(root_lines.get(bad, 1), f"the root mapping must hold exactly the key '{ROOT_KEY}'")
    servers_node = next(v for k, v in root_node.value if k.value == ROOT_KEY)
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
        reg.records.append(LlmRecord(name, record, parts, line_no))
    return reg
