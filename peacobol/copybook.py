from __future__ import annotations
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any
DECL_RE = re.compile(r"^\s*(\d{2}|77)\s+([A-Z0-9-]+)\b(.*)$", re.I)
REDEFINES_RE = re.compile(r"\bREDEFINES\s+([A-Z0-9-]+)", re.I)
OCCURS_RE = re.compile(r"\bOCCURS\s+(\d+)\s+(?:TO\s+(\d+)\s+)?TIMES(?:\s+DEPENDING\s+ON\s+([A-Z0-9-]+))?", re.I)
PIC_RE = re.compile(r"\bPIC(?:TURE)?\s+(?:IS\s+)?([^\s.]+)", re.I)
USAGE_RE = re.compile(r"(?:\bUSAGE\s+(?:IS\s+)?)?\b(COMP(?:-[1-5])?|BINARY|PACKED-DECIMAL|DISPLAY)\b", re.I)
SYNC_RE = re.compile(r"\bSYNC(?:HRONIZED)?(?:\s+(LEFT|RIGHT))?\b", re.I)
RENAMES_RE = re.compile(r"\bRENAMES\s+([A-Z0-9-]+)(?:\s+THRU\s+([A-Z0-9-]+))?", re.I)
VALUES_RE = re.compile(r"\bVALUES?\s+(.+)", re.I)
@dataclass
class Field:
    level: int
    name: str
    picture: str | None
    usage: str
    offset: int = 0
    length: int = 0
    total_length: int = 0
    occurs: int = 1
    occurs_min: int = 1
    redefines: str | None = None
    parent: str | None = None
    line: int = 0
    children: list["Field"] = field(default_factory=list)
    occurs_depending_on: str | None = None
    sync: str | None = None
    renames_thru: str | None = None
    condition_names: list[dict[str, Any]] = field(default_factory=list)
    @property
    def elementary(self) -> bool:
        return self.picture is not None
    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
def _expanded_count(pic: str, symbols: set[str]) -> int:
    pic = pic.upper()
    total = 0
    i = 0
    while i < len(pic):
        ch = pic[i]
        if ch in symbols:
            repeat = 1
            if i + 1 < len(pic) and pic[i + 1] == "(":
                end = pic.find(")", i + 2)
                if end != -1 and pic[i + 2:end].isdigit():
                    repeat = int(pic[i + 2:end])
                    i = end
            total += repeat
        i += 1
    if "CR" in pic:
        total += 2
    if "DB" in pic:
        total += 2
    return total
def picture_digits(pic: str) -> int:
    return _expanded_count(pic, {"9", "Z", "*", "P"})
def display_length(pic: str) -> int:
    # S, V and P are non-storage symbols; edited characters occupy storage.
    return _expanded_count(pic, {"X", "A", "9", "Z", "*", "0", "B", "/", ",", ".", "+", "-"})
def storage_length(pic: str, usage: str) -> int:
    digits = picture_digits(pic)
    u = (usage or "DISPLAY").upper()
    if u in ("COMP-3", "PACKED-DECIMAL"):
        return (digits + 2) // 2
    if u in ("COMP", "COMP-4", "BINARY", "COMP-5"):
        return 2 if digits <= 4 else 4 if digits <= 9 else 8
    if u == "COMP-1":
        return 4
    if u == "COMP-2":
        return 8
    return display_length(pic)
def _logical_lines(path: Path) -> list[tuple[int, str]]:
    entries: list[tuple[int, str]] = []
    pending = ""
    start = 0
    for number, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if len(raw) >= 7 and raw[6] in ("*", "/"):
            continue
        if raw.strip().startswith(">>"):
            continue
        fixed = len(raw) >= 7 and (raw[:6].strip().isdigit() or not raw[:6].strip())
        if fixed and raw[6].isalnum() and DECL_RE.match(raw.strip()):
            # Declaration code starts before column 8: free format, even
            # though the first six columns happen to look like a sequence area.
            fixed = False
        continuation = fixed and raw[6] == "-"
        source_area = raw[7:] if continuation else raw[6:] if fixed else raw
        continuation_separator = " " if continuation and source_area[:1].isspace() else ""
        text = source_area.strip()
        if text.startswith(">>"):
            continue
        if "*>" in text:
            text = text.split("*>", 1)[0].strip()
        if raw.startswith("-") and len(raw) > 1 and raw[1].isspace() and not continuation:
            continuation = True
            continuation_separator = " "
            text = raw[1:].strip()
        if not text:
            continue
        begins_entry = DECL_RE.match(text) is not None
        if begins_entry and pending:
            entries.append((start, pending))
            pending = ""
        if not pending:
            start = number
        separator = continuation_separator if continuation else " "
        pending = f"{pending}{separator}{text}".strip()
        if text.endswith("."):
            entries.append((start, pending))
            pending = ""
    if pending:
        entries.append((start, pending))
    return entries
def parse_copybook(path: Path) -> list[Field]:
    path = path.resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Copybook not found: {path}")
    roots: list[Field] = []
    stack: list[Field] = []
    def _find_with_parent(nodes: list[Field], target_name: str, parent: Field | None = None):
        for item in nodes:
            if item.name == target_name:
                return item, parent
            found = _find_with_parent(item.children, target_name, item)
            if found is not None:
                return found
        return None
    for line_number, statement in _logical_lines(path):
        m = DECL_RE.match(statement)
        if not m:
            continue
        level, name, tail = m.groups()
        level_i = int(level)
        while stack and stack[-1].level >= level_i:
            stack.pop()
        parent_node = stack[-1] if stack and level_i != 77 else None
        if level_i == 88:
            if parent_node is not None:
                values_m = VALUES_RE.search(tail)
                values = re.findall(r"'[^']*'|\"[^\"]*\"|[^\s,]+", values_m.group(1).rstrip(".").strip()) if values_m else []
                parent_node.condition_names.append({"name": name.upper(), "values": values, "line": line_number})
            continue
        redef_m = REDEFINES_RE.search(tail)
        occurs_m = OCCURS_RE.search(tail)
        pic_m = PIC_RE.search(tail)
        usage_m = USAGE_RE.search(tail)
        sync_m = SYNC_RE.search(tail)
        if level_i == 66:
            renames_m = RENAMES_RE.search(tail)
            node = Field(
                level=level_i,
                name=name.upper(),
                picture=None,
                usage=(usage_m.group(1) if usage_m else "DISPLAY").upper(),
                redefines=renames_m.group(1).upper() if renames_m else None,
                renames_thru=renames_m.group(2).upper() if renames_m and renames_m.group(2) else None,
                line=line_number,
            )
            found = _find_with_parent(roots, node.redefines) if node.redefines else None
            if found is not None and found[1] is not None:
                node.parent = found[1].name
                found[1].children.append(node)
            else:
                roots.append(node)
            continue
        occurs_min = int(occurs_m.group(1)) if occurs_m else 1
        occurs = int(occurs_m.group(2) or occurs_m.group(1)) if occurs_m else 1
        inherited_usage = parent_node.usage if parent_node is not None else "DISPLAY"
        node = Field(
            level=level_i,
            name=name.upper(),
            picture=pic_m.group(1).upper() if pic_m else None,
            usage=(usage_m.group(1) if usage_m else inherited_usage).upper(),
            occurs=occurs,
            occurs_min=occurs_min,
            occurs_depending_on=occurs_m.group(3).upper() if occurs_m and occurs_m.group(3) else None,
            sync=((sync_m.group(1) or "LEFT").upper() if sync_m else None),
            redefines=redef_m.group(1).upper() if redef_m else None,
            line=line_number,
        )
        if parent_node is not None:
            node.parent = parent_node.name
            parent_node.children.append(node)
        else:
            roots.append(node)
        stack.append(node)
    _layout_siblings(roots, 0)
    return roots
def _align_up(value: int, alignment: int) -> int:
    return ((value + alignment - 1) // alignment) * alignment if alignment > 1 else value

def _node_alignment(node: Field) -> int:
    if node.elementary:
        usage = (node.usage or "DISPLAY").upper()
        if usage == "COMP-1":
            return 4
        if usage == "COMP-2":
            return 8
        if usage in ("COMP", "COMP-4", "BINARY", "COMP-5"):
            return storage_length(node.picture or "", usage)
        return 1
    return max((_node_alignment(child) for child in node.children), default=1)

def _layout_siblings(nodes: list[Field], start: int) -> int:
    cursor = start
    extent = start
    by_name: dict[str, Field] = {}
    for node in nodes:
        if node.level == 66:
            target = by_name.get(node.redefines or "")
            if target is None:
                raise ValueError(f"Line {node.line}: RENAMES target {node.redefines} was not found among prior siblings")
            thru = by_name.get(node.renames_thru or "")
            node.offset = target.offset
            end_node = thru or target
            node.length = end_node.offset + end_node.total_length - node.offset
        elif node.redefines:
            target = by_name.get(node.redefines)
            if target is None:
                raise ValueError(f"Line {node.line}: REDEFINES target {node.redefines} was not found among prior siblings")
            node.offset = target.offset
        else:
            node.offset = cursor
            if node.sync:
                alignment = _node_alignment(node)
                if node.sync == "RIGHT" and node.elementary:
                    length = storage_length(node.picture or "", node.usage)
                    node.offset = _align_up(cursor + length, alignment) - length
                else:
                    node.offset = _align_up(cursor, alignment)
        if node.level == 66:
            pass
        elif node.elementary:
            node.length = storage_length(node.picture or "", node.usage)
        else:
            child_end = _layout_siblings(node.children, node.offset)
            node.length = child_end - node.offset
        node.total_length = node.length * node.occurs
        node_end = node.offset + node.total_length
        extent = max(extent, node_end)
        if not node.redefines:
            cursor = node_end
        else:
            cursor = max(cursor, node_end)
        by_name[node.name] = node
    return max(cursor, extent)
def record_length(fields: list[Field]) -> int:
    return max((f.offset + f.total_length for f in fields), default=0)
def flatten_fields(fields: list[Field]) -> list[Field]:
    out: list[Field] = []
    for item in fields:
        out.append(item)
        out.extend(flatten_fields(item.children))
    return out
