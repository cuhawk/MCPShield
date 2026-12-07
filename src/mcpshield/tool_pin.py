"""Fingerprint MCP tool definitions and report changes against a reviewed catalog."""

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from enum import StrEnum
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import quote

from . import __version__
from .taint import has_instructions

DEFAULT_LOCKFILE = "mcpshield.tools.lock.json"
LOCKFILE_VERSION = 1
DIGEST = re.compile(r"[0-9a-f]{64}")
SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/"
    "errata01/os/schemas/sarif-schema-2.1.0.json"
)


class Drift(StrEnum):
    UNCHANGED = "UNCHANGED"
    DESCRIPTION_DRIFT = "DESCRIPTION_DRIFT"
    SCHEMA_DRIFT = "SCHEMA_DRIFT"
    UNPINNED_NEW_TOOL = "UNPINNED_NEW_TOOL"
    REMOVED_TOOL = "REMOVED_TOOL"
    INJECTION_DRIFT = "INJECTION_DRIFT"


@dataclass(frozen=True)
class ToolPin:
    sha256: str
    description_sha256: str
    schema_sha256: str


@dataclass(frozen=True)
class ToolDrift:
    name: str
    status: Drift


def _digest(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _definition(tool):
    if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"]:
        raise ValueError("invalid tool name")
    if not isinstance(tool.get("inputSchema"), dict):
        raise ValueError("tool inputSchema must be an object")
    if "description" in tool and not isinstance(tool["description"], str):
        raise ValueError("tool description must be a string")
    if "annotations" in tool and not isinstance(tool["annotations"], dict):
        raise ValueError("tool annotations must be an object")
    return {key: tool[key] for key in ("name", "description", "inputSchema", "annotations")
            if key in tool}


def _tool_index(tools):
    if not isinstance(tools, list):
        raise ValueError("tools must be an array")
    indexed = {}
    for tool in tools:
        definition = _definition(tool)
        name = definition["name"]
        if name in indexed:
            raise ValueError("duplicate tool name in catalog")
        indexed[name] = definition
    return indexed


def catalog_page(result):
    if not isinstance(result, dict):
        raise ValueError("invalid tools/list result")
    cursor = result.get("nextCursor")
    if "nextCursor" in result and not isinstance(cursor, str):
        raise ValueError("nextCursor must be a string")
    return _tool_index(result.get("tools")), cursor


def _fingerprint(definition):
    schema = {"inputSchema": definition["inputSchema"]}
    if "annotations" in definition:
        schema["annotations"] = definition["annotations"]
    return ToolPin(_digest(definition), _digest(definition.get("description")), _digest(schema))


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON object field")
    return fields


def _nonfinite(_value):
    raise ValueError("non-finite JSON number")


def _read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=_unique_fields,
                      parse_constant=_nonfinite)


def write_json(path, payload):
    path = Path(path)
    content = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as temp:
        temporary = Path(temp.name)
        try:
            temp.write(content)
            temp.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def read_tool_catalog(path):
    """Read a complete catalog snapshot from a tools array, result, or JSON-RPC reply."""
    payload = _read_json(path)
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict) and "result" in payload:
        if "error" in payload:
            raise ValueError("invalid tools/list response")
        payload = payload["result"]
    tools, cursor = catalog_page(payload)
    if cursor is not None:
        raise ValueError("tools snapshot is paginated; supply all pages as a single array")
    return list(tools.values())


def write_tool_lockfile(tools, path=DEFAULT_LOCKFILE):
    pins = {name: asdict(_fingerprint(tool)) for name, tool in _tool_index(tools).items()}
    write_json(path, {"version": LOCKFILE_VERSION, "algorithm": "sha256", "tools": pins})


def load_tool_lockfile(path):
    data = _read_json(path)
    if (not isinstance(data, dict) or type(data.get("version")) is not int
            or data["version"] != LOCKFILE_VERSION or data.get("algorithm") != "sha256"):
        raise ValueError("unsupported tool lockfile format")
    if not isinstance(data.get("tools"), dict):
        raise ValueError("tool lockfile must contain a tools object")
    pins = {}
    for name, pin in data["tools"].items():
        if (not name or not isinstance(pin, dict) or pin.keys() != ToolPin.__annotations__.keys()
                or not all(isinstance(value, str) and DIGEST.fullmatch(value)
                           for value in pin.values())):
            raise ValueError("invalid tool lockfile entry")
        pins[name] = ToolPin(**pin)
    return pins


def classify_tool(definition, pin):
    if pin is None:
        return Drift.UNPINNED_NEW_TOOL
    if definition is None:
        return Drift.REMOVED_TOOL
    live = _fingerprint(definition)
    if live == pin:
        return Drift.UNCHANGED
    description_changed = live.description_sha256 != pin.description_sha256
    if description_changed and has_instructions(definition.get("description", "")):
        return Drift.INJECTION_DRIFT
    if live.schema_sha256 != pin.schema_sha256 or not description_changed:
        return Drift.SCHEMA_DRIFT
    return Drift.DESCRIPTION_DRIFT


def verify_tools_against_lockfile(tools, lockfile=DEFAULT_LOCKFILE):
    indexed = _tool_index(tools)
    pins = load_tool_lockfile(lockfile)
    return [ToolDrift(name, classify_tool(indexed.get(name), pins.get(name)))
            for name in sorted(indexed.keys() | pins.keys())]


_RULES = (
    ("MCPSHIELD-PIN-001", "ToolDescriptionDrift", "Pinned tool description changed"),
    ("MCPSHIELD-PIN-002", "ToolSchemaDrift", "Pinned tool schema or annotations changed"),
    ("MCPSHIELD-PIN-003", "ToolInventoryDrift", "Tool added to or removed from the catalog"),
    ("MCPSHIELD-PIN-004", "ToolInjectionDrift", "Changed description contains instructional content"),
)
_RULE_INDEX = {
    Drift.DESCRIPTION_DRIFT: 0,
    Drift.SCHEMA_DRIFT: 1,
    Drift.UNPINNED_NEW_TOOL: 2,
    Drift.REMOVED_TOOL: 2,
    Drift.INJECTION_DRIFT: 3,
}


def export_drift_sarif(findings, *, tools_json=None, lockfile=None):
    """Return a deterministic SARIF 2.1.0 log containing drift findings."""
    results = []
    for finding in sorted(findings, key=lambda item: (item.name, item.status)):
        if finding.status == Drift.UNCHANGED:
            continue
        index = _RULE_INDEX[finding.status]
        rule_id, _, description = _RULES[index]
        result = {
            "ruleId": rule_id,
            "ruleIndex": index,
            "level": "error" if finding.status == Drift.INJECTION_DRIFT else "warning",
            "message": {"text": f"{description}: {finding.name}"},
            "properties": {"toolName": finding.name, "pinStatus": finding.status},
        }
        location = {"logicalLocations": [{"name": finding.name, "kind": "function"}]}
        path = lockfile if finding.status == Drift.REMOVED_TOOL else tools_json
        if path is not None:
            path = Path(path)
            uri = path.as_uri() if path.is_absolute() else quote(path.as_posix())
            location["physicalLocation"] = {"artifactLocation": {"uri": uri}}
        result["locations"] = [location]
        results.append(result)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "MCPShield",
                "semanticVersion": __version__,
                "rules": [{"id": rule_id, "name": name, "shortDescription": {"text": text}}
                          for rule_id, name, text in _RULES],
            }},
            "results": results,
        }],
    }
