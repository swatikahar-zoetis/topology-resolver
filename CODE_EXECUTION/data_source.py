"""Core logic for the `resource` section (contract v2.0, section 3.2) of ONE incident.

Ported from the standalone `itops_diag_ci_topology_resolver.py` script so it can be served as a
Topaz Fabric CODE_EXECUTION tool (see `main.py`), while maintaining the existing output structure.

Input : the case envelope produced by the T01 tool (`itops_diag_incident_context_from_tool`).
Output: the same envelope with `resource` filled; triage ... review stay null until their own
        tools run.

Vocabulary values (resource type, platform, OS family, topology role) and the allowed `ids` /
`attrs` keys come from `data/registry.json`.

CMDB-sourced values come from `fetch_cmdb()`, backed by `cmdb_client`: the CMDB API first, falling
back to the exported `data/cmdb_ci_server_Linux.xlsx` dump when the API is not configured, errors,
or has no record for the host. Hostname prefixes AZR/AWV determine cloud facts first; otherwise
the CMDB virtual flag and manufacturer determine platform and resource type. The OS family comes
from the Group line in the T01 description. When neither CMDB source answers,
`DEFAULT_ASSUME_IS_VIRTUAL` keeps the case moving and the caller flags it via the
IS_VIRTUAL_ASSUMED warning.

The hosting console (VMware/Lenovo XCC/HPE iLO/escalate) comes from
`cmdb_client.classify_hosting` and is reported under `ext.hosting`. Symptom classification uses
the ticket description and is handled by the incident classifier tool, not this one.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import cmdb_client
from constants import (
    CMDB_DUMP_WARNING,
    CMDB_UNAVAILABLE,
    DEFAULT_ASSUME_IS_VIRTUAL,
    IS_VIRTUAL_ASSUMED,
    RESOURCE_TYPE_CLOUD,
    RESOURCE_TYPE_PHYSICAL,
    RESOURCE_TYPE_VIRTUAL,
    RESOURCE_TYPE_UNKNOWN,
    STEP,
    TOOL_NAME,
)

REGISTRY_PATH = Path(__file__).with_name("data") / "registry.json"
SCHEMA_PATH = Path(__file__).with_name("data") / "diagnostic_case.schema.json"


# ---------------------------------------------------------------- registry ---


def load_registry(path: Path = REGISTRY_PATH) -> dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}


def vocab_value(registry: dict[str, Any], name: str, value: str | None, fallback: str = "UNKNOWN") -> str:
    """Return value when registered under registry.vocab[name], else the fallback."""
    allowed = registry.get("vocab", {}).get(name, [])
    if value in allowed:
        return value
    return fallback if fallback in allowed else "UNKNOWN"


def registered_keys(registry: dict[str, Any], section: str, values: dict[str, Any]) -> dict[str, Any]:
    """Drop keys that are not listed in registry.ids / registry.attrs (rule 3)."""
    allowed = registry.get(section, {})
    return {key: value for key, value in values.items() if key in allowed}


def get_registry_revision(registry_path: Path = REGISTRY_PATH) -> Any:
    return load_registry(registry_path).get("registry_revision")


# Registry is static reference data; load once at import time.
_REGISTRY = load_registry()


# -------------------------------------------------------------------- cmdb ---


def os_family_of(description: str | None) -> tuple[str, str]:
    """Extract the T01 description's Group line and determine its OS family."""
    text = description if isinstance(description, str) else ""
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {"'", '"'}:
        text = text[1:-1]
    match = re.search(r"^\s*Group\s*:\s*(.*?)\s*$", text, re.IGNORECASE | re.MULTILINE)
    group = match.group(1) if match else None
    family, token = cmdb_client.os_family_from_group(group)
    return family, ("T01_DESCRIPTION_GROUP" if token else "NONE")


def hostname_from_description(description: str | None) -> tuple[str | None, str | None]:
    """Extract the explicit Host line when T01 did not populate impacted_resource.hostname."""
    text = description if isinstance(description, str) else ""
    match = re.search(r"^\s*Host\s*:\s*([^\s,;]+)", text, re.IGNORECASE | re.MULTILINE)
    if not match:
        return None, None
    name = match.group(1).strip().lower()
    return name.split(".", 1)[0], name if "." in name else None


def fetch_cmdb(
    hostname: str | None,
    ip_address: str | None,
    monitoring_id: str | None,
    source: cmdb_client.CmdbSource | None = None,
    assignment_group: str | None = None,
    assume_is_virtual: bool | None = DEFAULT_ASSUME_IS_VIRTUAL,
    description: str | None = None,
) -> dict[str, Any] | None:
    """Resolve the CI and shape it into the block this tool consumes.

    `source` is the swap point. The default resolves the CMDB API first and falls back to the
    exported dump when the API is unavailable; whichever source answers is recorded in
    `cmdb_origin`. Hostname cloud prefixes take priority over CMDB values. Otherwise the CMDB
    virtual flag and manufacturer determine the platform. When neither source answers,
    `assume_is_virtual` keeps the scenario moving and the caller flags it.
    """
    source = source or cmdb_client.get_source("auto")
    record: dict[str, Any] | None = None
    try:
        record = source.get(hostname)
    except NotImplementedError:
        record = None

    cmdb_answered = record is not None
    if not cmdb_answered:
        if assume_is_virtual is None or not hostname:
            return None
        record = {"name": hostname, "is_virtual": assume_is_virtual, "manufacturer": None}

    # The source that actually answered, not the one we asked.
    origin = (getattr(source, "last_origin", None) or source.source_name) if cmdb_answered else "ASSUMED"

    # Cloud hostname prefixes take precedence; otherwise use CMDB virtuality and manufacturer.
    cmdb_is_virtual = record.get("is_virtual")
    platform, is_virtual, platform_source = cmdb_client.resolve_platform(
        hostname or record.get("name"), record.get("manufacturer"), cmdb_is_virtual
    )
    conflicts: list[dict[str, Any]] = []
    if cmdb_answered and cmdb_client.virtual_disagrees(is_virtual, cmdb_is_virtual):
        conflicts.append(
            {
                "field": "is_virtual",
                "values": [
                    {"value": is_virtual, "source": platform_source},
                    {"value": cmdb_is_virtual, "source": f"{origin}:Is Virtual"},
                ],
                "resolution": "HOSTNAME_PREFIX_WINS",
            }
        )

    hosting = cmdb_client.classify_hosting(
        hostname or record.get("name"), is_virtual, record.get("manufacturer")
    )
    if platform_source.startswith("HOSTNAME_PREFIX_"):
        resource_type = RESOURCE_TYPE_CLOUD
    elif is_virtual is True:
        resource_type = RESOURCE_TYPE_VIRTUAL
    elif is_virtual is False:
        resource_type = RESOURCE_TYPE_PHYSICAL
    else:
        resource_type = RESOURCE_TYPE_UNKNOWN
    os_family, os_source = os_family_of(description)
    fact_source = (
        platform_source
        if cmdb_answered or platform_source.startswith("HOSTNAME_PREFIX_")
        else "ASSUMED"
    )

    return {
        "resolution": "RESOLVED" if cmdb_answered else "RESOLVED_LOW_CONFIDENCE",
        "method": "HOSTNAME_EXACT" if cmdb_answered else "ASSUMED_IS_VIRTUAL",
        "score": 1 if cmdb_answered else None,
        "sys_id": record.get("sys_id"),
        "name": record.get("name"),
        "class": record.get("ci_class"),
        "operational_status": record.get("operational_status"),
        "ip_address": record.get("ip_address"),
        "candidates": [],
        "resource_type": resource_type,
        "platform": platform,
        "os_family": os_family,
        "is_virtual": is_virtual,
        "environment": record.get("environment"),
        "criticality": None,
        "conflicts": conflicts,
        "sources": {
            "platform": fact_source,
            "resource_type": fact_source,
            "os_family": os_source,
            "is_virtual": fact_source,
        },
        "attrs": {
            "os_name": record.get("operating_system"),
            "os_version": record.get("os_version"),
        },
        "ids": {
            "fqdn": record.get("fqdn"),
            "serial_number": record.get("serial_number"),
        },
        "topology_nodes": [],
        "topology_source": "CMDB" if cmdb_answered else "UNKNOWN",
        "hosting": hosting,
        "cmdb_answered": cmdb_answered,
        "cmdb_origin": origin,
        "cmdb_fallback_reason": getattr(source, "last_fallback_reason", None),
        "record": record,
    }


# ----------------------------------------------------------------- helpers ---


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ci_block(cmdb: dict[str, Any] | None, ticket_ci_sys_id: Any) -> dict[str, Any]:
    if cmdb is None:
        return {
            "resolution": "UNRESOLVED",
            "method": None,
            "score": None,
            "sys_id": None,
            "name": None,
            "class": None,
            "operational_status": None,
            "ticket_ci_agrees": None,
            "ticket_ci_agrees_reason": "CI sys_id is unavailable; the CMDB lookup did not resolve a CI.",
            "candidates": [],
        }
    ci_sys_id = cmdb.get("sys_id")
    ticket_sys_id = str(ticket_ci_sys_id).strip() if ticket_ci_sys_id is not None else ""
    resolved_sys_id = str(ci_sys_id).strip() if ci_sys_id is not None else ""
    if not ticket_sys_id and not resolved_sys_id:
        ticket_ci_agrees = None
        ticket_ci_agrees_reason = (
            "incident_context.impacted_resource.ci_sys_id and resource.ci.sys_id are both missing."
        )
    elif not ticket_sys_id:
        ticket_ci_agrees = None
        ticket_ci_agrees_reason = "incident_context.impacted_resource.ci_sys_id is missing."
    elif not resolved_sys_id:
        ticket_ci_agrees = None
        ticket_ci_agrees_reason = "resource.ci.sys_id is missing."
    else:
        ticket_ci_agrees = ticket_sys_id == resolved_sys_id
        ticket_ci_agrees_reason = None

    return {
        "resolution": cmdb.get("resolution", "RESOLVED"),
        "method": cmdb.get("method"),
        "score": cmdb.get("score"),
        "sys_id": ci_sys_id,
        "name": cmdb.get("name"),
        "class": cmdb.get("class"),
        "operational_status": cmdb.get("operational_status"),
        "ticket_ci_agrees": ticket_ci_agrees,
        "ticket_ci_agrees_reason": ticket_ci_agrees_reason,
        "candidates": cmdb.get("candidates", []),
    }


def _fill_missing_impacted_resource_fields(
    impacted: dict[str, Any], resource: dict[str, Any]
) -> None:
    """Backfill blank T01 CI identifiers from the resolver's output block."""
    ci = resource.get("ci") or {}
    if ci.get("resolution") != "RESOLVED":
        return

    for target, source_key in (
        ("ci_name", ci.get("name")),
        ("ci_sys_id", ci.get("sys_id")),
        ("fqdn", (resource.get("ids") or {}).get("fqdn")),
        ("ip_address", next(iter(resource.get("ips") or []), None)),
    ):
        current = impacted.get(target)
        value = source_key
        if (current is None or (isinstance(current, str) and not current.strip())) and value:
            impacted[target] = value


def _profile_block(cmdb: dict[str, Any] | None, registry: dict[str, Any]) -> dict[str, Any]:
    if cmdb is None:
        return {
            "resource_type": "UNKNOWN",
            "platform": "UNKNOWN",
            "os_family": "UNKNOWN",
            "is_virtual": None,
            "environment": None,
            "criticality": None,
            "routing_ready": False,
            "conflicts": [],
            "sources": {},
            "attrs": {},
        }
    profile = {
        "resource_type": cmdb.get("resource_type") or "UNKNOWN",
        # PLATFORM is determined by the hostname prefix, then CMDB virtuality and manufacturer.
        "platform": cmdb.get("platform") or cmdb_client.PLATFORM_UNKNOWN,
        "os_family": (
            cmdb.get("os_family")
            if cmdb.get("os_family") in {"LINUX", "WINDOWS"}
            else vocab_value(registry, "os_family", cmdb.get("os_family"), "OTHER")
        ),
        "is_virtual": cmdb.get("is_virtual"),
        "environment": cmdb.get("environment"),
        "criticality": cmdb.get("criticality"),
        "routing_ready": False,
        "conflicts": cmdb.get("conflicts", []),
        "sources": cmdb.get("sources", {}),
        "attrs": {
            key: value
            for key, value in registered_keys(registry, "attrs", cmdb.get("attrs") or {}).items()
            if value is not None
        },
    }
    known = (
        profile["resource_type"] not in ("UNKNOWN", "OTHER")
        and profile["os_family"] not in ("UNKNOWN", "OTHER")
        and profile["platform"] != cmdb_client.PLATFORM_UNKNOWN
    )
    escalate = bool((cmdb.get("hosting") or {}).get("escalate"))
    profile["routing_ready"] = known and not profile["conflicts"] and not escalate
    return profile


def _topology_block(
    cmdb: dict[str, Any] | None, hostname: str | None, ci_name: str | None, registry: dict[str, Any]
) -> dict[str, Any]:
    self_name = ci_name or hostname
    if cmdb is None:
        role = vocab_value(registry, "topology_role", "SELF", "OTHER")
        nodes = [{"role": role, "name": self_name, "sys_id": None, "ids": {}}] if self_name else []
        return {
            "source": "UNKNOWN",
            "nodes": nodes,
            "related_names": sorted({n["name"] for n in nodes if n["name"]}),
        }
    nodes = [
        {
            "role": vocab_value(registry, "topology_role", node.get("role"), "OTHER"),
            "name": node.get("name"),
            "sys_id": node.get("sys_id"),
            "ids": registered_keys(registry, "ids", node.get("ids") or {}),
        }
        for node in cmdb.get("topology_nodes", [])
    ]
    return {
        "source": cmdb.get("topology_source", "CMDB"),
        "nodes": nodes,
        "related_names": sorted({n["name"] for n in nodes if n["name"]}),
    }


# ------------------------------------------------------------ section build --


def build_resource(
    incident_context: dict[str, Any],
    registry: dict[str, Any] | None = None,
    source: cmdb_client.CmdbSource | None = None,
    assume_is_virtual: bool | None = DEFAULT_ASSUME_IS_VIRTUAL,
) -> dict[str, Any]:
    """Build the `resource` section (contract section 3.2) from a filled incident_context."""
    registry = registry if registry is not None else _REGISTRY
    impacted = incident_context.get("impacted_resource") or {}
    monitoring = incident_context.get("monitoring_source") or {}

    hostname = impacted.get("hostname")
    fqdn = impacted.get("fqdn")
    ip_address = impacted.get("ip_address")
    monitoring_id = monitoring.get("monitoring_id")
    description = incident_context.get("description")

    if not isinstance(hostname, str) or not hostname.strip():
        hostname, description_fqdn = hostname_from_description(description)
        if hostname:
            impacted["hostname"] = hostname
            if not fqdn and description_fqdn:
                fqdn = description_fqdn
                impacted["fqdn"] = fqdn

    source = source or cmdb_client.get_source("auto")
    cmdb = fetch_cmdb(
        hostname,
        ip_address,
        monitoring_id,
        source,
        assume_is_virtual=assume_is_virtual,
        description=description,
    )
    ci = _ci_block(cmdb, impacted.get("ci_sys_id"))

    ids: dict[str, Any] = {"hostname": hostname, "fqdn": fqdn}
    if monitoring.get("source") == "LOGICMONITOR":
        ids["lm_device_id"] = monitoring_id
    elif monitoring.get("source") == "DYNATRACE":
        ids["dt_entity_id"] = monitoring_id
    if cmdb:
        ids.update({k: v for k, v in (cmdb.get("ids") or {}).items() if v is not None})
    ids = registered_keys(registry, "ids", ids)
    if ids.get("fqdn") is None and cmdb and (cmdb.get("ids") or {}).get("fqdn"):
        ids["fqdn"] = cmdb["ids"]["fqdn"]

    warnings: list[str] = []
    ext: dict[str, Any] = {}
    if cmdb is None:
        warnings.append(CMDB_UNAVAILABLE)
    else:
        if not cmdb["cmdb_answered"]:
            warnings.extend([CMDB_UNAVAILABLE, IS_VIRTUAL_ASSUMED])
        elif cmdb["cmdb_origin"] == "CMDB_DUMP_XLSX":
            # Real CI facts, but served by the export because the API did not answer.
            warnings.extend([CMDB_UNAVAILABLE, CMDB_DUMP_WARNING])
        hosting = cmdb["hosting"]
        ext["hosting"] = {
            "platform_type": hosting["platform_type"],
            "resource_type": hosting["resource_type"],
            "hosting_platform": hosting["hosting_platform"],
            "hosting_type": hosting["hosting_type"],
            "virtualization": hosting["virtualization"],
            "manufacturer": hosting["manufacturer"],
            "diagnostic_target": hosting["diagnostic_target"],
            "rule_id": hosting["rule_id"],
            "escalate": hosting["escalate"],
            "reason": hosting["reason"],
            "is_virtual_source": cmdb["cmdb_origin"],
            "cmdb_fallback_reason": cmdb["cmdb_fallback_reason"],
        }

    resource = {
        "status": "PARTIAL" if cmdb is None or not cmdb["cmdb_answered"] else "OK",
        "tool": TOOL_NAME,
        "at": _now(),
        "warnings": warnings,
        "ci": ci,
        "profile": _profile_block(cmdb, registry),
        "ips": list(
            dict.fromkeys(
                ip for ip in (ip_address, cmdb.get("ip_address") if cmdb else None) if ip
            )
        ),
        "ids": ids,
        "topology": _topology_block(cmdb, hostname, ci.get("name"), registry),
        "ext": ext,
    }
    _fill_missing_impacted_resource_fields(impacted, resource)
    resource["ci"] = _ci_block(cmdb, impacted.get("ci_sys_id"))
    return resource


def unwrap_case(payload: Any) -> dict[str, Any]:
    """Find the case envelope inside whatever wrapper the upstream node delivered."""
    seen = 0
    while seen < 10:
        seen += 1
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except json.JSONDecodeError:
                break
            continue
        if isinstance(payload, list):
            if len(payload) != 1:
                raise ValueError(f"Payload holds {len(payload)} sections; this tool processes one incident.")
            payload = payload[0]
            continue
        if not isinstance(payload, dict):
            break
        if payload.get("incident_context"):
            return payload
        for key in ("case", "output", "response", "result", "body", "data"):
            if key in payload:
                payload = payload[key]
                break
        else:
            break
    raise ValueError("Payload has no incident_context section; run the T01 tool first.")


def resolve_case(payload: Any, registry: dict[str, Any] | None = None) -> dict[str, Any]:
    """Take the T01 case envelope and return it with `resource`, `status` and `trace` updated."""
    registry = registry if registry is not None else _REGISTRY
    case = unwrap_case(payload)

    context = case["incident_context"]
    started = datetime.now(timezone.utc)
    case["resource"] = build_resource(context, registry)
    elapsed_ms = int((datetime.now(timezone.utc) - started).total_seconds() * 1000)

    previous_warnings = (case.get("status") or {}).get("warnings") or []
    case["status"] = {
        "step": STEP,
        "conditional_key": "CONTINUE",
        "handoff": None,
        "warnings": list(previous_warnings) + case["resource"]["warnings"],
    }
    case["trace"] = list(case.get("trace") or []) + [
        {"step": STEP, "tool": TOOL_NAME, "at": case["resource"]["at"], "ms": elapsed_ms, "key": "CONTINUE"}
    ]
    return case
