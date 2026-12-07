"""CMDB API access + hosting-platform classification (single source of truth).

Ported from the standalone `cmdb_client.py` module (used by
`itops_diag_ci_topology_resolver.py`) so the Topaz Fabric tool keeps the exact same mapping
behaviour. Owns four things so the rule can never drift between callers:

  1. WHERE CI facts come from        -> CmdbSource implementations
  2. HOW platform / is_virtual are decided -> resolve_platform()
  3. HOW hosting platform is decided -> classify_hosting()   (the flowchart if/else)
  4. HOW OS family is decided        -> os_family_from_group() (T01 description Group line)

------------------------------------------------------------------------------
MAPPING (as specified)
------------------------------------------------------------------------------
  PLATFORM       LENOVO / HPE / VMWARE / AZURE / AWS
                                             <- hostname prefix, CMDB virtual, manufacturer
  RESOURCE_TYPE  PHYSICAL / VIRTUAL / CLOUD  <- hostname prefix and CMDB virtual
  OS             LINUX / WINDOWS             <- Group line in SNOW ticket description
  SYMPTOM        Server Down / etc           <- SNOW ticket description   (owned by T03)

------------------------------------------------------------------------------
PLATFORM / IS_VIRTUAL DECISION (resolve_platform)
------------------------------------------------------------------------------
    hostname prefix AZR (any case) -> platform AZURE, is_virtual True
    hostname prefix AWV (any case) -> platform AWS,   is_virtual True
    otherwise virtual True         -> platform VMWARE
    otherwise virtual False        -> manufacturer LENOVO/HPE, or UNKNOWN

------------------------------------------------------------------------------
HOSTING PLATFORM DECISION (classify_hosting, in this exact order)
------------------------------------------------------------------------------
    hostname prefix "AWV"  -> AWS                       (cloud)
    hostname prefix "AZR"  -> Azure                     (cloud)
    anything else          -> On-Prem, then ask the CMDB API:
        is_virtual TRUE    -> Virtual  -> VMware vSphere         (VMWARE_VSPHERE)
        is_virtual FALSE   -> Physical -> manufacturer?
                                  Lenovo -> Lenovo XCC console   (LENOVO_XCC)
                                  HPE    -> HPE iLO              (HPE_ILO)
                                  other  -> not covered, escalate
        is_virtual missing -> cannot decide, escalate

------------------------------------------------------------------------------
PRODUCTION SWITCH
------------------------------------------------------------------------------
ApiCmdbSource is the production path. Implement its fetch() against the real
ServiceNow CMDB table and nothing else changes - every source returns the same
normalised record:

    name, manufacturer, is_virtual, operating_system, os_version, os_display,
    environment, ci_class, operational_status, install_status, fqdn, ip_address,
    serial_number, model_number, support_group, owner_group, domain,
    hosted_by, primary_functional_area, dmz
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import requests
from dotenv import load_dotenv

logger = logging.getLogger(__name__)
load_dotenv()

DUMP_PATH = Path(__file__).with_name("data") / "cmdb_ci_server_Linux.xlsx"


def _env(key: str) -> str:
    """Read a config value straight from the environment (populated from .env by load_dotenv)."""
    return os.getenv(key, "").strip()

# Column names exactly as exported by the CMDB (dump headers == API-ish labels).
COL_NAME = "Computer Name"
COL_MANUFACTURER = "Manufacturer"
COL_IS_VIRTUAL = "Is Virtual"
COL_OS = "Operating System"
COL_OS_VERSION = "OS Version"

# Hostname prefixes that identify cloud-hosted resources.
AWS_PREFIX = "AWV"
AZURE_PREFIX = "AZR"

# Manufacturer values with a defined out-of-band console in the flowchart.
LENOVO = "LENOVO"
HPE = "HPE"

PLATFORM_AWS = "AWS"
PLATFORM_AZURE = "AZURE"
PLATFORM_ONPREM = "ON_PREM"

HOSTING_CLOUD_AWS = "CLOUD_AWS"
HOSTING_CLOUD_AZURE = "CLOUD_AZURE"
HOSTING_ON_PREM_VIRTUAL = "ON_PREM_VIRTUAL"
HOSTING_ON_PREM_PHYSICAL = "ON_PREM_PHYSICAL"
HOSTING_ON_PREM_UNKNOWN = "ON_PREM_UNKNOWN"

TARGET_VMWARE = "VMWARE_VSPHERE"
TARGET_LENOVO = "LENOVO_XCC"
TARGET_HPE = "HPE_ILO"

RESOURCE_VIRTUAL = "Virtual"
RESOURCE_PHYSICAL = "Physical"
RESOURCE_UNKNOWN = "Unknown"

# Every value is upper-cased so route keys are stable.
PLATFORM_UNKNOWN = "UNKNOWN"
PLATFORM_VMWARE = "VMWARE"

# Manufacturers that mean the host is physical. Anything else - including an
# empty cell, VMWare, RedHat or Microsoft - means virtual.
PHYSICAL_MANUFACTURERS = {LENOVO, HPE}

# Hostname prefixes that identify cloud hosts, checked case-insensitively.
VIRTUAL_PLATFORM_PREFIXES = (
    ("AZR", PLATFORM_AZURE),
    ("AWV", PLATFORM_AWS),
)


def resolve_platform(
    hostname: str | None,
    manufacturer: str | None,
    cmdb_is_virtual: bool | None = None,
) -> tuple[str, bool | None, str]:
    """Resolve platform and virtuality from cloud hostname prefixes, then CMDB facts."""
    maker = (_text(manufacturer) or "").upper()
    host = (_text(hostname) or "").upper()
    for prefix, platform in VIRTUAL_PLATFORM_PREFIXES:
        if host.startswith(prefix):
            return platform, True, f"HOSTNAME_PREFIX_{prefix}"

    if cmdb_is_virtual is True:
        return PLATFORM_VMWARE, True, "CMDB_VIRTUAL"
    if cmdb_is_virtual is False:
        if maker in PHYSICAL_MANUFACTURERS:
            return maker, False, "CMDB_MANUFACTURER"
        return PLATFORM_UNKNOWN, False, "CMDB_MANUFACTURER_UNSUPPORTED"
    return PLATFORM_UNKNOWN, None, "CMDB_VIRTUAL_UNKNOWN"


def virtual_disagrees(derived: bool | None, cmdb_value: bool | None) -> bool:
    """True when the resolved is_virtual value contradicts the CMDB virtual value."""
    return cmdb_value is not None and derived != cmdb_value


def _text(value: Any) -> str | None:
    """Normalise a cell / field to a clean string, or None when empty."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"nan", "nat", "none", "null"}:
        return None
    return text


def _to_bool(value: Any) -> bool | None:
    """is_virtual -> True / False / None. Never guesses on an unrecognised value."""
    if isinstance(value, bool):
        return value
    text = _text(value)
    if text is None:
        return None
    lowered = text.lower()
    if lowered in {"true", "yes", "y", "1", "1.0"}:
        return True
    if lowered in {"false", "no", "n", "0", "0.0"}:
        return False
    return None


def os_family_from_group(assignment_group: str | None) -> tuple[str, str | None]:
    """Determine OS family from Linux or Windows text in the incident Group field."""
    group = (_text(assignment_group) or "").upper()
    has_linux = "LINUX" in group
    has_windows = "WINDOWS" in group
    if has_linux == has_windows:
        return "UNKNOWN", None
    return ("LINUX", "LINUX") if has_linux else ("WINDOWS", "WINDOWS")


def normalise_record(raw: dict[str, Any]) -> dict[str, Any]:
    """Map a raw CMDB row/payload onto the shared record shape."""
    os_name = _text(raw.get(COL_OS)) or _text(raw.get("os"))
    os_version = _text(raw.get(COL_OS_VERSION)) or _text(raw.get("os_version"))
    os_display = " ".join(part for part in (os_name, os_version) if part) or None
    return {
        "name": (
            _text(raw.get(COL_NAME))
            or _text(raw.get("hostname"))
            or _text(raw.get("host_name"))
            or _text(raw.get("name"))
        ),
        "manufacturer": _text(raw.get(COL_MANUFACTURER)) or _text(raw.get("manufacturer")),
        "is_virtual": _to_bool(raw.get(COL_IS_VIRTUAL) if COL_IS_VIRTUAL in raw else raw.get("virtual")),
        "operating_system": os_name,
        "os_version": os_version,
        "os_display": os_display,
        "environment": _text(raw.get("Environment")) or _text(raw.get("environment")),
        "ci_class": _text(raw.get("Class")) or _text(raw.get("sys_class_name")),
        "operational_status": _text(raw.get("Operational status")) or _text(raw.get("operational_status")),
        "install_status": _text(raw.get("Install Status")) or _text(raw.get("install_status")),
        "fqdn": _text(raw.get("Fully qualified domain name")) or _text(raw.get("fqdn")),
        "ip_address": _text(raw.get("IP Address")) or _text(raw.get("ip_address")),
        "serial_number": _text(raw.get("Serial number")) or _text(raw.get("serial_number")),
        "model_number": _text(raw.get("Model number")) or _text(raw.get("model_id")),
        "support_group": _text(raw.get("Support Group")),
        "owner_group": _text(raw.get("Owner Group")),
        "domain": _text(raw.get("Domain")),
        "hosted_by": _text(raw.get("Hosted By")),
        "primary_functional_area": _text(raw.get("Primary Functional Area")),
        "dmz": _text(raw.get("DMZ")),
        "sys_id": _text(raw.get("sys_id")),
    }


def load_case(path: Path | str) -> dict[str, Any]:
    """Read a pipeline case file, tolerating the wrappers the runners add.

    Accepts the bare case, a single-element list, and tool-runner envelopes that
    nest it under one or more `output` keys alongside `metrics`.
    """
    case = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(case, list):
        if len(case) != 1:
            raise ValueError(f"{path} holds {len(case)} cases; this tool processes one incident.")
        case = case[0]
    # Unwrap {"output": {"output": {...}}, "metrics": {...}} - any depth.
    while isinstance(case, dict) and "incident_context" not in case and isinstance(case.get("output"), (dict, list)):
        case = case["output"]
        if isinstance(case, list) and len(case) == 1:
            case = case[0]
    if not isinstance(case, dict):
        raise ValueError(f"{path} does not contain a case object.")
    return case


class CmdbSource:
    """Interface shared by every CMDB implementation."""

    source_name = "CMDB"
    available = True

    def get(self, hostname: str | None) -> dict[str, Any] | None:
        raise NotImplementedError


class ApiCmdbSource(CmdbSource):
    """Production CMDB API source: the ServiceNow process API (client-credentials OAuth).

    Configured entirely from the environment (loaded from .env via load_dotenv, read with
    os.getenv): CLIENT_ID, CLIENT_SECRET, SNOW_ENDPOINT, SNOW_API_URL (or SNOW_URL), plus the
    optional SNOW_TOKEN_URL, SNOW_SCOPE, SNOW_CA_BUNDLE, SNOW_VERIFY_SSL, SNOW_TIMEOUT. Until
    those are granted the source reports itself unavailable, and the caller decides how to
    degrade - it never fabricates a CI.
    """

    source_name = "CMDB_API"

    def __init__(self, table: str = "cmdb_ci_server") -> None:
        self.table = table

    @property
    def available(self) -> bool:  # type: ignore[override]
        return bool(
            _env("SNOW_ENDPOINT")
            and (_env("SNOW_API_URL") or _env("SNOW_URL"))
            and _env("CLIENT_ID")
            and _env("CLIENT_SECRET")
        )

    def fetch(self, hostname: str) -> dict[str, Any] | None:
        """Query the ServiceNow CMDB for ONE CI via the configured process API.

        Returns the raw record dict (or None) - normalise_record() handles both the API field
        names (`sys_class_name`, `virtual`, ...) and the export header names.
        """
        endpoint = _env("SNOW_ENDPOINT")
        client_id = _env("CLIENT_ID")
        client_secret = _env("CLIENT_SECRET")
        api_url_setting = _env("SNOW_API_URL") or _env("SNOW_URL")
        if not (endpoint and client_id and client_secret and api_url_setting):
            return None

        endpoint = endpoint.rstrip("/") + "/"
        api_url = (
            api_url_setting
            if api_url_setting.lower().startswith(("http://", "https://"))
            else urljoin(endpoint, api_url_setting.lstrip("/"))
        )
        token_url = _env("SNOW_TOKEN_URL")
        if not token_url:
            token_url = urljoin(endpoint, "oauth_token.do")
        elif not token_url.lower().startswith(("http://", "https://")):
            token_url = urljoin(endpoint, token_url.lstrip("/"))

        scope = _env("SNOW_SCOPE")
        ca_bundle = _env("SNOW_CA_BUNDLE")
        verify_setting = _env("SNOW_VERIFY_SSL").lower()
        verify: bool | str = (
            str(Path(ca_bundle).expanduser()) if ca_bundle else verify_setting not in {"false", "0", "no", "off"}
        )
        if isinstance(verify, str) and not Path(verify).is_file():
            logger.error("Configured SNOW_CA_BUNDLE does not exist")
            return None

        timeout = float(_env("SNOW_TIMEOUT") or "30")
        token_form = {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
        }
        if scope:
            token_form["scope"] = scope

        try:
            token_response = requests.post(
                token_url,
                data=token_form,
                headers={"Accept": "application/json"},
                timeout=timeout,
                verify=verify,
            )
            token_response.raise_for_status()
            access_token = token_response.json().get("access_token")
            if not access_token:
                logger.warning("ServiceNow OAuth response did not contain an access token")
                return None

            fields = (
                "sys_id,name,hostname,host_name,sys_class_name,operational_status,virtual,manufacturer,"
                "os,os_version,environment,fqdn,ip_address,serial_number"
            )
            headers = {
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            }
            response = requests.post(
                api_url,
                json={
                    "tool_name": "topaz_fabric",
                    "task_type": self.table,
                    "action": "read",
                    "fields": fields,
                    "eQuery": f"name={hostname}",
                    "offset": 0,
                    "limit": 10,
                },
                headers=headers,
                timeout=timeout,
                verify=verify,
            )
            response.raise_for_status()
            body = response.json()
            result = body.get("result", body) if isinstance(body, dict) else {}
            records = result.get("records", []) if isinstance(result, dict) else []
            if isinstance(records, dict):
                records = [records]
            logger.info("CMDB records retrieved for %s: %d", hostname, len(records))
            return records[0] if records else None
        except (requests.RequestException, ValueError, TypeError) as exc:
            logger.warning("ServiceNow CMDB lookup failed: %s", type(exc).__name__)
            return None

    def get(self, hostname: str | None) -> dict[str, Any] | None:
        key = _text(hostname)
        if key is None or not self.available:
            return None
        raw = self.fetch(key)
        return normalise_record(raw) if raw else None


class ExcelCmdbSource(CmdbSource):
    """CMDB facts from the exported dump. Offline stand-in for the API."""

    source_name = "CMDB_DUMP_XLSX"

    def __init__(self, path: Path | str = DUMP_PATH) -> None:
        self.path = Path(path)
        self._records: dict[str, dict[str, Any]] | None = None

    def _load(self) -> dict[str, dict[str, Any]]:
        if self._records is not None:
            return self._records
        if not self.path.exists():
            raise FileNotFoundError(f"CMDB dump not found: {self.path}")
        import pandas as pd

        # dtype=str keeps OS Version exactly as exported ("8.10" stays "8.10";
        # float parsing would silently turn it into 8.1).
        frame = pd.read_excel(self.path, dtype=str)
        records: dict[str, dict[str, Any]] = {}
        for raw in frame.to_dict(orient="records"):
            record = normalise_record(raw)
            if record["name"]:
                records[record["name"].upper()] = record
        self._records = records
        return records

    def get(self, hostname: str | None) -> dict[str, Any] | None:
        key = _text(hostname)
        if key is None:
            return None
        return self._load().get(key.upper())

    def __len__(self) -> int:
        return len(self._load())


class FallbackCmdbSource(CmdbSource):
    """CMDB API first, exported dump second.

    Use the API whenever it is configured and answers. If it is not configured,
    raises, or has no record for the host, fall back to cmdb_ci_server_Linux.xlsx
    so the pipeline keeps running offline. `last_origin` always names the source
    that actually produced the record, so the caller can report it honestly.
    """

    source_name = "CMDB_API_WITH_DUMP_FALLBACK"

    def __init__(self, api: CmdbSource | None = None, path: Path | str = DUMP_PATH) -> None:
        self.api = api or ApiCmdbSource()
        self.dump = ExcelCmdbSource(path)
        self.last_origin: str | None = None
        self.last_fallback_reason: str | None = None

    @property
    def available(self) -> bool:  # type: ignore[override]
        return self.api.available or self.dump.path.exists()

    def get(self, hostname: str | None) -> dict[str, Any] | None:
        self.last_origin = None
        self.last_fallback_reason = None

        if not self.api.available:
            self.last_fallback_reason = "API_NOT_CONFIGURED"
        else:
            try:
                record = self.api.get(hostname)
            except NotImplementedError:
                self.last_fallback_reason = "API_NOT_IMPLEMENTED"
            except Exception as exc:  # network/auth/5xx - degrade, never fabricate
                self.last_fallback_reason = f"API_ERROR: {type(exc).__name__}"
            else:
                if record is not None:
                    self.last_origin = self.api.source_name
                    return record
                self.last_fallback_reason = "API_NO_RECORD"

        try:
            record = self.dump.get(hostname)
        except FileNotFoundError:
            return None
        if record is not None:
            self.last_origin = self.dump.source_name
        return record


def get_source(mode: str = "auto", path: Path | str = DUMP_PATH) -> CmdbSource:
    """auto = API when available, dump otherwise. api/dump force one source."""
    if mode == "auto":
        return FallbackCmdbSource(path=path)
    if mode == "api":
        return ApiCmdbSource()
    if mode == "dump":
        return ExcelCmdbSource(path)
    raise ValueError(f"unknown CMDB mode: {mode!r}")


def resource_type_of(is_virtual: bool | None) -> str:
    """RESOURCE_TYPE comes from the CMDB is_virtual field."""
    if is_virtual is True:
        return RESOURCE_VIRTUAL
    if is_virtual is False:
        return RESOURCE_PHYSICAL
    return RESOURCE_UNKNOWN


def classify_hosting(hostname: str | None, is_virtual: bool | None, manufacturer: str | None) -> dict[str, Any]:
    """The hosting flowchart, written as the literal if/else chain it describes."""
    host = (_text(hostname) or "").upper()
    maker = (_text(manufacturer) or "").upper()

    # --- Cloud is decided by hostname prefix alone, before any CMDB question. ---
    if host.startswith(AWS_PREFIX):
        return {
            "platform_type": "Cloud",
            "platform": PLATFORM_AWS,
            "hosting_platform": "AWS",
            "hosting_type": HOSTING_CLOUD_AWS,
            "resource_type": "Cloud (AWS)",
            "virtualization": None,
            "manufacturer": None,
            "diagnostic_target": None,
            "rule_id": "HOSTNAME_PREFIX_AWV",
            "escalate": False,
            "reason": "Cloud branch; the flowchart defines no on-prem console for AWS.",
        }

    if host.startswith(AZURE_PREFIX):
        return {
            "platform_type": "Cloud",
            "platform": PLATFORM_AZURE,
            "hosting_platform": "Azure",
            "hosting_type": HOSTING_CLOUD_AZURE,
            "resource_type": "Cloud (Azure)",
            "virtualization": None,
            "manufacturer": None,
            "diagnostic_target": None,
            "rule_id": "HOSTNAME_PREFIX_AZR",
            "escalate": False,
            "reason": "Cloud branch; the flowchart defines no on-prem console for Azure.",
        }

    # --- Everything else is On-Prem: now the CMDB decides virtual vs physical. ---
    if is_virtual is True:
        return {
            "platform_type": "VMware",
            "platform": PLATFORM_ONPREM,
            "hosting_platform": "VMware vSphere",
            "hosting_type": HOSTING_ON_PREM_VIRTUAL,
            "resource_type": "VMware (vSphere)",
            "virtualization": "VMware vSphere",
            "manufacturer": _text(manufacturer),
            "diagnostic_target": TARGET_VMWARE,
            "rule_id": "CMDB_IS_VIRTUAL_TRUE",
            "escalate": False,
            "reason": None,
        }

    if is_virtual is False:
        if maker == LENOVO:
            return {
                "platform_type": "Physical",
                "platform": PLATFORM_ONPREM,
                "hosting_platform": "On-Premises (Physical)",
                "hosting_type": HOSTING_ON_PREM_PHYSICAL,
                "resource_type": "PHYSICAL (LENOVO)",
                "virtualization": None,
                "manufacturer": _text(manufacturer),
                "diagnostic_target": TARGET_LENOVO,
                "rule_id": "CMDB_MANUFACTURER_LENOVO",
                "escalate": False,
                "reason": None,
            }
        if maker == HPE:
            return {
                "platform_type": "Physical",
                "platform": PLATFORM_ONPREM,
                "hosting_platform": "On-Premises (Physical)",
                "hosting_type": HOSTING_ON_PREM_PHYSICAL,
                "resource_type": "PHYSICAL (HPE)",
                "virtualization": None,
                "manufacturer": _text(manufacturer),
                "diagnostic_target": TARGET_HPE,
                "rule_id": "CMDB_MANUFACTURER_HPE",
                "escalate": False,
                "reason": None,
            }
        return {
            "platform_type": "Physical",
            "platform": PLATFORM_ONPREM,
            "hosting_platform": "On-Premises (Physical)",
            "hosting_type": HOSTING_ON_PREM_PHYSICAL,
            "resource_type": "PHYSICAL (OTHER)",
            "virtualization": None,
            "manufacturer": _text(manufacturer),
            "diagnostic_target": None,
            "rule_id": "CMDB_MANUFACTURER_NOT_COVERED",
            "escalate": True,
            "reason": f"Manufacturer {_text(manufacturer) or 'missing'!r} has no console in the flowchart.",
        }

    # --- CMDB could not tell us virtual vs physical: do not guess. ---
    return {
        "platform_type": "Unknown",
        "platform": PLATFORM_ONPREM,
        "hosting_platform": "On-Premises (Undetermined)",
        "hosting_type": HOSTING_ON_PREM_UNKNOWN,
        "resource_type": "Unknown",
        "virtualization": None,
        "manufacturer": _text(manufacturer),
        "diagnostic_target": None,
        "rule_id": "CMDB_IS_VIRTUAL_MISSING",
        "escalate": True,
        "reason": "CMDB returned no is_virtual value, so virtual vs physical cannot be decided.",
    }
