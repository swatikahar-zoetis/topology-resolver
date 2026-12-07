import sys
import unittest
from pathlib import Path

CODE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CODE_DIR))

from data_source import build_resource


class RecordingCmdbSource:
    source_name = "CMDB_API"

    def __init__(self):
        self.hostname = None

    def get(self, hostname):
        self.hostname = hostname
        return {
            "name": hostname,
            "manufacturer": None,
            "is_virtual": True,
            "operating_system": None,
            "os_version": None,
            "environment": None,
            "ci_class": "Server",
            "operational_status": "Operational",
            "fqdn": None,
            "ip_address": None,
            "serial_number": None,
            "sys_id": "test-sys-id",
        }


class HostnameFallbackTests(unittest.TestCase):
    def test_explicit_host_line_is_used_when_structured_hostname_is_missing(self):
        context = {
            "impacted_resource": {"hostname": None, "fqdn": None},
            "monitoring_source": {},
            "description": "Group: Linux Servers\nHost: kzdl6211\nSeverity Level: critical",
        }
        source = RecordingCmdbSource()

        resource = build_resource(context, source=source)

        self.assertEqual(source.hostname, "kzdl6211")
        self.assertEqual(context["impacted_resource"]["hostname"], "kzdl6211")
        self.assertEqual(resource["status"], "OK")
        self.assertNotIn("CMDB_API_UNAVAILABLE", resource["warnings"])

    def test_fqdn_host_line_populates_hostname_and_fqdn(self):
        context = {
            "impacted_resource": {"hostname": "", "fqdn": None},
            "monitoring_source": {},
            "description": "Host: app01.example.com\n",
        }
        source = RecordingCmdbSource()

        build_resource(context, source=source)

        self.assertEqual(source.hostname, "app01")
        self.assertEqual(context["impacted_resource"]["hostname"], "app01")
        self.assertEqual(context["impacted_resource"]["fqdn"], "app01.example.com")

    def test_linux_group_is_parsed_when_description_is_wrapped_in_quotes(self):
        context = {
            "impacted_resource": {"hostname": "kzdl6211"},
            "monitoring_source": {},
            "description": (
                '"Group: KZD/Production/Linux/KZD Linux, Devices by Type/Linux Servers\n'
                'Host: kzdl6211\nSeverity Level: critical"'
            ),
        }

        resource = build_resource(context, source=RecordingCmdbSource())

        self.assertEqual(resource["profile"]["os_family"], "LINUX")
        self.assertTrue(resource["profile"]["routing_ready"])


if __name__ == "__main__":
    unittest.main()
