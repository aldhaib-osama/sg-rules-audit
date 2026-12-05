import unittest

from sg_rules_audit import audit_groups


def group(rules, egress=None, gid="sg-1"):
    return {"GroupId": gid, "IpPermissions": rules,
            "IpPermissionsEgress": egress or []}


def world_rule(from_port, to_port, proto="tcp"):
    return {"IpProtocol": proto, "FromPort": from_port, "ToPort": to_port,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}


def issues(findings):
    return [f["issue"] for f in findings]


class AuditTests(unittest.TestCase):
    def test_ssh_open_to_world_high(self):
        doc = {"SecurityGroups": [group([world_rule(22, 22)])]}
        findings = audit_groups(doc)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertIn("SSH", findings[0]["issue"])

    def test_all_protocols_high(self):
        doc = {"SecurityGroups": [group([{"IpProtocol": "-1",
                                          "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])]}
        self.assertTrue(any("all protocols" in i for i in issues(audit_groups(doc))))

    def test_web_port_info_only(self):
        doc = {"SecurityGroups": [group([world_rule(443, 443)])]}
        findings = audit_groups(doc)
        self.assertEqual(findings[0]["severity"], "info")

    def test_internal_only_no_findings(self):
        rule = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}
        self.assertEqual(audit_groups({"SecurityGroups": [group([rule])]}), [])

    def test_ipv6_world_flagged(self):
        rule = {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389,
                "IpRanges": [], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}
        findings = audit_groups({"SecurityGroups": [group([rule])]})
        self.assertEqual(findings[0]["severity"], "high")

    def test_port_range_covering_sensitive(self):
        findings = audit_groups({"SecurityGroups": [group([world_rule(1, 1024)])]})
        self.assertTrue(any("SSH" in i for i in issues(findings)))

    def test_non_sensitive_world_medium(self):
        findings = audit_groups({"SecurityGroups": [group([world_rule(8080, 8080)])]})
        self.assertEqual(findings[0]["severity"], "medium")

    def test_unrestricted_egress_low(self):
        egress = [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
        findings = audit_groups({"SecurityGroups": [group([], egress)]})
        self.assertEqual(findings[0]["severity"], "low")

    def test_empty_document_info(self):
        self.assertEqual(audit_groups({"SecurityGroups": []})[0]["severity"], "info")

    def test_group_id_in_path(self):
        findings = audit_groups({"SecurityGroups": [group([world_rule(22, 22)], gid="sg-abc")]})
        self.assertIn("sg-abc", findings[0]["path"])


if __name__ == "__main__":
    unittest.main()
