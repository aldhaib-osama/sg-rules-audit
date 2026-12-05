"""Audit AWS security group rules (supplied as JSON) for common exposure
mistakes. Offline static check: it reads a file shaped like the output of
`aws ec2 describe-security-groups` and prints findings. It never calls AWS
and does not know your architecture, so a finding is a prompt to look, not
a verdict."""
import json
import sys

SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 1433: "MSSQL", 3306: "MySQL",
                   5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch",
                   27017: "MongoDB", 2375: "Docker API"}
OPEN_CIDRS = ("0.0.0.0/0", "::/0")


def port_span(rule):
    proto = rule.get("IpProtocol", "-1")
    if proto == "-1":
        return 0, 65535, True
    return rule.get("FromPort", 0), rule.get("ToPort", 65535), False


def rule_open_to_world(rule):
    cidrs = [ip.get("CidrIp") for ip in rule.get("IpRanges", [])]
    cidrs += [ip.get("CidrIpv6") for ip in rule.get("Ipv6Ranges", [])]
    return [c for c in cidrs if c in OPEN_CIDRS]


def audit_rule(group_id, direction, rule, findings):
    base = "/%s/%s" % (group_id, direction)
    if direction != "ingress":
        if rule_open_to_world(rule):
            findings.append({"severity": "low", "path": base,
                             "issue": "unrestricted egress to the internet"})
        return
    open_cidrs = rule_open_to_world(rule)
    if not open_cidrs:
        return
    low, high, all_proto = port_span(rule)
    if all_proto:
        findings.append({"severity": "high", "path": base,
                         "issue": "all protocols and ports open to " + ", ".join(open_cidrs)})
        return
    for port, name in SENSITIVE_PORTS.items():
        if low <= port <= high:
            findings.append({"severity": "high", "path": base,
                             "issue": "%s port %d open to %s" % (name, port, ", ".join(open_cidrs))})
            return
    if low <= 80 <= high or low <= 443 <= high:
        findings.append({"severity": "info", "path": base,
                         "issue": "web port open to the internet; confirm it is intended"})
    else:
        findings.append({"severity": "medium", "path": base,
                         "issue": "ports %d-%d open to %s" % (low, high, ", ".join(open_cidrs))})


def audit_groups(doc):
    findings = []
    groups = doc.get("SecurityGroups", doc if isinstance(doc, list) else [])
    if not groups:
        return [{"severity": "info", "path": "/SecurityGroups",
                 "issue": "no security groups found"}]
    for group in groups:
        gid = group.get("GroupId", "<unknown>")
        for rule in group.get("IpPermissions", []):
            audit_rule(gid, "ingress", rule, findings)
        for rule in group.get("IpPermissionsEgress", []):
            audit_rule(gid, "egress", rule, findings)
    return findings


def main(argv):
    if len(argv) != 2:
        print("usage: python sg_rules_audit.py <groups.json>", file=sys.stderr)
        return 2
    with open(argv[1], "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    findings = audit_groups(doc)
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    findings.sort(key=lambda f: order.get(f["severity"], 4))
    print(json.dumps({"findings": findings, "count": len(findings)}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
