# sg-rules-audit

Static audit of AWS security group rules for common exposure mistakes, for learning cloud network security basics.

You give it a JSON file shaped like `aws ec2 describe-security-groups` output. It reports findings as JSON: sensitive ports (SSH, RDP, databases, Docker API) open to the world, all-protocol rules open to the world, other world-open port ranges, unrestricted egress, and world-open web ports flagged only as info.

## What it is

- An offline educational checker. It reads one file and prints findings.
- A way to practice reading security group rules the way an auditor would.

## What it is NOT

- Not a full cloud audit and not a CIS benchmark certification.
- It never calls AWS. It only reads the file you give it.
- It does not know your architecture. A world-open port can be intended; a finding is a prompt to look, not a verdict.

## Usage

```
python sg_rules_audit.py example.json
```

`example.json` is fictional and intentionally contains findings so you can see the output shape.

## Tests

```
python -m unittest -v
```

[VERIFY: run the tests yourself before citing the count in an interview.]

## Provenance

Initial code was AI-assisted. [TO FILL: Dahoba's own review notes.]
