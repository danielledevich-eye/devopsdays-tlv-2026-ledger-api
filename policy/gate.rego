package lab.gate

import rego.v1

default allow := false

allow if count(deny) == 0

ev(kind) := [e |
	some e in input.evidence
	e.kind == kind
	e.verified == true
]

# Rule 1: build-identity evidence must exist
deny contains "no verified build-identity evidence" if {
	count(ev("build-identity")) == 0
}

# Rule 2: build-identity signature must be verified
deny contains "build-identity signature is not verified" if {
	some e in ev("build-identity")
	e.predicate.signatureVerified == false
}

# Rule 3: build-identity tree must match expected
deny contains "build-identity belongs to different content" if {
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
}

# Rule 4: unit-test evidence must exist and have no failures
deny contains "no verified unit-test evidence" if {
	count(ev("unit-test")) == 0
}

deny contains "unit-test evidence reports test failures" if {
	some e in ev("unit-test")
	e.predicate.failed > 0
}

# Rule 5 (STAGING only): security-scan evidence must exist and have no critical findings
deny contains "no verified security-scan evidence" if {
	input.stage == "STAGING"
	count(ev("security-scan")) == 0
}

deny contains "security-scan reports critical findings" if {
	input.stage == "STAGING"
	some e in ev("security-scan")
	e.predicate.critical > 0
}

# Rule 6 (PROD only): a release-approval by a Release Manager must exist
required_role := "Release Manager"

deny contains "no verified release-approval evidence" if {
	input.stage == "PROD"
	count(ev("release-approval")) == 0
}

deny contains msg if {
	input.stage == "PROD"
	count(ev("release-approval")) > 0
	count([a | some a in ev("release-approval"); a.predicate.role == required_role]) == 0
	msg := sprintf("no release-approval by a Release Manager (found roles: %v)", [[a.predicate.role | some a in ev("release-approval")]])
}
