package lab.gate

import rego.v1

# Shared base: a fully valid DEV input (build-identity + unit-test, no failures)
valid_dev_input := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [
		{
			"kind": "build-identity",
			"verified": true,
			"signer": "test-key",
			"predicate": {"signatureVerified": true, "tree": "abc123"},
		},
		{
			"kind": "unit-test",
			"verified": true,
			"signer": "test-key",
			"predicate": {"failed": 0, "passed": 10},
		},
	],
}

# Shared base: a fully valid STAGING input (adds security-scan, no criticals)
valid_staging_input := {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [
		{
			"kind": "build-identity",
			"verified": true,
			"signer": "test-key",
			"predicate": {"signatureVerified": true, "tree": "abc123"},
		},
		{
			"kind": "unit-test",
			"verified": true,
			"signer": "test-key",
			"predicate": {"failed": 0, "passed": 10},
		},
		{
			"kind": "security-scan",
			"verified": true,
			"signer": "test-key",
			"predicate": {"critical": 0, "high": 2},
		},
	],
}

# --- Rule 1: build-identity must exist ---

test_allow_dev_all_evidence if {
	allow with input as valid_dev_input
}

test_deny_missing_build_identity if {
	input_no_bi := json.patch(valid_dev_input, [{"op": "replace", "path": "/evidence", "value": [
		valid_dev_input.evidence[1],
	]}])
	deny["no verified build-identity evidence"] with input as input_no_bi
}

# --- Rule 2: signature must be verified ---

test_allow_signature_verified if {
	allow with input as valid_dev_input
}

test_deny_signature_not_verified if {
	input_bad_sig := json.patch(valid_dev_input, [{"op": "replace", "path": "/evidence/0/predicate/signatureVerified", "value": false}])
	deny["build-identity signature is not verified"] with input as input_bad_sig
}

# --- Rule 3: tree must match expected ---

test_allow_tree_matches if {
	allow with input as valid_dev_input
}

test_deny_tree_mismatch if {
	input_bad_tree := json.patch(valid_dev_input, [{"op": "replace", "path": "/evidence/0/predicate/tree", "value": "different-tree"}])
	deny["build-identity belongs to different content"] with input as input_bad_tree
}

# --- Rule 4: unit-test must exist and pass ---

test_allow_unit_tests_pass if {
	allow with input as valid_dev_input
}

test_deny_missing_unit_test if {
	input_no_ut := json.patch(valid_dev_input, [{"op": "replace", "path": "/evidence", "value": [
		valid_dev_input.evidence[0],
	]}])
	deny["no verified unit-test evidence"] with input as input_no_ut
}

test_deny_unit_test_failures if {
	input_failing := json.patch(valid_dev_input, [{"op": "replace", "path": "/evidence/1/predicate/failed", "value": 3}])
	deny["unit-test evidence reports test failures"] with input as input_failing
}

# --- Rule 5: STAGING requires security-scan with no criticals ---

test_allow_staging_all_evidence if {
	allow with input as valid_staging_input
}

test_deny_staging_missing_scan if {
	input_no_scan := json.patch(valid_staging_input, [{"op": "replace", "path": "/evidence", "value": [
		valid_staging_input.evidence[0],
		valid_staging_input.evidence[1],
	]}])
	deny["no verified security-scan evidence"] with input as input_no_scan
}

test_deny_staging_critical_findings if {
	input_critical := json.patch(valid_staging_input, [{"op": "replace", "path": "/evidence/2/predicate/critical", "value": 1}])
	deny["security-scan reports critical findings"] with input as input_critical
}

# DEV should NOT be denied for missing security-scan
test_allow_dev_no_scan_required if {
	allow with input as valid_dev_input
	not deny["no verified security-scan evidence"] with input as valid_dev_input
}

# Shared base: a fully valid PROD input (adds release-approval by Release Manager)
valid_prod_input := {
	"stage": "PROD",
	"expected_tree": "abc123",
	"evidence": [
		{
			"kind": "build-identity",
			"verified": true,
			"signer": "test-key",
			"predicate": {"signatureVerified": true, "tree": "abc123"},
		},
		{
			"kind": "unit-test",
			"verified": true,
			"signer": "test-key",
			"predicate": {"failed": 0, "passed": 10},
		},
		{
			"kind": "security-scan",
			"verified": true,
			"signer": "test-key",
			"predicate": {"critical": 0, "high": 2},
		},
		{
			"kind": "release-approval",
			"verified": true,
			"signer": "test-key",
			"predicate": {"approver": "Rita Release-Manager", "role": "Release Manager", "ticket": "CHG0012345"},
		},
	],
}

# --- Rule 6: PROD requires release-approval by a Release Manager ---

test_allow_prod_with_release_manager_approval if {
	allow with input as valid_prod_input
}

test_deny_prod_missing_approval if {
	input_no_approval := json.patch(valid_prod_input, [{"op": "replace", "path": "/evidence", "value": [
		valid_prod_input.evidence[0],
		valid_prod_input.evidence[1],
		valid_prod_input.evidence[2],
	]}])
	deny["no verified release-approval evidence"] with input as input_no_approval
}

test_deny_prod_wrong_role if {
	input_wrong_role := json.patch(valid_prod_input, [{"op": "replace", "path": "/evidence/3/predicate/role", "value": "Developer"}])
	some d in deny with input as input_wrong_role
	startswith(d, "no release-approval by a Release Manager")
}

# A wrong-role approval must not block a later correct one
test_allow_prod_mixed_roles if {
	input_mixed := {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [
			valid_prod_input.evidence[0],
			valid_prod_input.evidence[1],
			valid_prod_input.evidence[2],
			{
				"kind": "release-approval",
				"verified": true,
				"signer": "test-key",
				"predicate": {"approver": "Dev Dan", "role": "Developer", "ticket": "CHG0000001"},
			},
			{
				"kind": "release-approval",
				"verified": true,
				"signer": "test-key",
				"predicate": {"approver": "Rita Release-Manager", "role": "Release Manager", "ticket": "CHG0012345"},
			},
		],
	}
	allow with input as input_mixed
}
