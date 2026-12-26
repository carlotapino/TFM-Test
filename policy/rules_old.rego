package main

import rego.v1

# These rules evaluate the JSON plan (terraform show -json), not the .tf files.

# Resources that will exist after the plan (created, updated or replaced).
planned_resources contains rc if {
	some rc in input.resource_changes
	rc.change.after != null
}

as_list(x) := x if is_array(x)

as_list(x) := [x] if not is_array(x)

# Statements of a policy document stored as a JSON string.
statements(policy) := as_list(json.unmarshal(policy).Statement)

# ---------- PR2 (T2): no bucket policy gives write or delete permissions to any principal ----------

wildcard_principal(s) if s.Principal == "*"

wildcard_principal(s) if "*" in as_list(s.Principal.AWS)

deny contains msg if {
	some rc in planned_resources
	rc.type == "aws_s3_bucket_policy"
	is_string(rc.change.after.policy)
	some s in statements(rc.change.after.policy)
	s.Effect == "Allow"
	wildcard_principal(s)
	some action in as_list(s.Action)
	regex.match(`^(s3:(PutObject|DeleteObject|\*)|\*)$`, action)
	msg := sprintf("PR2: %s gives write or delete permissions to any principal", [rc.address])
}

# ---------- PR5 (T2): no IAM policy allows every action on every resource ----------

iam_policy_types := {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"}

deny contains msg if {
	some rc in planned_resources
	rc.type in iam_policy_types
	is_string(rc.change.after.policy)
	some s in statements(rc.change.after.policy)
	s.Effect == "Allow"
	"*" in as_list(s.Action)
	"*" in as_list(s.Resource)
	msg := sprintf("PR5: %s allows every action on every resource", [rc.address])
}

# ---------- PR7 (T7): a plan that destroys or replaces resources is flagged ----------

warn contains msg if {
	some rc in input.resource_changes
	"delete" in rc.change.actions
	msg := sprintf("PR7: the plan destroys or replaces %s, check that it is intended", [rc.address])
}

# ---------- PR8 (R7): only instance types allowed by the project ----------

allowed_instance_types := {"t2.micro", "t3.micro"}

deny contains msg if {
	some rc in planned_resources
	rc.type == "aws_instance"
	not rc.change.after.instance_type in allowed_instance_types
	msg := sprintf("PR8: %s uses %v, which is not in the list of allowed instance types", [rc.address, rc.change.after.instance_type])
}

# ---------- Extra: policies that the plan cannot show ----------
# If a policy depends on values only known after apply, PR2 and PR5 cannot read it.
# Flag it so that the reviewer checks it by hand.

policy_types := iam_policy_types | {"aws_s3_bucket_policy"}

warn contains msg if {
	some rc in planned_resources
	rc.type in policy_types
	rc.change.after_unknown.policy == true
	msg := sprintf("%s: the policy is unknown at plan time, so PR2 and PR5 cannot check it. Review it manually", [rc.address])
}
