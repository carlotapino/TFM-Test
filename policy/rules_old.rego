package main

import rego.v1

# Conftest reads every Terraform block as a list.
# This helper returns [name, block] pairs for a resource type.
resource_blocks(type) := {[name, block] |
	some name, value in input.resource[type]
	is_array(value)
	some block in value
} | {[name, value] |
	some name, value in input.resource[type]
	is_object(value)
}

# ---------- PR2 (T2): no bucket policy gives write or delete permissions to any principal ----------

deny contains msg if {
	some [name, block] in resource_blocks("aws_s3_bucket_policy")
	regex.match(`"?Effect"?\s*[=:]\s*"Allow"`, block.policy)
	regex.match(`"?(Principal|AWS)"?\s*[=:]\s*"\*"`, block.policy)
	regex.match(`s3:(PutObject|DeleteObject|\*)`, block.policy)
	msg := sprintf("PR2: aws_s3_bucket_policy.%s gives write or delete permissions to any principal", [name])
}

# ---------- PR5 (T2): no IAM policy allows every action on every resource ----------

iam_policy_types := {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"}

deny contains msg if {
	some type in iam_policy_types
	some [name, block] in resource_blocks(type)
	regex.match(`"?Action"?\s*[=:]\s*\[?\s*"\*"`, block.policy)
	regex.match(`"?Resource"?\s*[=:]\s*\[?\s*"\*"`, block.policy)
	msg := sprintf("PR5: %s.%s allows every action on every resource", [type, name])
}

# ---------- PR7 (T7): a plan that destroys or replaces resources is flagged ----------
# Only applies to the JSON plan, not to the Terraform files.

warn contains msg if {
	some change in input.resource_changes
	"delete" in change.change.actions
	msg := sprintf("PR7: the plan destroys or replaces %s, check that it is intended", [change.address])
}

# ---------- PR8 (R8): only instance types allowed by the project ----------

allowed_instance_types := {"t2.micro", "t3.micro"}

deny contains msg if {
	some [name, block] in resource_blocks("aws_instance")
	not block.instance_type in allowed_instance_types
	msg := sprintf("PR8: aws_instance.%s uses %v, which is not in the list of allowed instance types", [name, block.instance_type])
}
