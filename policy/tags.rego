package main

import rego.v1

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.change.after != null
	not rc.change.after.tags.Owner
	msg := sprintf("%s no té el tag de propietari", [rc.address])
}
