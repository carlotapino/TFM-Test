variable "emulator_url" {
  type    = string
  default = ""
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  s3_use_path_style           = true

  endpoints {
    ec2   = var.emulator_url
    iam   = var.emulator_url
    s3    = var.emulator_url
    sts   = var.emulator_url
    elbv2 = var.emulator_url
  }
}
