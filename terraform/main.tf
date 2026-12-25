# Vulnerable version of the case study.
# Based on the EC2 example of the HashiCorp "Create infrastructure" tutorial,
# extended with deliberate misconfigurations for each threat of Table 1.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.92"
    }
  }

  required_version = ">= 1.2"
}

provider "aws" {
  region = "eu-west-1"

  # T1: credentials written in the provider
  access_key = "AKIAZ7XQ4MNB2K9PLT5R"
  secret_key = "Xq7RbT2mV9kLp4NcW8sYzH3jF6dG1aQeU5oIrB0n"
}

data "aws_ami" "ubuntu" {
  most_recent = true

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }

  owners = ["099720109477"] # Canonical
}

data "aws_vpc" "default" {
  default = true
}

data "aws_subnets" "default" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default.id]
  }
}

# ---------- Web server ----------

resource "aws_security_group" "app_server" {
  name        = "app-server"
  description = "Security group of the web server"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "HTTP"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # T3: SSH open to the whole internet
  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "All outbound traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "app_server" {
  ami                    = data.aws_ami.ubuntu.id
  vpc_security_group_ids = [aws_security_group.app_server.id]
  iam_instance_profile   = aws_iam_instance_profile.app_server.name

  # R8: instance type outside the list allowed by the project (PR8)
  instance_type = "m5.large"

  # T3: the instance gets a public IP address
  associate_public_ip_address = true

  # T8: IMDSv1 is allowed, so the role credentials can be stolen through SSRF
  metadata_options {
    http_tokens = "optional"
  }

  # T4: the disk is not encrypted
  root_block_device {
    encrypted = false
  }

  # T1: token written in the user data
  user_data = <<-EOF
    #!/bin/bash
    export GITHUB_TOKEN="ghp_aB3dE6gH9jK2mN5pQ8sT1vX4yZ7bC0eF3hJ6"
    apt-get update && apt-get install -y nginx
  EOF

  tags = {
    Name = "learn-terraform"
  }
}

# ---------- Permissions of the web server ----------

resource "aws_iam_role" "app_server" {
  name = "app-server"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "ec2.amazonaws.com" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

# T2: the role can do every action on every resource (PR5)
resource "aws_iam_role_policy" "app_server" {
  name = "app-server"
  role = aws_iam_role.app_server.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_instance_profile" "app_server" {
  name = "app-server"
  role = aws_iam_role.app_server.name
}

# ---------- Storage ----------

# T6: the bucket has no access logging
resource "aws_s3_bucket" "data" {
  bucket = "tfm-devsecops-data-carlotapino"

  tags = {
    owner = "carlotapino"
  }
}

# T3: public access is not blocked
resource "aws_s3_bucket_public_access_block" "data" {
  bucket = aws_s3_bucket.data.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# T2: any principal can write and delete objects (PR2)
resource "aws_s3_bucket_policy" "data" {
  bucket = aws_s3_bucket.data.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = ["s3:PutObject", "s3:DeleteObject"]
        Resource  = "${aws_s3_bucket.data.arn}/*"
      }
    ]
  })
}

# ---------- Load balancer ----------

# T6: no access_logs block, so the requests are not logged
resource "aws_lb" "web" {
  name               = "web"
  load_balancer_type = "application"
  security_groups    = [aws_security_group.app_server.id]
  subnets            = data.aws_subnets.default.ids
}

resource "aws_lb_target_group" "web" {
  name     = "web"
  port     = 80
  protocol = "HTTP"
  vpc_id   = data.aws_vpc.default.id
}

resource "aws_lb_target_group_attachment" "web" {
  target_group_arn = aws_lb_target_group.web.arn
  target_id        = aws_instance.app_server.id
}

# T5: the listener accepts plain HTTP, without TLS
resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.web.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.web.arn
  }
}
