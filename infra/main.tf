# Misconfigured on purpose for the IaC scan. Do not apply.
resource "aws_s3_bucket" "public" {
  bucket = "scan-test-public-bucket"
}

resource "aws_s3_bucket_acl" "public" {
  bucket = aws_s3_bucket.public.id
    acl    = "private"

}

resource "aws_security_group" "open" {
  name = "open-to-the-world"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "db" {
  identifier          = "scan-test"
  engine              = "mysql"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  publicly_accessible = true
  storage_encrypted   = false
  skip_final_snapshot = true
  enabled_cloudwatch_logs_exports = ["error","slowquery"]
}

resource "aws_iam_policy" "admin" {
  name = "allow-everything"
    policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["ec2:DescribeInstances"], Resource = "*" }]
  })

}
