resource "aws_security_group" "debug" {
  name        = "nexanotes-debug"
  description = "Debug temporaire"
  ingress {
    description = "SSH debug"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
