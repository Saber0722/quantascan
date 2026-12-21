resource "tls_private_key" "ca" {
  algorithm = "ECDSA"   # expect: ec-keygen
}

resource "aws_lb_listener" "https" {
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"   # expect: tls-classical-kex
}

resource "aws_lb_listener" "pq" {
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
}
