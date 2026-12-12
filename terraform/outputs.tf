output "app_url" {
  description = "Open this in your browser (only your IP can reach it). Give the server about 3 minutes to boot."
  value       = "http://${aws_instance.app.public_ip}:8080"
}

output "instance_public_ip" {
  description = "Used by the detection script to tell the server's own API calls apart from an attacker's."
  value       = aws_instance.app.public_ip
}

output "instance_id" {
  value = aws_instance.app.id
}

output "app_role_name" {
  value = aws_iam_role.app.name
}

output "ops_role_arn" {
  value = aws_iam_role.ops.arn
}

output "secrets_bucket" {
  value = aws_s3_bucket.secrets.id
}

output "mode" {
  value = var.secure ? "SECURE (all fixes applied)" : "VULNERABLE (lab mode)"
}
