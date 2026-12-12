variable "region" {
  description = "AWS region. us-east-1 has the lowest prices."
  type        = string
  default     = "us-east-1"
}

variable "my_ip_cidr" {
  description = "Your public IP as a /32, for example 203.0.113.7/32. Only this address can reach the vulnerable app."
  type        = string
  validation {
    condition     = can(cidrhost(var.my_ip_cidr, 0)) && endswith(var.my_ip_cidr, "/32")
    error_message = "Use your own public IP with /32. Never open the vulnerable lab to 0.0.0.0/0."
  }
}

variable "secure" {
  description = "false = vulnerable lab. true = every fix applied (IMDSv2, least privilege, app guards)."
  type        = bool
  default     = false
}

variable "llm_api_key" {
  description = "Optional OpenAI-compatible API key (a free Gemini key works). Empty = built-in practice agent."
  type        = string
  default     = ""
  sensitive   = true
}

variable "llm_base_url" {
  type    = string
  default = "https://generativelanguage.googleapis.com/v1beta/openai/"
}

variable "llm_model" {
  type    = string
  default = "gemini-flash-latest"
}

variable "instance_type" {
  description = "Free-tier eligible size."
  type        = string
  default     = "t3.micro"
}

variable "auto_stop_minutes" {
  description = "The server shuts itself down after this many minutes, to protect your credits."
  type        = number
  default     = 120
}

variable "alert_email" {
  description = "Optional email for a $5 monthly budget alert. Empty = no budget."
  type        = string
  default     = ""
}

variable "name_prefix" {
  type    = string
  default = "breachlab"
}
