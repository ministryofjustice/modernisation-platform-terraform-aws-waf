###############################################################################
#  Input variables for WAF module
###############################################################################

# Application identifier used for naming and tagging resources
variable "application_name" {
  description = "Application identifier used for naming and tagging."
  type        = string
}

# Common tags to apply to all resources
variable "tags" {
  description = "Common tags applied to all resources."
  type        = map(string)
  default     = {}
}

# Optional explicit Web ACL name; if null, defaults to lower(\"${var.application_name}-waf\")
variable "web_acl_name" {
  description = "Explicit name for the WAFv2 Web ACL. If null, defaults to app name (lowercased)."
  type        = string
  default     = null

  # Keep names AWS-friendly
  validation {
    condition     = var.web_acl_name == null || can(regex("^[A-Za-z0-9_-]+$", var.web_acl_name))
    error_message = "web_acl_name may only contain letters, numbers, hyphen (-), and underscore (_)."
  }
}

# Priority for the explicit IP-set block rule (defaults to 1).
variable "blocked_ip_rule_priority" {
  description = "Priority for the IP-set 'blocked-ip' rule."
  type        = number
  default     = 1

  validation {
    condition     = var.blocked_ip_rule_priority >= 1 && floor(var.blocked_ip_rule_priority) == var.blocked_ip_rule_priority
    error_message = "blocked_ip_rule_priority must be a positive integer (>= 1)."
  }
}


###############################################################################
# Networking / geographic blocking
###############################################################################

# Block traffic from outside the United Kingdom (GB) if true
variable "block_non_uk_traffic" {
  description = "If true, add a WAF rule that blocks any request not originating from the United Kingdom (GB)."
  type        = bool
  default     = false
}

# IPv4 or IPv6 selection for the WAF IP set
variable "ip_address_version" {
  description = "IP version for the IP set (IPV4 or IPV6)."
  type        = string
  default     = "IPV4"
  validation {
    condition     = contains(["IPV4", "IPV6"], var.ip_address_version)
    error_message = "ip_address_version must be either \"IPV4\" or \"IPV6\"."
  }
}

###############################################################################
# DDoS protection / rate limiting
###############################################################################

# Enable Shield-style rate limiting
variable "enable_ddos_protection" {
  description = "If true (default), create a Shield-style rate-based blocking rule at the WebACL."
  type        = bool
  default     = true
}

# Threshold for rate-based rule (requests per 5-min)
variable "ddos_rate_limit" {
  description = "Requests per 5-minute window that triggers the DDoS rate-based block. Required when enable_ddos_protection = true."
  type        = number
  validation {
    condition     = var.ddos_rate_limit > 0
    error_message = "ddos_rate_limit must be a positive number."
  }
}

###############################################################################
# AWS Managed Rule Groups
###############################################################################

# Whether managed rule groups should block (true) or just monitor (false)
variable "managed_rule_enforce" {
  description = "When true, AWS Managed Rule Groups are set to block (override_action = \"none\"). When false (default) they run in count mode."
  type        = bool
  default     = false
}

# List of managed rule groups to apply
variable "managed_rule_groups" {
  description = <<EOT
List of managed rule groups to enable. Each object supports:
  * name            – (Required) Rule group name, e.g. "AWSManagedRulesCommonRuleSet".
  * vendor_name     – (Optional) Defaults to "AWS".
  * override_action – (Optional) "count" or "none". If omitted, the module uses managed_rule_enforce to decide.
  * priority        – (Optional) Rule priority. If omitted, the module assigns priorities starting at 10.
EOT
  type = list(object({
    name            = string
    vendor_name     = optional(string, "AWS")
    override_action = optional(string)
    priority        = optional(number)
  }))
  default = [
    { name = "AWSManagedRulesKnownBadInputsRuleSet" },
    { name = "AWSManagedRulesCommonRuleSet" },
    { name = "AWSManagedRulesSQLiRuleSet" },
    { name = "AWSManagedRulesLinuxRuleSet" },
    { name = "AWSManagedRulesAnonymousIpList" },
    { name = "AWSManagedRulesBotControlRuleSet" }
  ]
}

###############################################################################
# Maintenance mode
###############################################################################

# When true, a highest-priority (priority 0) rule blocks every request with HTTP 503
variable "enable_maintenance_mode" {
  description = "If true, a highest-priority (priority 0) rule blocks every request and returns HTTP 503 with a GOV.UK-styled maintenance page. Defaults to false."
  type        = bool
  default     = false
}

# Plain-text message shown on the maintenance page (HTML is escaped)
variable "maintenance_mode_message" {
  description = "Plain-text message shown on the maintenance page. Maximum 300 characters, printable ASCII only. Any HTML characters are escaped."
  type        = string
  default     = "We are making improvements to this service and it is unavailable at the moment. We apologise for any inconvenience."

  validation {
    condition     = length(var.maintenance_mode_message) >= 1 && length(var.maintenance_mode_message) <= 300
    error_message = "maintenance_mode_message must be between 1 and 300 characters."
  }

  validation {
    condition     = can(regex("^[\\x20-\\x7E]*$", var.maintenance_mode_message))
    error_message = "maintenance_mode_message must contain only printable ASCII characters (no newlines or non-ASCII text)."
  }
}

###############################################################################
# Bot Control (AWSManagedRulesBotControlRuleSet) configuration
###############################################################################

# Inspection level passed to the Bot Control managed rule group.
# COMMON  - detects self-identifying / common bots (default, covers ~99% of use cases).
# TARGETED - adds detection for sophisticated bots; higher WCU usage and cost.
variable "bot_control_inspection_level" {
  description = "Inspection level for AWSManagedRulesBotControlRuleSet. \"COMMON\" (default) detects common and self-identifying bots. \"TARGETED\" adds machine-learning detections for sophisticated bots at additional cost."
  type        = string
  default     = "COMMON"

  validation {
    condition     = contains(["COMMON", "TARGETED"], var.bot_control_inspection_level)
    error_message = "bot_control_inspection_level must be either \"COMMON\" or \"TARGETED\"."
  }
}

# Optional scope-down for Bot Control: when set, the rule group only inspects
# requests originating from these CIDRs (e.g. ["34.0.0.0/8"] for GCP traffic).
variable "bot_control_scope_down_cidrs" {
  description = "Optional list of IPv4 CIDR ranges. When non-empty, AWSManagedRulesBotControlRuleSet only inspects requests whose source IP matches one of these CIDRs (e.g. [\"34.0.0.0/8\"]). When empty (default), Bot Control inspects all traffic reaching it."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for cidr in var.bot_control_scope_down_cidrs :
      can(cidrhost(cidr, 0))
    ])
    error_message = "Each entry in bot_control_scope_down_cidrs must be a valid IPv4 CIDR (e.g. \"34.0.0.0/8\")."
  }
}

# Explicit override for managed rule actions (true = block, false = count)
variable "managed_rule_actions" {
  description = "Map of AWS Managed Rule Group names to boolean flag indicating whether to block (true) or count (false)."
  type        = map(bool)
  default     = {}
}

# Optional additional rule attachments (managed by name/vendor or external by ARN)
variable "additional_managed_rules" {
  description = <<EOT
Additional rule attachments to include in the WebACL.
Supply either:
- Managed: { name, vendor_name, version?, override_action?, priority?, rule_action_overrides? }
- External by ARN: { arn, override_action?, priority? }

rule_action_overrides maps a rule name inside a managed group to "block", "count" or "allow",
e.g. { ASPNetDynamicCompilationRCE_URIPATH = "block" }. Only applies to managed groups.

If 'priority' is omitted, a fallback of 1000 + index(...) is used.
EOT
  type = list(object({
    # Managed path:
    name        = optional(string)
    vendor_name = optional(string)
    version     = optional(string)
    # External path:
    arn = optional(string)

    override_action       = optional(string) # "none" | "count"
    priority              = optional(number)
    rule_action_overrides = optional(map(string), {}) # managed only: rule name => "block" | "count" | "allow"
  }))
  default = []

  # Ensure each item is *either* managed-by-name or external-by-ARN (but not both / not neither)
  validation {
    condition = alltrue([
      for r in var.additional_managed_rules :
      (
        (try(r.arn, null) != null && try(r.name, null) == null) ||
        (try(r.arn, null) == null && try(r.name, null) != null)
      )
    ])
    error_message = "Each additional_managed_rules item must specify either 'arn' (external) or 'name' (managed), but not both."
  }

  # If override_action is set, it must be one of the accepted values
  validation {
    condition = alltrue([
      for r in var.additional_managed_rules :
      (
        try(r.override_action, null) == null ||
        contains(["none", "count", "NONE", "COUNT"], r.override_action)
      )
    ])
    error_message = "additional_managed_rules.override_action must be either 'none' or 'count' (case-insensitive) when set."
  }

  # rule_action_overrides values must be valid actions, and only apply to managed groups
  validation {
    condition = alltrue(flatten([
      for r in var.additional_managed_rules : [
        for action in values(coalesce(r.rule_action_overrides, {})) :
        contains(["block", "count", "allow"], lower(action)) && try(r.name, null) != null
      ]
    ]))
    error_message = "additional_managed_rules.rule_action_overrides values must be 'block', 'count' or 'allow', and can only be set on managed rule groups (name, not arn)."
  }
}

###############################################################################
# Logging configuration
###############################################################################

# Name of SSM parameter to hold the IP block list
variable "ssm_parameter_name" {
  description = "Name of the SSM SecureString parameter that stores the JSON-encoded blocked IP list."
  type        = string
  default     = "/waf/ip_block_list"
}

# List of resource ARNs (e.g., ALBs, CloudFront distributions) to associate with this WebACL
variable "associated_resource_arns" {
  description = "List of resource ARNs (e.g. ALB, CloudFront distribution) to associate with the Web ACL."
  type        = list(string)
  default     = []
}

# CloudWatch log retention period in days
variable "log_retention_in_days" {
  description = "Retention period for the WAF logs."
  type        = number
  default     = 365
}

# Existing CloudWatch log group ARN (if not auto-created)
variable "log_destination_arn" {
  description = "Optional ARN of an existing CloudWatch Log Group to send WAF logs to."
  type        = string
  default     = null
}

###############################################################################
# Centralised logging and alerting
###############################################################################

# Core logging account to forward logs to
variable "core_logging_account_id" {
  description = "Account ID for core logging."
  type        = string
  default     = ""
}

# Whether to enable forwarding logs to the core logging account
variable "enable_core_logging" {
  description = "Whether to enable forwarding logs to the core logging account."
  type        = bool
  default     = true
}

# Enable creation of DDoS detection CloudWatch alarms
variable "enable_ddos_alarms" {
  description = "Enable DDoS protection CloudWatch alarms."
  type        = bool
  default     = true
}

# Enable integration with PagerDuty for alerting
variable "enable_pagerduty_integration" {
  description = "Enable PagerDuty SNS integration for DDoS alarms."
  type        = bool
  default     = true
}

# Map of monitored resources (by ARN) for DDoS detection alarms
variable "ddos_alarm_resources" {
  description = "Map of resources to monitor for DDoS alarms. Each value must contain 'arn'."
  type = map(object({
    arn = string
  }))
  default = {}
}

# Explicit priorities for built-in AWS Managed Rule Groups
variable "managed_rule_priorities" {
  description = <<EOT
Map of AWS Managed Rule Group names to explicit priority integers.
Lower numbers are evaluated first (higher priority).
If omitted for a rule, a sensible default order is used (10,20,30…).
EOT
  type        = map(number)
  default     = {}

  validation {
    condition = alltrue([
      for v in values(var.managed_rule_priorities) : v >= 1 && floor(v) == v
    ])
    error_message = "All managed_rule_priorities values must be integers of 1 or more. Priority 0 is reserved for the maintenance mode rule."
  }
}
