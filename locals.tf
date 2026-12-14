locals {
  base_name                            = lower(format("%s-waf", var.application_name))
  effective_web_acl_name               = coalesce(var.web_acl_name, local.base_name)
  tags                                 = merge(var.tags, { Name = local.effective_web_acl_name })
  core_logging_account_id              = var.core_logging_account_id
  core_logging_cw_destination_arn      = "arn:aws:logs:eu-west-2:${local.core_logging_account_id}:destination:waf-logs-destination"
  core_logging_cw_destination_resource = "arn:aws:logs:eu-west-2:${local.core_logging_account_id}:destination/waf-logs-destination"
  pagerduty_integration_keys           = var.enable_pagerduty_integration ? jsondecode(data.aws_secretsmanager_secret_version.pagerduty_integration_keys[0].secret_string) : {}
  ddos_enabled                         = var.enable_ddos_protection
  ddos_rate_limit_valid                = !local.ddos_enabled || (local.ddos_enabled && var.ddos_rate_limit > 0)

  # Maintenance mode: priority 0 is evaluated before every other rule
  maintenance_mode_priority = 0
  maintenance_mode_body_key = "${local.effective_web_acl_name}-maintenance"

  # Escape HTML special characters so the user message cannot inject markup
  maintenance_mode_message_escaped = replace(replace(replace(replace(replace(
    var.maintenance_mode_message,
    "&", "&amp;"),
    "<", "&lt;"),
    ">", "&gt;"),
    "\"", "&quot;"),
    "'", "&#39;"
  )

  # GOV.UK-styled page with inline CSS (no external assets). Roughly 1 KB plus up to 6x the
  # escaped message length, so with a 300 character message it stays well under the 4096 byte WAF limit.
  maintenance_mode_body = <<-HTML
    <!DOCTYPE html>
    <html lang="en" class="govuk-template">
    <head>
      <meta charset="utf-8">
      <title>Service temporarily unavailable - GOV.UK</title>
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <style>
        body { margin: 0; font-family: Arial, sans-serif; color: #0b0c0c; background: #ffffff; }
        .govuk-header { background: #0b0c0c; padding: 10px 15px; }
        .govuk-header__logotype { color: #ffffff; font-size: 30px; font-weight: 700; text-decoration: none; }
        .govuk-width-container { max-width: 960px; margin: 0 auto; padding: 30px 15px; }
        .govuk-heading-xl { font-size: 48px; line-height: 1.04; font-weight: 700; margin: 0 0 30px; }
        .govuk-body { font-size: 19px; line-height: 1.32; margin: 0 0 20px; }
        .govuk-footer { border-top: 1px solid #b1b4b6; padding: 20px 15px; font-size: 16px; }
        a { color: #1d70b8; }
      </style>
    </head>
    <body>
      <header class="govuk-header"><a class="govuk-header__logotype" href="https://www.gov.uk">GOV.UK</a></header>
      <main class="govuk-width-container">
        <h1 class="govuk-heading-xl">Service temporarily unavailable</h1>
        <p class="govuk-body">${local.maintenance_mode_message_escaped}</p>
        <p class="govuk-body">Please try again later.</p>
      </main>
      <footer class="govuk-footer"><a href="https://www.gov.uk/help/contact-gov-uk">Contact GOV.UK</a> for help.</footer>
    </body>
    </html>
    HTML
}


resource "null_resource" "validate_ddos_config" {
  count = var.enable_ddos_protection && var.ddos_rate_limit == null ? 1 : 0

  provisioner "local-exec" {
    command = "echo 'ERROR: ddos_rate_limit must be set when enable_ddos_protection is true' && exit 1"
  }
}

#############################################
# Managed rule groups: default order + prio
#############################################

# Keep this list aligned with the AWS managed groups the module supports.
# (It mirrors the order that was previously hardcoded.)
locals {
  default_managed_rule_order = [
    "AWSManagedRulesKnownBadInputsRuleSet",
    "AWSManagedRulesCommonRuleSet",
    "AWSManagedRulesSQLiRuleSet",
    "AWSManagedRulesLinuxRuleSet",
    "AWSManagedRulesAnonymousIpList",
    "AWSManagedRulesBotControlRuleSet",
  ]

  # Provide spaced defaults (10,20,30,...) so users can insert in-between later.
  default_managed_rule_priority_map = {
    for idx, name in local.default_managed_rule_order :
    name => (idx + 1) * 10
  }

  # Final priority map: user overrides win, defaults fill the rest
  effective_managed_rule_priority_map = merge(
    local.default_managed_rule_priority_map,
    var.managed_rule_priorities
  )

  # Build the structure expected by main.tf's dynamic "rule"
  # managed_rule_actions is expected to be a map(name => bool):
  #   true  => override_action = "none"  (respect vendor actions; typically block)
  #   false => override_action = "count" (count only)
  managed_rule_groups_with_priority = [
    for name in local.default_managed_rule_order : {
      name        = name
      vendor_name = "AWS"
      # true  => none  (respect vendor actions; typically block)
      # false => count (count only)
      override_action = (try(var.managed_rule_actions[name], false) ? "none" : "count")
      priority        = local.effective_managed_rule_priority_map[name]
    }
    if contains(keys(var.managed_rule_actions), name)
  ]

  #########################################
  # Sanity checks to prevent collisions
  #########################################

  # Static priorities already consumed by fixed rules in main.tf
  # - Blocked IP set: priority = var.blocked_ip_rule_priority
  # - DDoS rate-limit: priority = 2 (when enabled)
  # - Geo block (allow only GB): priority = 3 (when enabled)
  # - Maintenance mode: priority = 0 (when enabled, evaluated before everything else)
  static_priorities_in_use = concat(
    [var.blocked_ip_rule_priority],
    var.enable_ddos_protection ? [2] : [],
    var.block_non_uk_traffic ? [3] : [],
    var.enable_maintenance_mode ? [local.maintenance_mode_priority] : []
  )


  managed_priorities = [for r in local.managed_rule_groups_with_priority : r.priority]

  # Additional rules (managed by name/vendor OR external by ARN)
  # Use explicit priority if provided; otherwise fallback to 1000 + index(...)
  additional_priorities = [
    for r in var.additional_managed_rules :
    try(r.priority, 1000 + index(var.additional_managed_rules, r))
  ]


  all_priorities_in_use = concat(
    local.static_priorities_in_use,
    local.managed_priorities,
    local.additional_priorities
  )

  priorities_are_unique = length(distinct(local.all_priorities_in_use)) == length(local.all_priorities_in_use)
}
