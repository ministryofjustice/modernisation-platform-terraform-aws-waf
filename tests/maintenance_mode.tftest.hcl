# Focused tests for the maintenance mode feature.
# Runs with mock providers, so no AWS credentials are needed.
# Run from the module root with: terraform test -filter=tests/maintenance_mode.tftest.hcl

mock_provider "aws" {}

mock_provider "aws" {
  alias = "modernisation-platform"
}

variables {
  application_name             = "testapp"
  ddos_rate_limit              = 1500
  enable_pagerduty_integration = false
  enable_ddos_alarms           = false
  enable_core_logging          = false
  managed_rule_actions         = {}
}

# Maintenance mode is disabled by default and adds nothing to the Web ACL
run "maintenance_mode_disabled_by_default" {
  command = plan

  assert {
    condition     = length([for r in aws_wafv2_web_acl.mp_waf_acl.rule : r if r.name == "testapp-waf-maintenance-mode"]) == 0
    error_message = "Maintenance rule should not exist when enable_maintenance_mode is false (default)."
  }

  assert {
    condition     = length(aws_wafv2_web_acl.mp_waf_acl.custom_response_body) == 0
    error_message = "No custom response body should be defined when maintenance mode is disabled."
  }
}

# When enabled, the rule is the highest priority (0) and returns 503 using the custom body
run "maintenance_mode_enabled_rule" {
  command = plan

  variables {
    enable_maintenance_mode = true
  }

  assert {
    condition     = length([for r in aws_wafv2_web_acl.mp_waf_acl.rule : r if r.name == "testapp-waf-maintenance-mode" && r.priority == 0]) == 1
    error_message = "Maintenance rule should exist at priority 0 when enabled."
  }

  assert {
    condition     = alltrue([for r in aws_wafv2_web_acl.mp_waf_acl.rule : r.priority > 0 || r.name == "testapp-waf-maintenance-mode"])
    error_message = "No other rule may use priority 0."
  }

  assert {
    condition     = length([for b in aws_wafv2_web_acl.mp_waf_acl.custom_response_body : b if b.content_type == "TEXT_HTML" && b.key == "testapp-waf-maintenance"]) == 1
    error_message = "Custom response body should be TEXT_HTML with the maintenance key."
  }

  assert {
    condition     = strcontains([for b in aws_wafv2_web_acl.mp_waf_acl.custom_response_body : b.content if b.key == "testapp-waf-maintenance"][0], "Service temporarily unavailable")
    error_message = "Maintenance page should use the GOV.UK-styled heading."
  }

  assert {
    condition     = length([for b in aws_wafv2_web_acl.mp_waf_acl.custom_response_body : b.content if b.key == "testapp-waf-maintenance"][0]) <= 4096
    error_message = "Custom response body must be at most 4096 bytes (AWS WAF limit)."
  }
}

# User messages are HTML-escaped so they cannot inject markup
run "maintenance_message_is_escaped" {
  command = plan

  variables {
    enable_maintenance_mode  = true
    maintenance_mode_message = "Tom & Jerry <test> \"quoted\" 'single'"
  }

  assert {
    condition     = strcontains([for b in aws_wafv2_web_acl.mp_waf_acl.custom_response_body : b.content if b.key == "testapp-waf-maintenance"][0], "Tom &amp; Jerry &lt;test&gt; &quot;quoted&quot; &#39;single&#39;")
    error_message = "Special characters in the maintenance message must be HTML-escaped."
  }
}

# Validation: messages over 300 characters are rejected
run "maintenance_message_too_long_rejected" {
  command = plan

  variables {
    enable_maintenance_mode  = true
    maintenance_mode_message = join("", [for i in range(301) : "a"])
  }

  expect_failures = [var.maintenance_mode_message]
}

# Validation: non-ASCII or multi-line messages are rejected
run "maintenance_message_non_ascii_rejected" {
  command = plan

  variables {
    maintenance_mode_message = "Caf\u00e9 closed"
  }

  expect_failures = [var.maintenance_mode_message]
}

# Validation: managed rule priorities may not use 0 (reserved for maintenance mode)
run "managed_rule_priority_zero_rejected" {
  command = plan

  variables {
    managed_rule_priorities = {
      AWSManagedRulesCommonRuleSet = 0
    }
  }

  expect_failures = [var.managed_rule_priorities]
}
