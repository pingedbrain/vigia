variable "region" {
  description = "The region of your floe stacks."
  type        = string
  default     = "us-east-2"
}

variable "name_prefix" {
  description = "Prefix for every resource name."
  type        = string
  default     = "vigia-"
}

variable "tables" {
  description = "floe's tables, by source: { cloudtrail = \"floe.cloudtrail\", dns = \"floe_dns.dns\" }. The rules of the other sources do not run."
  type        = map(string)
  validation {
    condition     = length(var.tables) > 0 && alltrue([for t in values(var.tables) : can(regex("^[a-z0-9_]+\\.[a-z0-9_]+$", t))])
    error_message = "Each table is database.table, and there must be one at least."
  }
  validation {
    condition     = length(setsubtract(keys(var.tables), ["cloudtrail", "guardduty", "vpcflow", "alb", "waf", "dns", "s3access"])) == 0
    error_message = "The sources are cloudtrail, guardduty, vpcflow, alb, waf, dns and s3access."
  }
}

variable "warehouse_buckets" {
  description = "The buckets that hold those tables: the warehouse_bucket output of each floe stack."
  type        = set(string)
}

variable "emails" {
  description = "Addresses that get the cases and the alarms. AWS asks each one to confirm. For Slack or a pager, subscribe to the topic_arn output."
  type        = set(string)
  default     = []
}

variable "every_minutes" {
  description = "Minutes between runs. Athena charges for 10 MB at least per query, and only the tables with new logs are read."
  type        = number
  default     = 60
  validation {
    condition     = var.every_minutes >= 5 && var.every_minutes <= 1440 && floor(var.every_minutes) == var.every_minutes
    error_message = "every_minutes must be a whole number from 5 to 1440."
  }
}

variable "rules_dir" {
  description = "Folder with your own .sql rules. One with the name of a rule of vigia takes its place."
  type        = string
  default     = null
}

variable "disabled_rules" {
  description = "Rules that do not run, by name."
  type        = set(string)
  default     = []
}

variable "mute" {
  description = "What is known to be fine: a rule (or \"*\") and an identity, that can have * in it: [{ rule = \"access-key-created\", identity = \"arn:aws:iam::*:role/terraform\" }]."
  type        = list(object({ rule = string, identity = string }))
  default     = []
  validation {
    condition     = alltrue([for m in var.mute : can(regex("^([a-z0-9-]+|\\*)$", m.rule)) && can(regex("^\\S+$", m.identity))])
    error_message = "Each rule is the name of a rule or *, and each identity is an ARN without spaces."
  }
}

variable "reserve_concurrency" {
  description = "Keep one execution of the account for vigia, so that two runs never overlap. Turn it off in accounts with a limit too low to reserve any."
  type        = bool
  default     = true
}

variable "max_gb_per_query" {
  description = "Athena stops a query that reads more than this. The rule fails and the alarm goes on."
  type        = number
  default     = 100
}

variable "protect_state" {
  description = "Do not let Terraform delete the table with the cases."
  type        = bool
  default     = true
}

variable "lambda_zip_path" {
  description = "The zip of the function, from a release or from `make zip`."
  type        = string
  default     = "../../vigia-lambda-arm64.zip"
}
