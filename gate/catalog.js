// Integration catalog — the systems GroundControl can gate out of the box.
// Each entry knows how to launch the upstream MCP server and how to score its
// riskiest tools, so the gate is smart on first contact instead of guessing.
//
// `env` lists the secrets the customer must supply (rendered as placeholders in
// the wizard and the generated gateway.config.json). `risk` maps specific tool
// names to a level, overriding the heuristic classifier for known-dangerous ops.

export const CATALOG = [
  // ---- source control ----
  { id: "github", label: "GitHub", cat: "Source control", command: "npx", args: ["-y", "@modelcontextprotocol/server-github"],
    env: { GITHUB_PERSONAL_ACCESS_TOKEN: "ghp_xxx" },
    risk: { merge_pull_request: "high", create_or_update_file: "medium", push_files: "high", delete_file: "high", create_repository: "medium" } },
  { id: "gitlab", label: "GitLab", cat: "Source control", command: "npx", args: ["-y", "@modelcontextprotocol/server-gitlab"],
    env: { GITLAB_PERSONAL_ACCESS_TOKEN: "glpat-xxx", GITLAB_API_URL: "https://gitlab.com/api/v4" },
    risk: { create_merge_request: "medium", merge_merge_request: "high", delete_file: "high" } },
  { id: "git", label: "Git (local repo)", cat: "Source control", command: "npx", args: ["-y", "mcp-server-git", "--repository", "C:\\path\\to\\repo"],
    env: {}, risk: { git_reset: "high", git_checkout: "medium", git_commit: "medium" } },

  // ---- infra & cloud ----
  { id: "aws", label: "AWS", cat: "Cloud & infra", command: "npx", args: ["-y", "@modelcontextprotocol/server-aws"],
    env: { AWS_ACCESS_KEY_ID: "AKIA...", AWS_SECRET_ACCESS_KEY: "xxx", AWS_REGION: "us-east-1" },
    risk: { terminate_instances: "high", delete_bucket: "high", delete_object: "high", create_instance: "medium", update_security_group: "high" } },
  { id: "terraform", label: "Terraform", cat: "Cloud & infra", command: "npx", args: ["-y", "@hashicorp/terraform-mcp-server"],
    env: {}, risk: { apply: "high", destroy: "high", plan: "low" } },
  { id: "docker", label: "Docker", cat: "Cloud & infra", command: "npx", args: ["-y", "mcp-server-docker"],
    env: {}, risk: { remove_container: "high", stop_container: "medium", run_container: "medium", remove_image: "medium" } },

  // ---- databases ----
  { id: "postgres", label: "Postgres", cat: "Databases", command: "npx", args: ["-y", "@modelcontextprotocol/server-postgres", "postgresql://user:pass@host:5432/db"],
    env: {}, risk: { query: "medium" }, note: "Read-only queries score low; writes/DDL score higher by content." },
  { id: "sqlite", label: "SQLite", cat: "Databases", command: "npx", args: ["-y", "mcp-server-sqlite", "--db-path", "C:\\path\\to\\db.sqlite"],
    env: {}, risk: { write_query: "medium", create_table: "medium" } },
  { id: "mongodb", label: "MongoDB", cat: "Databases", command: "npx", args: ["-y", "mongodb-mcp-server"],
    env: { MDB_MCP_CONNECTION_STRING: "mongodb+srv://..." }, risk: { delete: "high", drop_collection: "high", update: "medium", insert: "medium" } },

  // ---- comms & productivity ----
  { id: "slack", label: "Slack", cat: "Communication", command: "npx", args: ["-y", "@modelcontextprotocol/server-slack"],
    env: { SLACK_BOT_TOKEN: "xoxb-xxx", SLACK_TEAM_ID: "Txxx" },
    risk: { post_message: "medium", delete_message: "medium" } },
  { id: "notion", label: "Notion", cat: "Communication", command: "npx", args: ["-y", "@notionhq/notion-mcp-server"],
    env: { NOTION_TOKEN: "ntn_xxx" }, risk: { delete_block: "medium", update_page: "medium", create_page: "low" } },
  { id: "linear", label: "Linear", cat: "Communication", command: "npx", args: ["-y", "mcp-linear"],
    env: { LINEAR_API_KEY: "lin_api_xxx" }, risk: { delete_issue: "medium", update_issue: "low", create_issue: "low" } },
  { id: "jira", label: "Jira / Atlassian", cat: "Communication", command: "npx", args: ["-y", "@atlassian/mcp-server"],
    env: { JIRA_URL: "https://you.atlassian.net", JIRA_API_TOKEN: "xxx", JIRA_EMAIL: "you@co.com" },
    risk: { delete_issue: "high", transition_issue: "low", create_issue: "low" } },
  { id: "gdrive", label: "Google Drive", cat: "Communication", command: "npx", args: ["-y", "@modelcontextprotocol/server-gdrive"],
    env: { GDRIVE_CREDENTIALS_PATH: "C:\\path\\to\\creds.json" }, risk: { delete: "high", update: "medium" } },

  // ---- payments & ops ----
  { id: "stripe", label: "Stripe", cat: "Payments & ops", command: "npx", args: ["-y", "@stripe/mcp", "--tools=all"],
    env: { STRIPE_SECRET_KEY: "sk_live_xxx" },
    risk: { create_charge: "high", create_refund: "high", cancel_subscription: "high", create_payment_link: "medium", create_customer: "low" } },
  { id: "sentry", label: "Sentry", cat: "Payments & ops", command: "npx", args: ["-y", "@sentry/mcp-server"],
    env: { SENTRY_AUTH_TOKEN: "xxx" }, risk: { resolve_issue: "low", delete_issue: "medium" } },
  { id: "pagerduty", label: "PagerDuty", cat: "Payments & ops", command: "npx", args: ["-y", "pagerduty-mcp-server"],
    env: { PAGERDUTY_API_TOKEN: "xxx" }, risk: { trigger_incident: "medium", resolve_incident: "low" } },

  // ---- web & data ----
  { id: "playwright", label: "Browser (Playwright)", cat: "Web & data", command: "npx", args: ["-y", "@playwright/mcp"],
    env: {}, risk: { click: "medium", fill: "medium", navigate: "low", screenshot: "low" }, note: "A browsing agent can act on real sites — writes score medium." },
  { id: "fetch", label: "Web fetch", cat: "Web & data", command: "npx", args: ["-y", "@modelcontextprotocol/server-fetch"],
    env: {}, risk: { fetch: "low" } },
  { id: "brave", label: "Brave Search", cat: "Web & data", command: "npx", args: ["-y", "@modelcontextprotocol/server-brave-search"],
    env: { BRAVE_API_KEY: "xxx" }, risk: {} },
  { id: "filesystem", label: "Filesystem", cat: "Web & data", command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "C:\\path\\you\\allow"],
    env: {}, risk: { write_file: "medium", edit_file: "medium", move_file: "medium", create_directory: "low" } },
];

export const CATEGORIES = [...new Set(CATALOG.map(c => c.cat))];
export const byId = (id) => CATALOG.find(c => c.id === id);

// Merge every catalog entry's risk map into the flat overrides the gateway uses:
// { "github__merge_pull_request": "high", ... }
export function overridesFor(ids) {
  const out = {};
  for (const id of ids) {
    const e = byId(id); if (!e) continue;
    for (const [tool, lvl] of Object.entries(e.risk || {})) out[`${id}__${tool}`] = lvl;
  }
  return out;
}

// Build a gateway.config.json upstream block for the chosen integrations.
export function upstreamsFor(ids) {
  return ids.map(id => {
    const e = byId(id);
    return { name: e.id, enabled: true, command: e.command, args: e.args, env: e.env };
  });
}
