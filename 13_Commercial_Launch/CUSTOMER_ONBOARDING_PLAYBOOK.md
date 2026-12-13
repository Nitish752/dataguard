# Customer Onboarding Playbook

1. Create Organization & Production Workspace.
2. Create least-privilege `dg_read` and `dg_write` roles on target DB.
3. Deploy `dataguard-agent` Docker container with local env/Vault DSNs.
4. Run initial Posture Scan & configure Slack `#db-approvals` webhook.
