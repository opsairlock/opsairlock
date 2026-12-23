# OpsAirlock — Client & Operator Handover Card

- **Target Host**: `{{TARGET_NAME}}`
- **Access Mode**: `{{MODE}}` (`Human Web SSH` / `AI Agent SSH + MCP`)
- **Temporary Username**: `{{USERNAME}}`
- **Auto-Revoke (UTC)**: `{{EXPIRES_AT}}`
- **Purpose**: `{{NOTE}}`

## For the Server Owner (Admin)
- **Admin & Video Replay Console**: `{{BASE_URL}}/@warpgate/admin`
- **One-Click Revoke (CLI)**: `opsairlock revoke {{USERNAME}}`
- **3-Second Risk Audit**: `opsairlock audit --user {{USERNAME}} --export audit-digest.md`

## For the External Engineer / AI Agent
- All terminal sessions and commands are recorded for security compliance.
- Access automatically expires at `{{EXPIRES_AT}}` (UTC).

---
*Secured by OpsAirlock — Zero-Trust Airlock for AI Agents & Freelancers*
