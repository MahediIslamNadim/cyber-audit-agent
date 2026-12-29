# Connecting `cyber-audit-agent` to Gemini Chat & Gemini CLI via MCP

`cyber-audit-agent` includes a built-in, production-grade **Model Context Protocol (MCP 2025-03-26)** Streamable HTTP server at `POST /mcp` (and discovery metadata at `GET /mcp`).

## 1. Configure `.env` on your Ubuntu VPS

Generate a strong random API key and add it to `.env`:

```bash
python3 -c "import secrets; print('MCP_API_KEY=' + secrets.token_urlsafe(32))"
```

Add the generated line (and optional rate limit) to `.env`:

```env
MCP_API_KEY=<paste-your-generated-key>
MCP_RATE_LIMIT_PER_MIN=60
```

Restart the systemd service:

```bash
sudo systemctl restart cyberagent
```

## 2. Expose `/mcp` over HTTPS with Nginx + Certbot

Gemini Custom Connectors require a public `https://` endpoint. Add this block to your Nginx site config:

```nginx
location /mcp {
    proxy_pass http://127.0.0.1:8000/mcp;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off;
}
```

Test and reload Nginx, then enable TLS if not already configured:

```bash
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d your-domain.com
```

Verify the endpoint:

```bash
curl -H "Authorization: Bearer $MCP_API_KEY" https://your-domain.com/mcp
```

## 3. Connect to Gemini Chat (Custom Connectors)

1. Open `https://gemini.google.com/customize/connectors` in your browser.
2. Select **+ Custom** (Create custom app).
3. Enter your **MCP Server URL**: `https://your-domain.com/mcp`.
4. Provide credentials under **Additional settings** if required by your reverse-proxy OAuth gateway, then select **Next → Connect**.
5. In any Gemini chat, type `@` and select your connected `cyber-audit-agent` app.

## 4. Connect to Gemini CLI (Bearer Token)

```bash
gemini mcp add -s user --transport http \
  --header "Authorization: Bearer $MCP_API_KEY" \
  cyber-audit-agent https://your-domain.com/mcp
```

## Available MCP Capabilities

- **Tools (9):** `get_platform_status`, `list_security_issues`, `list_recent_findings`, `list_learned_patterns`, `list_detection_rules`, `list_pending_actions`, `update_issue_status`, `control_orchestrator`, `propose_remediation_action` (HITL-only; never auto-executes destructive commands).
- **Resources (3):** `cyberaudit://status`, `cyberaudit://issues/open`, `cyberaudit://rules`.
- **Prompts (2):** `daily_security_briefing`, `triage_high_severity_issues`.
