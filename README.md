
Veyl

Zero-trust secrets vault and Human-in-the-Loop firewall for autonomous AI agents.

Single ~10 MB Go binary · Embedded React UI · Pure-Go SQLite · Zero external dependencies

Markdown demo embed: ![Veyl Demo — Freezing an AI agent request for Telegram approval](./demo.gif)
Why Veyl?

Autonomous AI agents (n8n workflows, custom Python/Node bots, background scripts) shouldn't hold raw production API keys for Stripe, OpenAI, or GitHub. One prompt injection or hallucinated loop can leak credentials, drain balances, or trigger destructive mutations at 3 AM.

Veyl sits between your agents and upstream APIs:

    Your agent only gets a scoped, revocable token (veyl_ag_...).
    Requests route through http://localhost:8080/proxy/{service}/*.
    Veyl enforces policies (allowed methods, blocked paths, rate limits), freezes sensitive requests for Telegram Approve/Deny, injects the real decrypted key in memory, and logs sanitized telemetry.

Features

    Zero-Trust Credential Injection: Agents never see real upstream API keys. Incoming agent tokens are stripped before forwarding.
    Human-in-the-Loop (Telegram): Freeze high-risk HTTP requests (e.g., POST /v1/refunds, DELETE *) up to 60s via Go channels until you tap Approve or Deny on Telegram, complete with a sanitized JSON payload preview (strictly omitting sensitive keys and truncating long values). Uses Long Polling — works out-of-the-box on localhost with no public webhook required.
    JSON Payload Inspection: Field-level `gjson` policy rules per agent/service (`eq`, `neq`, `gt`, `lt`, `contains`, `not_ends_with`, `regex`) to deterministically block (`403`) or escalate (`require_approval`) hijacked payloads (e.g., refunds over $500 or emails outside `@company.com`).
    Outbound DLP Scanner: Scans outbound `POST`/`PUT`/`PATCH` request bodies for leaked OpenAI/GitHub/AWS/Stripe keys, Luhn-validated credit card numbers, and user-defined custom regexes or canary strings — blocking or escalating without ever logging the matched secret.
    Default-Deny Policy Engine: Per-agent allowlists for services and HTTP methods, path-traversal-hardened regex blocking, and in-memory token-bucket rate limiting.
    Instant Kill Switch & Audit Logs: Disable any compromised agent in one click and inspect zero-leak request logs from the embedded dark-mode dashboard.
    Self-Hosted Simplicity: One static Go binary (~10 MB) with the React dashboard embedded via //go:embed and pure-Go SQLite (WAL mode). No Postgres, no Redis, no Node runtime.

Quickstart (30 seconds)

git clone https://github.com/MrAdrean/Veyl
cd veyl
cp .env.example .env


Generate a 256-bit master key and an admin API key, and paste both into .env (`VEYL_MASTER_KEY=` and `VEYL_ADMIN_KEY=`):

openssl rand -hex 32
openssl rand -hex 24

Start Veyl with Docker (binds to `127.0.0.1:8080` by default):

docker compose up -d

Or build and run directly without compose:

docker build -t veyl:latest .
docker run -d --name veyl -p 127.0.0.1:8080:8080 --env-file .env -v veyl_data:/data veyl:latest

Open http://localhost:8080 to access the dashboard.
Optional: Enable Telegram Approvals

    Create a bot via @BotFather and get your TELEGRAM_BOT_TOKEN.
    Get your personal TELEGRAM_CHAT_ID via @userinfobot and send /start to your new bot.
    Add both to .env and restart the container.

Security Architecture

    Vault Encryption: AES-256-GCM with unique crypto/rand 12-byte nonces, service-bound AAD, and Argon2id key derivation (or raw 64-char hex key). Decrypted keys are wiped from memory (ZeroBytes) after use.
    Agent Tokens: 32-byte random tokens stored exclusively as SHA-256 hex hashes. Raw tokens are shown once at creation.
    Fail-Closed: `VEYL_ADMIN_KEY` is required (the Admin API refuses all requests if unset), Docker Compose binds to `127.0.0.1:8080` by default, and if an approval rule matches while Telegram is unavailable, times out (60s), or the agent/policy is revoked during the approval window, the request is automatically denied (403).
    Zero-Leak Telemetry: Query strings, auth headers, and upstream keys are never written to stdout or SQLite audit logs.

Zero-Egress Network Isolation (Docker)

To stop a prompt-injected agent from bypassing Veyl and exfiltrating data directly to an attacker's server, run the isolated Compose topology in `docker-compose.isolated.yml`:

docker compose -f docker-compose.isolated.yml up -d

This defines two Docker networks:
- `agent_internal` (`internal: true`): has no default gateway and zero outbound internet access. Your `ai-agent` container attaches ONLY to `agent_internal`.
- `veyl_egress` (standard bridge): attached only to `veyl` alongside `agent_internal`, forcing 100% of outbound API traffic through Veyl's policy rules, JSON payload inspector, Outbound DLP scanner, and Telegram approval gate.

Veyl Cloud (Managed Hosting)

Don't want to manage Docker containers, backups, or uptime yourself?
Join the Veyl Cloud waitlist ($19/mo) → https://tally.so/r/0V6XPZ
(Includes managed hosting, Slack/Teams approvals, and team audit exports.)

Production Setup & Consulting

Deploying autonomous AI agents for clients or internal ops and need a hardened production setup (custom policies, payload inspection, or Slack/Teams integration)?
Reach out directly: support@witasoft.com

License

