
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
    Human-in-the-Loop (Telegram): Freeze high-risk HTTP requests (e.g., POST /v1/refunds, DELETE *) up to 60s via Go channels until you tap Approve or Deny on Telegram. Uses Long Polling — works out-of-the-box on localhost with no public webhook required.
    Default-Deny Policy Engine: Per-agent allowlists for services and HTTP methods, path-traversal-hardened regex blocking, and in-memory token-bucket rate limiting.
    Instant Kill Switch & Audit Logs: Disable any compromised agent in one click and inspect zero-leak request logs from the embedded dark-mode dashboard.
    Self-Hosted Simplicity: One static Go binary (~10 MB) with the React dashboard embedded via //go:embed and pure-Go SQLite (WAL mode). No Postgres, no Redis, no Node runtime.

Quickstart (30 seconds)

git clone https://github.com/MrAdrean/Veyl
cd veyl
cp .env.example .env


Generate a 256-bit master key and paste it into .env (VEYL_MASTER_KEY=):

openssl rand -hex 32

Start Veyl with Docker:

docker compose up -d

Or build and run directly without compose:

docker build -t veyl:latest .
docker run -d --name veyl -p 8080:8080 --env-file .env -v veyl_data:/data veyl:latest

Open http://localhost:8080 to access the dashboard.
Optional: Enable Telegram Approvals

    Create a bot via @BotFather and get your TELEGRAM_BOT_TOKEN.
    Get your personal TELEGRAM_CHAT_ID via @userinfobot and send /start to your new bot.
    Add both to .env and restart the container.

Security Architecture

    Vault Encryption: AES-256-GCM with unique crypto/rand 12-byte nonces, service-bound AAD, and Argon2id key derivation (or raw 64-char hex key). Decrypted keys are wiped from memory (ZeroBytes) after use.
    Agent Tokens: 32-byte random tokens stored exclusively as SHA-256 hex hashes. Raw tokens are shown once at creation.
    Fail-Closed: If an approval rule matches and Telegram is unavailable or times out (60s), the request is automatically denied (403).
    Zero-Leak Telemetry: Query strings, auth headers, and upstream keys are never written to stdout or SQLite audit logs.

Veyl Cloud (Managed Hosting)

Don't want to manage Docker containers, backups, or uptime yourself?
Join the Veyl Cloud waitlist ($19/mo) → https://tally.so/r/0V6XPZ
(Includes managed hosting, Slack/Teams approvals, and team audit exports.)

Production Setup & Consulting

Deploying autonomous AI agents for clients or internal ops and need a hardened production setup (custom policies, payload inspection, or Slack/Teams integration)?
Reach out directly: support@witasoft.com

License

