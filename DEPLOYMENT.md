# ZENTRADO Production Deployment Runbook

## 1. Prerequisites
- Node.js 20 LTS or newer
- Persistent storage volume mounted at `/app/data` (or custom `ZENTRADO_DB_PATH`) for:
  - SQLite WAL database (`zentrado.db`, `-wal`, `-shm`)
  - AES-256-GCM encrypted KYC document vault (`data/kyc_uploads/`)
  - Verified WAL binary backups & SHA-256 manifests (`data/backups/`)
- Reverse proxy (Nginx / Caddy / Cloudflare) terminating TLS 1.3 and forwarding `X-Forwarded-Proto: https` and `X-Forwarded-Host`.

## 2. Cryptographic Secrets (Mandatory in `NODE_ENV=production`)
Generate three distinct 256-bit keys before launching:
```bash
openssl rand -hex 32  # DATA_ENCRYPTION_KEY (AES-256-GCM for KYC files, TOTP secrets, bank details)
openssl rand -hex 32  # GATEWAY_WEBHOOK_SECRET (internal webhook verification fallback)
openssl rand -hex 32  # SESSION_SIGNING_SECRET (session cookie integrity)
```
**Critical:** Do not rotate `DATA_ENCRYPTION_KEY` without re-encrypting stored KYC files, bank accounts, and TOTP secrets first.

## 3. Payment Gateway & Payout Setup (Fail-Closed Live Providers)
ZENTRADO never accepts simulated payments or payouts. Configure the following live credentials:
1. **Razorpay Checkout & Refunds**:
   - `RAZORPAY_KEY_ID` (`rzp_live_...`)
   - `RAZORPAY_KEY_SECRET`
   - `RAZORPAY_WEBHOOK_SECRET`
   - Register webhook URL in Razorpay Dashboard: `https://<your-domain>/api/payments/webhook/razorpay`
   - Subscribe to events: `payment.captured`, `payment.failed`.
2. **RazorpayX Automated Bank Payouts**:
   - `RAZORPAYX_KEY_ID`
   - `RAZORPAYX_KEY_SECRET`
   - `RAZORPAYX_ACCOUNT_NUMBER` (corporate escrow/current account number)
   - Register webhook URL in RazorpayX Dashboard: `https://<your-domain>/api/webhooks/razorpayx-payout`
   - Subscribe to events: `payout.processed`, `payout.reversed`, `payout.rejected`, `payout.failed`.

## 4. OTP Email, SMS & AI Advisor Configuration
- **Resend Email OTP & Security Alerts**: `RESEND_API_KEY` + verified sender domain in `SMTP_FROM_EMAIL` (e.g., `security@zentrado.com`).
- **Twilio SMS OTP**: `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_PHONE_NUMBER` (`E.164` format).
- **ZENTRADO AI Catalog Guide**: `GEMINI_API_KEY` (server-side only, never exposed to browsers).

## 5. Build, Migrate & Launch
```bash
npm ci --omit=dev
npm run build
NODE_ENV=production npm start
```
On first boot, `initDatabase()` automatically verifies all 26 SQLite tables and 25 indexes (`server/migrations/001_production_schema.sql`), enables `WAL` mode + `foreign_keys = ON`, and loads existing customer records cleanly.

## 6. Owner Super Admin Initialization (`/owner`)
1. Public admin registration (`/api/admin/register`) is permanently disabled (`403`).
2. Navigate privately to `/owner` (no link exists in customer navigation):
   - **Option A (Vault Claim)**: Claim ownership once with an owner email and a strong 12+ character password (`upper + lower + digit + symbol`). Scan/enter the returned `otpauthUrl` / `totpBase32` in Google Authenticator, 1Password, or Authy, and store the one-time `ZNT-RCV-...` offline recovery key in cold storage.
   - **Option B (`ADMIN_PASSCODE` Env Var)**: Set a strong `ADMIN_PASSCODE` in your secret manager to override Vault Claim completely; TOTP Authenticator 2FA remains enforced.
3. Inside **Compliance & Escrow Settlements**, configure:
   - Live Merchant Payment Provider authorization & Legal Compliance reference (`RBI-PA` / entity registration)
   - Verified Proprietor Settlement Bank Accounts (IFSC + account number)

## 7. Operational Security & Legal Compliance Checklist
- [ ] HTTPS enforced via TLS reverse proxy (`force_https = 1` in Owner Security Settings)
- [ ] All secret keys stored strictly in secret manager (never `.env` committed to git)
- [ ] Daily WAL binary SQLite backups enabled and verified via `/api/admin/backups/:id/verify`
- [ ] RBI / Payment Aggregator & KYC/AML legal approvals verified prior to enabling bank settlements
- [ ] `GET /api/system/integrations` confirms `productionLaunchReady: true`
