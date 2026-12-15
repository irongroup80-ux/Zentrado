# Security Summary

**Verified Production Platform**: ZENTRADO Real-Money Commerce & Membership System  
**Demo/Sandbox Systems Removed**: 100% removed (`VisualDemoPanel`, `PaymentSandboxModal`, `/api/demo/*`, `/api/payments/sandbox-gateway`, `/api/payments/verify`, `/api/admin/plan-rates/settings`, `/api/admin/payouts/:id/simulate-failure`, OTP HTTP leakage, and `demo_enrollments` DB tables)

### Production Controls Verified
| Area | File | Enforcement & Safeguard |
|---|---|---|
| Fail-Closed Live Providers | `server/providers.ts`, `server.ts` | Live Razorpay, RazorpayX, Resend, Twilio, and Gemini APIs require real server-side `process.env` credentials and fail closed with `HTTP 503` (`mode: 'unconfigured'`) when absent. Fixed `getIntegrationReadiness()` secret status checking for `DATA_ENCRYPTION_KEY`, `GATEWAY_WEBHOOK_SECRET`, `SESSION_SIGNING_SECRET`, and `ADMIN_PASSCODE`. |
| Owner-Only Super Admin Vault | `server.ts`, `server/security.ts`, `src/App.tsx`, `src/components/AdminPortalView.tsx` | Public admin signup permanently closed (`POST /api/admin/register` -> `403`); zero admin links in customer UI; private vault requires 12+ char mixed-case/symbol passwords, persistent brute-force lockout (`423`), RFC 6238 Authenticator App TOTP 2FA, one-time offline recovery key (`ZNT-RCV-...`), and active session inspection/revocation (`GET/DELETE /api/admin/sessions`, `POST /api/admin/security/revoke-all-sessions`). |
| Scoped Cookies & CSRF Integrity | `server.ts`, `src/lib/api.ts` | Customer (`znt_user_sid`) and Admin (`znt_admin_sid`) sessions live in `HttpOnly; SameSite=Lax/None` cookies paired with constant-time `X-CSRF-Token` headers and `Origin`/`Host` checks across all mutating endpoints. |
| Encryption At Rest & KYC Privacy | `server/security.ts`, `server.ts` | TOTP secrets, customer/proprietor bank accounts, and uploaded KYC files (magic-byte verified PNG/JPEG/PDF <= 2MB) are encrypted at rest with AES-256-GCM; downloads enforce owner/admin RBAC + `X-Content-Type-Options: nosniff`. |
| Real Razorpay & RazorpayX Ledger | `server.ts`, `server/accounting.ts` | Checkout (`POST /api/payments/razorpay/verify`) and webhooks (`POST /api/payments/webhook/razorpay`, `POST /api/webhooks/razorpayx-payout`) verify HMAC-SHA256 signatures and deduplicate via `webhook_events`; Razorpay refunds and RazorpayX IMPS payouts use idempotency keys and atomic SQLite balance rollback on provider failure. |
| 12-Tier Catalog, Upgrades & Bonus Isolation | `server/db.ts`, `server.ts` | Strict `₹100`–`₹2,00,000` catalog cap, duplicate subscription block (`409`), universal principal credit upgrades, 5-referral `₹100` Bonus Wallet restricted solely to `₹100` plan activation (`403` on bank withdrawal/refund), and admin-verified maturity/early withdrawals. |
| WAL Binary Backups & Tamper Detection | `server/backup.ts` | Online `db.backup()` WAL-safe `.db` binary backups verified by SHA-256 checksums and `PRAGMA integrity_check`; tampered backup verification or restore rejects cleanly (`HTTP 400`). |

---

## PoC Verification

### 1. Automated TypeScript, Lint, Build & Security Suite (`28/28` Passing)
- `npx tsc --noEmit`: Exited `0` with zero errors.
- `npm run build` (`compile_applet`) & `lint_applet`: Exited `0`.
- `npm test` (`tsx --test tests/security-and-payments.test.ts`): **28 passing / 0 failing** across Super Admin RBAC/TOTP 2FA/lockout, session revocation, fail-closed `503` unconfigured provider checks, `404` checks on deprecated demo/sandbox routes and `/data/zentrado.db` & `/.env`, Razorpay HMAC/webhook verification, RazorpayX atomic failure rollback, OTP cooldown/5-attempt lockout, AES-256-GCM KYC & IFSC bank verification, 12-tier upgrades (`₹100`–`₹2,00,000`), 5-referral non-withdrawable `₹100` Bonus Wallet, and WAL binary backup/tamper rejection.

### 2. Live Server HTTP Probes (`http://127.0.0.1:3000`)
- `GET /api/health` -> `HTTP 200` (`{"status":"ok","service":"zentrado-core"}`)
- `GET /api/system/integrations` -> `HTTP 200` (`razorpay.mode = "unconfigured"`, `secrets.configured = false`, `productionLaunchReady = false`)
- `GET /api/catalog/overview` -> `HTTP 200` (`plans = 12`, `products = 6`, `gatewayMode = "unconfigured"`, zero demo fields)
- `GET /api/admin/overview` (unauthenticated) -> `HTTP 403` (`Administrator authorization required.`)
- `POST /api/demo/enroll` -> `HTTP 404` (`API endpoint not found.`)
- `POST /api/payments/sandbox-gateway` -> `HTTP 404` (`API endpoint not found.`)
- `GET /data/zentrado.db` -> `HTTP 404`
- `GET /.env` -> `HTTP 404`

### 3. SQLite Integrity & Zero-Demo Code Audit
- Live DB (`./data/zentrado.db`) `PRAGMA integrity_check;`: `[{"integrity_check":"ok"}]` (`plans=12`, `products=6`, genuine records preserved).
- Grep across `server.ts`, `server/`, `src/`, `tests/` confirmed zero remaining demo/sandbox UI components, endpoints, `sandbox2faOtp` / `sandboxVerificationCodes` leaks, or simulated earning formulas.
- Production source archive generated at `/app/applet/zentrado-production-release.zip` (`45` tracked source/asset/doc files, excluding `node_modules`, `.env`, `data/*.db*`, `dist`, and `.git`).
