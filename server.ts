import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';
import {
  computeSubscriptionEligibility,
  computeUserEligibleBalanceSummary,
  createAuditLog,
  createNotification,
  evaluateReferralsForUser,
  getComplianceGates,
  getFeatureSettings,
  getMerchantBankAccounts,
  getReferralSettings,
  getRegistrationSettings,
  getSecuritySettings,
  getSettlementPoolSummary,
  getWebsiteSettings,
  settleVerifiedTransaction,
} from './server/accounting.ts';
import { askMarketplaceAdvisor, AiServiceUnavailableError } from './server/ai.ts';
import {
  createVerifiedBackup,
  resolveSafeBackupPath,
  restoreFromVerifiedBackup,
  startScheduledBackups,
  verifyBackupIntegrity,
} from './server/backup.ts';
import { DATA_DIR, db, getSetting, initDatabase, MAX_PLAN_PRICE_INR, setSetting } from './server/db.ts';
import {
  createRazorpayOrder,
  createRazorpayRefund,
  createRazorpayXPayout,
  dispatchEmailMessage,
  dispatchEmailOtp,
  dispatchSmsOtp,
  getIntegrationReadiness,
  getRazorpayConfig,
  getRazorpayXConfig,
  verifyRazorpayPaymentSignature,
  verifyRazorpayWebhookSignature,
} from './server/providers.ts';
import {
  buildTotpUri,
  checkRateLimit,
  decryptSensitive,
  detectSafeDocumentMime,
  encryptSensitive,
  generateOtpCode,
  generateSecureToken,
  generateTotpSecret,
  hashPassword,
  hashToken,
  isProductionMode,
  isSafeMediaUrl,
  isStrongAdminPassword,
  isValidBankAccountNumber,
  isValidIfsc,
  maskBankAccount,
  sha256Hex,
  timingSafeEqualStrings,
  validateProductionSecrets,
  verifyPassword,
  verifyTotpCode,
} from './server/security.ts';

const secretValidation = validateProductionSecrets();
if (!secretValidation.ok) {
  console.error('SECURITY BOOT FAILURE:', secretValidation.warnings.join(' | '));
  if (process.env.NODE_ENV === 'production') {
    process.exit(1);
  }
}

initDatabase();

const USER_COOKIE_NAME = 'znt_user_sid';
const ADMIN_COOKIE_NAME = 'znt_admin_sid';

interface AuthenticatedUser {
  id: string;
  email: string;
  mobile: string;
  password_hash: string;
  full_name: string;
  role: 'user' | 'seller' | 'admin' | 'super_admin';
  email_verified: number;
  mobile_verified: number;
  kyc_status: string;
  registration_status: string;
  account_ownership_verified: number;
  wallet_balance_inr: number;
  referral_code?: string;
  referred_by_user_id?: string | null;
  status: string;
  encrypted_payout_details: string;
  created_at: string;
  session_scope?: 'user' | 'admin';
  csrf_token?: string;
}

interface AuthedRequest extends Request {
  user?: AuthenticatedUser;
  rawBody?: string;
}

export const app = express();
app.set('trust proxy', 1);

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  const scriptSrc = isProductionMode()
    ? "script-src 'self' https://checkout.razorpay.com https://cdn.jsdelivr.net"
    : "script-src 'self' 'unsafe-inline' https://checkout.razorpay.com https://cdn.jsdelivr.net";
  const connectSrc = isProductionMode()
    ? "connect-src 'self' https://api.razorpay.com https://lumberjack.razorpay.com"
    : "connect-src 'self' ws: wss: https://api.razorpay.com https://lumberjack.razorpay.com";
  const frameAncestors =
    "frame-ancestors 'self' https://aistudio.google.com https://makersuite.google.com https://*.googleusercontent.com https://*.corp.google.com";
  res.setHeader(
    'Content-Security-Policy',
    `default-src 'self'; ${scriptSrc}; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https:; ${connectSrc}; frame-src https://api.razorpay.com https://checkout.razorpay.com; ${frameAncestors}`
  );

  const sec = getSecuritySettings();
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  if (isHttps) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }

  const host = String(req.headers.host || '').split(':')[0];
  const isLocalHost = host === 'localhost' || host === '127.0.0.1' || host === '0.0.0.0';
  if ((process.env.NODE_ENV === 'production' || sec.forceHttps) && !isHttps && !isLocalHost) {
    if (req.path.startsWith('/api/')) {
      res.status(426).json({ error: 'HTTPS connection required for ZENTRADO API.' });
      return;
    }
    res.redirect(308, `https://${req.headers.host}${req.originalUrl}`);
    return;
  }

  next();
});

// Explicitly block direct HTTP access to internal source, config, backups, and database files before SPA/static fallback
const BLOCKED_PATH_PREFIXES = ['/data', '/backups', '/server', '/tests', '/.env', '/.git'];
const BLOCKED_EXACT_PATHS = new Set([
  '/server.ts',
  '/package.json',
  '/package-lock.json',
  '/tsconfig.json',
  '/vite.config.ts',
  '/vitest.config.ts',
  '/metadata.json',
]);
const BLOCKED_EXTENSIONS_RE = /\.(db|db-wal|db-shm|sqlite|sqlite3|sql|bak|enc|pem|key|log)$/i;

app.use((req, res, next) => {
  const cleanPath = decodeURIComponent(req.path || '/').toLowerCase();
  if (
    BLOCKED_PATH_PREFIXES.some((p) => cleanPath === p || cleanPath.startsWith(`${p}/`) || cleanPath.startsWith(`${p}.`)) ||
    BLOCKED_EXACT_PATHS.has(cleanPath) ||
    BLOCKED_EXTENSIONS_RE.test(cleanPath)
  ) {
    res.status(404).send('Not found');
    return;
  }
  next();
});

const kycUploadJson = express.json({ limit: '3mb' });

app.use((req, res, next) => {
  if (req.path === '/api/account/kyc' && req.method === 'POST') {
    kycUploadJson(req, res, next);
    return;
  }
  express.json({
    limit: '1mb',
    verify: (r, _res, buf) => {
      (r as AuthedRequest).rawBody = buf.toString('utf8');
    },
  })(req, res, next);
});

function getClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) {
    return fwd.split(',')[0].trim();
  }
  return req.ip || 'unknown';
}

function parseCookies(req: Request): Record<string, string> {
  const header = req.headers.cookie;
  if (!header) return {};
  const result: Record<string, string> = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      result[key] = decodeURIComponent(val);
    } catch {
      result[key] = val;
    }
  }
  return result;
}

function isHttpsRequest(req: Request): boolean {
  return (
    req.secure ||
    req.headers['x-forwarded-proto'] === 'https' ||
    process.env.NODE_ENV === 'production'
  );
}

function setSessionCookie(req: Request, res: Response, cookieName: string, token: string, ttlSeconds: number): void {
  const isHttps = isHttpsRequest(req);
  const parts = [
    `${cookieName}=${encodeURIComponent(token)}`,
    'Path=/',
    `Max-Age=${ttlSeconds}`,
    'HttpOnly',
    isHttps ? 'SameSite=None' : 'SameSite=Lax',
  ];
  if (isHttps) {
    parts.push('Secure', 'Partitioned');
  }
  res.append('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(req: Request, res: Response, cookieName: string): void {
  const isHttps = isHttpsRequest(req);
  const parts = [
    `${cookieName}=`,
    'Path=/',
    'Max-Age=0',
    'HttpOnly',
    isHttps ? 'SameSite=None' : 'SameSite=Lax',
  ];
  if (isHttps) {
    parts.push('Secure', 'Partitioned');
  }
  res.append('Set-Cookie', parts.join('; '));
}

function getScopedSessionUser(req: Request, scope: 'user' | 'admin'): AuthenticatedUser | null {
  const cookies = parseCookies(req);
  const cookieName = scope === 'admin' ? ADMIN_COOKIE_NAME : USER_COOKIE_NAME;
  const token = cookies[cookieName];
  if (!token) return null;

  const tokenHash = hashToken(token);
  const now = new Date().toISOString();
  const row = db
    .prepare(`
      SELECT u.*, s.session_scope, s.csrf_token
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ? AND s.session_scope = ? AND s.expires_at > ? AND u.status = 'active'
    `)
    .get(tokenHash, scope, now) as AuthenticatedUser | undefined;

  if (!row) return null;
  db.prepare('UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?').run(now, tokenHash);
  return row;
}

function verifyCsrfAndOrigin(req: Request, user: AuthenticatedUser): { ok: boolean; reason?: string } {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return { ok: true };
  }

  const originHeader = req.headers.origin;
  const refererHeader = req.headers.referer;
  const expectedHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  if (typeof originHeader === 'string' && originHeader && expectedHost) {
    try {
      const originHost = new URL(originHeader).host;
      if (originHost !== expectedHost) {
        return { ok: false, reason: 'Cross-origin request rejected.' };
      }
    } catch {
      return { ok: false, reason: 'Malformed Origin header rejected.' };
    }
  } else if (typeof refererHeader === 'string' && refererHeader && expectedHost) {
    try {
      const refererHost = new URL(refererHeader).host;
      if (refererHost !== expectedHost) {
        return { ok: false, reason: 'Cross-origin Referer rejected.' };
      }
    } catch {
      return { ok: false, reason: 'Malformed Referer header rejected.' };
    }
  }

  const providedCsrf = String(req.headers['x-csrf-token'] || '');
  const expectedCsrf = user.csrf_token || '';
  if (!providedCsrf || !expectedCsrf || !timingSafeEqualStrings(providedCsrf, expectedCsrf)) {
    return { ok: false, reason: 'Invalid or missing CSRF token.' };
  }

  return { ok: true };
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const user = getScopedSessionUser(req, 'user');
  if (!user) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  if (user.role === 'admin' || user.role === 'super_admin' || user.registration_status !== 'approved') {
    res.status(403).json({ error: 'Customer session required for user portal routes.' });
    return;
  }

  const csrf = verifyCsrfAndOrigin(req, user);
  if (!csrf.ok) {
    createAuditLog({
      actorUserId: user.id,
      actorRole: user.role,
      action: 'CSRF_VALIDATION_FAILED',
      targetType: 'user_api',
      targetId: req.path,
      ipAddress: getClientIp(req),
      riskFlag: 'blocked',
      metadata: { reason: csrf.reason },
    });
    res.status(403).json({ error: csrf.reason || 'CSRF validation failed.' });
    return;
  }

  req.user = user;
  next();
}

function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction): void {
  const user = getScopedSessionUser(req, 'admin');
  if (!user || (user.role !== 'admin' && user.role !== 'super_admin')) {
    const anyCustomer = getScopedSessionUser(req, 'user');
    createAuditLog({
      actorUserId: anyCustomer?.id ?? null,
      actorRole: anyCustomer?.role ?? 'anonymous',
      action: 'UNAUTHORIZED_ADMIN_ACCESS_ATTEMPT',
      targetType: 'admin_api',
      targetId: req.path,
      ipAddress: getClientIp(req),
      riskFlag: 'blocked',
    });
    res.status(403).json({ error: 'Administrator authorization required.' });
    return;
  }

  const csrf = verifyCsrfAndOrigin(req, user);
  if (!csrf.ok) {
    createAuditLog({
      actorUserId: user.id,
      actorRole: user.role,
      action: 'ADMIN_CSRF_VALIDATION_FAILED',
      targetType: 'admin_api',
      targetId: req.path,
      ipAddress: getClientIp(req),
      riskFlag: 'blocked',
      metadata: { reason: csrf.reason },
    });
    res.status(403).json({ error: csrf.reason || 'Admin CSRF validation failed.' });
    return;
  }

  req.user = user;
  next();
}

function createCookieSession(
  req: Request,
  res: Response,
  userId: string,
  scope: 'user' | 'admin'
): { csrfToken: string } {
  const sec = getSecuritySettings();
  const ttlHours = scope === 'admin' ? Math.min(24, sec.sessionTtlHours) : sec.sessionTtlHours;
  const ttlMs = ttlHours * 3600 * 1000;
  const token = generateSecureToken();
  const tokenHash = hashToken(token);
  const csrfToken = generateSecureToken();
  const now = new Date();
  const expires = new Date(now.getTime() + ttlMs).toISOString();

  db.prepare(`
    INSERT INTO sessions (token_hash, user_id, session_scope, csrf_token, expires_at, ip_address, user_agent, last_seen_at, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    tokenHash,
    userId,
    scope,
    csrfToken,
    expires,
    getClientIp(req),
    String(req.headers['user-agent'] ?? '').slice(0, 200),
    now.toISOString(),
    now.toISOString()
  );

  setSessionCookie(req, res, scope === 'admin' ? ADMIN_COOKIE_NAME : USER_COOKIE_NAME, token, Math.floor(ttlMs / 1000));
  return { csrfToken };
}

function sanitizeUser(u: AuthenticatedUser) {
  let payoutMasked = '';
  if (u.encrypted_payout_details) {
    const raw = decryptSensitive(u.encrypted_payout_details);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as { accountLabel?: string; upiOrIban?: string };
        const val = parsed.upiOrIban ?? '';
        const tail = val.length > 4 ? val.slice(-4) : val;
        payoutMasked = `${parsed.accountLabel || 'Verified Account'} (••••${tail})`;
      } catch {
        payoutMasked = 'Encrypted Payout Profile Saved';
      }
    }
  }
  return {
    id: u.id,
    email: u.email,
    mobile: u.mobile,
    fullName: u.full_name,
    role: u.role,
    emailVerified: Boolean(u.email_verified),
    mobileVerified: Boolean(u.mobile_verified),
    kycStatus: u.kyc_status,
    registrationStatus: u.registration_status || 'approved',
    accountOwnershipVerified: Boolean(u.account_ownership_verified),
    walletBalanceInr: u.wallet_balance_inr,
    referralCode: u.referral_code || '',
    referredByUserId: u.referred_by_user_id || null,
    status: u.status,
    payoutMasked,
    createdAt: u.created_at,
  };
}

function normalizeEmailCanonical(email: string): string {
  const lower = email.trim().toLowerCase();
  const atIdx = lower.indexOf('@');
  if (atIdx <= 0) return lower;
  const local = lower.slice(0, atIdx).split('+')[0].replace(/\./g, '');
  const domain = lower.slice(atIdx + 1);
  return `${local}@${domain}`;
}

function normalizeMobileLast10(mobile: string): string {
  const digits = mobile.replace(/\D/g, '');
  if (digits.length < 8) return '';
  return digits.slice(-10);
}

function generateUniqueReferralCode(seedName?: string): string {
  const cleanPrefix = (seedName || '')
    .replace(/[^A-Za-z0-9]/g, '')
    .toUpperCase()
    .slice(0, 3)
    .padEnd(3, 'Z');
  for (let i = 0; i < 12; i += 1) {
    const code = `ZNT${cleanPrefix}${crypto.randomBytes(3).toString('hex').slice(0, 5).toUpperCase()}`;
    const exists = db.prepare('SELECT id FROM users WHERE referral_code = ?').get(code);
    if (!exists) return code;
  }
  return `ZNT${crypto.randomUUID().replace(/-/g, '').slice(0, 8).toUpperCase()}`;
}

function getAdminLockoutState(): { locked: boolean; minutesRemaining: number; lockedUntil: string } {
  const lockedUntil = getSetting('admin_locked_until', '');
  if (!lockedUntil) return { locked: false, minutesRemaining: 0, lockedUntil: '' };
  const msLeft = new Date(lockedUntil).getTime() - Date.now();
  if (Number.isNaN(msLeft) || msLeft <= 0) {
    setSetting('admin_locked_until', '');
    setSetting('admin_failed_attempts', '0');
    return { locked: false, minutesRemaining: 0, lockedUntil: '' };
  }
  return { locked: true, minutesRemaining: Math.ceil(msLeft / 60000), lockedUntil };
}

function recordAdminFailedAttempt(ip: string, reason: string): { lockedNow: boolean; attempts: number } {
  const sec = getSecuritySettings();
  const current = Number(getSetting('admin_failed_attempts', '0')) || 0;
  const next = current + 1;
  setSetting('admin_failed_attempts', String(next));

  let lockedNow = false;
  if (next >= sec.adminMaxFailedAttempts) {
    const until = new Date(Date.now() + sec.adminLockoutMinutes * 60000).toISOString();
    setSetting('admin_locked_until', until);
    lockedNow = true;
    createAuditLog({
      actorUserId: null,
      actorRole: 'anonymous',
      action: 'ADMIN_LOCKOUT_TRIGGERED',
      targetType: 'admin_auth',
      targetId: ip,
      ipAddress: ip,
      riskFlag: 'blocked',
      metadata: { attempts: next, reason, lockedUntil: until },
    });
  } else {
    createAuditLog({
      actorUserId: null,
      actorRole: 'anonymous',
      action: 'ADMIN_AUTH_FAILED',
      targetType: 'admin_auth',
      targetId: ip,
      ipAddress: ip,
      riskFlag: 'elevated',
      metadata: { attempts: next, reason },
    });
  }

  return { lockedNow, attempts: next };
}

function resetAdminLockout(): void {
  setSetting('admin_failed_attempts', '0');
  setSetting('admin_locked_until', '');
}

function getRootAdminUser(): AuthenticatedUser {
  let adminUser = db
    .prepare("SELECT * FROM users WHERE role IN ('super_admin', 'admin') ORDER BY created_at ASC LIMIT 1")
    .get() as AuthenticatedUser | undefined;

  if (!adminUser) {
    const now = new Date().toISOString();
    const adminId = 'USR-ADMIN-ROOT';
    db.prepare(`
      INSERT INTO users (id, email, mobile, password_hash, full_name, role, email_verified, mobile_verified, kyc_status, registration_status, account_ownership_verified, wallet_balance_inr, status, created_at, updated_at)
      VALUES (?, 'admin@zentrado.com', '+910000000000', ?, 'ZENTRADO Super Administrator', 'super_admin', 1, 1, 'verified', 'approved', 0, 0, 'active', ?, ?)
    `).run(adminId, hashPassword(generateSecureToken()), now, now);
    adminUser = db.prepare('SELECT * FROM users WHERE id = ?').get(adminId) as AuthenticatedUser;
  }
  return adminUser;
}

// ---------- HEALTH & PUBLIC CATALOG ----------

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', service: 'zentrado-core', timestamp: new Date().toISOString() });
});

app.get('/api/system/integrations', (_req, res) => {
  res.json({ integrations: getIntegrationReadiness() });
});

app.get('/api/catalog/overview', (req, res) => {
  const category = typeof req.query.category === 'string' ? req.query.category.trim() : '';
  const search = typeof req.query.search === 'string' ? req.query.search.trim().toLowerCase() : '';
  const resaleFilter = typeof req.query.resale === 'string' ? req.query.resale : 'all';

  const websiteCfg = getWebsiteSettings();
  const regCfg = getRegistrationSettings();

  const plans = db
    .prepare('SELECT id, name, tier_label, price_inr, duration_days, product_title, image_url, plan_category, terms_text, is_active, created_at FROM plans WHERE is_active = 1 ORDER BY price_inr ASC')
    .all() as Array<Record<string, unknown>>;

  let products = db
    .prepare(`
      SELECT p.*, u.full_name as seller_name
      FROM products p
      JOIN users u ON u.id = p.seller_id
      WHERE p.status != 'paused'
      ORDER BY p.created_at DESC
    `)
    .all() as Array<Record<string, unknown>>;

  if (category && category !== 'All') {
    products = products.filter((p) => String(p.category) === category);
  }
  if (resaleFilter === 'resale') {
    products = products.filter((p) => Number(p.is_resale) === 1);
  } else if (resaleFilter === 'new') {
    products = products.filter((p) => Number(p.is_resale) === 0);
  }
  if (search) {
    products = products.filter(
      (p) =>
        String(p.title).toLowerCase().includes(search) ||
        String(p.category).toLowerCase().includes(search) ||
        String(p.description).toLowerCase().includes(search)
    );
  }

  const verifiedReviews = db
    .prepare(`
      SELECT id, author_name, author_role, product_id, order_id, rating, comment, is_verified_purchase, created_at
      FROM reviews
      WHERE is_verified_purchase = 1
      ORDER BY created_at DESC
      LIMIT 12
    `)
    .all();

  const recentLedger = db
    .prepare(`
      SELECT l.id, l.transaction_id, l.entry_type, l.account_bucket, l.amount_inr, l.description, l.reconciliation_status, l.created_at
      FROM ledger_entries l
      ORDER BY l.created_at DESC
      LIMIT 12
    `)
    .all();

  const stats = db
    .prepare(`
      SELECT
        (SELECT COUNT(*) FROM transactions WHERE status = 'captured') as verified_tx_count,
        (SELECT COALESCE(SUM(amount_inr), 0) FROM transactions WHERE status = 'captured') as settled_volume_inr,
        (SELECT COUNT(*) FROM products WHERE status = 'active') as active_listings,
        (SELECT COUNT(*) FROM reviews WHERE is_verified_purchase = 1) as verified_reviews_count
    `)
    .get();

  const readiness = getIntegrationReadiness();
  res.json({
    plans,
    products,
    verifiedReviews,
    recentLedger,
    stats,
    complianceGates: getComplianceGates(),
    websiteSettings: websiteCfg,
    registrationSettings: regCfg,
    referralSettings: getReferralSettings(),
    featureSettings: getFeatureSettings(),
    gatewayMode: readiness.razorpay.mode,
    integrations: {
      razorpayConfigured: readiness.razorpay.configured,
      razorpayKeyId: readiness.razorpay.keyId,
      razorpayXConfigured: readiness.razorpayX.configured,
      resendConfigured: readiness.emailOtp.configured,
      twilioConfigured: readiness.smsOtp.configured,
      geminiConfigured: readiness.geminiAi.configured,
      productionEnforced: readiness.productionEnforced,
    },
  });
});

// ---------- CUSTOMER REGISTRATION, LOGIN & SELF-PORTAL ----------

app.post('/api/auth/register', (req, res) => {
  const ip = getClientIp(req);
  if (!checkRateLimit(`reg:${ip}`, 25, 60_000)) {
    res.status(429).json({ error: 'Too many registration requests. Please wait a minute.' });
    return;
  }

  const regSettings = getRegistrationSettings();
  if (!regSettings.allowCustomerRegistration) {
    res.status(403).json({ error: 'New customer registration is currently paused by platform administration.' });
    return;
  }

  const { email, mobile, password, fullName, referralCode } = req.body ?? {};
  if (
    typeof email !== 'string' ||
    typeof password !== 'string' ||
    typeof fullName !== 'string' ||
    !email.includes('@') ||
    password.length < 8 ||
    fullName.trim().length < 2
  ) {
    res.status(400).json({ error: 'Provide a valid full name, email, and password (minimum 8 characters).' });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const normalizedMobile = typeof mobile === 'string' ? mobile.trim() : '';
  const mobileLast10 = normalizeMobileLast10(normalizedMobile);
  const canonicalEmail = normalizeEmailCanonical(normalizedEmail);

  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(normalizedEmail);
  if (existing) {
    res.status(409).json({ error: 'An account with this email is already registered.' });
    return;
  }

  if (mobileLast10) {
    const allMobiles = db
      .prepare("SELECT id, mobile FROM users WHERE mobile != '' AND mobile IS NOT NULL")
      .all() as Array<{ id: string; mobile: string }>;
    const dupMob = allMobiles.find((u) => normalizeMobileLast10(u.mobile) === mobileLast10);
    if (dupMob) {
      res.status(409).json({ error: 'An account with this mobile number is already registered.' });
      return;
    }
  }

  const cleanRefCode = typeof referralCode === 'string' ? referralCode.trim().toUpperCase() : '';
  let referrerUser: AuthenticatedUser | undefined;
  let referralRejectionReason = '';

  if (cleanRefCode) {
    const refCfg = getReferralSettings();
    referrerUser = db
      .prepare("SELECT * FROM users WHERE UPPER(referral_code) = ? AND role NOT IN ('admin', 'super_admin')")
      .get(cleanRefCode) as AuthenticatedUser | undefined;
    if (!referrerUser) {
      res.status(400).json({ error: 'Invalid referral code. Please verify the referral link or leave it blank.' });
      return;
    }
    if (
      normalizeEmailCanonical(referrerUser.email) === canonicalEmail ||
      (mobileLast10 && normalizeMobileLast10(referrerUser.mobile) === mobileLast10)
    ) {
      res.status(400).json({ error: 'Self-referral or duplicate identity referral is prohibited.' });
      return;
    }
    // Check same canonical email across all existing users
    const allUsers = db.prepare('SELECT id, email FROM users').all() as Array<{ id: string; email: string }>;
    if (allUsers.some((u) => normalizeEmailCanonical(u.email) === canonicalEmail)) {
      referralRejectionReason = 'Duplicate normalized email alias detected';
    } else if (!refCfg.referralEnabled || refCfg.referralPaused) {
      referralRejectionReason = 'Referral program paused during signup';
    }
  }

  const userId = `USR-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  const userReferralCode = generateUniqueReferralCode(fullName);
  const now = new Date().toISOString();
  const passwordHash = hashPassword(password);
  const regStatus = regSettings.registrationApprovalRequired ? 'pending' : 'approved';

  // Strictly enforce role = 'user', initial kyc_status = 'unverified', and wallet_balance_inr = 0
  db.prepare(`
    INSERT INTO users (
      id, email, mobile, password_hash, full_name, role, email_verified, mobile_verified,
      kyc_status, registration_status, account_ownership_verified, wallet_balance_inr,
      referral_code, referred_by_user_id, status, created_at, updated_at
    )
    VALUES (?, ?, ?, ?, ?, 'user', 0, 0, 'unverified', ?, 0, 0, ?, ?, 'active', ?, ?)
  `).run(
    userId,
    normalizedEmail,
    normalizedMobile,
    passwordHash,
    fullName.trim(),
    regStatus,
    userReferralCode,
    referrerUser ? referrerUser.id : null,
    now,
    now
  );

  if (referrerUser) {
    const refId = `REF-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const initialRefStatus = referralRejectionReason ? 'rejected' : 'registered';
    const fraudFlag = referralRejectionReason ? 'duplicate_identity' : 'clean';
    db.prepare(`
      INSERT INTO referrals (
        id, referrer_user_id, referred_user_id, referral_code_used, ip_address,
        status, fraud_flag, eligibility_note, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      refId,
      referrerUser.id,
      userId,
      cleanRefCode,
      ip,
      initialRefStatus,
      fraudFlag,
      referralRejectionReason || 'Awaiting required user verification',
      now,
      now
    );

    createNotification(
      referrerUser.id,
      'New Referral Registered',
      `A user registered with your referral code (${cleanRefCode}). Referral counts once verification requirements complete.`,
      'referral'
    );
    evaluateReferralsForUser(referrerUser.id);
  }

  const readiness = getIntegrationReadiness();
  const emailCode = generateOtpCode();
  const mobileCode = generateOtpCode();
  const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();

  if (readiness.emailOtp.configured) {
    db.prepare(`
      INSERT INTO verification_tokens (id, user_id, channel, code_hash, attempt_count, max_attempts, expires_at, created_at)
      VALUES (?, ?, 'email', ?, 0, 5, ?, ?)
    `).run(`OTP-${crypto.randomUUID().slice(0, 8)}`, userId, hashToken(emailCode), expiresAt, now);

    void dispatchEmailOtp({
      toEmail: normalizedEmail,
      subject: 'ZENTRADO Email Verification Code',
      code: emailCode,
      purpose: 'Email Verification',
    });
  }

  if (normalizedMobile && readiness.smsOtp.configured) {
    db.prepare(`
      INSERT INTO verification_tokens (id, user_id, channel, code_hash, attempt_count, max_attempts, expires_at, created_at)
      VALUES (?, ?, 'mobile', ?, 0, 5, ?, ?)
    `).run(`OTP-${crypto.randomUUID().slice(0, 8)}`, userId, hashToken(mobileCode), expiresAt, now);

    void dispatchSmsOtp({
      toMobile: normalizedMobile,
      code: mobileCode,
      purpose: 'Mobile Verification',
    });
  }

  createNotification(
    userId,
    'Welcome to ZENTRADO',
    regStatus === 'pending'
      ? 'Your account registration is pending administrator approval.'
      : 'Verify your email/mobile once OTP providers are active and submit KYC documents in Account Security.',
    'security'
  );

  createAuditLog({
    actorUserId: userId,
    actorRole: 'user',
    action: 'USER_REGISTERED',
    targetType: 'user',
    targetId: userId,
    ipAddress: ip,
    metadata: { registrationStatus: regStatus, referredByUserId: referrerUser?.id || null },
  });

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId) as AuthenticatedUser;

  if (regStatus === 'pending') {
    res.status(201).json({
      pendingApproval: true,
      user: sanitizeUser(user),
      message: 'Registration received and awaiting administrator review.',
    });
    return;
  }

  const { csrfToken } = createCookieSession(req, res, userId, 'user');
  res.status(201).json({
    csrfToken,
    user: sanitizeUser(user),
    otpDeliveryStatus: {
      email: readiness.emailOtp.configured ? 'dispatched' : 'unconfigured',
      mobile: normalizedMobile
        ? readiness.smsOtp.configured
          ? 'dispatched'
          : 'unconfigured'
        : 'not_provided',
    },
  });
});

app.post('/api/auth/login', (req, res) => {
  const ip = getClientIp(req);
  if (!checkRateLimit(`login:${ip}`, 30, 60_000)) {
    createAuditLog({
      actorUserId: null,
      actorRole: 'anonymous',
      action: 'LOGIN_RATE_LIMIT_TRIGGERED',
      targetType: 'auth',
      targetId: ip,
      ipAddress: ip,
      riskFlag: 'blocked',
    });
    res.status(429).json({ error: 'Too many login attempts. Please wait one minute.' });
    return;
  }

  const { email, password } = req.body ?? {};
  if (typeof email !== 'string' || typeof password !== 'string') {
    res.status(400).json({ error: 'Email and password are required.' });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const user = db
    .prepare('SELECT * FROM users WHERE email = ?')
    .get(normalizedEmail) as AuthenticatedUser | undefined;

  if (!user || !verifyPassword(password, user.password_hash)) {
    createAuditLog({
      actorUserId: user?.id ?? null,
      actorRole: 'anonymous',
      action: 'LOGIN_FAILED',
      targetType: 'auth',
      targetId: normalizedEmail,
      ipAddress: ip,
      riskFlag: 'elevated',
    });
    res.status(401).json({ error: 'Invalid email or password.' });
    return;
  }

  // Never allow admin roles or expose admin hints via customer login
  if (user.role === 'admin' || user.role === 'super_admin') {
    createAuditLog({
      actorUserId: user.id,
      actorRole: user.role,
      action: 'ADMIN_LOGIN_BLOCKED_ON_USER_PORTAL',
      targetType: 'auth',
      targetId: user.id,
      ipAddress: ip,
      riskFlag: 'elevated',
    });
    res.status(401).json({ error: 'Invalid email or password.' });
    return;
  }

  if (user.registration_status === 'pending') {
    res.status(403).json({ error: 'Your registration is awaiting approval.' });
    return;
  }
  if (user.registration_status === 'rejected') {
    res.status(403).json({ error: 'Registration request was not approved.' });
    return;
  }
  if (user.status !== 'active') {
    res.status(403).json({ error: 'This account has been suspended by compliance.' });
    return;
  }

  const { csrfToken } = createCookieSession(req, res, user.id, 'user');
  createAuditLog({
    actorUserId: user.id,
    actorRole: user.role,
    action: 'USER_LOGIN',
    targetType: 'user',
    targetId: user.id,
    ipAddress: ip,
  });

  res.json({ csrfToken, user: sanitizeUser(user) });
});

app.post('/api/auth/logout', (req, res) => {
  const cookies = parseCookies(req);
  const token = cookies[USER_COOKIE_NAME];
  if (token) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(token));
  }
  clearSessionCookie(req, res, USER_COOKIE_NAME);
  res.json({ ok: true });
});

app.get('/api/auth/me', (req, res) => {
  const user = getScopedSessionUser(req, 'user');
  if (!user || user.role === 'admin' || user.role === 'super_admin' || user.registration_status !== 'approved') {
    res.json({ authenticated: false, user: null, csrfToken: null });
    return;
  }
  res.json({ authenticated: true, user: sanitizeUser(user), csrfToken: user.csrf_token });
});

app.post('/api/auth/request-otp', requireAuth, async (req: AuthedRequest, res) => {
  const channel = req.body?.channel;
  if (channel !== 'email' && channel !== 'mobile') {
    res.status(400).json({ error: 'Channel must be email or mobile.' });
    return;
  }
  if (channel === 'mobile' && !req.user!.mobile) {
    res.status(400).json({ error: 'Save your mobile number in Profile before requesting an SMS OTP.' });
    return;
  }

  const latest = db
    .prepare(
      'SELECT created_at FROM verification_tokens WHERE user_id = ? AND channel = ? ORDER BY created_at DESC LIMIT 1'
    )
    .get(req.user!.id, channel) as { created_at: string } | undefined;

  if (latest) {
    const elapsedSec = Math.floor((Date.now() - new Date(latest.created_at).getTime()) / 1000);
    if (elapsedSec >= 0 && elapsedSec < 60) {
      res.status(429).json({
        error: `Please wait ${60 - elapsedSec}s before requesting a new ${channel} verification code.`,
        retryAfterSeconds: 60 - elapsedSec,
      });
      return;
    }
  }

  const readiness = getIntegrationReadiness();
  if (channel === 'email' && !readiness.emailOtp.configured) {
    res.status(503).json({
      error: 'Email OTP delivery is not configured on this server (RESEND_API_KEY / RESEND_FROM_EMAIL missing).',
      deliveryMode: 'unconfigured',
    });
    return;
  }
  if (channel === 'mobile' && !readiness.smsOtp.configured) {
    res.status(503).json({
      error: 'SMS OTP delivery is not configured on this server (TWILIO_* credentials missing).',
      deliveryMode: 'unconfigured',
    });
    return;
  }

  const code = generateOtpCode();
  const delivery =
    channel === 'email'
      ? await dispatchEmailOtp({
          toEmail: req.user!.email,
          subject: 'ZENTRADO Email Verification Code',
          code,
          purpose: 'Email Verification',
        })
      : await dispatchSmsOtp({
          toMobile: req.user!.mobile,
          code,
          purpose: 'Mobile Verification',
        });

  if (!delivery.delivered) {
    res.status(502).json({
      error: delivery.error || `${channel === 'email' ? 'Email' : 'SMS'} OTP provider delivery failed.`,
      deliveryMode: delivery.mode,
    });
    return;
  }

  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();
  db.prepare(`
    INSERT INTO verification_tokens (id, user_id, channel, code_hash, attempt_count, max_attempts, expires_at, created_at)
    VALUES (?, ?, ?, ?, 0, 5, ?, ?)
  `).run(`OTP-${crypto.randomUUID().slice(0, 8)}`, req.user!.id, channel, hashToken(code), expiresAt, now);

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'OTP_REQUESTED',
    targetType: 'verification',
    targetId: channel,
    ipAddress: getClientIp(req),
    metadata: { deliveryMode: delivery.mode, delivered: delivery.delivered },
  });

  res.json({
    ok: true,
    channel,
    deliveryMode: delivery.mode,
    delivered: true,
  });
});

app.post('/api/auth/verify-otp', requireAuth, (req: AuthedRequest, res) => {
  const { channel, code } = req.body ?? {};
  if ((channel !== 'email' && channel !== 'mobile') || typeof code !== 'string') {
    res.status(400).json({ error: 'Valid channel and 6-digit code are required.' });
    return;
  }
  const now = new Date().toISOString();
  const activeToken = db
    .prepare(`
      SELECT * FROM verification_tokens
      WHERE user_id = ? AND channel = ? AND used_at IS NULL AND expires_at > ?
      ORDER BY created_at DESC
      LIMIT 1
    `)
    .get(req.user!.id, channel, now) as
    | { id: string; code_hash: string; attempt_count: number; max_attempts: number }
    | undefined;

  if (!activeToken) {
    res.status(400).json({ error: 'No active verification code found. Please request a fresh code.' });
    return;
  }

  if (activeToken.attempt_count >= activeToken.max_attempts) {
    db.prepare('UPDATE verification_tokens SET used_at = ? WHERE id = ?').run(now, activeToken.id);
    res.status(429).json({ error: 'Maximum OTP verification attempts exceeded. Please request a new code.' });
    return;
  }

  const codeHash = hashToken(code.trim());
  if (!timingSafeEqualStrings(codeHash, activeToken.code_hash)) {
    const nextAttempts = activeToken.attempt_count + 1;
    if (nextAttempts >= activeToken.max_attempts) {
      db.prepare('UPDATE verification_tokens SET attempt_count = ?, used_at = ? WHERE id = ?').run(
        nextAttempts,
        now,
        activeToken.id
      );
      createAuditLog({
        actorUserId: req.user!.id,
        actorRole: req.user!.role,
        action: 'OTP_INVALIDATED_MAX_ATTEMPTS',
        targetType: 'verification',
        targetId: channel,
        ipAddress: getClientIp(req),
        riskFlag: 'blocked',
      });
      res.status(429).json({
        error: 'Too many incorrect OTP attempts. This code has been invalidated; request a new code.',
      });
      return;
    }
    db.prepare('UPDATE verification_tokens SET attempt_count = ? WHERE id = ?').run(
      nextAttempts,
      activeToken.id
    );
    res.status(400).json({
      error: `Invalid verification code. ${activeToken.max_attempts - nextAttempts} attempt(s) remaining.`,
    });
    return;
  }

  db.prepare('UPDATE verification_tokens SET used_at = ? WHERE id = ?').run(now, activeToken.id);
  if (channel === 'email') {
    db.prepare('UPDATE users SET email_verified = 1, updated_at = ? WHERE id = ?').run(now, req.user!.id);
  } else {
    db.prepare('UPDATE users SET mobile_verified = 1, updated_at = ? WHERE id = ?').run(now, req.user!.id);
  }

  // KYC status is NEVER auto-promoted from OTP checks — requires real KYC document upload & Admin approval.
  const finalUser = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user!.id) as AuthenticatedUser;
  if (finalUser.referred_by_user_id) {
    evaluateReferralsForUser(finalUser.referred_by_user_id);
  }
  createNotification(
    req.user!.id,
    `${channel === 'email' ? 'Email' : 'Mobile'} Verified`,
    `Your ${channel} verification was confirmed.`,
    'security'
  );
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: `${channel.toUpperCase()}_VERIFIED`,
    targetType: 'user',
    targetId: req.user!.id,
    ipAddress: getClientIp(req),
  });

  res.json({ user: sanitizeUser(finalUser) });
});

app.post('/api/auth/forgot-password', async (req, res) => {
  const ip = getClientIp(req);
  if (!checkRateLimit(`reset:${ip}`, 15, 60_000)) {
    res.status(429).json({ error: 'Too many recovery requests.' });
    return;
  }
  const readiness = getIntegrationReadiness();
  if (!readiness.emailOtp.configured) {
    res.status(503).json({
      error: 'Email password recovery is not configured on this server (RESEND_API_KEY / RESEND_FROM_EMAIL missing).',
      deliveryMode: 'unconfigured',
    });
    return;
  }

  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const user = db.prepare('SELECT id, role, email FROM users WHERE email = ?').get(email) as
    | { id: string; role: string; email: string }
    | undefined;
  if (!user || user.role === 'admin' || user.role === 'super_admin') {
    res.json({ ok: true, message: 'If an account matches this email, a recovery code has been sent.' });
    return;
  }

  const latest = db
    .prepare(
      "SELECT created_at FROM verification_tokens WHERE user_id = ? AND channel = 'password_reset' ORDER BY created_at DESC LIMIT 1"
    )
    .get(user.id) as { created_at: string } | undefined;
  if (latest) {
    const elapsedSec = Math.floor((Date.now() - new Date(latest.created_at).getTime()) / 1000);
    if (elapsedSec >= 0 && elapsedSec < 60) {
      res.status(429).json({ error: `Please wait ${60 - elapsedSec}s before requesting another recovery code.` });
      return;
    }
  }

  const code = generateOtpCode();
  const delivery = await dispatchEmailOtp({
    toEmail: user.email,
    subject: 'ZENTRADO Password Recovery Code',
    code,
    purpose: 'Password Reset',
  });
  if (!delivery.delivered) {
    res.status(502).json({ error: delivery.error || 'Failed to dispatch recovery email.' });
    return;
  }

  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();
  db.prepare(`
    INSERT INTO verification_tokens (id, user_id, channel, code_hash, attempt_count, max_attempts, expires_at, created_at)
    VALUES (?, ?, 'password_reset', ?, 0, 5, ?, ?)
  `).run(`RST-${crypto.randomUUID().slice(0, 8)}`, user.id, hashToken(code), expiresAt, now);

  createAuditLog({
    actorUserId: user.id,
    actorRole: 'user',
    action: 'PASSWORD_RECOVERY_REQUESTED',
    targetType: 'user',
    targetId: user.id,
    ipAddress: ip,
  });

  res.json({
    ok: true,
    message: 'Recovery code dispatched to your registered email address.',
    deliveryMode: delivery.mode,
  });
});

app.post('/api/auth/reset-password', (req, res) => {
  const { email, code, newPassword } = req.body ?? {};
  if (typeof email !== 'string' || typeof code !== 'string' || typeof newPassword !== 'string' || newPassword.length < 8) {
    res.status(400).json({ error: 'Valid email, recovery code, and new password (8+ chars) required.' });
    return;
  }
  const user = db.prepare('SELECT id, role FROM users WHERE email = ?').get(email.trim().toLowerCase()) as
    | { id: string; role: string }
    | undefined;
  if (!user || user.role === 'admin' || user.role === 'super_admin') {
    res.status(400).json({ error: 'Invalid recovery code or email.' });
    return;
  }

  const now = new Date().toISOString();
  const tokenRow = db
    .prepare(`
      SELECT id, code_hash, attempt_count, max_attempts FROM verification_tokens
      WHERE user_id = ? AND channel = 'password_reset' AND used_at IS NULL AND expires_at > ?
      ORDER BY created_at DESC LIMIT 1
    `)
    .get(user.id, now) as
    | { id: string; code_hash: string; attempt_count: number; max_attempts: number }
    | undefined;

  if (!tokenRow || tokenRow.attempt_count >= tokenRow.max_attempts) {
    res.status(400).json({ error: 'Invalid or expired recovery code.' });
    return;
  }

  if (!timingSafeEqualStrings(hashToken(code.trim()), tokenRow.code_hash)) {
    const nextAttempts = tokenRow.attempt_count + 1;
    db.prepare('UPDATE verification_tokens SET attempt_count = ?, used_at = CASE WHEN ? >= max_attempts THEN ? ELSE used_at END WHERE id = ?').run(
      nextAttempts,
      nextAttempts,
      now,
      tokenRow.id
    );
    res.status(400).json({ error: 'Invalid or expired recovery code.' });
    return;
  }

  db.prepare('UPDATE verification_tokens SET used_at = ? WHERE id = ?').run(now, tokenRow.id);
  db.prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?').run(
    hashPassword(newPassword),
    now,
    user.id
  );
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);

  createAuditLog({
    actorUserId: user.id,
    actorRole: 'user',
    action: 'PASSWORD_RESET_COMPLETED',
    targetType: 'user',
    targetId: user.id,
    ipAddress: getClientIp(req),
  });

  res.json({ ok: true });
});

app.post('/api/account/change-password', requireAuth, (req: AuthedRequest, res) => {
  const { currentPassword, newPassword } = req.body ?? {};
  if (typeof currentPassword !== 'string' || typeof newPassword !== 'string' || newPassword.length < 8) {
    res.status(400).json({ error: 'Current password and new password (minimum 8 characters) are required.' });
    return;
  }
  if (!verifyPassword(currentPassword, req.user!.password_hash)) {
    res.status(401).json({ error: 'Current password is incorrect.' });
    return;
  }
  if (currentPassword === newPassword) {
    res.status(400).json({ error: 'New password must differ from current password.' });
    return;
  }

  const now = new Date().toISOString();
  db.prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?').run(
    hashPassword(newPassword),
    now,
    req.user!.id
  );

  const cookies = parseCookies(req);
  const currentHash = cookies[USER_COOKIE_NAME] ? hashToken(cookies[USER_COOKIE_NAME]) : '';
  db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').run(req.user!.id, currentHash);

  createNotification(
    req.user!.id,
    'Password Updated',
    'Your account password was changed and other active sessions were signed out.',
    'security'
  );
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'USER_PASSWORD_CHANGED',
    targetType: 'user',
    targetId: req.user!.id,
    ipAddress: getClientIp(req),
  });

  res.json({ ok: true });
});

app.get('/api/account/sessions', requireAuth, (req: AuthedRequest, res) => {
  const cookies = parseCookies(req);
  const currentHash = cookies[USER_COOKIE_NAME] ? hashToken(cookies[USER_COOKIE_NAME]) : '';
  const now = new Date().toISOString();
  const rows = db
    .prepare(`
      SELECT token_hash, ip_address, user_agent, last_seen_at, created_at, expires_at
      FROM sessions
      WHERE user_id = ? AND session_scope = 'user' AND expires_at > ?
      ORDER BY last_seen_at DESC
    `)
    .all(req.user!.id, now) as Array<{
      token_hash: string;
      ip_address: string;
      user_agent: string;
      last_seen_at: string;
      created_at: string;
      expires_at: string;
    }>;

  res.json({
    sessions: rows.map((r) => ({
      sessionId: r.token_hash.slice(0, 12),
      isCurrent: r.token_hash === currentHash,
      ipAddress: r.ip_address,
      userAgent: r.user_agent,
      lastSeenAt: r.last_seen_at,
      createdAt: r.created_at,
      expiresAt: r.expires_at,
    })),
  });
});

app.delete('/api/account/sessions/:sessionId', requireAuth, (req: AuthedRequest, res) => {
  const prefix = String(req.params.sessionId || '').trim();
  if (!/^[a-f0-9]{12}$/i.test(prefix)) {
    res.status(400).json({ error: 'Invalid session identifier.' });
    return;
  }
  const cookies = parseCookies(req);
  const currentHash = cookies[USER_COOKIE_NAME] ? hashToken(cookies[USER_COOKIE_NAME]) : '';
  if (currentHash.startsWith(prefix)) {
    res.status(400).json({ error: 'Use Sign Out to terminate your current active session.' });
    return;
  }
  const result = db
    .prepare("DELETE FROM sessions WHERE user_id = ? AND session_scope = 'user' AND token_hash LIKE ?")
    .run(req.user!.id, `${prefix}%`);
  if (result.changes === 0) {
    res.status(404).json({ error: 'Session not found.' });
    return;
  }
  res.json({ ok: true });
});

app.post('/api/account/sessions/revoke-others', requireAuth, (req: AuthedRequest, res) => {
  const cookies = parseCookies(req);
  const currentHash = cookies[USER_COOKIE_NAME] ? hashToken(cookies[USER_COOKIE_NAME]) : '';
  const result = db
    .prepare("DELETE FROM sessions WHERE user_id = ? AND session_scope = 'user' AND token_hash != ?")
    .run(req.user!.id, currentHash);
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'USER_OTHER_SESSIONS_REVOKED',
    targetType: 'sessions',
    targetId: req.user!.id,
    ipAddress: getClientIp(req),
    metadata: { revokedCount: result.changes },
  });
  res.json({ ok: true, revokedCount: result.changes });
});

app.get('/api/account/tickets', requireAuth, (req: AuthedRequest, res) => {
  const tickets = db
    .prepare('SELECT * FROM support_tickets WHERE user_id = ? ORDER BY created_at DESC')
    .all(req.user!.id);
  res.json({ tickets });
});

app.post('/api/ai/advisor', requireAuth, async (req: AuthedRequest, res) => {
  if (!checkRateLimit(`ai:${req.user!.id}`, 10, 60_000)) {
    res.status(429).json({ error: 'AI advisor rate limit reached. Please wait a minute.' });
    return;
  }
  const question = typeof req.body?.question === 'string' ? req.body.question.trim() : '';
  if (question.length < 4 || question.length > 500) {
    res.status(400).json({ error: 'Ask a question between 4 and 500 characters.' });
    return;
  }

  const plans = db
    .prepare('SELECT id, name, tier_label, price_inr, duration_days FROM plans WHERE is_active = 1 ORDER BY price_inr ASC')
    .all() as Array<Record<string, unknown>>;
  const products = db
    .prepare("SELECT id, title, category, price_inr, condition_grade, stock FROM products WHERE status = 'active' ORDER BY created_at DESC LIMIT 12")
    .all() as Array<Record<string, unknown>>;

  const planSummary = plans
    .map(
      (p) =>
        `${String(p.id)} | ${String(p.name)} (${String(p.tier_label)}) | ₹${Number(p.price_inr).toLocaleString('en-IN')} | Validity: ${Number(p.duration_days)} days`
    )
    .join('\n');
  const marketplaceSummary = products
    .map(
      (pr) =>
        `${String(pr.id)} | ${String(pr.title)} | ${String(pr.category)} | ₹${Number(pr.price_inr).toLocaleString('en-IN')} | Stock: ${Number(pr.stock)}`
    )
    .join('\n');

  try {
    const result = await askMarketplaceAdvisor({ question, planSummary, marketplaceSummary });
    res.json({ ok: true, answer: result.answer, model: result.model });
  } catch (err) {
    if (err instanceof AiServiceUnavailableError) {
      res.status(503).json({ error: err.message, unconfigured: true });
      return;
    }
    res.status(502).json({ error: err instanceof Error ? err.message : 'AI advisor request failed.' });
  }
});

// ---------- USER PROFILE, BANK TRANSFER GATES & DASHBOARD ----------

app.patch('/api/account/profile', requireAuth, (req: AuthedRequest, res) => {
  const { fullName, mobile, accountLabel, upiOrIban } = req.body ?? {};
  const now = new Date().toISOString();
  let encryptedPayout = req.user!.encrypted_payout_details;
  let ownershipChanged = false;

  if (typeof upiOrIban === 'string' && upiOrIban.trim().length >= 4) {
    encryptedPayout = encryptSensitive(
      JSON.stringify({
        accountLabel: typeof accountLabel === 'string' && accountLabel.trim() ? accountLabel.trim() : 'Primary Bank/UPI',
        upiOrIban: upiOrIban.trim(),
      })
    );
    ownershipChanged = true;
  }

  const nextName =
    typeof fullName === 'string' && fullName.trim().length >= 2 ? fullName.trim() : req.user!.full_name;
  const nextMobile = typeof mobile === 'string' ? mobile.trim() : req.user!.mobile;

  db.prepare(`
    UPDATE users
    SET full_name = ?, mobile = ?, encrypted_payout_details = ?,
        account_ownership_verified = CASE WHEN ? = 1 THEN 0 ELSE account_ownership_verified END,
        updated_at = ?
    WHERE id = ?
  `).run(nextName, nextMobile, encryptedPayout, ownershipChanged ? 1 : 0, now, req.user!.id);

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'PROFILE_UPDATED',
    targetType: 'user',
    targetId: req.user!.id,
    ipAddress: getClientIp(req),
    metadata: { payoutUpdated: ownershipChanged },
  });

  const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user!.id) as AuthenticatedUser;
  res.json({ user: sanitizeUser(updated) });
});

app.post('/api/account/bank-transfer/request', requireAuth, (req: AuthedRequest, res) => {
  const gates = getComplianceGates();
  const user = req.user!;
  const missingRequirements: string[] = [];

  if (!gates.paymentProviderVerified) {
    missingRequirements.push('Payment provider live settlement integration is not verified.');
  }
  if (!gates.legalComplianceVerified || user.kyc_status !== 'verified') {
    missingRequirements.push('Legal compliance sign-off and verified user KYC are required.');
  }
  if (!user.account_ownership_verified || !user.encrypted_payout_details) {
    missingRequirements.push('Authorized bank account ownership must be saved and verified.');
  }

  if (missingRequirements.length > 0) {
    createAuditLog({
      actorUserId: user.id,
      actorRole: user.role,
      action: 'BANK_TRANSFER_BLOCKED_UNVERIFIED',
      targetType: 'bank_transfer',
      targetId: user.id,
      ipAddress: getClientIp(req),
      riskFlag: 'elevated',
      metadata: { missingRequirements },
    });
    res.status(403).json({
      error: 'Bank transfers are disabled until payment provider, legal requirements, and authorized account ownership are verified.',
      missingRequirements,
    });
    return;
  }

  const amountInr = Number(req.body?.amountInr);
  if (!Number.isFinite(amountInr) || amountInr < 100) {
    res.status(400).json({ error: 'Minimum transfer amount is ₹100.' });
    return;
  }
  if (amountInr > user.wallet_balance_inr) {
    res.status(400).json({ error: 'Requested amount exceeds verified account balance.' });
    return;
  }

  const transferId = `BNK-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO bank_transfers (
      id, user_id, amount_inr, provider_verified, legal_verified, ownership_verified,
      provider_ref, legal_ref, ownership_ref, status, created_at, updated_at
    ) VALUES (?, ?, ?, 1, 1, 1, ?, ?, 'VERIFIED_OWNERSHIP', 'pending_approval', ?, ?)
  `).run(
    transferId,
    user.id,
    Math.round(amountInr * 100) / 100,
    gates.paymentProviderName,
    gates.legalComplianceRef,
    now,
    now
  );

  createAuditLog({
    actorUserId: user.id,
    actorRole: user.role,
    action: 'BANK_TRANSFER_REQUESTED',
    targetType: 'bank_transfer',
    targetId: transferId,
    ipAddress: getClientIp(req),
    metadata: { amountInr },
  });

  res.status(201).json({ id: transferId, status: 'pending_approval' });
});

const KYC_UPLOAD_DIR = path.join(DATA_DIR, 'kyc_uploads');
if (!fs.existsSync(KYC_UPLOAD_DIR)) {
  fs.mkdirSync(KYC_UPLOAD_DIR, { recursive: true });
}

app.get('/api/account/bank-accounts', requireAuth, (req: AuthedRequest, res) => {
  const accounts = db
    .prepare(`
      SELECT id, user_id, account_holder, bank_name, ifsc_code, account_masked, is_primary,
             verification_status, verification_note, verified_by, verified_at, created_at, updated_at
      FROM bank_accounts
      WHERE user_id = ?
      ORDER BY is_primary DESC, created_at DESC
    `)
    .all(req.user!.id);
  res.json({ bankAccounts: accounts });
});

app.post('/api/account/bank-accounts', requireAuth, (req: AuthedRequest, res) => {
  const { accountHolder, bankName, ifscCode, accountNumber, isPrimary } = req.body ?? {};
  if (
    typeof accountHolder !== 'string' ||
    accountHolder.trim().length < 2 ||
    typeof bankName !== 'string' ||
    bankName.trim().length < 2 ||
    typeof ifscCode !== 'string' ||
    !isValidIfsc(ifscCode) ||
    typeof accountNumber !== 'string' ||
    !isValidBankAccountNumber(accountNumber)
  ) {
    res.status(400).json({
      error: 'Provide valid account holder, bank name, 11-character IFSC code (e.g., HDFC0001234), and 8–20 digit account number.',
    });
    return;
  }

  const cleanAcc = accountNumber.replace(/\s+/g, '');
  const cleanIfsc = ifscCode.trim().toUpperCase();
  const masked = maskBankAccount(cleanAcc);
  const encAcc = encryptSensitive(cleanAcc);
  const now = new Date().toISOString();
  const id = `BNKA-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;

  const existingCount = (
    db.prepare('SELECT COUNT(*) as c FROM bank_accounts WHERE user_id = ?').get(req.user!.id) as { c: number }
  ).c;
  const setPrimary = Boolean(isPrimary) || existingCount === 0 ? 1 : 0;

  db.transaction(() => {
    if (setPrimary === 1) {
      db.prepare('UPDATE bank_accounts SET is_primary = 0 WHERE user_id = ?').run(req.user!.id);
    }
    db.prepare(`
      INSERT INTO bank_accounts (
        id, user_id, account_holder, bank_name, ifsc_code, encrypted_account_number, account_masked,
        is_primary, verification_status, verification_note, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', 'Awaiting Super Admin ownership verification', ?, ?)
    `).run(id, req.user!.id, accountHolder.trim(), bankName.trim(), cleanIfsc, encAcc, masked, setPrimary, now, now);

    // Sync masked profile reference so compliance checks reflect saved payout profile
    const encProfile = encryptSensitive(
      JSON.stringify({ accountLabel: `${bankName.trim()} (${cleanIfsc})`, upiOrIban: cleanAcc })
    );
    db.prepare('UPDATE users SET encrypted_payout_details = ?, updated_at = ? WHERE id = ?').run(
      encProfile,
      now,
      req.user!.id
    );
  })();

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'BANK_ACCOUNT_ADDED',
    targetType: 'bank_account',
    targetId: id,
    ipAddress: getClientIp(req),
    metadata: { bankName: bankName.trim(), ifscCode: cleanIfsc, accountMasked: masked },
  });

  const created = db
    .prepare(
      'SELECT id, user_id, account_holder, bank_name, ifsc_code, account_masked, is_primary, verification_status, verification_note, verified_at, created_at FROM bank_accounts WHERE id = ?'
    )
    .get(id);
  res.status(201).json({ bankAccount: created });
});

app.patch('/api/account/bank-accounts/:id/primary', requireAuth, (req: AuthedRequest, res) => {
  const row = db
    .prepare('SELECT id FROM bank_accounts WHERE id = ? AND user_id = ?')
    .get(req.params.id, req.user!.id);
  if (!row) {
    res.status(404).json({ error: 'Bank account not found.' });
    return;
  }
  const now = new Date().toISOString();
  db.transaction(() => {
    db.prepare('UPDATE bank_accounts SET is_primary = 0, updated_at = ? WHERE user_id = ?').run(now, req.user!.id);
    db.prepare('UPDATE bank_accounts SET is_primary = 1, updated_at = ? WHERE id = ?').run(now, req.params.id);
  })();
  res.json({ ok: true });
});

app.delete('/api/account/bank-accounts/:id', requireAuth, (req: AuthedRequest, res) => {
  const row = db
    .prepare('SELECT id FROM bank_accounts WHERE id = ? AND user_id = ?')
    .get(req.params.id, req.user!.id);
  if (!row) {
    res.status(404).json({ error: 'Bank account not found.' });
    return;
  }
  const activeWdr = db
    .prepare(
      "SELECT id FROM withdrawal_requests WHERE bank_account_id = ? AND status IN ('requested', 'approved', 'payout_pending')"
    )
    .get(req.params.id);
  if (activeWdr) {
    res.status(409).json({ error: 'Cannot remove a bank account linked to an open withdrawal request.' });
    return;
  }
  const now = new Date().toISOString();
  db.prepare('DELETE FROM bank_accounts WHERE id = ? AND user_id = ?').run(req.params.id, req.user!.id);
  const remVerified = (
    db
      .prepare("SELECT COUNT(*) as c FROM bank_accounts WHERE user_id = ? AND verification_status = 'verified'")
      .get(req.user!.id) as { c: number }
  ).c;
  if (remVerified === 0 && !req.user!.encrypted_payout_details) {
    db.prepare('UPDATE users SET account_ownership_verified = 0, updated_at = ? WHERE id = ?').run(
      now,
      req.user!.id
    );
  }
  res.json({ ok: true });
});

app.get('/api/account/kyc', requireAuth, (req: AuthedRequest, res) => {
  const submissions = db
    .prepare(`
      SELECT id, user_id, doc_type, doc_number_masked, original_filename, mime_type, file_size_bytes,
             file_sha256, status, reviewer_note, reviewed_by, reviewed_at, created_at, updated_at
      FROM kyc_submissions
      WHERE user_id = ?
      ORDER BY created_at DESC
    `)
    .all(req.user!.id);
  res.json({ kycStatus: req.user!.kyc_status, submissions });
});

app.post('/api/account/kyc', requireAuth, (req: AuthedRequest, res) => {
  const { docType, docNumberMasked, originalFilename, fileBase64 } = req.body ?? {};
  const allowedTypes = ['aadhaar_masked', 'pan', 'passport', 'driving_license'];
  if (
    !allowedTypes.includes(docType) ||
    typeof docNumberMasked !== 'string' ||
    docNumberMasked.trim().length < 4 ||
    docNumberMasked.trim().length > 32 ||
    typeof fileBase64 !== 'string' ||
    fileBase64.length < 24
  ) {
    res.status(400).json({
      error: 'Valid docType, masked document number (4-32 chars), and base64 document payload required.',
    });
    return;
  }

  const cleanBase64 = fileBase64.replace(/^data:[^;]+;base64,/i, '').trim();
  let fileBuf: Buffer;
  try {
    fileBuf = Buffer.from(cleanBase64, 'base64');
  } catch {
    res.status(400).json({ error: 'Invalid base64 document payload.' });
    return;
  }

  const magicCheck = detectSafeDocumentMime(fileBuf);
  if (!magicCheck.ok || !magicCheck.mime || !magicCheck.ext) {
    res.status(400).json({ error: magicCheck.reason || 'Invalid or unsafe file format.' });
    return;
  }

  const kycId = `KYC-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  const storedName = `${kycId}.${magicCheck.ext}.enc`;
  const resolvedPath = path.resolve(KYC_UPLOAD_DIR, storedName);
  if (!resolvedPath.startsWith(path.resolve(KYC_UPLOAD_DIR) + path.sep)) {
    res.status(400).json({ error: 'Unsafe storage path rejected.' });
    return;
  }

  const fileSha256 = sha256Hex(fileBuf);
  const encryptedPayload = encryptSensitive(fileBuf.toString('base64'));
  fs.writeFileSync(resolvedPath, encryptedPayload, 'utf8');

  const safeOrigName = path
    .basename(typeof originalFilename === 'string' && originalFilename.trim() ? originalFilename.trim() : `kyc.${magicCheck.ext}`)
    .replace(/[^\w.-]/g, '_')
    .slice(0, 80);

  const now = new Date().toISOString();
  db.transaction(() => {
    db.prepare(`
      INSERT INTO kyc_submissions (
        id, user_id, doc_type, doc_number_masked, encrypted_file_path, original_filename,
        mime_type, file_size_bytes, file_sha256, status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
    `).run(
      kycId,
      req.user!.id,
      docType,
      docNumberMasked.trim(),
      storedName,
      safeOrigName,
      magicCheck.mime,
      fileBuf.length,
      fileSha256,
      now,
      now
    );
    db.prepare("UPDATE users SET kyc_status = 'pending', updated_at = ? WHERE id = ?").run(now, req.user!.id);
  })();

  createNotification(
    req.user!.id,
    `KYC Document ${kycId} Submitted`,
    'Your encrypted KYC document was received and is pending Super Admin verification.',
    'security'
  );
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'KYC_DOCUMENT_SUBMITTED',
    targetType: 'kyc_submission',
    targetId: kycId,
    ipAddress: getClientIp(req),
    metadata: { docType, mime: magicCheck.mime, bytes: fileBuf.length },
  });

  res.status(201).json({
    id: kycId,
    status: 'pending',
    mimeType: magicCheck.mime,
    fileSizeBytes: fileBuf.length,
    fileSha256,
  });
});

app.get('/api/kyc/:id/document', (req: AuthedRequest, res) => {
  const adminUser = getScopedSessionUser(req, 'admin');
  const custUser = getScopedSessionUser(req, 'user');
  const actor = adminUser || custUser;
  if (!actor) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }

  const sub = db.prepare('SELECT * FROM kyc_submissions WHERE id = ?').get(req.params.id) as
    | Record<string, unknown>
    | undefined;
  if (!sub) {
    res.status(404).json({ error: 'KYC submission not found.' });
    return;
  }

  const isAdmin = Boolean(adminUser && (adminUser.role === 'admin' || adminUser.role === 'super_admin'));
  if (String(sub.user_id) !== actor.id && !isAdmin) {
    createAuditLog({
      actorUserId: actor.id,
      actorRole: actor.role,
      action: 'UNAUTHORIZED_KYC_DOCUMENT_ACCESS',
      targetType: 'kyc_submission',
      targetId: req.params.id,
      ipAddress: getClientIp(req),
      riskFlag: 'blocked',
    });
    res.status(403).json({ error: 'Unauthorized KYC document access.' });
    return;
  }

  const safeFile = path.basename(String(sub.encrypted_file_path));
  const resolved = path.resolve(KYC_UPLOAD_DIR, safeFile);
  if (!resolved.startsWith(path.resolve(KYC_UPLOAD_DIR) + path.sep) || !fs.existsSync(resolved)) {
    res.status(404).json({ error: 'Encrypted KYC file unavailable.' });
    return;
  }

  const decryptedB64 = decryptSensitive(fs.readFileSync(resolved, 'utf8'));
  if (!decryptedB64) {
    res.status(500).json({ error: 'Unable to decrypt KYC document.' });
    return;
  }
  const outBuf = Buffer.from(decryptedB64, 'base64');
  const safeFilename = path.basename(String(sub.original_filename || 'document')).replace(/["\r\n]/g, '_');
  const disposition = req.query.inline === '1' ? 'inline' : 'attachment';
  res.setHeader('Content-Type', String(sub.mime_type || 'application/octet-stream'));
  res.setHeader('Content-Disposition', `${disposition}; filename="${safeFilename}"`);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.send(outBuf);
});

app.post('/api/withdrawals/request', requireAuth, (req: AuthedRequest, res) => {
  const user = req.user!;
  const featureCfg = getFeatureSettings();
  if (!featureCfg.withdrawalsEnabled) {
    res.status(403).json({ error: 'Withdrawals are currently paused by platform administration.' });
    return;
  }

  const requestTypeRaw = typeof req.body?.requestType === 'string' ? req.body.requestType.trim() : 'wallet';
  const requestType: 'wallet' | 'plan_maturity' | 'early_withdrawal' =
    requestTypeRaw === 'plan_maturity' || requestTypeRaw === 'early_withdrawal' ? requestTypeRaw : 'wallet';

  if (requestType === 'early_withdrawal' && !featureCfg.earlyWithdrawalsEnabled) {
    res.status(403).json({ error: 'Early plan withdrawals are currently disabled by Super Admin.' });
    return;
  }

  const subscriptionId = typeof req.body?.subscriptionId === 'string' ? req.body.subscriptionId.trim() : '';
  const reason =
    typeof req.body?.reason === 'string' && req.body.reason.trim()
      ? req.body.reason.trim()
      : requestType === 'plan_maturity'
        ? '60-Day Plan Completion Withdrawal Request'
        : requestType === 'early_withdrawal'
          ? 'Early Plan Withdrawal Request'
          : 'Customer withdrawal review request';
  const customDest = typeof req.body?.destinationMasked === 'string' ? req.body.destinationMasked.trim() : '';
  const bankAccountId = typeof req.body?.bankAccountId === 'string' ? req.body.bankAccountId.trim() : '';

  let linkedBankId = '';
  let resolvedDest = customDest;
  if (bankAccountId) {
    const bank = db
      .prepare('SELECT * FROM bank_accounts WHERE id = ? AND user_id = ?')
      .get(bankAccountId, user.id) as Record<string, unknown> | undefined;
    if (!bank) {
      res.status(404).json({ error: 'Selected bank account not found in your profile.' });
      return;
    }
    linkedBankId = String(bank.id);
    resolvedDest = `${String(bank.bank_name)} ${String(bank.account_masked)} (${String(bank.ifsc_code)})`;
  } else {
    const primaryBank = db
      .prepare('SELECT * FROM bank_accounts WHERE user_id = ? ORDER BY is_primary DESC, created_at DESC LIMIT 1')
      .get(user.id) as Record<string, unknown> | undefined;
    if (primaryBank && !resolvedDest) {
      linkedBankId = String(primaryBank.id);
      resolvedDest = `${String(primaryBank.bank_name)} ${String(primaryBank.account_masked)} (${String(primaryBank.ifsc_code)})`;
    }
  }

  const sanitized = sanitizeUser(user);
  const destinationMasked = resolvedDest || sanitized.payoutMasked || 'Pending Verified Payout Profile';
  const id = `WDR-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  const txId = `ZNT-TX-WDR-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;
  const now = new Date().toISOString();

  let roundedAmount = 0;
  let planId = '';
  let principalPaidInr = 0;
  let daysHeld = 0;
  let eligibleAmountInr = 0;

  if (requestType === 'wallet') {
    const amountInr = Number(req.body?.amountInr);
    if (!Number.isFinite(amountInr) || amountInr < 100) {
      res.status(400).json({ error: 'Minimum withdrawal request amount is ₹100.' });
      return;
    }
    if (amountInr > user.wallet_balance_inr) {
      res.status(400).json({
        error:
          'Requested amount exceeds your Verified Wallet Balance. Plan principal withdrawals must be submitted directly from an active paid plan.',
      });
      return;
    }
    roundedAmount = Math.round(amountInr * 100) / 100;
    eligibleAmountInr = roundedAmount;
  } else {
    if (!subscriptionId) {
      res.status(400).json({ error: 'Select an active verified plan subscription to withdraw.' });
      return;
    }
    const sub = db
      .prepare(`
        SELECT ps.*, p.duration_days, p.name as plan_name
        FROM plan_subscriptions ps
        JOIN plans p ON p.id = ps.plan_id
        WHERE ps.id = ? AND ps.user_id = ?
      `)
      .get(subscriptionId, user.id) as
      | {
          id: string;
          plan_id: string;
          plan_name: string;
          principal_inr: number;
          duration_days: number;
          maturity_date: string;
          created_at: string;
          funding_source: string;
          payment_status: string;
          withdrawal_status: string;
        }
      | undefined;

    if (!sub || sub.payment_status !== 'verified') {
      res.status(404).json({ error: 'Active verified plan subscription not found for withdrawal.' });
      return;
    }

    if (sub.funding_source === 'referral_bonus') {
      res.status(403).json({
        error:
          'Referral Bonus ₹100 plan activations are promotional single-use plan credits and cannot be withdrawn directly to a bank account.',
      });
      return;
    }

    const existingOpenWdr = db
      .prepare(
        "SELECT id, status FROM withdrawal_requests WHERE subscription_id = ? AND status IN ('requested', 'pending', 'approved', 'payout_pending', 'settled')"
      )
      .get(subscriptionId) as { id: string; status: string } | undefined;
    if (existingOpenWdr) {
      res.status(409).json({
        error: `A withdrawal request (${existingOpenWdr.id} · ${existingOpenWdr.status}) already exists for this plan. Double withdrawal is blocked.`,
      });
      return;
    }

    const existingRefund = db
      .prepare(
        "SELECT id FROM refunds WHERE reference_type = 'plan' AND reference_id = ? AND status IN ('requested', 'approved', 'processed')"
      )
      .get(subscriptionId);
    if (existingRefund) {
      res.status(409).json({ error: 'Cannot request withdrawal while a refund exists for this plan.' });
      return;
    }

    const existingUpgrade = db
      .prepare(
        "SELECT id FROM plan_upgrades WHERE from_subscription_id = ? AND status IN ('pending_payment', 'completed')"
      )
      .get(subscriptionId);
    if (existingUpgrade) {
      res.status(409).json({ error: 'Cannot withdraw a plan that has a pending or completed upgrade.' });
      return;
    }

    const elig = computeSubscriptionEligibility(sub, featureCfg.earlyWithdrawalFeePercent);
    daysHeld = elig.daysHeld;
    principalPaidInr = elig.principalInr;
    planId = sub.plan_id;

    if (requestType === 'plan_maturity') {
      if (!elig.isMatured) {
        res.status(400).json({
          error: `60-Day completion is not yet reached (${elig.daysHeld}/${elig.durationDays} days). Submit an Early Withdrawal Request instead or wait ${elig.daysRemaining} day(s).`,
        });
        return;
      }
      eligibleAmountInr = elig.eligibleMaturityWithdrawalInr;
      roundedAmount = eligibleAmountInr;
    } else {
      if (elig.isMatured) {
        res.status(400).json({
          error: 'This plan has already completed its 60-day term. Use the full 60-Day Completion Withdrawal option.',
        });
        return;
      }
      eligibleAmountInr = elig.eligibleEarlyWithdrawalInr;
      roundedAmount = eligibleAmountInr;
    }

    if (roundedAmount <= 0) {
      res.status(400).json({ error: 'Calculated eligible withdrawal amount must be greater than ₹0.' });
      return;
    }
  }

  db.transaction(() => {
    db.prepare(`
      INSERT INTO withdrawal_requests (
        id, tx_id, user_id, request_type, subscription_id, plan_id,
        principal_paid_inr, days_held, eligible_amount_inr,
        bank_account_id, amount_inr, destination_masked, reason, status, admin_note, created_at, updated_at
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'requested', '', ?, ?)
    `).run(
      id,
      txId,
      user.id,
      requestType,
      subscriptionId,
      planId,
      principalPaidInr,
      daysHeld,
      eligibleAmountInr,
      linkedBankId,
      roundedAmount,
      destinationMasked,
      reason,
      now,
      now
    );

    if (subscriptionId) {
      db.prepare("UPDATE plan_subscriptions SET withdrawal_status = 'requested' WHERE id = ? AND user_id = ?").run(
        subscriptionId,
        user.id
      );
    }
  })();

  const typeLabel =
    requestType === 'plan_maturity'
      ? '60-Day Plan Withdrawal'
      : requestType === 'early_withdrawal'
        ? 'Early Plan Withdrawal'
        : 'Wallet Withdrawal';

  createNotification(
    user.id,
    `${typeLabel} ${id} Submitted`,
    `${typeLabel} (${txId}) for ₹${roundedAmount.toLocaleString('en-IN')} queued for Super Admin compliance review.`,
    'payout'
  );
  createAuditLog({
    actorUserId: user.id,
    actorRole: user.role,
    action: 'WITHDRAWAL_REQUESTED',
    targetType: 'withdrawal_request',
    targetId: id,
    ipAddress: getClientIp(req),
    metadata: {
      txId,
      requestType,
      subscriptionId,
      planId,
      principalPaidInr,
      daysHeld,
      eligibleAmountInr,
      amountInr: roundedAmount,
      bankAccountId: linkedBankId,
      destinationMasked,
    },
  });

  res.status(201).json({
    id,
    txId,
    requestType,
    subscriptionId,
    status: 'requested',
    amountInr: roundedAmount,
    eligibleAmountInr,
    principalPaidInr,
    daysHeld,
    destinationMasked,
    bankAccountId: linkedBankId,
  });
});

app.post('/api/withdrawals/:id/cancel', requireAuth, (req: AuthedRequest, res) => {
  const wr = db
    .prepare('SELECT * FROM withdrawal_requests WHERE id = ? AND user_id = ?')
    .get(req.params.id, req.user!.id) as Record<string, unknown> | undefined;
  if (!wr) {
    res.status(404).json({ error: 'Withdrawal request not found.' });
    return;
  }
  if (wr.status !== 'requested' && wr.status !== 'pending') {
    res.status(409).json({ error: 'Only unapproved requested or pending withdrawals can be cancelled.' });
    return;
  }
  const now = new Date().toISOString();
  db.transaction(() => {
    db.prepare(
      "UPDATE withdrawal_requests SET status = 'rejected', rejection_reason = 'Cancelled by customer', updated_at = ? WHERE id = ?"
    ).run(now, req.params.id);
    if (wr.subscription_id) {
      db.prepare("UPDATE plan_subscriptions SET withdrawal_status = 'none' WHERE id = ? AND user_id = ?").run(
        String(wr.subscription_id),
        req.user!.id
      );
    }
  })();
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'WITHDRAWAL_CANCELLED_BY_USER',
    targetType: 'withdrawal_request',
    targetId: req.params.id,
    ipAddress: getClientIp(req),
  });
  res.json({ ok: true, status: 'rejected' });
});

app.get('/api/account/dashboard', requireAuth, (req: AuthedRequest, res) => {
  const uid = req.user!.id;
  const gates = getComplianceGates();
  const featureCfg = getFeatureSettings();
  const referralCfg = getReferralSettings();
  if (req.user!.referred_by_user_id) {
    evaluateReferralsForUser(req.user!.referred_by_user_id);
  }
  evaluateReferralsForUser(uid);

  const rawSubs = db
    .prepare(`
      SELECT s.*, p.name as plan_name, p.tier_label, p.duration_days,
             p.image_url, p.product_title, p.plan_category
      FROM plan_subscriptions s
      JOIN plans p ON p.id = s.plan_id
      WHERE s.user_id = ?
      ORDER BY s.created_at DESC
    `)
    .all(uid) as Array<Record<string, unknown>>;

  const subscriptions = rawSubs.map((s) => {
    const elig = computeSubscriptionEligibility(
      {
        principal_inr: Number(s.principal_inr),
        duration_days: Number(s.duration_days || 60),
        maturity_date: String(s.maturity_date),
        created_at: String(s.created_at),
        funding_source: String(s.funding_source || 'cash_gateway'),
        payment_status: String(s.payment_status),
        withdrawal_status: String(s.withdrawal_status || 'none'),
      },
      featureCfg.earlyWithdrawalFeePercent
    );
    return {
      ...s,
      days_held: elig.daysHeld,
      days_remaining: elig.daysRemaining,
      is_matured: elig.isMatured,
      is_bonus_funded: elig.isBonusFunded,
      real_cash_paid_inr: elig.realCashPaidInr,
      eligible_early_withdrawal_inr: elig.eligibleEarlyWithdrawalInr,
      eligible_maturity_withdrawal_inr: elig.eligibleMaturityWithdrawalInr,
    };
  });

  const buyerOrders = db
    .prepare(`
      SELECT o.*, pr.title as product_title, pr.image_url, pr.category
      FROM orders o
      JOIN products pr ON pr.id = o.product_id
      WHERE o.buyer_id = ?
      ORDER BY o.created_at DESC
    `)
    .all(uid);

  const sellerOrders = db
    .prepare(`
      SELECT o.*, pr.title as product_title, pr.image_url, u.full_name as buyer_name
      FROM orders o
      JOIN products pr ON pr.id = o.product_id
      JOIN users u ON u.id = o.buyer_id
      WHERE o.seller_id = ?
      ORDER BY o.created_at DESC
    `)
    .all(uid);

  const sellerProducts = db
    .prepare('SELECT * FROM products WHERE seller_id = ? ORDER BY created_at DESC')
    .all(uid);

  const transactions = db
    .prepare('SELECT * FROM transactions WHERE user_id = ? ORDER BY created_at DESC')
    .all(uid);

  const ledgerEntries = db
    .prepare('SELECT * FROM ledger_entries WHERE user_id = ? ORDER BY created_at DESC')
    .all(uid);

  const planUpgrades = db
    .prepare(`
      SELECT pu.*, fp.name as from_plan_name, fp.tier_label as from_tier_label,
             tp.name as to_plan_name, tp.tier_label as to_tier_label,
             ns.order_code as new_order_code
      FROM plan_upgrades pu
      JOIN plans fp ON fp.id = pu.from_plan_id
      JOIN plans tp ON tp.id = pu.to_plan_id
      LEFT JOIN plan_subscriptions ns ON ns.id = pu.new_subscription_id
      WHERE pu.user_id = ?
      ORDER BY pu.created_at DESC
    `)
    .all(uid);

  const withdrawalRequests = db
    .prepare('SELECT * FROM withdrawal_requests WHERE user_id = ? ORDER BY created_at DESC')
    .all(uid);

  const bankAccounts = db
    .prepare(`
      SELECT id, user_id, account_holder, bank_name, ifsc_code, account_masked, is_primary,
             verification_status, verification_note, verified_at, created_at
      FROM bank_accounts
      WHERE user_id = ?
      ORDER BY is_primary DESC, created_at DESC
    `)
    .all(uid) as Array<Record<string, unknown>>;

  const kycSubmissions = db
    .prepare(`
      SELECT id, doc_type, doc_number_masked, original_filename, mime_type, file_size_bytes,
             file_sha256, status, reviewer_note, reviewed_at, created_at
      FROM kyc_submissions
      WHERE user_id = ?
      ORDER BY created_at DESC
    `)
    .all(uid);

  const payouts = db
    .prepare('SELECT * FROM payouts WHERE user_id = ? ORDER BY created_at DESC')
    .all(uid);

  const refunds = db
    .prepare('SELECT * FROM refunds WHERE user_id = ? ORDER BY created_at DESC')
    .all(uid);

  const bankTransfers = db
    .prepare('SELECT * FROM bank_transfers WHERE user_id = ? ORDER BY created_at DESC')
    .all(uid);

  const notifications = db
    .prepare('SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 30')
    .all(uid);

  const tickets = db
    .prepare('SELECT * FROM support_tickets WHERE user_id = ? ORDER BY created_at DESC')
    .all(uid);

  const activity = db
    .prepare('SELECT * FROM audit_logs WHERE actor_user_id = ? ORDER BY created_at DESC LIMIT 30')
    .all(uid);

  const totals = db
    .prepare(`
      SELECT
        (SELECT COALESCE(SUM(amount_inr), 0) FROM transactions WHERE user_id = ? AND status = 'captured' AND reference_type != 'referral_bonus_plan') as total_purchases_inr,
        (SELECT COUNT(*) FROM plan_subscriptions WHERE user_id = ? AND payment_status = 'verified') as active_plans_count,
        (SELECT COUNT(*) FROM orders WHERE buyer_id = ?) as total_orders_count
    `)
    .get(uid, uid, uid);

  const hasVerifiedBank = bankAccounts.some((b) => b.verification_status === 'verified');

  const referrals = db
    .prepare(`
      SELECT r.id, r.referral_code_used, r.status, r.fraud_flag, r.eligibility_note, r.created_at, r.updated_at,
             u.full_name as referred_name, u.email as referred_email,
             u.email_verified, u.mobile_verified, u.kyc_status, u.registration_status, u.status as account_status
      FROM referrals r
      JOIN users u ON u.id = r.referred_user_id
      WHERE r.referrer_user_id = ?
      ORDER BY r.created_at DESC
    `)
    .all(uid) as Array<Record<string, unknown>>;

  const bonusGrants = db
    .prepare('SELECT * FROM referral_bonus_grants WHERE user_id = ? ORDER BY created_at DESC')
    .all(uid) as Array<Record<string, unknown>>;

  const successfulReferrals = referrals.filter((r) => r.status === 'verified_eligible').length;
  const pendingOrRejectedReferrals = referrals.length - successfulReferrals;
  const eligibleBalanceSummary = computeUserEligibleBalanceSummary(uid);
  const referralCode = sanitizeUser(req.user!).referralCode;
  const originUrl =
    process.env.APP_URL?.trim() || `${req.protocol}://${String(req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000')}`;

  const pendingBonusInr = bonusGrants
    .filter((g) => g.status === 'pending_approval' || g.status === 'paused')
    .reduce((acc, g) => acc + (Number(g.bonus_amount_inr) || 0), 0);
  const redeemedBonusInr = bonusGrants
    .filter((g) => g.status === 'redeemed')
    .reduce((acc, g) => acc + (Number(g.bonus_amount_inr) || 0), 0);

  res.json({
    user: sanitizeUser(req.user!),
    totals,
    eligibleBalanceSummary,
    featureSettings: featureCfg,
    bonusWallet: {
      availableBonusInr: eligibleBalanceSummary.referralBonusAvailableInr,
      pendingBonusInr: Math.round(pendingBonusInr * 100) / 100,
      redeemedBonusInr: Math.round(redeemedBonusInr * 100) / 100,
      referralsCompleted: successfulReferrals,
      referralsRequired: referralCfg.referralRequiredCount,
      bonusAmountInr: referralCfg.referralBonusAmountInr,
      isBankWithdrawable: false,
      eligibleFor100BonusPlan:
        eligibleBalanceSummary.referralBonusAvailableInr >= 100 &&
        !rawSubs.some((s) => String(s.plan_id) === 'ZNT-PLN-0100' && ['verified', 'pending'].includes(String(s.payment_status))),
      grants: bonusGrants,
    },
    referralSummary: {
      referralCode,
      referralLink: `${originUrl.replace(/\/+$/, '')}/?ref=${encodeURIComponent(referralCode)}`,
      totalReferrals: referrals.length,
      successfulReferrals,
      pendingOrRejectedReferrals,
      referralsRequired: referralCfg.referralRequiredCount,
      bonusAmountInr: referralCfg.referralBonusAmountInr,
      availableBonusInr: eligibleBalanceSummary.referralBonusAvailableInr,
      isBankWithdrawable: false,
      referrals,
      bonusGrants,
      referralSettings: referralCfg,
    },
    subscriptions,
    planUpgrades,
    buyerOrders,
    sellerOrders,
    sellerProducts,
    transactions,
    ledgerEntries,
    refunds,
    withdrawalRequests,
    bankAccounts,
    kycSubmissions,
    payouts,
    bankTransfers,
    complianceGates: {
      ...gates,
      accountOwnershipVerified: Boolean(req.user!.account_ownership_verified) || hasVerifiedBank,
      payoutProfileSaved: Boolean(req.user!.encrypted_payout_details) || bankAccounts.length > 0,
      bankTransferEnabled:
        gates.paymentProviderVerified &&
        gates.legalComplianceVerified &&
        req.user!.kyc_status === 'verified' &&
        (Boolean(req.user!.account_ownership_verified) || hasVerifiedBank) &&
        (Boolean(req.user!.encrypted_payout_details) || bankAccounts.length > 0),
    },
    notifications,
    tickets,
    activity,
  });
});

app.post('/api/account/notifications/read', requireAuth, (req: AuthedRequest, res) => {
  db.prepare('UPDATE notifications SET is_read = 1 WHERE user_id = ?').run(req.user!.id);
  res.json({ ok: true });
});

// ---------- MARKETPLACE SELLING, RESALE & ORDER LIFECYCLE ----------

app.post('/api/marketplace/products', requireAuth, (req: AuthedRequest, res) => {
  if (!getFeatureSettings().marketplaceEnabled) {
    res.status(403).json({ error: 'Marketplace selling is currently paused by platform administration.' });
    return;
  }
  const { title, category, description, priceInr, stock, imageUrl, conditionGrade } = req.body ?? {};
  const numericPrice = Number(priceInr);
  const numericStock = Math.floor(Number(stock));

  if (
    typeof title !== 'string' ||
    title.trim().length < 3 ||
    typeof category !== 'string' ||
    typeof description !== 'string' ||
    !Number.isFinite(numericPrice) ||
    numericPrice < 100 ||
    !Number.isFinite(numericStock) ||
    numericStock < 1
  ) {
    res.status(400).json({ error: 'Valid title, category, description, price (>= ₹100), and stock (>=1) required.' });
    return;
  }

  const chosenImg =
    typeof imageUrl === 'string' && isSafeMediaUrl(imageUrl)
      ? imageUrl.trim()
      : '/src/assets/images/product_precision_console_1797172979626.jpg';

  const id = `PRD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO products (id, seller_id, title, category, description, price_inr, stock, image_url, is_resale, condition_grade, status, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 'active', ?)
  `).run(
    id,
    req.user!.id,
    title.trim(),
    category.trim(),
    description.trim(),
    Math.round(numericPrice * 100) / 100,
    numericStock,
    chosenImg,
    typeof conditionGrade === 'string' && conditionGrade.trim() ? conditionGrade.trim() : 'Brand New',
    now
  );

  if (req.user!.role === 'user') {
    db.prepare("UPDATE users SET role = 'seller', updated_at = ? WHERE id = ?").run(now, req.user!.id);
  }

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'PRODUCT_LISTED',
    targetType: 'product',
    targetId: id,
    ipAddress: getClientIp(req),
  });

  const product = db.prepare('SELECT * FROM products WHERE id = ?').get(id);
  res.status(201).json({ product });
});

app.post('/api/marketplace/resell/:orderId', requireAuth, (req: AuthedRequest, res) => {
  if (!getFeatureSettings().marketplaceEnabled) {
    res.status(403).json({ error: 'Marketplace resale listings are currently paused by platform administration.' });
    return;
  }
  const { resalePriceInr, conditionGrade, notes } = req.body ?? {};
  const order = db
    .prepare(`
      SELECT o.*, p.title, p.category, p.image_url, p.description
      FROM orders o
      JOIN products p ON p.id = o.product_id
      WHERE o.id = ? AND o.buyer_id = ?
    `)
    .get(req.params.orderId, req.user!.id) as Record<string, unknown> | undefined;

  if (!order) {
    res.status(404).json({ error: 'Verified purchase order not found.' });
    return;
  }
  if (order.order_status === 'cancelled' || order.order_status === 'refunded' || order.order_status === 'awaiting_payment') {
    res.status(400).json({ error: 'Only paid or delivered items can be listed for certified resale.' });
    return;
  }

  const price = Number(resalePriceInr);
  if (!Number.isFinite(price) || price < 100) {
    res.status(400).json({ error: 'Valid resale price (>= ₹100) is required.' });
    return;
  }

  const id = `PRD-RSL-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO products (id, seller_id, title, category, description, price_inr, stock, image_url, is_resale, original_product_id, condition_grade, status, created_at)
    VALUES (?, ?, ?, ?, ?, ?, 1, ?, 1, ?, ?, 'active', ?)
  `).run(
    id,
    req.user!.id,
    `${String(order.title)} — Certified Resale`,
    String(order.category),
    typeof notes === 'string' && notes.trim() ? notes.trim() : String(order.description),
    Math.round(price * 100) / 100,
    String(order.image_url),
    String(order.product_id),
    typeof conditionGrade === 'string' && conditionGrade.trim() ? conditionGrade.trim() : 'Mint · Authenticated',
    now
  );

  if (req.user!.role === 'user') {
    db.prepare("UPDATE users SET role = 'seller', updated_at = ? WHERE id = ?").run(now, req.user!.id);
  }

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'PRODUCT_RESALE_LISTED',
    targetType: 'product',
    targetId: id,
    ipAddress: getClientIp(req),
    metadata: { sourceOrderId: order.id },
  });

  res.status(201).json({ productId: id });
});

app.post('/api/orders/:id/advance', requireAuth, (req: AuthedRequest, res) => {
  const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(req.params.id) as
    | Record<string, unknown>
    | undefined;
  if (!order) {
    res.status(404).json({ error: 'Order not found.' });
    return;
  }
  if (order.seller_id !== req.user!.id) {
    res.status(403).json({ error: 'Only the seller can advance fulfillment status.' });
    return;
  }

  const nextMap: Record<string, string> = {
    paid: 'processing',
    processing: 'shipped',
    shipped: 'delivered',
  };
  const current = String(order.order_status);
  const nextStatus = nextMap[current];
  if (!nextStatus) {
    res.status(400).json({ error: `Order cannot be advanced from ${current}.` });
    return;
  }

  const now = new Date().toISOString();
  db.prepare('UPDATE orders SET order_status = ?, updated_at = ? WHERE id = ?').run(nextStatus, now, req.params.id);
  createNotification(
    String(order.buyer_id),
    `Order ${String(order.id)} Update: ${nextStatus.toUpperCase()}`,
    `Your order status moved to ${nextStatus}. Tracking: ${String(order.tracking_code)}`,
    'order'
  );
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ORDER_STATUS_ADVANCED',
    targetType: 'order',
    targetId: String(order.id),
    ipAddress: getClientIp(req),
    metadata: { from: current, to: nextStatus },
  });

  res.json({ ok: true, orderStatus: nextStatus });
});

app.post('/api/orders/:id/cancel', requireAuth, (req: AuthedRequest, res) => {
  const { reason } = req.body ?? {};
  const order = db
    .prepare('SELECT * FROM orders WHERE id = ? AND buyer_id = ?')
    .get(req.params.id, req.user!.id) as Record<string, unknown> | undefined;

  if (!order) {
    res.status(404).json({ error: 'Order not found.' });
    return;
  }
  if (!['paid', 'processing'].includes(String(order.order_status))) {
    res.status(400).json({ error: 'Order can only be cancelled prior to shipment.' });
    return;
  }

  const existingRefund = db
    .prepare("SELECT id FROM refunds WHERE reference_type = 'order' AND reference_id = ?")
    .get(String(order.id));
  if (existingRefund) {
    res.status(409).json({ error: 'A cancellation/refund request is already open for this order.' });
    return;
  }

  const now = new Date().toISOString();
  const refundId = `RFD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;

  db.prepare("UPDATE orders SET order_status = 'cancelled', updated_at = ? WHERE id = ?").run(now, String(order.id));
  db.prepare(`
    INSERT INTO refunds (id, transaction_id, user_id, reference_type, reference_id, amount_inr, reason, status, created_at, updated_at)
    VALUES (?, ?, ?, 'order', ?, ?, ?, 'requested', ?, ?)
  `).run(
    refundId,
    String(order.payment_tx_id),
    req.user!.id,
    String(order.id),
    Number(order.total_inr),
    typeof reason === 'string' && reason.trim() ? reason.trim() : 'Buyer requested cancellation before shipment',
    now,
    now
  );

  createNotification(
    req.user!.id,
    `Cancellation & Refund ${refundId} Submitted`,
    `Order ${String(order.id)} marked cancelled. Refund of ₹${Number(order.total_inr).toLocaleString('en-IN')} queued for reconciliation.`,
    'refund'
  );
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ORDER_CANCELLED_REFUND_REQUESTED',
    targetType: 'order',
    targetId: String(order.id),
    ipAddress: getClientIp(req),
  });

  res.json({ ok: true, refundId });
});

app.post('/api/reviews', requireAuth, (req: AuthedRequest, res) => {
  const { orderId, rating, comment } = req.body ?? {};
  const numRating = Math.round(Number(rating));
  if (typeof orderId !== 'string' || numRating < 1 || numRating > 5 || typeof comment !== 'string' || comment.trim().length < 10) {
    res.status(400).json({ error: 'Verified order ID, rating (1-5), and review text (10+ chars) required.' });
    return;
  }

  const order = db
    .prepare("SELECT * FROM orders WHERE id = ? AND buyer_id = ? AND order_status IN ('paid', 'processing', 'shipped', 'delivered')")
    .get(orderId, req.user!.id) as Record<string, unknown> | undefined;

  if (!order) {
    res.status(403).json({ error: 'Only verified purchasers can publish reviews on ZENTRADO.' });
    return;
  }

  const existing = db.prepare('SELECT id FROM reviews WHERE order_id = ?').get(orderId);
  if (existing) {
    res.status(409).json({ error: 'A verified review has already been submitted for this order.' });
    return;
  }

  const id = `REV-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  const now = new Date().toISOString();
  db.prepare(`
    INSERT INTO reviews (id, user_id, author_name, author_role, product_id, order_id, rating, comment, is_verified_purchase, created_at)
    VALUES (?, ?, ?, 'Verified Buyer', ?, ?, ?, ?, 1, ?)
  `).run(id, req.user!.id, req.user!.full_name, String(order.product_id), orderId, numRating, comment.trim(), now);

  res.status(201).json({ ok: true, id });
});

// ---------- LIVE PAYMENT GATEWAY (RAZORPAY), WEBHOOKS & VERIFICATION ----------

app.get('/api/payments/history', requireAuth, (req: AuthedRequest, res) => {
  const transactions = db
    .prepare('SELECT * FROM transactions WHERE user_id = ? ORDER BY created_at DESC')
    .all(req.user!.id);
  const ledgerEntries = db
    .prepare('SELECT * FROM ledger_entries WHERE user_id = ? ORDER BY created_at DESC')
    .all(req.user!.id);
  res.json({ transactions, ledgerEntries });
});

app.post('/api/payments/initiate', requireAuth, async (req: AuthedRequest, res) => {
  const ip = getClientIp(req);
  if (!checkRateLimit(`pay:${req.user!.id}`, 25, 60_000)) {
    createAuditLog({
      actorUserId: req.user!.id,
      actorRole: req.user!.role,
      action: 'PAYMENT_VELOCITY_BLOCKED',
      targetType: 'payment',
      targetId: req.user!.id,
      ipAddress: ip,
      riskFlag: 'blocked',
    });
    res.status(429).json({ error: 'Payment attempt limit reached. Please wait briefly.' });
    return;
  }

  const { idempotencyKey, referenceType, referenceId, paymentMethod, quantity } = req.body ?? {};
  if (
    typeof idempotencyKey !== 'string' ||
    idempotencyKey.trim().length < 8 ||
    (referenceType !== 'plan' && referenceType !== 'order') ||
    typeof referenceId !== 'string'
  ) {
    res.status(400).json({ error: 'Valid idempotencyKey, referenceType, and referenceId required.' });
    return;
  }

  const rp = getRazorpayConfig();
  if (!rp.configured) {
    res.status(503).json({
      error: 'Live Razorpay payment gateway is not configured on this server (RAZORPAY_KEY_ID / RAZORPAY_KEY_SECRET missing).',
      gatewayMode: 'unconfigured',
    });
    return;
  }

  const existingTx = db
    .prepare('SELECT * FROM transactions WHERE idempotency_key = ?')
    .get(idempotencyKey.trim()) as Record<string, unknown> | undefined;

  if (existingTx) {
    if (existingTx.user_id !== req.user!.id) {
      res.status(409).json({ error: 'Duplicate idempotency key conflict.' });
      return;
    }
    res.json({
      transaction: existingTx,
      idempotentReplay: true,
      razorpayKeyId: rp.keyId,
      gatewayMode: 'live_razorpay',
    });
    return;
  }

  let amountInr = 0;
  let description = '';

  if (referenceType === 'plan') {
    const plan = db
      .prepare('SELECT * FROM plans WHERE id = ? AND is_active = 1')
      .get(referenceId) as Record<string, unknown> | undefined;
    if (!plan) {
      res.status(404).json({ error: 'Selected plan not found or inactive.' });
      return;
    }
    if (Number(plan.price_inr) > MAX_PLAN_PRICE_INR) {
      res.status(400).json({ error: 'Plan exceeds maximum permitted tier limit of ₹2,00,000.' });
      return;
    }
    const existingSub = db
      .prepare("SELECT id FROM plan_subscriptions WHERE user_id = ? AND plan_id = ? AND payment_status IN ('verified', 'pending')")
      .get(req.user!.id, referenceId) as { id: string } | undefined;
    if (existingSub) {
      res.status(409).json({
        error: 'Duplicate plan purchase prevented: you already have an active subscription for this tier. Use Plan Upgrade to move to a higher tier.',
      });
      return;
    }
    amountInr = Number(plan.price_inr);
    description = `${String(plan.name)} (${String(plan.id)})`;
  } else {
    if (!getFeatureSettings().marketplaceEnabled) {
      res.status(403).json({ error: 'Marketplace product orders are currently paused by platform administration.' });
      return;
    }
    const qty = Math.max(1, Math.floor(Number(quantity) || 1));
    const product = db
      .prepare("SELECT * FROM products WHERE id = ? AND status = 'active'")
      .get(referenceId) as Record<string, unknown> | undefined;
    if (!product) {
      res.status(404).json({ error: 'Product unavailable.' });
      return;
    }
    if (Number(product.stock) < qty) {
      res.status(400).json({ error: 'Requested quantity exceeds available inventory.' });
      return;
    }
    amountInr = Math.round(Number(product.price_inr) * qty * 100) / 100;
    description = `${String(product.title)} × ${qty}`;
  }

  const txId = `ZNT-TX-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  const rpOrder = await createRazorpayOrder({
    amountInr,
    receipt: txId,
    notes: { referenceType, referenceId, userId: req.user!.id },
  });
  if (!rpOrder.ok || !rpOrder.orderId) {
    res.status(502).json({ error: rpOrder.error || 'Razorpay order initialization failed.' });
    return;
  }

  const now = new Date().toISOString();
  db.prepare(`
    INSERT INTO transactions (
      id, idempotency_key, user_id, reference_type, reference_id, amount_inr, currency,
      gateway_provider, gateway_order_id, payment_method, status, reconciled, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, 'INR', 'razorpay', ?, ?, 'initiated', 0, ?, ?)
  `).run(
    txId,
    idempotencyKey.trim(),
    req.user!.id,
    referenceType,
    referenceId,
    amountInr,
    rpOrder.orderId,
    typeof paymentMethod === 'string' && paymentMethod.trim() ? paymentMethod.trim() : 'razorpay',
    now,
    now
  );

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'PAYMENT_INTENT_INITIATED',
    targetType: 'transaction',
    targetId: txId,
    ipAddress: ip,
    metadata: { referenceType, referenceId, amountInr, description, providerMode: 'razorpay' },
  });

  const tx = db.prepare('SELECT * FROM transactions WHERE id = ?').get(txId);
  res.status(201).json({
    transaction: tx,
    description,
    razorpayKeyId: rp.keyId,
    gatewayMode: 'live_razorpay',
  });
});

app.get('/api/plans/upgrade/quote', requireAuth, (req: AuthedRequest, res) => {
  if (!getFeatureSettings().planUpgradesEnabled) {
    res.status(403).json({ error: 'Plan upgrades are currently paused by platform administration.' });
    return;
  }
  const fromSubscriptionId = typeof req.query.fromSubscriptionId === 'string' ? req.query.fromSubscriptionId.trim() : '';
  const toPlanId = typeof req.query.toPlanId === 'string' ? req.query.toPlanId.trim() : '';

  if (!fromSubscriptionId || !toPlanId) {
    res.status(400).json({ error: 'Both fromSubscriptionId and toPlanId are required.' });
    return;
  }

  const fromSub = db
    .prepare(`
      SELECT s.*, p.name as plan_name, p.tier_label
      FROM plan_subscriptions s
      JOIN plans p ON p.id = s.plan_id
      WHERE s.id = ? AND s.user_id = ?
    `)
    .get(fromSubscriptionId, req.user!.id) as Record<string, unknown> | undefined;

  if (!fromSub || fromSub.payment_status !== 'verified') {
    res.status(404).json({ error: 'Eligible active plan subscription not found.' });
    return;
  }

  const pendingRefund = db
    .prepare("SELECT id FROM refunds WHERE reference_type = 'plan' AND reference_id = ? AND status IN ('requested', 'approved')")
    .get(fromSubscriptionId);
  if (pendingRefund) {
    res.status(409).json({ error: 'Cannot upgrade a plan that currently has an open refund request.' });
    return;
  }

  const pendingWdr = db
    .prepare(
      "SELECT id FROM withdrawal_requests WHERE subscription_id = ? AND status IN ('requested', 'pending', 'approved', 'payout_pending', 'settled')"
    )
    .get(fromSubscriptionId);
  if (pendingWdr) {
    res.status(409).json({ error: 'Cannot upgrade a plan that currently has an open or settled withdrawal request.' });
    return;
  }

  const toPlan = db
    .prepare('SELECT * FROM plans WHERE id = ? AND is_active = 1')
    .get(toPlanId) as Record<string, unknown> | undefined;
  if (!toPlan) {
    res.status(404).json({ error: 'Target upgrade plan not found or inactive.' });
    return;
  }

  const existingPlanPriceInr = Math.round(Number(fromSub.principal_inr) * 100) / 100;
  const newPlanPriceInr = Math.round(Number(toPlan.price_inr) * 100) / 100;

  if (newPlanPriceInr > MAX_PLAN_PRICE_INR) {
    res.status(400).json({ error: 'Target plan exceeds ₹2,00,000 catalog cap.' });
    return;
  }
  if (newPlanPriceInr <= existingPlanPriceInr) {
    res.status(400).json({ error: 'Upgrades are only supported to a strictly higher-priced active plan.' });
    return;
  }

  const alreadyTarget = db
    .prepare("SELECT id FROM plan_subscriptions WHERE user_id = ? AND plan_id = ? AND payment_status = 'verified'")
    .get(req.user!.id, toPlanId);
  if (alreadyTarget) {
    res.status(409).json({ error: 'You already hold an active verified subscription for the target plan.' });
    return;
  }

  const eligibleCreditInr = existingPlanPriceInr;
  const additionalAmountInr = Math.round((newPlanPriceInr - eligibleCreditInr) * 100) / 100;

  res.json({
    quote: {
      fromSubscriptionId: String(fromSub.id),
      fromOrderCode: String(fromSub.order_code || fromSub.id),
      fromPlanId: String(fromSub.plan_id),
      fromPlanName: String(fromSub.plan_name),
      toPlanId: String(toPlan.id),
      toPlanName: String(toPlan.name),
      existingPlanPriceInr,
      newPlanPriceInr,
      eligibleCreditInr,
      additionalAmountInr,
    },
  });
});

app.post('/api/plans/upgrade/initiate', requireAuth, async (req: AuthedRequest, res) => {
  if (!getFeatureSettings().planUpgradesEnabled) {
    res.status(403).json({ error: 'Plan upgrades are currently paused by platform administration.' });
    return;
  }
  const ip = getClientIp(req);
  if (!checkRateLimit(`pay:${req.user!.id}`, 25, 60_000)) {
    res.status(429).json({ error: 'Payment attempt limit reached. Please wait briefly.' });
    return;
  }

  const { idempotencyKey, fromSubscriptionId, toPlanId, paymentMethod } = req.body ?? {};
  if (
    typeof idempotencyKey !== 'string' ||
    idempotencyKey.trim().length < 8 ||
    typeof fromSubscriptionId !== 'string' ||
    typeof toPlanId !== 'string'
  ) {
    res.status(400).json({ error: 'Valid idempotencyKey, fromSubscriptionId, and toPlanId are required.' });
    return;
  }

  const rp = getRazorpayConfig();
  if (!rp.configured) {
    res.status(503).json({
      error: 'Live Razorpay payment gateway is not configured on this server (RAZORPAY_KEY_ID / RAZORPAY_KEY_SECRET missing).',
      gatewayMode: 'unconfigured',
    });
    return;
  }

  const existingTx = db
    .prepare('SELECT * FROM transactions WHERE idempotency_key = ?')
    .get(idempotencyKey.trim()) as Record<string, unknown> | undefined;
  if (existingTx) {
    if (existingTx.user_id !== req.user!.id) {
      res.status(409).json({ error: 'Duplicate idempotency key conflict.' });
      return;
    }
    res.json({
      transaction: existingTx,
      idempotentReplay: true,
      razorpayKeyId: rp.keyId,
      gatewayMode: 'live_razorpay',
    });
    return;
  }

  const fromSub = db
    .prepare(`
      SELECT s.*, p.name as plan_name
      FROM plan_subscriptions s
      JOIN plans p ON p.id = s.plan_id
      WHERE s.id = ? AND s.user_id = ?
    `)
    .get(fromSubscriptionId.trim(), req.user!.id) as Record<string, unknown> | undefined;

  if (!fromSub || fromSub.payment_status !== 'verified') {
    res.status(404).json({ error: 'Eligible verified subscription not found for upgrade.' });
    return;
  }

  const pendingRefund = db
    .prepare("SELECT id FROM refunds WHERE reference_type = 'plan' AND reference_id = ? AND status IN ('requested', 'approved')")
    .get(fromSubscriptionId.trim());
  if (pendingRefund) {
    res.status(409).json({ error: 'Cannot upgrade a plan that currently has an open refund request.' });
    return;
  }

  const pendingWdr = db
    .prepare(
      "SELECT id FROM withdrawal_requests WHERE subscription_id = ? AND status IN ('requested', 'pending', 'approved', 'payout_pending', 'settled')"
    )
    .get(fromSubscriptionId.trim());
  if (pendingWdr) {
    res.status(409).json({ error: 'Cannot upgrade a plan that currently has an open or settled withdrawal request.' });
    return;
  }

  const toPlan = db
    .prepare('SELECT * FROM plans WHERE id = ? AND is_active = 1')
    .get(toPlanId.trim()) as Record<string, unknown> | undefined;
  if (!toPlan) {
    res.status(404).json({ error: 'Target plan not found or inactive.' });
    return;
  }

  const existingPlanPriceInr = Math.round(Number(fromSub.principal_inr) * 100) / 100;
  const newPlanPriceInr = Math.round(Number(toPlan.price_inr) * 100) / 100;
  if (newPlanPriceInr > MAX_PLAN_PRICE_INR || newPlanPriceInr <= existingPlanPriceInr) {
    res.status(400).json({ error: 'Upgrade target must be strictly higher than current plan and within ₹2,00,000.' });
    return;
  }

  const alreadyTarget = db
    .prepare("SELECT id FROM plan_subscriptions WHERE user_id = ? AND plan_id = ? AND payment_status = 'verified'")
    .get(req.user!.id, toPlanId.trim());
  if (alreadyTarget) {
    res.status(409).json({ error: 'You already own an active subscription for the target plan tier.' });
    return;
  }

  const eligibleCreditInr = existingPlanPriceInr;
  const additionalAmountInr = Math.round((newPlanPriceInr - eligibleCreditInr) * 100) / 100;
  const upgradeId = `UPG-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  const txId = `ZNT-TX-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;

  const rpOrder = await createRazorpayOrder({
    amountInr: additionalAmountInr,
    receipt: txId,
    notes: { referenceType: 'plan_upgrade', upgradeId, userId: req.user!.id },
  });
  if (!rpOrder.ok || !rpOrder.orderId) {
    res.status(502).json({ error: rpOrder.error || 'Razorpay upgrade order initialization failed.' });
    return;
  }

  const now = new Date().toISOString();
  const description = `Upgrade: ${String(fromSub.plan_name)} (₹${existingPlanPriceInr.toLocaleString('en-IN')}) → ${String(toPlan.name)} (₹${newPlanPriceInr.toLocaleString('en-IN')})`;

  db.transaction(() => {
    db.prepare(`
      INSERT INTO plan_upgrades (
        id, user_id, from_subscription_id, from_plan_id, to_plan_id,
        existing_plan_price_inr, new_plan_price_inr, eligible_credit_inr, additional_amount_inr,
        payment_tx_id, status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_payment', ?, ?)
    `).run(
      upgradeId,
      req.user!.id,
      String(fromSub.id),
      String(fromSub.plan_id),
      String(toPlan.id),
      existingPlanPriceInr,
      newPlanPriceInr,
      eligibleCreditInr,
      additionalAmountInr,
      txId,
      now,
      now
    );

    db.prepare(`
      INSERT INTO transactions (
        id, idempotency_key, user_id, reference_type, reference_id, amount_inr, currency,
        gateway_provider, gateway_order_id, payment_method, status, reconciled, created_at, updated_at
      ) VALUES (?, ?, ?, 'plan_upgrade', ?, ?, 'INR', 'razorpay', ?, ?, 'initiated', 0, ?, ?)
    `).run(
      txId,
      idempotencyKey.trim(),
      req.user!.id,
      upgradeId,
      additionalAmountInr,
      rpOrder.orderId,
      typeof paymentMethod === 'string' && paymentMethod.trim() ? paymentMethod.trim() : 'razorpay',
      now,
      now
    );
  })();

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'PLAN_UPGRADE_INITIATED',
    targetType: 'plan_upgrade',
    targetId: upgradeId,
    ipAddress: ip,
    metadata: {
      txId,
      fromSubscriptionId: fromSub.id,
      fromPlanId: fromSub.plan_id,
      toPlanId: toPlan.id,
      existingPlanPriceInr,
      newPlanPriceInr,
      eligibleCreditInr,
      additionalAmountInr,
      providerMode: 'razorpay',
    },
  });

  const tx = db.prepare('SELECT * FROM transactions WHERE id = ?').get(txId);
  res.status(201).json({
    upgradeId,
    transaction: tx,
    description,
    razorpayKeyId: rp.keyId,
    gatewayMode: 'live_razorpay',
    upgradeBreakdown: {
      existingPlanPriceInr,
      newPlanPriceInr,
      eligibleCreditInr,
      additionalAmountInr,
      fromPlanName: String(fromSub.plan_name),
      toPlanName: String(toPlan.name),
    },
  });
});

app.post('/api/plans/redeem-referral-bonus', requireAuth, (req: AuthedRequest, res) => {
  const uid = req.user!.id;
  const ip = getClientIp(req);
  const refCfg = getReferralSettings();

  if (!refCfg.referralEnabled || refCfg.referralPaused) {
    res.status(403).json({ error: 'Referral bonus program is currently paused or disabled by Super Admin.' });
    return;
  }

  evaluateReferralsForUser(uid);

  const planId = typeof req.body?.planId === 'string' && req.body.planId.trim() ? req.body.planId.trim() : 'ZNT-PLN-0100';
  if (planId !== 'ZNT-PLN-0100') {
    res.status(400).json({ error: 'Referral bonus can strictly be redeemed only for the ₹100 plan (ZNT-PLN-0100).' });
    return;
  }

  try {
    const result = db.transaction(() => {
      const grant = db
        .prepare("SELECT * FROM referral_bonus_grants WHERE user_id = ? AND status = 'available' ORDER BY batch_number ASC LIMIT 1")
        .get(uid) as Record<string, unknown> | undefined;

      if (!grant) {
        const pendingGrant = db
          .prepare("SELECT status FROM referral_bonus_grants WHERE user_id = ? ORDER BY batch_number ASC LIMIT 1")
          .get(uid) as { status: string } | undefined;
        if (pendingGrant?.status === 'redeemed') {
          throw new Error('Referral bonus has already been redeemed (single-use only).');
        }
        if (pendingGrant?.status === 'pending_approval') {
          throw new Error('Your referral bonus is awaiting Super Admin approval.');
        }
        if (pendingGrant?.status === 'paused' || pendingGrant?.status === 'disabled' || pendingGrant?.status === 'rejected') {
          throw new Error(`Your referral bonus is currently ${pendingGrant.status} by administration.`);
        }
        throw new Error(`No available ₹${refCfg.referralBonusAmountInr} referral bonus found. Complete ${refCfg.referralRequiredCount} verified referrals first.`);
      }

      const plan = db.prepare('SELECT * FROM plans WHERE id = ? AND is_active = 1').get(planId) as
        | Record<string, unknown>
        | undefined;
      if (!plan) {
        throw new Error('The ₹100 plan is currently unavailable or deactivated.');
      }
      const planPrice = Number(plan.price_inr);
      if (planPrice > Number(grant.bonus_amount_inr) || planPrice !== 100) {
        throw new Error('Referral bonus is valid strictly for purchasing the ₹100 plan only.');
      }

      const existingSub = db
        .prepare("SELECT id FROM plan_subscriptions WHERE user_id = ? AND plan_id = ? AND payment_status IN ('verified', 'pending')")
        .get(uid, planId);
      if (existingSub) {
        throw new Error('You already have an active ₹100 plan subscription.');
      }

      const txId = `ZNT-TX-RBN-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;
      const subId = `SUB-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
      const orderCode = `ZNT-RBN-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;
      const now = new Date().toISOString();
      const durationDays = Math.max(7, Number(plan.duration_days) || 60);
      const maturityDate = new Date(Date.now() + durationDays * 86400000).toISOString();

      const grantClaim = db
        .prepare(
          "UPDATE referral_bonus_grants SET status = 'redeemed', linked_subscription_id = ?, redemption_tx_id = ?, redeemed_at = ?, updated_at = ? WHERE id = ? AND status = 'available'"
        )
        .run(subId, txId, now, now, String(grant.id));

      if (grantClaim.changes === 0) {
        throw new Error('Referral bonus was already claimed.');
      }

      db.prepare(`
        INSERT INTO transactions (
          id, idempotency_key, user_id, reference_type, reference_id, amount_inr, currency,
          gateway_provider, gateway_order_id, gateway_payment_id, payment_method, status, reconciled, reconciled_at, created_at, updated_at
        ) VALUES (?, ?, ?, 'referral_bonus_plan', ?, ?, 'INR', 'zentrado_referral_bonus', ?, ?, 'referral_bonus', 'captured', 1, ?, ?, ?)
      `).run(txId, `rbn-${String(grant.id)}`, uid, subId, planPrice, String(grant.id), String(grant.id), now, now, now);

      db.prepare(`
        INSERT INTO ledger_entries (id, transaction_id, user_id, entry_type, account_bucket, amount_inr, description, reconciliation_status, created_at)
        VALUES (?, ?, ?, 'debit', 'referral_bonus_redemption', ?, ?, 'reconciled', ?)
      `).run(
        `LED-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
        txId,
        uid,
        planPrice,
        `Single-use ₹${planPrice} referral bonus (${String(grant.id)}) redeemed for Plan ${planId} (non-withdrawable promotional credit)`,
        now
      );

      db.prepare(`
        INSERT INTO plan_subscriptions (
          id, order_code, user_id, plan_id, purchase_tx_id, principal_inr, funding_source, withdrawal_status, payment_status, maturity_date, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'referral_bonus', 'none', 'verified', ?, ?)
      `).run(subId, orderCode, uid, planId, txId, planPrice, maturityDate, now);

      createNotification(
        uid,
        `₹100 Plan Activated via Referral Bonus (${orderCode})`,
        `Your ₹100 Referral Bonus (${String(grant.id)}) activated Plan ${String(plan.name)}. Promotional bonus plans cannot be withdrawn directly to bank.`,
        'referral'
      );
      createAuditLog({
        actorUserId: uid,
        actorRole: req.user!.role,
        action: 'REFERRAL_BONUS_REDEEMED_FOR_PLAN',
        targetType: 'plan_subscription',
        targetId: subId,
        ipAddress: ip,
        metadata: { grantId: grant.id, txId, orderCode, planId, amountInr: planPrice },
      });

      return { grantId: String(grant.id), subscriptionId: subId, txId, orderCode, planId, amountInr: planPrice };
    })();

    res.status(201).json({ ok: true, ...result });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unable to redeem referral bonus.';
    const isConflict =
      msg.includes('already been redeemed') ||
      msg.includes('already claimed') ||
      msg.includes('awaiting Super Admin') ||
      msg.includes('already have an active') ||
      msg.includes('currently ');
    res.status(isConflict ? 409 : 400).json({ error: msg });
  }
});

app.post('/api/payments/razorpay/verify', requireAuth, (req: AuthedRequest, res) => {
  const { txId, razorpay_order_id, razorpay_payment_id, razorpay_signature, shippingAddress, quantity } =
    req.body ?? {};
  if (
    typeof txId !== 'string' ||
    typeof razorpay_order_id !== 'string' ||
    typeof razorpay_payment_id !== 'string' ||
    typeof razorpay_signature !== 'string'
  ) {
    res.status(400).json({ error: 'Missing Razorpay verification fields.' });
    return;
  }

  const tx = db
    .prepare('SELECT * FROM transactions WHERE id = ? AND user_id = ?')
    .get(txId, req.user!.id) as Record<string, unknown> | undefined;
  if (!tx) {
    res.status(404).json({ error: 'Transaction not found.' });
    return;
  }

  if (
    String(tx.gateway_provider) !== 'razorpay' ||
    String(tx.gateway_order_id) !== razorpay_order_id ||
    !verifyRazorpayPaymentSignature({
      razorpayOrderId: razorpay_order_id,
      razorpayPaymentId: razorpay_payment_id,
      razorpaySignature: razorpay_signature,
    })
  ) {
    createAuditLog({
      actorUserId: req.user!.id,
      actorRole: req.user!.role,
      action: 'RAZORPAY_PAYMENT_SIGNATURE_INVALID',
      targetType: 'transaction',
      targetId: txId,
      ipAddress: getClientIp(req),
      riskFlag: 'blocked',
    });
    res.status(400).json({ error: 'Razorpay payment HMAC-SHA256 verification failed.' });
    return;
  }

  const settled = settleVerifiedTransaction({
    txId,
    gatewayPaymentId: razorpay_payment_id,
    gatewaySignature: razorpay_signature,
    shippingAddress: typeof shippingAddress === 'string' ? shippingAddress : undefined,
    quantity: typeof quantity === 'number' ? quantity : 1,
    ipAddress: getClientIp(req),
  });
  if (!settled.ok) {
    res.status(400).json({ error: settled.error });
    return;
  }
  const updatedTx = db.prepare('SELECT * FROM transactions WHERE id = ?').get(txId);
  const ledger = db.prepare('SELECT * FROM ledger_entries WHERE transaction_id = ?').all(txId);
  res.json({ verified: true, referenceId: settled.referenceId, transaction: updatedTx, ledger });
});

app.post('/api/payments/webhook/razorpay', (req: AuthedRequest, res) => {
  const sig = String(req.headers['x-razorpay-signature'] || '');
  const rawBody = req.rawBody || JSON.stringify(req.body ?? {});
  if (!verifyRazorpayWebhookSignature(rawBody, sig)) {
    createAuditLog({
      actorUserId: null,
      actorRole: 'webhook',
      action: 'RAZORPAY_WEBHOOK_SIGNATURE_INVALID',
      targetType: 'webhook',
      targetId: 'razorpay',
      ipAddress: getClientIp(req),
      riskFlag: 'blocked',
    });
    res.status(401).json({ error: 'Invalid Razorpay webhook signature.' });
    return;
  }

  const body = req.body as Record<string, unknown>;
  const eventType = String(body.event || 'unknown');
  const eventId = String(req.headers['x-razorpay-event-id'] || sha256Hex(rawBody));
  const now = new Date().toISOString();

  const existingEvt = db
    .prepare('SELECT id FROM webhook_events WHERE event_id = ?')
    .get(eventId) as { id: string } | undefined;
  if (existingEvt) {
    res.json({ received: true, duplicate: true });
    return;
  }

  const payloadEntity = ((body.payload as Record<string, unknown> | undefined)?.payment as
    | { entity?: Record<string, unknown> }
    | undefined)?.entity;
  const gatewayOrderId = typeof payloadEntity?.order_id === 'string' ? payloadEntity.order_id : '';
  const gatewayPaymentId = typeof payloadEntity?.id === 'string' ? payloadEntity.id : '';

  let status: 'processed' | 'ignored' | 'failed' = 'ignored';
  let settledRef = '';

  if (eventType === 'payment.captured' && gatewayOrderId && gatewayPaymentId) {
    const tx = db
      .prepare('SELECT id FROM transactions WHERE gateway_order_id = ?')
      .get(gatewayOrderId) as { id: string } | undefined;
    if (tx) {
      const result = settleVerifiedTransaction({
        txId: tx.id,
        gatewayPaymentId,
        gatewaySignature: sig,
        ipAddress: getClientIp(req),
      });
      if (result.ok) {
        status = 'processed';
        settledRef = result.referenceId;
      } else {
        status = 'failed';
      }
    }
  } else if (eventType === 'payment.failed' && gatewayOrderId) {
    db.prepare("UPDATE transactions SET status = 'failed', failure_reason = ?, updated_at = ? WHERE gateway_order_id = ? AND status != 'captured'").run(
      String(payloadEntity?.error_description || 'Razorpay payment failed webhook'),
      now,
      gatewayOrderId
    );
    status = 'processed';
  }

  db.prepare(`
    INSERT INTO webhook_events (id, provider, event_id, event_type, signature_verified, payload_sha256, status, processed_at, created_at)
    VALUES (?, 'razorpay', ?, ?, 1, ?, ?, ?, ?)
  `).run(`WHK-${crypto.randomUUID().slice(0, 8).toUpperCase()}`, eventId, eventType, sha256Hex(rawBody), status, now, now);

  res.json({ received: true, status, referenceId: settledRef || undefined });
});

app.get('/api/receipts/:txId', (req: AuthedRequest, res) => {
  const adminUser = getScopedSessionUser(req, 'admin');
  const custUser = getScopedSessionUser(req, 'user');
  const actor = adminUser || custUser;

  if (!actor) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }

  const tx = db.prepare('SELECT * FROM transactions WHERE id = ?').get(req.params.txId) as
    | Record<string, unknown>
    | undefined;
  if (!tx) {
    res.status(404).json({ error: 'Receipt not found.' });
    return;
  }
  const isAdmin = Boolean(adminUser && (adminUser.role === 'admin' || adminUser.role === 'super_admin'));
  if (tx.user_id !== actor.id && !isAdmin) {
    createAuditLog({
      actorUserId: actor.id,
      actorRole: actor.role,
      action: 'UNAUTHORIZED_RECEIPT_ACCESS_ATTEMPT',
      targetType: 'receipt',
      targetId: req.params.txId,
      ipAddress: getClientIp(req),
      riskFlag: 'elevated',
    });
    res.status(403).json({ error: 'Unauthorized receipt access.' });
    return;
  }

  const buyer = db.prepare('SELECT id, full_name, email, mobile FROM users WHERE id = ?').get(String(tx.user_id));
  const ledger = db.prepare('SELECT * FROM ledger_entries WHERE transaction_id = ?').all(req.params.txId);
  let detail: unknown = null;
  if (tx.reference_type === 'plan' || tx.reference_type === 'referral_bonus_plan') {
    detail = db
      .prepare('SELECT s.*, p.name as plan_name, p.terms_text FROM plan_subscriptions s JOIN plans p ON p.id = s.plan_id WHERE s.purchase_tx_id = ?')
      .get(req.params.txId);
  } else if (tx.reference_type === 'plan_upgrade') {
    detail = db
      .prepare(`
        SELECT pu.*, fp.name as from_plan_name, tp.name as to_plan_name, ns.order_code as new_order_code
        FROM plan_upgrades pu
        JOIN plans fp ON fp.id = pu.from_plan_id
        JOIN plans tp ON tp.id = pu.to_plan_id
        LEFT JOIN plan_subscriptions ns ON ns.id = pu.new_subscription_id
        WHERE pu.id = ? OR pu.payment_tx_id = ?
      `)
      .get(String(tx.reference_id), req.params.txId);
  } else if (tx.reference_type === 'order') {
    detail = db
      .prepare('SELECT o.*, pr.title as product_title FROM orders o JOIN products pr ON pr.id = o.product_id WHERE o.payment_tx_id = ?')
      .get(req.params.txId);
  }

  res.json({ receipt: { transaction: tx, buyer, ledger, detail } });
});

// ---------- REFUNDS & SUPPORT TICKETS ----------

app.post('/api/refunds/request', requireAuth, (req: AuthedRequest, res) => {
  const { referenceType, referenceId, reason } = req.body ?? {};
  if ((referenceType !== 'plan' && referenceType !== 'order') || typeof referenceId !== 'string' || typeof reason !== 'string' || reason.trim().length < 5) {
    res.status(400).json({ error: 'Valid referenceType, referenceId, and reason required.' });
    return;
  }

  let txId = '';
  let amountInr = 0;

  if (referenceType === 'order') {
    const order = db
      .prepare('SELECT * FROM orders WHERE id = ? AND buyer_id = ?')
      .get(referenceId, req.user!.id) as Record<string, unknown> | undefined;
    if (!order || order.order_status === 'refunded') {
      res.status(400).json({ error: 'Order ineligible for refund.' });
      return;
    }
    txId = String(order.payment_tx_id);
    amountInr = Number(order.total_inr);
  } else {
    const sub = db
      .prepare('SELECT * FROM plan_subscriptions WHERE id = ? AND user_id = ?')
      .get(referenceId, req.user!.id) as Record<string, unknown> | undefined;
    if (!sub || sub.payment_status !== 'verified') {
      res.status(400).json({ error: 'Only active verified plan subscriptions (not refunded or superseded) are eligible for refund.' });
      return;
    }
    if (String(sub.funding_source || 'cash_gateway') === 'referral_bonus') {
      res.status(403).json({
        error: 'Promotional referral-bonus plans are non-refundable and cannot be converted into withdrawable cash.',
      });
      return;
    }
    const existingWdr = db
      .prepare(
        "SELECT id FROM withdrawal_requests WHERE subscription_id = ? AND status IN ('requested', 'pending', 'approved', 'payout_pending', 'settled')"
      )
      .get(referenceId);
    if (existingWdr) {
      res.status(409).json({ error: 'A withdrawal request already exists for this plan subscription.' });
      return;
    }
    txId = String(sub.purchase_tx_id);
    amountInr = Number(sub.principal_inr);
  }

  const existing = db
    .prepare("SELECT id FROM refunds WHERE reference_type = ? AND reference_id = ? AND status IN ('requested', 'approved', 'processed')")
    .get(referenceType, referenceId);
  if (existing) {
    res.status(409).json({ error: 'A refund record already exists for this item.' });
    return;
  }

  const id = `RFD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO refunds (id, transaction_id, user_id, reference_type, reference_id, amount_inr, reason, status, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'requested', ?, ?)
  `).run(id, txId, req.user!.id, referenceType, referenceId, amountInr, reason.trim(), now, now);

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'REFUND_REQUESTED',
    targetType: 'refund',
    targetId: id,
    ipAddress: getClientIp(req),
  });

  res.status(201).json({ id, status: 'requested' });
});

app.post('/api/support/tickets', (req: AuthedRequest, res) => {
  const user = getScopedSessionUser(req, 'user');
  const { contactEmail, subject, category, message } = req.body ?? {};
  const email = user?.email || (typeof contactEmail === 'string' ? contactEmail.trim() : '');

  if (!email.includes('@') || typeof subject !== 'string' || subject.trim().length < 3 || typeof message !== 'string' || message.trim().length < 10) {
    res.status(400).json({ error: 'Valid email, subject, and message (10+ characters) required.' });
    return;
  }

  const id = `TKT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  const now = new Date().toISOString();
  db.prepare(`
    INSERT INTO support_tickets (id, user_id, contact_email, subject, category, message, status, admin_reply, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, 'open', '', ?, ?)
  `).run(
    id,
    user?.id ?? null,
    email,
    subject.trim(),
    typeof category === 'string' && category.trim() ? category.trim() : 'General Inquiry',
    message.trim(),
    now,
    now
  );

  res.status(201).json({ id, status: 'open' });
});

// ---------- PRIVATE SUPER ADMIN VAULT (2FA + LOCKOUT + RECOVERY + FULL CONTROL) ----------

app.post('/api/admin/register', (_req, res) => {
  res.status(403).json({ error: 'Public administrator registration is permanently closed.' });
});

app.get('/api/admin/status', (req: AuthedRequest, res) => {
  const envPass = process.env.ADMIN_PASSCODE?.trim();
  const claimedHash = getSetting('admin_password_hash', '');
  const adminUser = getScopedSessionUser(req, 'admin');
  const isAuthenticatedAdmin = Boolean(
    adminUser && (adminUser.role === 'admin' || adminUser.role === 'super_admin')
  );
  const lockout = getAdminLockoutState();
  const sec = getSecuritySettings();

  res.json({
    requiresEnvPasscode: Boolean(envPass && envPass.length > 0),
    isClaimed: Boolean(claimedHash),
    isAuthenticatedAdmin,
    csrfToken: isAuthenticatedAdmin ? adminUser?.csrf_token : null,
    user: isAuthenticatedAdmin && adminUser ? sanitizeUser(adminUser) : null,
    isLocked: lockout.locked,
    minutesRemaining: lockout.minutesRemaining,
    totpEnabled: sec.adminTotpEnabled,
  });
});

app.post('/api/admin/claim', (req, res) => {
  const ip = getClientIp(req);
  if (!checkRateLimit(`adminclaim:${ip}`, 10, 60_000)) {
    res.status(429).json({ error: 'Too many admin initialization attempts.' });
    return;
  }

  const envPass = process.env.ADMIN_PASSCODE?.trim();
  if (envPass && envPass.length > 0) {
    res.status(403).json({ error: 'Super Admin credential is managed via environment configuration.' });
    return;
  }

  if (getSetting('admin_password_hash', '')) {
    res.status(409).json({ error: 'Super Admin Vault has already been initialized. Please sign in.' });
    return;
  }

  const { passcode, fullName, email } = req.body ?? {};
  const passCheck = isStrongAdminPassword(typeof passcode === 'string' ? passcode : '');
  if (!passCheck.ok) {
    res.status(400).json({ error: passCheck.error });
    return;
  }

  const now = new Date().toISOString();
  const adminEmail =
    typeof email === 'string' && email.includes('@') ? email.trim().toLowerCase() : 'admin@zentrado.com';
  const adminName =
    typeof fullName === 'string' && fullName.trim().length >= 2 ? fullName.trim() : 'ZENTRADO Super Administrator';

  const totpSecret = generateTotpSecret();
  const recoveryCode = `ZNT-RCV-${generateSecureToken().slice(0, 12).toUpperCase()}`;

  try {
    const adminUser = db.transaction(() => {
      if (getSetting('admin_password_hash', '')) {
        throw new Error('Already claimed');
      }
      const passHash = hashPassword(passcode);
      setSetting('admin_password_hash', passHash);
      setSetting('admin_totp_secret_enc', encryptSensitive(totpSecret));
      setSetting('admin_totp_enabled', '1');
      setSetting('admin_recovery_hash', hashToken(recoveryCode));

      let u = db.prepare('SELECT * FROM users WHERE email = ?').get(adminEmail) as AuthenticatedUser | undefined;
      if (!u) {
        const adminId = 'USR-ADMIN-ROOT';
        db.prepare(`
          INSERT INTO users (id, email, mobile, password_hash, full_name, role, email_verified, mobile_verified, kyc_status, registration_status, account_ownership_verified, wallet_balance_inr, status, created_at, updated_at)
          VALUES (?, ?, '+910000000000', ?, ?, 'super_admin', 1, 1, 'verified', 'approved', 0, 0, 'active', ?, ?)
        `).run(adminId, adminEmail, passHash, adminName, now, now);
        u = db.prepare('SELECT * FROM users WHERE id = ?').get(adminId) as AuthenticatedUser;
      } else {
        db.prepare(
          "UPDATE users SET role = 'super_admin', registration_status = 'approved', password_hash = ?, updated_at = ? WHERE id = ?"
        ).run(passHash, now, u.id);
        u = db.prepare('SELECT * FROM users WHERE id = ?').get(u.id) as AuthenticatedUser;
      }
      return u;
    })();

    const challengeToken = generateSecureToken();
    const challengeExpires = new Date(Date.now() + 10 * 60 * 1000).toISOString();

    db.prepare(`
      INSERT INTO verification_tokens (id, user_id, channel, code_hash, expires_at, created_at)
      VALUES (?, ?, 'admin_2fa', ?, ?, ?)
    `).run(challengeToken, adminUser.id, hashToken(generateSecureToken()), challengeExpires, now);

    createAuditLog({
      actorUserId: adminUser.id,
      actorRole: adminUser.role,
      action: 'ADMIN_VAULT_INITIALIZED',
      targetType: 'system_config',
      targetId: 'admin_password_hash',
      ipAddress: ip,
    });

    res.status(201).json({
      mfaRequired: true,
      challengeToken,
      totpBase32: totpSecret,
      otpauthUrl: buildTotpUri(totpSecret, adminUser.email, 'ZENTRADO Vault'),
      recoveryCodeOnce: recoveryCode,
    });
  } catch {
    res.status(409).json({ error: 'Super Admin Vault already claimed.' });
  }
});

app.post('/api/admin/login', (req, res) => {
  const ip = getClientIp(req);
  if (!checkRateLimit(`adminlogin:${ip}`, 15, 60_000)) {
    res.status(429).json({ error: 'Rate limit exceeded for Super Admin authentication.' });
    return;
  }

  const lockout = getAdminLockoutState();
  if (lockout.locked) {
    createAuditLog({
      actorUserId: null,
      actorRole: 'anonymous',
      action: 'ADMIN_LOGIN_BLOCKED_LOCKOUT',
      targetType: 'admin_auth',
      targetId: ip,
      ipAddress: ip,
      riskFlag: 'blocked',
      metadata: { minutesRemaining: lockout.minutesRemaining },
    });
    res.status(423).json({
      error: `Super Admin login temporarily locked due to repeated failed attempts. Try again in ${lockout.minutesRemaining} minute(s).`,
      minutesRemaining: lockout.minutesRemaining,
    });
    return;
  }

  const { passcode, email } = req.body ?? {};
  if (typeof passcode !== 'string' || !passcode) {
    res.status(400).json({ error: 'Administrator password required.' });
    return;
  }

  const envPass = process.env.ADMIN_PASSCODE?.trim();
  const claimedHash = getSetting('admin_password_hash', '');
  let verified = false;

  if (envPass && envPass.length > 0) {
    verified = timingSafeEqualStrings(passcode, envPass);
  } else if (claimedHash) {
    verified = verifyPassword(passcode, claimedHash);
  } else {
    res.status(409).json({ error: 'Super Admin Vault has not been initialized yet.' });
    return;
  }

  const adminUser = getRootAdminUser();
  if (typeof email === 'string' && email.trim() && email.trim().toLowerCase() !== adminUser.email.toLowerCase()) {
    verified = false;
  }

  if (!verified) {
    const failState = recordAdminFailedAttempt(ip, 'Invalid administrator password');
    createNotification(
      adminUser.id,
      failState.lockedNow ? 'Security Alert: Admin Vault Locked' : 'Failed Super Admin Login Attempt',
      `Failed owner login attempt #${failState.attempts} from IP ${ip}.`,
      'security'
    );
    if (failState.lockedNow) {
      void dispatchEmailMessage({
        toEmail: adminUser.email,
        subject: 'ZENTRADO Security Alert: Super Admin Vault Temporarily Locked',
        htmlBody: `<p>Repeated invalid password attempts locked Super Admin sign-in from IP <strong>${ip}</strong>.</p>`,
      });
      res.status(423).json({
        error: 'Too many failed attempts. Super Admin login has been temporarily locked.',
      });
      return;
    }
    res.status(401).json({ error: 'Invalid administrator credentials.' });
    return;
  }

  // Provision TOTP secret lazily if env ADMIN_PASSCODE was used without Claim step
  if (!getSetting('admin_totp_secret_enc', '')) {
    const secret = generateTotpSecret();
    setSetting('admin_totp_secret_enc', encryptSensitive(secret));
    setSetting('admin_totp_enabled', '1');
  }

  const challengeToken = generateSecureToken();
  const now = new Date().toISOString();
  const challengeExpires = new Date(Date.now() + 5 * 60 * 1000).toISOString();

  db.prepare(`
    INSERT INTO verification_tokens (id, user_id, channel, code_hash, expires_at, created_at)
    VALUES (?, ?, 'admin_2fa', ?, ?, ?)
  `).run(challengeToken, adminUser.id, hashToken(generateSecureToken()), challengeExpires, now);

  createAuditLog({
    actorUserId: adminUser.id,
    actorRole: adminUser.role,
    action: 'ADMIN_PASSWORD_OK_TOTP_REQUIRED',
    targetType: 'admin_auth',
    targetId: adminUser.id,
    ipAddress: ip,
  });

  res.json({
    mfaRequired: true,
    challengeToken,
    totpEnabled: getSecuritySettings().adminTotpEnabled,
  });
});

app.post('/api/admin/verify-2fa', (req, res) => {
  const ip = getClientIp(req);
  if (!checkRateLimit(`admin2fa:${ip}`, 15, 60_000)) {
    res.status(429).json({ error: 'Too many 2FA attempts.' });
    return;
  }

  const lockout = getAdminLockoutState();
  if (lockout.locked) {
    res.status(423).json({
      error: `Super Admin login locked. Retry in ${lockout.minutesRemaining} minute(s).`,
    });
    return;
  }

  const { challengeToken, code } = req.body ?? {};
  if (typeof challengeToken !== 'string' || typeof code !== 'string' || !code.trim()) {
    res.status(400).json({ error: '2FA challenge token and 6-digit Authenticator TOTP code are required.' });
    return;
  }

  const now = new Date().toISOString();
  const challenge = db
    .prepare(`
      SELECT * FROM verification_tokens
      WHERE id = ? AND channel = 'admin_2fa' AND used_at IS NULL AND expires_at > ?
    `)
    .get(challengeToken.trim(), now) as Record<string, unknown> | undefined;

  if (!challenge) {
    recordAdminFailedAttempt(ip, 'Invalid or expired 2FA challenge');
    res.status(401).json({ error: 'Invalid or expired 2FA verification challenge.' });
    return;
  }

  const cleanCode = code.trim();
  let matchesTotp = false;
  const encSecret = getSetting('admin_totp_secret_enc', '');
  if (encSecret) {
    const base32 = decryptSensitive(encSecret);
    if (base32) {
      matchesTotp = verifyTotpCode(base32, cleanCode);
    }
  }

  if (!matchesTotp) {
    const failState = recordAdminFailedAttempt(ip, 'Invalid Authenticator TOTP code');
    if (failState.lockedNow) {
      res.status(423).json({ error: 'Super Admin login locked due to repeated invalid Authenticator codes.' });
      return;
    }
    res.status(401).json({ error: 'Invalid Authenticator 2FA code.' });
    return;
  }

  db.prepare('UPDATE verification_tokens SET used_at = ? WHERE id = ?').run(now, challengeToken.trim());
  resetAdminLockout();

  const adminUser = db.prepare('SELECT * FROM users WHERE id = ?').get(String(challenge.user_id)) as AuthenticatedUser;
  const { csrfToken } = createCookieSession(req, res, adminUser.id, 'admin');

  createNotification(
    adminUser.id,
    'Super Admin Vault Sign-In Verified',
    `Authenticated session opened from IP ${ip} at ${now.slice(0, 19).replace('T', ' ')} UTC.`,
    'security'
  );
  void dispatchEmailMessage({
    toEmail: adminUser.email,
    subject: 'ZENTRADO Security Notice: Super Admin Vault Sign-In',
    htmlBody: `<p>Your Super Admin Vault was unlocked from IP <strong>${ip}</strong> at ${now}.</p><p>If this was not you, immediately revoke all sessions inside Security Settings.</p>`,
  });

  createAuditLog({
    actorUserId: adminUser.id,
    actorRole: adminUser.role,
    action: 'ADMIN_LOGIN_2FA_VERIFIED',
    targetType: 'admin_auth',
    targetId: adminUser.id,
    ipAddress: ip,
    metadata: { method: 'totp_authenticator' },
  });

  res.json({ csrfToken, user: sanitizeUser(adminUser) });
});

app.post('/api/admin/forgot-password', async (req, res) => {
  const ip = getClientIp(req);
  if (!checkRateLimit(`adminrecover:${ip}`, 10, 60_000)) {
    res.status(429).json({ error: 'Too many recovery attempts.' });
    return;
  }

  const readiness = getIntegrationReadiness();
  if (!readiness.emailOtp.configured) {
    res.status(503).json({
      error:
        'Email recovery service (RESEND_API_KEY) is not configured. Use your offline Emergency Recovery Key (ZNT-RCV-...) directly in the Reset Password step.',
      deliveryMode: 'unconfigured',
    });
    return;
  }

  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const adminUser = getRootAdminUser();
  if (email !== adminUser.email.toLowerCase()) {
    res.json({ ok: true, message: 'If Super Admin email matches, a recovery code has been dispatched.' });
    return;
  }

  const otp = generateOtpCode();
  const delivery = await dispatchEmailOtp({
    toEmail: adminUser.email,
    subject: 'ZENTRADO Super Admin Vault Recovery Code',
    code: otp,
    purpose: 'Super Admin Vault Password Reset',
  });
  if (!delivery.delivered) {
    res.status(502).json({ error: delivery.error || 'Failed to dispatch Super Admin recovery email.' });
    return;
  }

  const now = new Date().toISOString();
  const expires = new Date(Date.now() + 10 * 60 * 1000).toISOString();

  db.prepare(`
    INSERT INTO verification_tokens (id, user_id, channel, code_hash, expires_at, created_at)
    VALUES (?, ?, 'admin_recovery', ?, ?, ?)
  `).run(`ARCV-${crypto.randomUUID().slice(0, 8)}`, adminUser.id, hashToken(otp), expires, now);

  createAuditLog({
    actorUserId: adminUser.id,
    actorRole: adminUser.role,
    action: 'ADMIN_RECOVERY_OTP_DISPATCHED',
    targetType: 'admin_auth',
    targetId: adminUser.id,
    ipAddress: ip,
  });

  res.json({
    ok: true,
    message: 'Super Admin recovery code dispatched via Resend.',
    deliveryMode: delivery.mode,
  });
});

app.post('/api/admin/reset-password', (req, res) => {
  const ip = getClientIp(req);
  if (!checkRateLimit(`adminreset:${ip}`, 10, 60_000)) {
    res.status(429).json({ error: 'Too many password reset attempts.' });
    return;
  }

  const { email, recoveryCode, totpCode, newPasscode } = req.body ?? {};
  if (typeof email !== 'string' || typeof recoveryCode !== 'string') {
    res.status(400).json({ error: 'Valid admin email and recovery OTP/key are required.' });
    return;
  }
  const passCheck = isStrongAdminPassword(typeof newPasscode === 'string' ? newPasscode : '');
  if (!passCheck.ok) {
    res.status(400).json({ error: passCheck.error });
    return;
  }

  const envPass = process.env.ADMIN_PASSCODE?.trim();
  if (envPass && envPass.length > 0) {
    res.status(403).json({ error: 'Password is managed via environment ADMIN_PASSCODE.' });
    return;
  }

  const adminUser = getRootAdminUser();
  if (email.trim().toLowerCase() !== adminUser.email.toLowerCase()) {
    res.status(400).json({ error: 'Invalid Super Admin recovery credentials.' });
    return;
  }

  const now = new Date().toISOString();
  const storedRecoveryHash = getSetting('admin_recovery_hash', '');
  const usedRecoveryKey =
    Boolean(storedRecoveryHash) && timingSafeEqualStrings(hashToken(recoveryCode.trim()), storedRecoveryHash);

  const recoveryRow = db
    .prepare(`
      SELECT id FROM verification_tokens
      WHERE user_id = ? AND channel = 'admin_recovery' AND code_hash = ? AND used_at IS NULL AND expires_at > ?
      ORDER BY created_at DESC LIMIT 1
    `)
    .get(adminUser.id, hashToken(recoveryCode.trim()), now) as { id: string } | undefined;

  if (!usedRecoveryKey && !recoveryRow) {
    res.status(400).json({ error: 'Invalid or expired recovery code/key.' });
    return;
  }

  const encSecret = getSetting('admin_totp_secret_enc', '');
  if (!usedRecoveryKey && encSecret && typeof totpCode === 'string' && totpCode.trim()) {
    const base32 = decryptSensitive(encSecret);
    if (base32 && !verifyTotpCode(base32, totpCode.trim())) {
      res.status(400).json({ error: 'Invalid Authenticator 2FA code.' });
      return;
    }
  }

  if (recoveryRow) {
    db.prepare('UPDATE verification_tokens SET used_at = ? WHERE id = ?').run(now, recoveryRow.id);
  }

  const nextHash = hashPassword(newPasscode);
  setSetting('admin_password_hash', nextHash);
  db.prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?').run(nextHash, now, adminUser.id);
  db.prepare("DELETE FROM sessions WHERE session_scope = 'admin'").run();
  resetAdminLockout();

  createAuditLog({
    actorUserId: adminUser.id,
    actorRole: adminUser.role,
    action: 'ADMIN_PASSWORD_RESET_COMPLETED',
    targetType: 'admin_auth',
    targetId: adminUser.id,
    ipAddress: ip,
  });

  res.json({ ok: true, message: 'Super Admin password updated and prior sessions cleared.' });
});

app.post('/api/admin/logout', (req, res) => {
  const cookies = parseCookies(req);
  const token = cookies[ADMIN_COOKIE_NAME];
  if (token) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(token));
  }
  clearSessionCookie(req, res, ADMIN_COOKIE_NAME);
  res.json({ ok: true });
});

app.get('/api/admin/sessions', requireAdmin, (req: AuthedRequest, res) => {
  const cookies = parseCookies(req);
  const currentHash = cookies[ADMIN_COOKIE_NAME] ? hashToken(cookies[ADMIN_COOKIE_NAME]) : '';
  const now = new Date().toISOString();
  const rows = db
    .prepare(`
      SELECT s.token_hash, s.user_id, s.session_scope, s.ip_address, s.user_agent, s.last_seen_at, s.created_at, s.expires_at,
             u.email as user_email, u.full_name as user_name, u.role as user_role
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.expires_at > ?
      ORDER BY s.last_seen_at DESC
      LIMIT 100
    `)
    .all(now) as Array<Record<string, unknown>>;

  res.json({
    sessions: rows.map((r) => ({
      sessionId: String(r.token_hash).slice(0, 12),
      isCurrent: String(r.token_hash) === currentHash,
      userId: String(r.user_id),
      userEmail: String(r.user_email),
      userName: String(r.user_name),
      userRole: String(r.user_role),
      scope: String(r.session_scope),
      ipAddress: String(r.ip_address),
      userAgent: String(r.user_agent),
      lastSeenAt: String(r.last_seen_at),
      createdAt: String(r.created_at),
      expiresAt: String(r.expires_at),
    })),
  });
});

app.delete('/api/admin/sessions/:sessionId', requireAdmin, (req: AuthedRequest, res) => {
  const prefix = String(req.params.sessionId || '').trim();
  if (!/^[a-f0-9]{12}$/i.test(prefix)) {
    res.status(400).json({ error: 'Invalid session identifier.' });
    return;
  }
  const cookies = parseCookies(req);
  const currentHash = cookies[ADMIN_COOKIE_NAME] ? hashToken(cookies[ADMIN_COOKIE_NAME]) : '';
  if (currentHash.startsWith(prefix)) {
    res.status(400).json({ error: 'Use Sign Out to terminate your current active session.' });
    return;
  }
  const result = db.prepare('DELETE FROM sessions WHERE token_hash LIKE ?').run(`${prefix}%`);
  if (result.changes === 0) {
    res.status(404).json({ error: 'Active session not found.' });
    return;
  }
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_INDIVIDUAL_SESSION_REVOKED',
    targetType: 'session',
    targetId: prefix,
    ipAddress: getClientIp(req),
  });
  res.json({ ok: true });
});

// ---------- COMPLETE 12-AREA SUPER ADMIN MANAGEMENT API ----------

app.get('/api/admin/overview', requireAdmin, (_req: AuthedRequest, res) => {
  const kpis = db
    .prepare(`
      SELECT
        (SELECT COUNT(*) FROM users WHERE role NOT IN ('admin', 'super_admin')) as total_users,
        (SELECT COUNT(*) FROM users WHERE role NOT IN ('admin', 'super_admin') AND status = 'active' AND registration_status = 'approved') as active_users,
        (SELECT COUNT(*) FROM users WHERE registration_status = 'pending') as pending_registrations_count,
        (SELECT COUNT(*) FROM transactions WHERE status = 'captured') as total_purchases_count,
        (SELECT COALESCE(SUM(amount_inr), 0) FROM transactions WHERE status = 'captured') as total_purchases_inr,
        (SELECT COALESCE(SUM(total_inr), 0) FROM orders WHERE order_status NOT IN ('cancelled', 'refunded', 'awaiting_payment')) as total_sales_inr,
        (SELECT COALESCE(SUM(platform_fee_inr), 0) FROM orders WHERE order_status NOT IN ('cancelled', 'refunded', 'awaiting_payment')) as platform_revenue_inr,
        (SELECT COUNT(*) FROM refunds WHERE status = 'requested') as pending_refunds_count,
        (SELECT COUNT(*) FROM withdrawal_requests WHERE status IN ('requested', 'pending', 'approved')) as pending_withdrawals_count,
        (SELECT COUNT(*) FROM withdrawal_requests WHERE request_type = 'early_withdrawal' AND status IN ('requested', 'pending', 'approved')) as pending_early_withdrawals_count,
        (SELECT COUNT(*) FROM withdrawal_requests WHERE request_type = 'plan_maturity' AND status IN ('requested', 'pending', 'approved')) as pending_maturity_withdrawals_count,
        (SELECT COUNT(*) FROM referrals WHERE status = 'registered') as pending_referrals_count,
        (SELECT COUNT(*) FROM referral_bonus_grants WHERE status = 'pending_approval') as pending_bonus_grants_count,
        (SELECT COUNT(*) FROM transactions WHERE is_flagged = 1) as flagged_transactions_count,
        (SELECT COUNT(*) FROM plan_upgrades WHERE status = 'pending_payment') as pending_upgrades_count,
        (SELECT COUNT(*) FROM plan_upgrades WHERE status = 'completed') as completed_upgrades_count,
        (SELECT COUNT(*) FROM support_tickets WHERE status != 'resolved') as open_tickets_count,
        (SELECT COUNT(*) FROM sessions WHERE expires_at > datetime('now')) as active_sessions_count
    `)
    .get();

  const usersRaw = db.prepare('SELECT * FROM users ORDER BY created_at DESC').all() as AuthenticatedUser[];
  const users = usersRaw.map(sanitizeUser);

  const products = db
    .prepare(`
      SELECT p.*, u.full_name as seller_name
      FROM products p
      JOIN users u ON u.id = p.seller_id
      ORDER BY p.created_at DESC
    `)
    .all();

  const plans = db.prepare('SELECT id, name, tier_label, price_inr, duration_days, product_title, image_url, plan_category, terms_text, is_active, created_at FROM plans ORDER BY price_inr ASC').all();

  const subscriptions = db
    .prepare(`
      SELECT s.*, u.full_name as user_name, u.email as user_email, p.name as plan_name
      FROM plan_subscriptions s
      JOIN users u ON u.id = s.user_id
      JOIN plans p ON p.id = s.plan_id
      ORDER BY s.created_at DESC
    `)
    .all();

  const planUpgrades = db
    .prepare(`
      SELECT pu.*, u.full_name as user_name, u.email as user_email,
             fp.name as from_plan_name, tp.name as to_plan_name, ns.order_code as new_order_code
      FROM plan_upgrades pu
      JOIN users u ON u.id = pu.user_id
      JOIN plans fp ON fp.id = pu.from_plan_id
      JOIN plans tp ON tp.id = pu.to_plan_id
      LEFT JOIN plan_subscriptions ns ON ns.id = pu.new_subscription_id
      ORDER BY pu.created_at DESC
    `)
    .all();

  const orders = db
    .prepare(`
      SELECT o.*, pr.title as product_title, b.email as buyer_email, s.email as seller_email
      FROM orders o
      JOIN products pr ON pr.id = o.product_id
      JOIN users b ON b.id = o.buyer_id
      JOIN users s ON s.id = o.seller_id
      ORDER BY o.created_at DESC
    `)
    .all();

  const transactions = db
    .prepare(`
      SELECT t.*, u.email as user_email
      FROM transactions t
      JOIN users u ON u.id = t.user_id
      ORDER BY t.created_at DESC
    `)
    .all();

  const ledgerEntries = db
    .prepare('SELECT * FROM ledger_entries ORDER BY created_at DESC LIMIT 100')
    .all();

  const refunds = db
    .prepare(`
      SELECT r.*, u.email as user_email
      FROM refunds r
      JOIN users u ON u.id = r.user_id
      ORDER BY r.created_at DESC
    `)
    .all();

  const withdrawalRequests = db
    .prepare(`
      SELECT w.*, u.email as user_email, u.full_name as user_name, u.kyc_status, u.account_ownership_verified,
             p.name as plan_name, ps.order_code as subscription_order_code, ps.created_at as subscription_created_at,
             ps.maturity_date as subscription_maturity_date
      FROM withdrawal_requests w
      JOIN users u ON u.id = w.user_id
      LEFT JOIN plans p ON p.id = w.plan_id
      LEFT JOIN plan_subscriptions ps ON ps.id = w.subscription_id
      ORDER BY w.created_at DESC
    `)
    .all();

  const referrals = db
    .prepare(`
      SELECT r.*,
             ru.full_name as referrer_name, ru.email as referrer_email, ru.referral_code as referrer_code,
             du.full_name as referred_name, du.email as referred_email, du.mobile as referred_mobile,
             du.email_verified, du.mobile_verified, du.kyc_status, du.registration_status, du.status as referred_account_status
      FROM referrals r
      JOIN users ru ON ru.id = r.referrer_user_id
      JOIN users du ON du.id = r.referred_user_id
      ORDER BY r.created_at DESC
    `)
    .all();

  const referralBonusGrants = db
    .prepare(`
      SELECT g.*, u.full_name as user_name, u.email as user_email, u.referral_code as user_referral_code
      FROM referral_bonus_grants g
      JOIN users u ON u.id = g.user_id
      ORDER BY g.created_at DESC
    `)
    .all();

  const bankTransfers = db
    .prepare(`
      SELECT b.*, u.email as user_email, u.full_name as user_name
      FROM bank_transfers b
      JOIN users u ON u.id = b.user_id
      ORDER BY b.created_at DESC
    `)
    .all();

  const tickets = db.prepare('SELECT * FROM support_tickets ORDER BY created_at DESC').all();
  const auditLogs = db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 150').all();
  const backups = db.prepare('SELECT * FROM backups ORDER BY created_at DESC LIMIT 25').all();
  const merchantSettlements = db
    .prepare('SELECT * FROM merchant_settlements ORDER BY created_at DESC LIMIT 50')
    .all();

  const kycSubmissions = db
    .prepare(`
      SELECT k.id, k.user_id, k.doc_type, k.doc_number_masked, k.original_filename, k.mime_type,
             k.file_size_bytes, k.file_sha256, k.status, k.reviewer_note, k.reviewed_by, k.reviewed_at,
             k.created_at, k.updated_at, u.email as user_email, u.full_name as user_name
      FROM kyc_submissions k
      JOIN users u ON u.id = k.user_id
      ORDER BY k.created_at DESC
    `)
    .all();

  const bankAccounts = db
    .prepare(`
      SELECT b.id, b.user_id, b.account_holder, b.bank_name, b.ifsc_code, b.account_masked,
             b.is_primary, b.verification_status, b.verification_note, b.verified_by, b.verified_at,
             b.created_at, b.updated_at, u.email as user_email, u.full_name as user_name
      FROM bank_accounts b
      JOIN users u ON u.id = b.user_id
      ORDER BY b.created_at DESC
    `)
    .all();

  const payouts = db
    .prepare(`
      SELECT p.*, u.email as user_email, u.full_name as user_name
      FROM payouts p
      JOIN users u ON u.id = p.user_id
      ORDER BY p.created_at DESC LIMIT 100
    `)
    .all();

  const adminAlerts = db
    .prepare("SELECT * FROM notifications WHERE user_id = (SELECT id FROM users WHERE role = 'super_admin' ORDER BY created_at ASC LIMIT 1) ORDER BY created_at DESC LIMIT 25")
    .all();

  res.json({
    kpis,
    integrationReadiness: getIntegrationReadiness(),
    complianceGates: getComplianceGates(),
    settlementPool: getSettlementPoolSummary(),
    merchantSettlements,
    websiteSettings: getWebsiteSettings(),
    registrationSettings: getRegistrationSettings(),
    securitySettings: getSecuritySettings(),
    referralSettings: getReferralSettings(),
    featureSettings: getFeatureSettings(),
    users,
    kycSubmissions,
    bankAccounts,
    payouts,
    products,
    plans,
    subscriptions,
    planUpgrades,
    orders,
    transactions,
    ledgerEntries,
    refunds,
    withdrawalRequests,
    referrals,
    referralBonusGrants,
    bankTransfers,
    tickets,
    auditLogs,
    backups,
    adminAlerts,
  });
});

app.post('/api/admin/kyc/:id/process', requireAdmin, (req: AuthedRequest, res) => {
  const { decision, reviewerNote } = req.body ?? {};
  if (decision !== 'approve' && decision !== 'reject') {
    res.status(400).json({ error: 'Decision must be approve or reject.' });
    return;
  }
  const sub = db.prepare('SELECT * FROM kyc_submissions WHERE id = ?').get(req.params.id) as
    | Record<string, unknown>
    | undefined;
  if (!sub) {
    res.status(404).json({ error: 'KYC submission not found.' });
    return;
  }
  const note = typeof reviewerNote === 'string' ? reviewerNote.trim() : '';
  if (decision === 'reject' && note.length < 5) {
    res.status(400).json({ error: 'Provide a rejection reason (minimum 5 characters).' });
    return;
  }

  const now = new Date().toISOString();
  const nextSubStatus = decision === 'approve' ? 'approved' : 'rejected';
  const nextUserKyc = decision === 'approve' ? 'verified' : 'rejected';

  db.transaction(() => {
    db.prepare(`
      UPDATE kyc_submissions SET status = ?, reviewer_note = ?, reviewed_by = ?, reviewed_at = ?, updated_at = ? WHERE id = ?
    `).run(nextSubStatus, note || 'Approved after document verification.', req.user!.id, now, now, req.params.id);

    db.prepare('UPDATE users SET kyc_status = ?, updated_at = ? WHERE id = ?').run(
      nextUserKyc,
      now,
      String(sub.user_id)
    );
  })();

  createNotification(
    String(sub.user_id),
    decision === 'approve' ? 'KYC Verification Approved' : 'KYC Submission Rejected',
    decision === 'approve'
      ? `Your KYC document (${String(sub.id)}) has been verified by Compliance.`
      : `Your KYC document (${String(sub.id)}) was rejected: ${note}`,
    'security'
  );
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: decision === 'approve' ? 'ADMIN_KYC_APPROVED' : 'ADMIN_KYC_REJECTED',
    targetType: 'kyc_submission',
    targetId: req.params.id,
    ipAddress: getClientIp(req),
    metadata: { userId: sub.user_id, note },
  });

  const kycUser = db.prepare('SELECT referred_by_user_id FROM users WHERE id = ?').get(String(sub.user_id)) as
    | { referred_by_user_id: string | null }
    | undefined;
  if (kycUser?.referred_by_user_id) {
    evaluateReferralsForUser(kycUser.referred_by_user_id);
  }

  res.json({ ok: true, status: nextSubStatus, kycStatus: nextUserKyc });
});

app.post('/api/admin/bank-accounts/:id/verify', requireAdmin, (req: AuthedRequest, res) => {
  const { decision, verificationNote } = req.body ?? {};
  if (decision !== 'verify' && decision !== 'reject') {
    res.status(400).json({ error: 'Decision must be verify or reject.' });
    return;
  }
  const bank = db.prepare('SELECT * FROM bank_accounts WHERE id = ?').get(req.params.id) as
    | Record<string, unknown>
    | undefined;
  if (!bank) {
    res.status(404).json({ error: 'Bank account record not found.' });
    return;
  }
  const note = typeof verificationNote === 'string' ? verificationNote.trim() : '';
  const now = new Date().toISOString();
  const nextStatus = decision === 'verify' ? 'verified' : 'rejected';

  db.transaction(() => {
    db.prepare(`
      UPDATE bank_accounts SET verification_status = ?, verification_note = ?, verified_by = ?, verified_at = ?, updated_at = ? WHERE id = ?
    `).run(
      nextStatus,
      note || (decision === 'verify' ? 'Bank account ownership confirmed' : 'Verification declined'),
      req.user!.id,
      now,
      now,
      req.params.id
    );

    if (decision === 'verify') {
      db.prepare('UPDATE users SET account_ownership_verified = 1, updated_at = ? WHERE id = ?').run(
        now,
        String(bank.user_id)
      );
    } else {
      const otherVerified = (
        db
          .prepare("SELECT COUNT(*) as c FROM bank_accounts WHERE user_id = ? AND verification_status = 'verified' AND id != ?")
          .get(String(bank.user_id), req.params.id) as { c: number }
      ).c;
      if (otherVerified === 0) {
        db.prepare('UPDATE users SET account_ownership_verified = 0, updated_at = ? WHERE id = ?').run(
          now,
          String(bank.user_id)
        );
      }
    }
  })();

  createNotification(
    String(bank.user_id),
    decision === 'verify' ? 'Bank Account Ownership Verified' : 'Bank Account Rejected',
    `${String(bank.bank_name)} ${String(bank.account_masked)} (${String(bank.ifsc_code)}): ${nextStatus.toUpperCase()}${note ? ` — ${note}` : ''}`,
    'payout'
  );
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: decision === 'verify' ? 'ADMIN_BANK_ACCOUNT_VERIFIED' : 'ADMIN_BANK_ACCOUNT_REJECTED',
    targetType: 'bank_account',
    targetId: req.params.id,
    ipAddress: getClientIp(req),
    metadata: { userId: bank.user_id, note },
  });

  res.json({ ok: true, verificationStatus: nextStatus });
});

// 1 & 2 & 12. Customer Management, Registration Approval & Permissions
app.patch('/api/admin/users/:id', requireAdmin, (req: AuthedRequest, res) => {
  const { kycStatus, role, status, registrationStatus, emailVerified, mobileVerified, accountOwnershipVerified } =
    req.body ?? {};
  const target = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id) as
    | AuthenticatedUser
    | undefined;
  if (!target) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }

  // Strictly restrict role changes to Super Admin only and prevent stripping own super_admin
  let nextRole = target.role;
  if (['user', 'seller', 'admin', 'super_admin'].includes(role) && role !== target.role) {
    if (req.user!.role !== 'super_admin') {
      res.status(403).json({ error: 'Only the root Super Admin can alter user roles or permissions.' });
      return;
    }
    if (target.id === req.user!.id && role !== 'super_admin') {
      res.status(400).json({ error: 'Root Super Admin cannot downgrade their own primary role.' });
      return;
    }
    nextRole = role;
  }

  const nextKyc = ['unverified', 'pending', 'verified', 'rejected'].includes(kycStatus)
    ? kycStatus
    : target.kyc_status;
  const nextStatus = ['active', 'suspended'].includes(status) ? status : target.status;
  const nextRegStatus = ['pending', 'approved', 'rejected'].includes(registrationStatus)
    ? registrationStatus
    : target.registration_status;
  const nextEmailV = typeof emailVerified === 'boolean' ? (emailVerified ? 1 : 0) : target.email_verified;
  const nextMobileV = typeof mobileVerified === 'boolean' ? (mobileVerified ? 1 : 0) : target.mobile_verified;
  const nextOwnershipV =
    typeof accountOwnershipVerified === 'boolean'
      ? accountOwnershipVerified
        ? 1
        : 0
      : target.account_ownership_verified;

  if (nextOwnershipV === 1 && !target.encrypted_payout_details) {
    const hasBank = db.prepare('SELECT id FROM bank_accounts WHERE user_id = ? LIMIT 1').get(target.id);
    if (!hasBank) {
      res.status(400).json({ error: 'Cannot verify account ownership until user saves payout account details.' });
      return;
    }
  }

  const now = new Date().toISOString();

  db.prepare(`
    UPDATE users
    SET role = ?, kyc_status = ?, status = ?, registration_status = ?, email_verified = ?, mobile_verified = ?, account_ownership_verified = ?, updated_at = ?
    WHERE id = ?
  `).run(nextRole, nextKyc, nextStatus, nextRegStatus, nextEmailV, nextMobileV, nextOwnershipV, now, target.id);

  if (nextStatus === 'suspended' || nextRegStatus === 'rejected') {
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(target.id);
  }

  createNotification(
    target.id,
    'Account Status Updated',
    `Registration: ${nextRegStatus.toUpperCase()} · KYC: ${nextKyc.toUpperCase()} · Ownership: ${nextOwnershipV ? 'VERIFIED' : 'PENDING'} · Role: ${nextRole}.`,
    'security'
  );
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_USER_UPDATED',
    targetType: 'user',
    targetId: target.id,
    ipAddress: getClientIp(req),
    metadata: { nextRole, nextKyc, nextStatus, nextRegStatus, nextOwnershipV },
  });

  if (target.referred_by_user_id) {
    evaluateReferralsForUser(target.referred_by_user_id);
  }

  res.json({ ok: true });
});

app.get('/api/admin/users/:id/financial-history', requireAdmin, (req: AuthedRequest, res) => {
  const target = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id) as
    | AuthenticatedUser
    | undefined;
  if (!target) {
    res.status(404).json({ error: 'Customer account not found.' });
    return;
  }

  const featureCfg = getFeatureSettings();
  const rawSubs = db
    .prepare(`
      SELECT ps.*, p.name as plan_name, p.tier_label, p.duration_days
      FROM plan_subscriptions ps
      JOIN plans p ON p.id = ps.plan_id
      WHERE ps.user_id = ?
      ORDER BY ps.created_at DESC
    `)
    .all(target.id) as Array<Record<string, unknown>>;

  const subscriptions = rawSubs.map((s) => {
    const elig = computeSubscriptionEligibility(
      {
        principal_inr: Number(s.principal_inr),
        duration_days: Number(s.duration_days || 60),
        maturity_date: String(s.maturity_date),
        created_at: String(s.created_at),
        funding_source: String(s.funding_source || 'cash_gateway'),
        payment_status: String(s.payment_status),
        withdrawal_status: String(s.withdrawal_status || 'none'),
      },
      featureCfg.earlyWithdrawalFeePercent
    );
    return { ...s, ...elig };
  });

  const transactions = db
    .prepare('SELECT * FROM transactions WHERE user_id = ? ORDER BY created_at DESC')
    .all(target.id);
  const ledgerEntries = db
    .prepare('SELECT * FROM ledger_entries WHERE user_id = ? ORDER BY created_at DESC')
    .all(target.id);
  const planUpgrades = db
    .prepare(`
      SELECT pu.*, fp.name as from_plan_name, tp.name as to_plan_name
      FROM plan_upgrades pu
      JOIN plans fp ON fp.id = pu.from_plan_id
      JOIN plans tp ON tp.id = pu.to_plan_id
      WHERE pu.user_id = ?
      ORDER BY pu.created_at DESC
    `)
    .all(target.id);
  const orders = db
    .prepare(`
      SELECT o.*, p.title as product_title
      FROM orders o
      JOIN products p ON p.id = o.product_id
      WHERE o.buyer_id = ? OR o.seller_id = ?
      ORDER BY o.created_at DESC
    `)
    .all(target.id, target.id);
  const withdrawalRequests = db
    .prepare(`
      SELECT w.*, p.name as plan_name
      FROM withdrawal_requests w
      LEFT JOIN plans p ON p.id = w.plan_id
      WHERE w.user_id = ?
      ORDER BY w.created_at DESC
    `)
    .all(target.id);
  const refunds = db
    .prepare('SELECT * FROM refunds WHERE user_id = ? ORDER BY created_at DESC')
    .all(target.id);
  const payouts = db
    .prepare('SELECT * FROM payouts WHERE user_id = ? ORDER BY created_at DESC')
    .all(target.id);
  const referralsAsReferrer = db
    .prepare(`
      SELECT r.*, du.full_name as referred_name, du.email as referred_email
      FROM referrals r
      JOIN users du ON du.id = r.referred_user_id
      WHERE r.referrer_user_id = ?
      ORDER BY r.created_at DESC
    `)
    .all(target.id);
  const referralBonusGrants = db
    .prepare('SELECT * FROM referral_bonus_grants WHERE user_id = ? ORDER BY created_at DESC')
    .all(target.id);
  const bankAccounts = db
    .prepare('SELECT id, bank_name, account_holder, ifsc_code, account_masked, verification_status, is_primary, created_at FROM bank_accounts WHERE user_id = ?')
    .all(target.id);

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_USER_FINANCIAL_HISTORY_VIEWED',
    targetType: 'user',
    targetId: target.id,
    ipAddress: getClientIp(req),
  });

  res.json({
    user: sanitizeUser(target),
    eligibleBalanceSummary: computeUserEligibleBalanceSummary(target.id),
    transactions,
    ledgerEntries,
    subscriptions,
    planUpgrades,
    orders,
    withdrawalRequests,
    refunds,
    payouts,
    referralsAsReferrer,
    referralBonusGrants,
    bankAccounts,
  });
});

app.post('/api/admin/referral/settings', requireAdmin, (req: AuthedRequest, res) => {
  const {
    referralEnabled,
    referralPaused,
    referralBonusAmountInr,
    referralRequiredCount,
    referralRequireEmailVerified,
    referralRequireMobileVerified,
    referralRequireKyc,
    referralRequireAdminApproval,
  } = req.body ?? {};

  if (typeof referralEnabled === 'boolean') {
    setSetting('referral_enabled', referralEnabled ? '1' : '0');
  }
  if (typeof referralPaused === 'boolean') {
    setSetting('referral_paused', referralPaused ? '1' : '0');
  }
  if (Number.isFinite(Number(referralBonusAmountInr)) && Number(referralBonusAmountInr) >= 1 && Number(referralBonusAmountInr) <= 10000) {
    setSetting('referral_bonus_amount_inr', String(Math.round(Number(referralBonusAmountInr))));
  }
  if (Number.isFinite(Number(referralRequiredCount)) && Number(referralRequiredCount) >= 1 && Number(referralRequiredCount) <= 50) {
    setSetting('referral_required_count', String(Math.round(Number(referralRequiredCount))));
  }
  if (typeof referralRequireEmailVerified === 'boolean') {
    setSetting('referral_require_email', referralRequireEmailVerified ? '1' : '0');
  }
  if (typeof referralRequireMobileVerified === 'boolean') {
    setSetting('referral_require_mobile', referralRequireMobileVerified ? '1' : '0');
  }
  if (typeof referralRequireKyc === 'boolean') {
    setSetting('referral_require_kyc', referralRequireKyc ? '1' : '0');
  }
  if (typeof referralRequireAdminApproval === 'boolean') {
    setSetting('referral_require_admin_approval', referralRequireAdminApproval ? '1' : '0');
  }

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_REFERRAL_SETTINGS_UPDATED',
    targetType: 'system_config',
    targetId: 'referral_settings',
    ipAddress: getClientIp(req),
    metadata: getReferralSettings() as unknown as Record<string, unknown>,
  });

  res.json({ ok: true, referralSettings: getReferralSettings() });
});

app.post('/api/admin/referrals/:id/process', requireAdmin, (req: AuthedRequest, res) => {
  const { decision, note } = req.body ?? {};
  if (decision !== 'approve' && decision !== 'pause' && decision !== 'reject') {
    res.status(400).json({ error: 'Decision must be approve, pause, or reject.' });
    return;
  }

  const refRow = db.prepare('SELECT * FROM referrals WHERE id = ?').get(req.params.id) as
    | Record<string, unknown>
    | undefined;
  if (!refRow) {
    res.status(404).json({ error: 'Referral record not found.' });
    return;
  }

  const now = new Date().toISOString();
  const nextStatus =
    decision === 'approve' ? 'verified_eligible' : decision === 'pause' ? 'paused' : 'rejected';
  const cleanNote =
    typeof note === 'string' && note.trim()
      ? note.trim()
      : decision === 'approve'
        ? 'Approved by Super Admin'
        : decision === 'pause'
          ? 'Paused for compliance audit'
          : 'Rejected by Super Admin';

  db.prepare(
    'UPDATE referrals SET status = ?, eligibility_note = ?, admin_reviewed_by = ?, updated_at = ? WHERE id = ?'
  ).run(nextStatus, cleanNote, req.user!.id, now, req.params.id);

  if (decision === 'approve') {
    evaluateReferralsForUser(String(refRow.referrer_user_id));
  }

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: `ADMIN_REFERRAL_${decision.toUpperCase()}`,
    targetType: 'referral',
    targetId: req.params.id,
    ipAddress: getClientIp(req),
    metadata: { referrerUserId: refRow.referrer_user_id, note: cleanNote },
  });

  res.json({ ok: true, status: nextStatus });
});

app.post('/api/admin/referral-bonuses/:id/process', requireAdmin, (req: AuthedRequest, res) => {
  const { decision, note } = req.body ?? {};
  if (decision !== 'approve' && decision !== 'pause' && decision !== 'reject' && decision !== 'disable') {
    res.status(400).json({ error: 'Decision must be approve, pause, reject, or disable.' });
    return;
  }

  const grant = db.prepare('SELECT * FROM referral_bonus_grants WHERE id = ?').get(req.params.id) as
    | Record<string, unknown>
    | undefined;
  if (!grant) {
    res.status(404).json({ error: 'Referral bonus grant not found.' });
    return;
  }
  if (grant.status === 'redeemed') {
    res.status(409).json({ error: 'Bonus grant has already been redeemed for a ₹100 plan.' });
    return;
  }

  const statusMap: Record<string, string> = {
    approve: 'available',
    pause: 'paused',
    reject: 'rejected',
    disable: 'disabled',
  };
  const nextStatus = statusMap[decision];
  const now = new Date().toISOString();
  const cleanNote = typeof note === 'string' && note.trim() ? note.trim() : `Updated to ${nextStatus} by Super Admin`;

  db.prepare(
    'UPDATE referral_bonus_grants SET status = ?, approved_by = ?, note = ?, updated_at = ? WHERE id = ?'
  ).run(nextStatus, req.user!.id, cleanNote, now, req.params.id);

  createNotification(
    String(grant.user_id),
    `Referral Bonus ${String(grant.id)} ${nextStatus.toUpperCase()}`,
    cleanNote,
    'referral'
  );
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: `ADMIN_REFERRAL_BONUS_${decision.toUpperCase()}`,
    targetType: 'referral_bonus_grant',
    targetId: req.params.id,
    ipAddress: getClientIp(req),
    metadata: { userId: grant.user_id, nextStatus, note: cleanNote },
  });

  res.json({ ok: true, status: nextStatus });
});

app.post('/api/admin/features/settings', requireAdmin, (req: AuthedRequest, res) => {
  const {
    marketplaceEnabled,
    allowCustomerRegistration,
    referralEnabled,
    referralPaused,
    withdrawalsEnabled,
    earlyWithdrawalsEnabled,
    planUpgradesEnabled,
    maintenanceMode,
    earlyWithdrawalFeePercent,
  } = req.body ?? {};

  if (typeof marketplaceEnabled === 'boolean') setSetting('marketplace_enabled', marketplaceEnabled ? '1' : '0');
  if (typeof allowCustomerRegistration === 'boolean') setSetting('allow_customer_registration', allowCustomerRegistration ? '1' : '0');
  if (typeof referralEnabled === 'boolean') setSetting('referral_enabled', referralEnabled ? '1' : '0');
  if (typeof referralPaused === 'boolean') setSetting('referral_paused', referralPaused ? '1' : '0');
  if (typeof withdrawalsEnabled === 'boolean') setSetting('withdrawals_enabled', withdrawalsEnabled ? '1' : '0');
  if (typeof earlyWithdrawalsEnabled === 'boolean') setSetting('early_withdrawals_enabled', earlyWithdrawalsEnabled ? '1' : '0');
  if (typeof planUpgradesEnabled === 'boolean') setSetting('plan_upgrades_enabled', planUpgradesEnabled ? '1' : '0');
  if (typeof maintenanceMode === 'boolean') setSetting('maintenance_mode', maintenanceMode ? '1' : '0');
  if (
    Number.isFinite(Number(earlyWithdrawalFeePercent)) &&
    Number(earlyWithdrawalFeePercent) >= 0 &&
    Number(earlyWithdrawalFeePercent) <= 50
  ) {
    setSetting('early_withdrawal_fee_percent', String(Math.round(Number(earlyWithdrawalFeePercent) * 100) / 100));
  }

  const featureSettings = getFeatureSettings();
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_FEATURE_SETTINGS_UPDATED',
    targetType: 'system_config',
    targetId: 'feature_settings',
    ipAddress: getClientIp(req),
    metadata: featureSettings as unknown as Record<string, unknown>,
  });

  res.json({
    ok: true,
    featureSettings,
    websiteSettings: getWebsiteSettings(),
    registrationSettings: getRegistrationSettings(),
    referralSettings: getReferralSettings(),
  });
});

app.post('/api/admin/transactions/:txId/flag', requireAdmin, (req: AuthedRequest, res) => {
  const { isFlagged, flagReason } = req.body ?? {};
  const tx = db.prepare('SELECT * FROM transactions WHERE id = ?').get(req.params.txId) as
    | Record<string, unknown>
    | undefined;
  if (!tx) {
    res.status(404).json({ error: 'Transaction not found.' });
    return;
  }

  const flagged = Boolean(isFlagged);
  const reason = typeof flagReason === 'string' ? flagReason.trim() : '';
  if (flagged && reason.length < 4) {
    res.status(400).json({ error: 'Provide a clear reason (4+ chars) when flagging a transaction.' });
    return;
  }

  const now = new Date().toISOString();
  db.prepare(
    'UPDATE transactions SET is_flagged = ?, flag_reason = ?, flagged_by = ?, flagged_at = ?, updated_at = ? WHERE id = ?'
  ).run(flagged ? 1 : 0, flagged ? reason : '', flagged ? req.user!.id : null, flagged ? now : null, now, req.params.txId);

  if (flagged) {
    createNotification(
      String(tx.user_id),
      `Transaction ${String(tx.id)} Flagged for Review`,
      `Compliance notice: ${reason}`,
      'security'
    );
  }
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: flagged ? 'ADMIN_TRANSACTION_FLAGGED' : 'ADMIN_TRANSACTION_UNFLAGGED',
    targetType: 'transaction',
    targetId: req.params.txId,
    ipAddress: getClientIp(req),
    riskFlag: flagged ? 'elevated' : 'normal',
    metadata: { flagged, reason },
  });

  res.json({ ok: true, isFlagged: flagged, flagReason: flagged ? reason : '' });
});

app.post('/api/admin/registration/settings', requireAdmin, (req: AuthedRequest, res) => {
  const { allowCustomerRegistration, registrationApprovalRequired } = req.body ?? {};
  if (typeof allowCustomerRegistration === 'boolean') {
    setSetting('allow_customer_registration', allowCustomerRegistration ? '1' : '0');
  }
  if (typeof registrationApprovalRequired === 'boolean') {
    setSetting('registration_approval_required', registrationApprovalRequired ? '1' : '0');
  }
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_REGISTRATION_SETTINGS_UPDATED',
    targetType: 'system_config',
    targetId: 'registration',
    ipAddress: getClientIp(req),
    metadata: getRegistrationSettings() as unknown as Record<string, unknown>,
  });
  res.json({ ok: true, registrationSettings: getRegistrationSettings() });
});

// 3. Plan Management (Create, Edit, Delete)
app.get('/api/admin/reports/transactions.csv', requireAdmin, (req: AuthedRequest, res) => {
  const rows = db
    .prepare(`
      SELECT t.id, t.created_at, u.email as user_email, u.full_name as user_name,
             t.reference_type, t.reference_id, t.amount_inr, t.payment_method,
             t.status, t.gateway_provider, t.gateway_order_id, t.gateway_payment_id, t.is_flagged
      FROM transactions t
      JOIN users u ON u.id = t.user_id
      ORDER BY t.created_at DESC
    `)
    .all() as Array<Record<string, unknown>>;

  const csvCell = (val: unknown): string => {
    const raw = String(val ?? '').replace(/\r?\n/g, ' ');
    const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
    return `"${safe.replaceAll('"', '""')}"`;
  };

  const headers = [
    'Transaction ID',
    'Date (ISO)',
    'Member Email',
    'Member Name',
    'Type',
    'Reference ID',
    'Amount (INR)',
    'Payment Method',
    'Status',
    'Gateway',
    'Gateway Order ID',
    'Gateway Payment ID',
    'Flagged',
  ];
  const lines = [headers.map(csvCell).join(',')];
  for (const r of rows) {
    lines.push(
      [
        r.id,
        r.created_at,
        r.user_email,
        r.user_name,
        r.reference_type,
        r.reference_id,
        r.amount_inr,
        r.payment_method,
        r.status,
        r.gateway_provider,
        r.gateway_order_id,
        r.gateway_payment_id,
        Number(r.is_flagged) === 1 ? 'YES' : 'NO',
      ]
        .map(csvCell)
        .join(',')
    );
  }

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_EXPORTED_TRANSACTIONS_CSV',
    targetType: 'report',
    targetId: 'transactions.csv',
    ipAddress: getClientIp(req),
    metadata: { rowCount: rows.length },
  });

  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="zentrado-transactions-report.csv"');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.send(lines.join('\n'));
});

app.post('/api/admin/plans', requireAdmin, (req: AuthedRequest, res) => {
  const {
    id,
    name,
    tierLabel,
    priceInr,
    durationDays,
    termsText,
    productTitle,
    imageUrl,
    planCategory,
  } = req.body ?? {};
  const numericPrice = Math.floor(Number(priceInr));
  const numericDays = Math.floor(Number(durationDays ?? 60));

  if (
    typeof name !== 'string' ||
    name.trim().length < 2 ||
    !Number.isFinite(numericPrice) ||
    numericPrice < 100 ||
    numericPrice > MAX_PLAN_PRICE_INR ||
    !Number.isFinite(numericDays) ||
    numericDays < 7
  ) {
    res.status(400).json({ error: `Valid plan name, price (₹100 to ₹${MAX_PLAN_PRICE_INR.toLocaleString('en-IN')}), and duration days (>= 7) required.` });
    return;
  }

  const planId =
    typeof id === 'string' && id.trim().length >= 4
      ? id.trim().toUpperCase()
      : `ZNT-PLN-${numericPrice}-${crypto.randomUUID().slice(0, 4).toUpperCase()}`;

  const existing = db.prepare('SELECT id FROM plans WHERE id = ?').get(planId);
  if (existing) {
    res.status(409).json({ error: 'Plan ID already exists.' });
    return;
  }

  const defaultImg =
    numericPrice < 500
      ? '/src/assets/images/plan_bonus_starter_1797248502504.jpg'
      : numericPrice < 1000
        ? '/src/assets/images/plan_core_reserve_1797248502548.jpg'
        : numericPrice < 5000
          ? '/src/assets/images/plan_standard_vault_1797248502168.jpg'
          : '/src/assets/images/plan_imperial_collection_1797248503327.jpg';

  const chosenImg =
    typeof imageUrl === 'string' && imageUrl.trim() && isSafeMediaUrl(imageUrl)
      ? imageUrl.trim()
      : defaultImg;
  const chosenProductTitle =
    typeof productTitle === 'string' && productTitle.trim().length >= 2
      ? productTitle.trim()
      : name.trim();
  const chosenCategory =
    typeof planCategory === 'string' && planCategory.trim()
      ? planCategory.trim()
      : numericPrice < 500
        ? 'below_500_standard'
        : numericPrice < 1000
          ? 'tier_500_999'
          : numericPrice < 5000
            ? 'tier_1000_4999'
            : 'tier_5000_200000';

  const now = new Date().toISOString();
  const terms =
    typeof termsText === 'string' && termsText.trim().length >= 10
      ? termsText.trim()
      : `Plan ${planId} (${name.trim()}) — Verified membership tier ₹${numericPrice.toLocaleString('en-IN')} valid for ${numericDays} days. Eligible for tier upgrade credit and admin-verified principal withdrawal.`;

  db.prepare(`
    INSERT INTO plans (
      id, name, tier_label, price_inr, duration_days, product_title, image_url, plan_category, terms_text, is_active, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
  `).run(
    planId,
    name.trim(),
    typeof tierLabel === 'string' && tierLabel.trim() ? tierLabel.trim() : 'Custom Tier',
    numericPrice,
    numericDays,
    chosenProductTitle,
    chosenImg,
    chosenCategory,
    terms,
    now
  );

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_PLAN_CREATED',
    targetType: 'plan',
    targetId: planId,
    ipAddress: getClientIp(req),
  });

  res.status(201).json({ ok: true, id: planId });
});

app.patch('/api/admin/plans/:id', requireAdmin, (req: AuthedRequest, res) => {
  const {
    name,
    tierLabel,
    priceInr,
    durationDays,
    termsText,
    isActive,
    productTitle,
    imageUrl,
    planCategory,
  } = req.body ?? {};
  const plan = db.prepare('SELECT * FROM plans WHERE id = ?').get(req.params.id) as
    | Record<string, unknown>
    | undefined;
  if (!plan) {
    res.status(404).json({ error: 'Plan not found.' });
    return;
  }

  if (priceInr !== undefined) {
    const parsedPrice = Math.floor(Number(priceInr));
    if (!Number.isFinite(parsedPrice) || parsedPrice < 100 || parsedPrice > MAX_PLAN_PRICE_INR) {
      res.status(400).json({ error: `Plan price must be between ₹100 and ₹${MAX_PLAN_PRICE_INR.toLocaleString('en-IN')}.` });
      return;
    }
  }

  if (typeof imageUrl === 'string' && imageUrl.trim() && !isSafeMediaUrl(imageUrl)) {
    res.status(400).json({ error: 'Invalid image URL. Provide an HTTPS URL or local /src/assets/images/ asset path.' });
    return;
  }

  const nextName = typeof name === 'string' && name.trim() ? name.trim() : String(plan.name);
  const nextTier = typeof tierLabel === 'string' && tierLabel.trim() ? tierLabel.trim() : String(plan.tier_label);
  const nextPrice = priceInr !== undefined ? Math.floor(Number(priceInr)) : Number(plan.price_inr);
  const nextDays = Number.isFinite(Number(durationDays)) && Number(durationDays) >= 7 ? Math.floor(Number(durationDays)) : Number(plan.duration_days || 60);
  const nextTerms = typeof termsText === 'string' && termsText.trim() ? termsText.trim() : String(plan.terms_text);
  const nextActive = typeof isActive === 'boolean' ? (isActive ? 1 : 0) : Number(plan.is_active);
  const nextProductTitle =
    typeof productTitle === 'string' && productTitle.trim()
      ? productTitle.trim()
      : String(plan.product_title || nextName);
  const nextImageUrl =
    typeof imageUrl === 'string' && imageUrl.trim() && isSafeMediaUrl(imageUrl)
      ? imageUrl.trim()
      : String(plan.image_url || '');
  const nextPlanCategory =
    typeof planCategory === 'string' && planCategory.trim()
      ? planCategory.trim()
      : String(plan.plan_category || '');

  db.prepare(`
    UPDATE plans
    SET name = ?, tier_label = ?, price_inr = ?, duration_days = ?,
        product_title = ?, image_url = ?, plan_category = ?, terms_text = ?, is_active = ?
    WHERE id = ?
  `).run(
    nextName,
    nextTier,
    nextPrice,
    nextDays,
    nextProductTitle,
    nextImageUrl,
    nextPlanCategory,
    nextTerms,
    nextActive,
    req.params.id
  );

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_PLAN_UPDATED',
    targetType: 'plan',
    targetId: req.params.id,
    ipAddress: getClientIp(req),
  });

  res.json({ ok: true });
});

app.delete('/api/admin/plans/:id', requireAdmin, (req: AuthedRequest, res) => {
  const plan = db.prepare('SELECT id FROM plans WHERE id = ?').get(req.params.id);
  if (!plan) {
    res.status(404).json({ error: 'Plan not found.' });
    return;
  }

  const subRef = db
    .prepare('SELECT COUNT(*) as c FROM plan_subscriptions WHERE plan_id = ?')
    .get(req.params.id) as { c: number };
  if (subRef.c > 0) {
    db.prepare('UPDATE plans SET is_active = 0 WHERE id = ?').run(req.params.id);
    createAuditLog({
      actorUserId: req.user!.id,
      actorRole: req.user!.role,
      action: 'ADMIN_PLAN_ARCHIVED',
      targetType: 'plan',
      targetId: req.params.id,
      ipAddress: getClientIp(req),
    });
    res.json({ ok: true, archived: true });
    return;
  }

  db.prepare('DELETE FROM plans WHERE id = ?').run(req.params.id);
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_PLAN_DELETED',
    targetType: 'plan',
    targetId: req.params.id,
    ipAddress: getClientIp(req),
  });
  res.json({ ok: true, deleted: true });
});

// 4. Product Management (Add, Edit, Delete)
app.post('/api/admin/products', requireAdmin, (req: AuthedRequest, res) => {
  const { title, category, description, priceInr, stock, imageUrl, conditionGrade } = req.body ?? {};
  const numericPrice = Number(priceInr);
  const numericStock = Math.floor(Number(stock ?? 1));

  if (
    typeof title !== 'string' ||
    title.trim().length < 3 ||
    typeof category !== 'string' ||
    typeof description !== 'string' ||
    !Number.isFinite(numericPrice) ||
    numericPrice < 100 ||
    !Number.isFinite(numericStock) ||
    numericStock < 0
  ) {
    res.status(400).json({ error: 'Valid title, category, description, price (>= ₹100), and stock required.' });
    return;
  }

  const chosenImg =
    typeof imageUrl === 'string' && isSafeMediaUrl(imageUrl)
      ? imageUrl.trim()
      : '/src/assets/images/product_chronograph_watch_1797172975888.jpg';

  const sellerRow =
    (db.prepare("SELECT id FROM users WHERE id = 'USR-CURATOR-01'").get() as { id: string } | undefined) ||
    (db.prepare("SELECT id FROM users WHERE role = 'seller' LIMIT 1").get() as { id: string } | undefined) ||
    { id: req.user!.id };

  const id = `PRD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO products (id, seller_id, title, category, description, price_inr, stock, image_url, is_resale, condition_grade, status, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
  `).run(
    id,
    sellerRow.id,
    title.trim(),
    category.trim(),
    description.trim(),
    Math.round(numericPrice * 100) / 100,
    numericStock,
    chosenImg,
    typeof conditionGrade === 'string' && conditionGrade.trim() ? conditionGrade.trim() : 'Brand New',
    numericStock > 0 ? 'active' : 'sold_out',
    now
  );

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_PRODUCT_CREATED',
    targetType: 'product',
    targetId: id,
    ipAddress: getClientIp(req),
  });

  res.status(201).json({ ok: true, id });
});

app.patch('/api/admin/products/:id', requireAdmin, (req: AuthedRequest, res) => {
  const { title, category, description, status, priceInr, stock, conditionGrade, imageUrl } = req.body ?? {};
  const product = db.prepare('SELECT * FROM products WHERE id = ?').get(req.params.id) as
    | Record<string, unknown>
    | undefined;
  if (!product) {
    res.status(404).json({ error: 'Product not found.' });
    return;
  }

  if (typeof imageUrl === 'string' && imageUrl.trim() && !isSafeMediaUrl(imageUrl)) {
    res.status(400).json({ error: 'Invalid product image URL.' });
    return;
  }

  const nextTitle = typeof title === 'string' && title.trim() ? title.trim() : String(product.title);
  const nextCategory = typeof category === 'string' && category.trim() ? category.trim() : String(product.category);
  const nextDesc = typeof description === 'string' && description.trim() ? description.trim() : String(product.description);
  const nextGrade = typeof conditionGrade === 'string' && conditionGrade.trim() ? conditionGrade.trim() : String(product.condition_grade);
  const nextStatus = ['active', 'paused', 'sold_out'].includes(status) ? status : String(product.status);
  const nextPrice = Number.isFinite(Number(priceInr)) && Number(priceInr) >= 100 ? Number(priceInr) : Number(product.price_inr);
  const nextStock = Number.isFinite(Number(stock)) && Number(stock) >= 0 ? Math.floor(Number(stock)) : Number(product.stock);
  const nextImg =
    typeof imageUrl === 'string' && imageUrl.trim() && isSafeMediaUrl(imageUrl)
      ? imageUrl.trim()
      : String(product.image_url);

  db.prepare(`
    UPDATE products
    SET title = ?, category = ?, description = ?, condition_grade = ?, status = ?, price_inr = ?, stock = ?, image_url = ?
    WHERE id = ?
  `).run(nextTitle, nextCategory, nextDesc, nextGrade, nextStatus, nextPrice, nextStock, nextImg, req.params.id);

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_PRODUCT_UPDATED',
    targetType: 'product',
    targetId: req.params.id,
    ipAddress: getClientIp(req),
  });

  res.json({ ok: true });
});

app.delete('/api/admin/products/:id', requireAdmin, (req: AuthedRequest, res) => {
  const product = db.prepare('SELECT id FROM products WHERE id = ?').get(req.params.id);
  if (!product) {
    res.status(404).json({ error: 'Product not found.' });
    return;
  }

  const orderRef = db.prepare('SELECT COUNT(*) as c FROM orders WHERE product_id = ?').get(req.params.id) as {
    c: number;
  };
  if (orderRef.c > 0) {
    db.prepare("UPDATE products SET status = 'paused' WHERE id = ?").run(req.params.id);
    createAuditLog({
      actorUserId: req.user!.id,
      actorRole: req.user!.role,
      action: 'ADMIN_PRODUCT_ARCHIVED',
      targetType: 'product',
      targetId: req.params.id,
      ipAddress: getClientIp(req),
    });
    res.json({ ok: true, archived: true });
    return;
  }

  db.prepare('DELETE FROM products WHERE id = ?').run(req.params.id);
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_PRODUCT_DELETED',
    targetType: 'product',
    targetId: req.params.id,
    ipAddress: getClientIp(req),
  });
  res.json({ ok: true, deleted: true });
});

// 5. Order Management
app.patch('/api/admin/orders/:id', requireAdmin, (req: AuthedRequest, res) => {
  const { orderStatus, trackingCode } = req.body ?? {};
  const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(req.params.id) as
    | Record<string, unknown>
    | undefined;
  if (!order) {
    res.status(404).json({ error: 'Order not found.' });
    return;
  }

  const allowed = ['paid', 'processing', 'shipped', 'delivered', 'cancelled'];
  const nextStatus = allowed.includes(orderStatus) ? orderStatus : String(order.order_status);
  const nextTrack = typeof trackingCode === 'string' && trackingCode.trim() ? trackingCode.trim() : String(order.tracking_code);
  const now = new Date().toISOString();

  db.prepare('UPDATE orders SET order_status = ?, tracking_code = ?, updated_at = ? WHERE id = ?').run(
    nextStatus,
    nextTrack,
    now,
    req.params.id
  );

  createNotification(
    String(order.buyer_id),
    `Order ${String(order.id)} Update`,
    `Order status is now ${nextStatus.toUpperCase()}. Tracking: ${nextTrack}`,
    'order'
  );
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_ORDER_UPDATED',
    targetType: 'order',
    targetId: req.params.id,
    ipAddress: getClientIp(req),
    metadata: { nextStatus, nextTrack },
  });

  res.json({ ok: true });
});

// 6. Website & Compliance Gate Settings
app.post('/api/admin/website/settings', requireAdmin, (req: AuthedRequest, res) => {
  const { siteName, siteTagline, supportEmail, maintenanceMode, marketplaceEnabled } = req.body ?? {};
  if (typeof siteName === 'string' && siteName.trim()) {
    setSetting('site_name', siteName.trim());
  }
  if (typeof siteTagline === 'string' && siteTagline.trim()) {
    setSetting('site_tagline', siteTagline.trim());
  }
  if (typeof supportEmail === 'string' && supportEmail.includes('@')) {
    setSetting('support_email', supportEmail.trim());
  }
  if (typeof maintenanceMode === 'boolean') {
    setSetting('maintenance_mode', maintenanceMode ? '1' : '0');
  }
  if (typeof marketplaceEnabled === 'boolean') {
    setSetting('marketplace_enabled', marketplaceEnabled ? '1' : '0');
  }

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_WEBSITE_SETTINGS_UPDATED',
    targetType: 'system_config',
    targetId: 'website_settings',
    ipAddress: getClientIp(req),
    metadata: getWebsiteSettings() as unknown as Record<string, unknown>,
  });
  res.json({ ok: true, websiteSettings: getWebsiteSettings() });
});

app.post('/api/admin/compliance/gates', requireAdmin, (req: AuthedRequest, res) => {
  const { paymentProviderVerified, paymentProviderName, legalComplianceVerified, legalComplianceRef } =
    req.body ?? {};

  if (typeof paymentProviderVerified === 'boolean') {
    if (paymentProviderVerified && (typeof paymentProviderName !== 'string' || paymentProviderName.trim().length < 4)) {
      res.status(400).json({ error: 'Provide verified payment provider name/merchant ID.' });
      return;
    }
    setSetting('payment_provider_verified', paymentProviderVerified ? '1' : '0');
    if (typeof paymentProviderName === 'string' && paymentProviderName.trim()) {
      setSetting('payment_provider_name', paymentProviderName.trim());
    }
  }

  if (typeof legalComplianceVerified === 'boolean') {
    if (legalComplianceVerified && (typeof legalComplianceRef !== 'string' || legalComplianceRef.trim().length < 5)) {
      res.status(400).json({ error: 'Provide legal compliance authorization reference.' });
      return;
    }
    setSetting('legal_compliance_verified', legalComplianceVerified ? '1' : '0');
    if (typeof legalComplianceRef === 'string') {
      setSetting('legal_compliance_ref', legalComplianceRef.trim());
    }
  }

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_COMPLIANCE_GATES_UPDATED',
    targetType: 'system_config',
    targetId: 'compliance_gates',
    ipAddress: getClientIp(req),
    metadata: getComplianceGates() as unknown as Record<string, unknown>,
  });

  res.json({ ok: true, complianceGates: getComplianceGates() });
});

function loadEncryptedMerchantBanks(): Array<{
  id: string;
  bankName: string;
  accountHolder: string;
  accountNumber: string;
  masked: string;
  ifscCode: string;
  verified: boolean;
  isPrimary: boolean;
  createdAt: string;
}> {
  const encList = getSetting('merchant_bank_accounts_enc', '');
  if (encList) {
    try {
      const parsed = JSON.parse(decryptSensitive(encList) || '[]');
      if (Array.isArray(parsed)) return parsed;
    } catch {
      // ignore
    }
  }
  const singleEnc = getSetting('merchant_bank_account_enc', '');
  const singleMasked = getSetting('merchant_bank_masked', '');
  if (singleEnc && singleMasked) {
    try {
      const parsed = JSON.parse(decryptSensitive(singleEnc) || '{}') as Record<string, string>;
      return [
        {
          id: 'MBANK-PRIMARY',
          bankName: String(parsed.bankName || 'Primary Bank'),
          accountHolder: String(parsed.accountHolder || 'Proprietor'),
          accountNumber: String(parsed.accountNumber || ''),
          masked: singleMasked,
          ifscCode: String(parsed.ifscCode || getSetting('merchant_bank_ifsc', '')),
          verified: getSetting('merchant_bank_verified', '0') === '1',
          isPrimary: true,
          createdAt: new Date().toISOString(),
        },
      ];
    } catch {
      // ignore
    }
  }
  return [];
}

function saveEncryptedMerchantBanks(
  list: Array<{
    id: string;
    bankName: string;
    accountHolder: string;
    accountNumber: string;
    masked: string;
    ifscCode: string;
    verified: boolean;
    isPrimary: boolean;
    createdAt: string;
  }>
): void {
  setSetting('merchant_bank_accounts_enc', encryptSensitive(JSON.stringify(list)));
  const primary = list.find((b) => b.isPrimary) || list[0];
  if (primary) {
    setSetting(
      'merchant_bank_account_enc',
      encryptSensitive(
        JSON.stringify({
          bankName: primary.bankName,
          accountHolder: primary.accountHolder,
          accountNumber: primary.accountNumber,
          ifscCode: primary.ifscCode,
        })
      )
    );
    setSetting('merchant_bank_masked', primary.masked);
    setSetting('merchant_bank_ifsc', primary.ifscCode);
    setSetting('merchant_bank_verified', primary.verified ? '1' : '0');
  } else {
    setSetting('merchant_bank_account_enc', '');
    setSetting('merchant_bank_masked', '');
    setSetting('merchant_bank_ifsc', '');
    setSetting('merchant_bank_verified', '0');
  }
}

app.post('/api/admin/merchant-bank', requireAdmin, (req: AuthedRequest, res) => {
  if (req.user!.role !== 'super_admin') {
    res.status(403).json({ error: 'Only root Super Admin can configure destination settlement bank details.' });
    return;
  }

  const { bankName, accountHolder, accountNumber, ifscCode, markOwnershipVerified } = req.body ?? {};
  if (
    typeof bankName !== 'string' ||
    bankName.trim().length < 2 ||
    typeof accountHolder !== 'string' ||
    accountHolder.trim().length < 2 ||
    typeof accountNumber !== 'string' ||
    !isValidBankAccountNumber(accountNumber) ||
    typeof ifscCode !== 'string' ||
    !isValidIfsc(ifscCode)
  ) {
    res.status(400).json({ error: 'Valid bank name, account holder, 8–20 digit account number, and valid IFSC (e.g. HDFC0000240) required.' });
    return;
  }

  const cleanAcc = accountNumber.replace(/\s+/g, '');
  const cleanIfsc = ifscCode.trim().toUpperCase();
  const masked = `${bankName.trim()} ••••${cleanAcc.slice(-4)} (${accountHolder.trim()})`;
  const now = new Date().toISOString();

  const existing = loadEncryptedMerchantBanks().map((b) => ({ ...b, isPrimary: false }));
  const matchedIdx = existing.findIndex(
    (b) => b.accountNumber === cleanAcc && b.ifscCode === cleanIfsc
  );
  const verifiedFlag =
    typeof markOwnershipVerified === 'boolean'
      ? markOwnershipVerified
      : matchedIdx >= 0
        ? existing[matchedIdx].verified
        : false;

  const nextEntry = {
    id: matchedIdx >= 0 ? existing[matchedIdx].id : `MBANK-${crypto.randomUUID().slice(0, 6).toUpperCase()}`,
    bankName: bankName.trim(),
    accountHolder: accountHolder.trim(),
    accountNumber: cleanAcc,
    masked,
    ifscCode: cleanIfsc,
    verified: verifiedFlag,
    isPrimary: true,
    createdAt: matchedIdx >= 0 ? existing[matchedIdx].createdAt : now,
  };
  if (matchedIdx >= 0) {
    existing[matchedIdx] = nextEntry;
  } else {
    existing.unshift(nextEntry);
  }
  saveEncryptedMerchantBanks(existing);

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_MERCHANT_BANK_UPDATED',
    targetType: 'merchant_bank',
    targetId: masked,
    ipAddress: getClientIp(req),
    metadata: { ifsc: cleanIfsc, ownershipVerified: verifiedFlag },
  });

  res.json({ ok: true, bankId: nextEntry.id, settlementPool: getSettlementPoolSummary() });
});

app.post('/api/admin/merchant-banks', requireAdmin, (req: AuthedRequest, res) => {
  if (req.user!.role !== 'super_admin') {
    res.status(403).json({ error: 'Only root Super Admin can manage proprietor destination bank accounts.' });
    return;
  }
  const { bankName, accountHolder, accountNumber, ifscCode, markOwnershipVerified, setAsPrimary } =
    req.body ?? {};
  if (
    typeof bankName !== 'string' ||
    bankName.trim().length < 2 ||
    typeof accountHolder !== 'string' ||
    accountHolder.trim().length < 2 ||
    typeof accountNumber !== 'string' ||
    !isValidBankAccountNumber(accountNumber) ||
    typeof ifscCode !== 'string' ||
    !isValidIfsc(ifscCode)
  ) {
    res.status(400).json({
      error: 'Valid bank name, account holder, 8–20 digit account number, and valid IFSC (e.g. HDFC0000240) required.',
    });
    return;
  }

  const cleanAcc = accountNumber.replace(/\s+/g, '');
  const cleanIfsc = ifscCode.trim().toUpperCase();
  const masked = `${bankName.trim()} ••••${cleanAcc.slice(-4)} (${accountHolder.trim()})`;
  const list = loadEncryptedMerchantBanks();
  const makePrimary = setAsPrimary === true || list.length === 0;
  const updated = makePrimary ? list.map((b) => ({ ...b, isPrimary: false })) : [...list];
  const entry = {
    id: `MBANK-${crypto.randomUUID().slice(0, 6).toUpperCase()}`,
    bankName: bankName.trim(),
    accountHolder: accountHolder.trim(),
    accountNumber: cleanAcc,
    masked,
    ifscCode: cleanIfsc,
    verified: Boolean(markOwnershipVerified),
    isPrimary: makePrimary,
    createdAt: new Date().toISOString(),
  };
  updated.push(entry);
  saveEncryptedMerchantBanks(updated);

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_MERCHANT_BANK_ADDED',
    targetType: 'merchant_bank',
    targetId: entry.id,
    ipAddress: getClientIp(req),
    metadata: { masked, ifsc: cleanIfsc, verified: entry.verified },
  });

  res.status(201).json({ ok: true, bankId: entry.id, settlementPool: getSettlementPoolSummary() });
});

app.patch('/api/admin/merchant-banks/:id', requireAdmin, (req: AuthedRequest, res) => {
  if (req.user!.role !== 'super_admin') {
    res.status(403).json({ error: 'Only root Super Admin can update proprietor destination bank accounts.' });
    return;
  }
  const list = loadEncryptedMerchantBanks();
  const idx = list.findIndex((b) => b.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: 'Proprietor destination bank account not found.' });
    return;
  }
  const { verified, setAsPrimary } = req.body ?? {};
  const nextList = list.map((b, i) => {
    const nextPrimary = setAsPrimary === true ? i === idx : b.isPrimary;
    const nextVerified = i === idx && typeof verified === 'boolean' ? verified : b.verified;
    return { ...b, isPrimary: nextPrimary, verified: nextVerified };
  });
  saveEncryptedMerchantBanks(nextList);

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_MERCHANT_BANK_PATCHED',
    targetType: 'merchant_bank',
    targetId: req.params.id,
    ipAddress: getClientIp(req),
    metadata: { verified: nextList[idx].verified, isPrimary: nextList[idx].isPrimary },
  });

  res.json({ ok: true, settlementPool: getSettlementPoolSummary() });
});

app.delete('/api/admin/merchant-banks/:id', requireAdmin, (req: AuthedRequest, res) => {
  if (req.user!.role !== 'super_admin') {
    res.status(403).json({ error: 'Only root Super Admin can delete proprietor destination bank accounts.' });
    return;
  }
  const list = loadEncryptedMerchantBanks();
  const next = list.filter((b) => b.id !== req.params.id);
  if (next.length === list.length) {
    res.status(404).json({ error: 'Proprietor destination bank account not found.' });
    return;
  }
  if (next.length > 0 && !next.some((b) => b.isPrimary)) {
    next[0].isPrimary = true;
  }
  saveEncryptedMerchantBanks(next);

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_MERCHANT_BANK_DELETED',
    targetType: 'merchant_bank',
    targetId: req.params.id,
    ipAddress: getClientIp(req),
  });

  res.json({ ok: true, settlementPool: getSettlementPoolSummary() });
});

app.post('/api/admin/merchant-settlement/transfer', requireAdmin, (req: AuthedRequest, res) => {
  if (req.user!.role !== 'super_admin') {
    res.status(403).json({ error: 'Only root Super Admin can initiate merchant bank transfers.' });
    return;
  }

  const gates = getComplianceGates();
  const pool = getSettlementPoolSummary();
  const merchantBankId = typeof req.body?.merchantBankId === 'string' ? req.body.merchantBankId.trim() : '';
  const bankAccounts = getMerchantBankAccounts();
  const selectedBank = merchantBankId
    ? bankAccounts.find((b) => b.id === merchantBankId)
    : bankAccounts.find((b) => b.isPrimary) || bankAccounts[0];

  const targetMasked = selectedBank ? selectedBank.masked : pool.merchantBankMasked;
  const targetIfsc = selectedBank ? selectedBank.ifscCode : pool.merchantBankIfsc;
  const targetVerified = selectedBank ? selectedBank.verified : pool.merchantBankVerified;

  const missing: string[] = [];

  if (!gates.paymentProviderVerified) {
    missing.push('Live payment provider settlement credentials are not verified.');
  }
  if (!gates.legalComplianceVerified) {
    missing.push('Legal and regulatory compliance verification is pending.');
  }
  if (merchantBankId && !selectedBank) {
    missing.push('Selected destination bank account does not exist.');
  } else if (!targetVerified || !targetMasked) {
    missing.push('Authorized destination bank account ownership is not verified.');
  }

  if (missing.length > 0) {
    createAuditLog({
      actorUserId: req.user!.id,
      actorRole: req.user!.role,
      action: 'MERCHANT_SETTLEMENT_BLOCKED_COMPLIANCE',
      targetType: 'merchant_settlement',
      targetId: req.user!.id,
      ipAddress: getClientIp(req),
      riskFlag: 'elevated',
      metadata: { missing, merchantBankId: merchantBankId || undefined },
    });
    res.status(403).json({
      error: 'Bank transfer settlement disabled until payment provider, legal requirements, and bank account ownership are verified.',
      missingRequirements: missing,
    });
    return;
  }

  const amountInr = Number(req.body?.amountInr);
  const note = typeof req.body?.note === 'string' ? req.body.note.trim() : 'Authorized Escrow Collection Settlement';
  if (!Number.isFinite(amountInr) || amountInr < 100) {
    res.status(400).json({ error: 'Minimum merchant bank transfer amount is ₹100.' });
    return;
  }
  if (amountInr > pool.availablePoolInr) {
    res.status(400).json({ error: `Requested transfer exceeds available collected escrow pool (₹${pool.availablePoolInr.toLocaleString('en-IN')}).` });
    return;
  }

  const settlementId = `STL-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  const txId = `ZNT-TX-STL-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;
  const now = new Date().toISOString();
  const rounded = Math.round(amountInr * 100) / 100;

  db.transaction(() => {
    db.prepare(`
      INSERT INTO merchant_settlements (
        id, admin_user_id, amount_inr, destination_bank_masked, destination_ifsc,
        provider_ref, legal_ref, status, note, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'settled', ?, ?, ?)
    `).run(
      settlementId,
      req.user!.id,
      rounded,
      targetMasked,
      targetIfsc,
      gates.paymentProviderName,
      gates.legalComplianceRef,
      note,
      now,
      now
    );

    db.prepare(`
      INSERT INTO transactions (
        id, idempotency_key, user_id, reference_type, reference_id, amount_inr, currency,
        gateway_provider, gateway_order_id, payment_method, status, reconciled, reconciled_at, created_at, updated_at
      ) VALUES (?, ?, ?, 'bank_transfer', ?, ?, 'INR', ?, ?, 'merchant_settlement', 'captured', 1, ?, ?, ?)
    `).run(txId, `stl-${settlementId}`, req.user!.id, settlementId, rounded, gates.paymentProviderName, settlementId, now, now, now);

    db.prepare(`
      INSERT INTO ledger_entries (id, transaction_id, user_id, entry_type, account_bucket, amount_inr, description, reconciliation_status, created_at)
      VALUES (?, ?, ?, 'debit', 'bank_transfer_settlement', ?, ?, 'reconciled', ?)
    `).run(
      `LED-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
      txId,
      req.user!.id,
      rounded,
      `Merchant escrow settlement ${settlementId} to ${targetMasked}`,
      now
    );
  })();

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'MERCHANT_SETTLEMENT_EXECUTED',
    targetType: 'merchant_settlement',
    targetId: settlementId,
    ipAddress: getClientIp(req),
    metadata: { amountInr: rounded, destination: targetMasked, merchantBankId: selectedBank?.id || 'primary' },
  });

  const settlementRow = db.prepare('SELECT * FROM merchant_settlements WHERE id = ?').get(settlementId);
  res.status(201).json({
    ok: true,
    settlementId,
    destinationBankMasked: targetMasked,
    destinationIfsc: targetIfsc,
    settlement: settlementRow,
    settlementPool: getSettlementPoolSummary(),
  });
});

// 8 & 9 & 10. Security Settings, TOTP 2FA Rotation, Session Revocation
app.post('/api/admin/security/settings', requireAdmin, (req: AuthedRequest, res) => {
  const { forceHttps, sessionTtlHours, adminMaxFailedAttempts, adminLockoutMinutes } = req.body ?? {};
  if (typeof forceHttps === 'boolean') {
    setSetting('force_https', forceHttps ? '1' : '0');
  }
  if (Number.isFinite(Number(sessionTtlHours)) && Number(sessionTtlHours) >= 1 && Number(sessionTtlHours) <= 720) {
    setSetting('session_ttl_hours', String(Math.floor(Number(sessionTtlHours))));
  }
  if (Number.isFinite(Number(adminMaxFailedAttempts)) && Number(adminMaxFailedAttempts) >= 3 && Number(adminMaxFailedAttempts) <= 20) {
    setSetting('admin_max_failed_attempts', String(Math.floor(Number(adminMaxFailedAttempts))));
  }
  if (Number.isFinite(Number(adminLockoutMinutes)) && Number(adminLockoutMinutes) >= 1 && Number(adminLockoutMinutes) <= 180) {
    setSetting('admin_lockout_minutes', String(Math.floor(Number(adminLockoutMinutes))));
  }

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_SECURITY_SETTINGS_UPDATED',
    targetType: 'system_config',
    targetId: 'security_settings',
    ipAddress: getClientIp(req),
    metadata: getSecuritySettings() as unknown as Record<string, unknown>,
  });
  res.json({ ok: true, securitySettings: getSecuritySettings() });
});

app.post('/api/admin/security/totp/setup', requireAdmin, (req: AuthedRequest, res) => {
  const pendingSecret = generateTotpSecret();
  setSetting('admin_totp_pending_enc', encryptSensitive(pendingSecret));
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_TOTP_ROTATION_INITIATED',
    targetType: 'admin_auth',
    targetId: req.user!.id,
    ipAddress: getClientIp(req),
  });
  res.json({
    totpBase32: pendingSecret,
    otpauthUrl: buildTotpUri(pendingSecret, req.user!.email, 'ZENTRADO Vault'),
  });
});

app.post('/api/admin/security/totp/confirm', requireAdmin, (req: AuthedRequest, res) => {
  const { code } = req.body ?? {};
  const encPending = getSetting('admin_totp_pending_enc', '');
  const pendingBase32 = encPending ? decryptSensitive(encPending) : '';
  if (!pendingBase32 || typeof code !== 'string' || !verifyTotpCode(pendingBase32, code.trim())) {
    res.status(400).json({ error: 'Invalid Authenticator code for pending secret.' });
    return;
  }
  setSetting('admin_totp_secret_enc', encryptSensitive(pendingBase32));
  setSetting('admin_totp_pending_enc', '');
  setSetting('admin_totp_enabled', '1');

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_TOTP_ROTATION_CONFIRMED',
    targetType: 'admin_auth',
    targetId: req.user!.id,
    ipAddress: getClientIp(req),
  });
  res.json({ ok: true, totpEnabled: true });
});

app.post('/api/admin/security/revoke-all-sessions', requireAdmin, (req: AuthedRequest, res) => {
  const scope = req.body?.scope === 'admin' ? 'admin' : req.body?.scope === 'user' ? 'user' : 'all';
  if (scope === 'user') {
    db.prepare("DELETE FROM sessions WHERE session_scope = 'user'").run();
  } else if (scope === 'admin') {
    const cookies = parseCookies(req);
    const currentHash = cookies[ADMIN_COOKIE_NAME] ? hashToken(cookies[ADMIN_COOKIE_NAME]) : '';
    db.prepare("DELETE FROM sessions WHERE session_scope = 'admin' AND token_hash != ?").run(currentHash);
  } else {
    const cookies = parseCookies(req);
    const currentHash = cookies[ADMIN_COOKIE_NAME] ? hashToken(cookies[ADMIN_COOKIE_NAME]) : '';
    db.prepare('DELETE FROM sessions WHERE token_hash != ?').run(currentHash);
  }

  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_SESSIONS_REVOKED',
    targetType: 'sessions',
    targetId: scope,
    ipAddress: getClientIp(req),
  });
  res.json({ ok: true, scope });
});

// Transactions, Reconciliation, Bank Transfers, Refunds, Support
app.post('/api/admin/reconcile/:txId', requireAdmin, (req: AuthedRequest, res) => {
  const tx = db.prepare('SELECT * FROM transactions WHERE id = ?').get(req.params.txId) as
    | Record<string, unknown>
    | undefined;
  if (!tx) {
    res.status(404).json({ error: 'Transaction not found.' });
    return;
  }
  const now = new Date().toISOString();
  db.prepare('UPDATE transactions SET reconciled = 1, reconciled_at = ?, updated_at = ? WHERE id = ?').run(
    now,
    now,
    req.params.txId
  );
  db.prepare("UPDATE ledger_entries SET reconciliation_status = 'reconciled' WHERE transaction_id = ?").run(
    req.params.txId
  );
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_TX_RECONCILED',
    targetType: 'transaction',
    targetId: req.params.txId,
    ipAddress: getClientIp(req),
  });
  res.json({ ok: true });
});

app.post('/api/admin/bank-transfers/:id/process', requireAdmin, (req: AuthedRequest, res) => {
  const { decision } = req.body ?? {};
  if (decision !== 'settle' && decision !== 'reject') {
    res.status(400).json({ error: 'Decision must be settle or reject.' });
    return;
  }

  const transfer = db.prepare('SELECT * FROM bank_transfers WHERE id = ?').get(req.params.id) as
    | Record<string, unknown>
    | undefined;
  if (!transfer || transfer.status !== 'pending_approval') {
    res.status(404).json({ error: 'Pending bank transfer request not found.' });
    return;
  }

  const now = new Date().toISOString();
  if (decision === 'reject') {
    db.prepare("UPDATE bank_transfers SET status = 'rejected', approved_by = ?, updated_at = ? WHERE id = ?").run(
      req.user!.id,
      now,
      req.params.id
    );
    createAuditLog({
      actorUserId: req.user!.id,
      actorRole: req.user!.role,
      action: 'ADMIN_BANK_TRANSFER_REJECTED',
      targetType: 'bank_transfer',
      targetId: req.params.id,
      ipAddress: getClientIp(req),
    });
    res.json({ ok: true, status: 'rejected' });
    return;
  }

  const gates = getComplianceGates();
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(String(transfer.user_id)) as
    | AuthenticatedUser
    | undefined;

  if (
    !gates.paymentProviderVerified ||
    !gates.legalComplianceVerified ||
    !user ||
    user.kyc_status !== 'verified' ||
    !user.account_ownership_verified
  ) {
    res.status(403).json({
      error: 'Cannot settle bank transfer: provider, legal compliance, or account ownership verification missing.',
    });
    return;
  }

  try {
    db.transaction(() => {
      const amount = Number(transfer.amount_inr);
      const upd = db
        .prepare('UPDATE users SET wallet_balance_inr = wallet_balance_inr - ?, updated_at = ? WHERE id = ? AND wallet_balance_inr >= ?')
        .run(amount, now, user.id, amount);
      if (upd.changes === 0) {
        throw new Error('Insufficient verified balance for bank transfer settlement.');
      }
      db.prepare("UPDATE bank_transfers SET status = 'settled', approved_by = ?, updated_at = ? WHERE id = ?").run(
        req.user!.id,
        now,
        req.params.id
      );
      const txId = `ZNT-TX-BNK-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;
      db.prepare(`
        INSERT INTO transactions (id, idempotency_key, user_id, reference_type, reference_id, amount_inr, currency, gateway_provider, gateway_order_id, payment_method, status, reconciled, reconciled_at, created_at, updated_at)
        VALUES (?, ?, ?, 'bank_transfer', ?, ?, 'INR', ?, ?, 'bank_transfer', 'captured', 1, ?, ?, ?)
      `).run(txId, `bnk-${req.params.id}`, user.id, req.params.id, amount, gates.paymentProviderName, req.params.id, now, now, now);

      db.prepare(`
        INSERT INTO ledger_entries (id, transaction_id, user_id, entry_type, account_bucket, amount_inr, description, reconciliation_status, created_at)
        VALUES (?, ?, ?, 'debit', 'bank_transfer_settlement', ?, ?, 'reconciled', ?)
      `).run(
        `LED-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
        txId,
        user.id,
        amount,
        `Authorized bank transfer ${req.params.id} settled`,
        now
      );
    })();

    createAuditLog({
      actorUserId: req.user!.id,
      actorRole: req.user!.role,
      action: 'ADMIN_BANK_TRANSFER_SETTLED',
      targetType: 'bank_transfer',
      targetId: req.params.id,
      ipAddress: getClientIp(req),
    });

    res.json({ ok: true, status: 'settled' });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Settlement failed' });
  }
});

app.post('/api/admin/refunds/:id/process', requireAdmin, async (req: AuthedRequest, res) => {
  const { decision } = req.body ?? {};
  if (decision !== 'approve' && decision !== 'reject') {
    res.status(400).json({ error: 'Decision must be approve or reject.' });
    return;
  }

  const refund = db.prepare('SELECT * FROM refunds WHERE id = ?').get(req.params.id) as
    | Record<string, unknown>
    | undefined;
  if (!refund) {
    res.status(404).json({ error: 'Refund record not found.' });
    return;
  }
  if (refund.status === 'processed' || refund.status === 'rejected') {
    res.status(409).json({ error: `Refund already ${String(refund.status)}.` });
    return;
  }

  const now = new Date().toISOString();

  if (decision === 'reject') {
    db.prepare("UPDATE refunds SET status = 'rejected', processed_by = ?, updated_at = ? WHERE id = ?").run(
      req.user!.id,
      now,
      req.params.id
    );
    createNotification(
      String(refund.user_id),
      `Refund ${String(refund.id)} Rejected`,
      'Compliance review declined the refund request.',
      'refund'
    );
    createAuditLog({
      actorUserId: req.user!.id,
      actorRole: req.user!.role,
      action: 'ADMIN_REFUND_REJECTED',
      targetType: 'refund',
      targetId: String(refund.id),
      ipAddress: getClientIp(req),
    });
    res.json({ ok: true, status: 'rejected' });
    return;
  }

  // If the original capture happened through live Razorpay, initiate the real Razorpay Refund API first
  const origTx = db.prepare('SELECT * FROM transactions WHERE id = ?').get(String(refund.transaction_id)) as
    | Record<string, unknown>
    | undefined;
  let gatewayRefundRef = '';
  if (origTx && origTx.gateway_provider === 'razorpay' && origTx.gateway_payment_id) {
    const rpRefund = await createRazorpayRefund({
      gatewayPaymentId: String(origTx.gateway_payment_id),
      amountInr: Number(refund.amount_inr),
      notes: { refundId: String(refund.id), approvedBy: req.user!.id },
    });
    if (!rpRefund.ok) {
      res.status(502).json({ error: rpRefund.error || 'Razorpay refund initiation failed.' });
      return;
    }
    gatewayRefundRef = rpRefund.refundId || '';
  }

  const processRefund = db.transaction(() => {
    db.prepare("UPDATE refunds SET status = 'processed', processed_by = ?, updated_at = ? WHERE id = ?").run(
      req.user!.id,
      now,
      req.params.id
    );
    db.prepare("UPDATE transactions SET status = 'refunded', updated_at = ? WHERE id = ?").run(
      now,
      String(refund.transaction_id)
    );

    if (refund.reference_type === 'order') {
      const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(String(refund.reference_id)) as
        | Record<string, unknown>
        | undefined;
      if (order) {
        db.prepare("UPDATE orders SET order_status = 'refunded', updated_at = ? WHERE id = ?").run(
          now,
          String(order.id)
        );
        db.prepare("UPDATE products SET stock = stock + ?, status = 'active' WHERE id = ?").run(
          Number(order.quantity),
          String(order.product_id)
        );
      }
    } else {
      db.prepare("UPDATE plan_subscriptions SET payment_status = 'refunded' WHERE id = ?").run(
        String(refund.reference_id)
      );
    }

    db.prepare(`
      INSERT INTO ledger_entries (id, transaction_id, user_id, entry_type, account_bucket, amount_inr, description, reconciliation_status, created_at)
      VALUES (?, ?, ?, 'debit', 'refund_reserve', ?, ?, 'reconciled', ?)
    `).run(
      `LED-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
      String(refund.transaction_id),
      String(refund.user_id),
      Number(refund.amount_inr),
      `Processed refund ${String(refund.id)} for ${String(refund.reference_type)} ${String(refund.reference_id)}${gatewayRefundRef ? ` [Razorpay: ${gatewayRefundRef}]` : ''}`,
      now
    );

    db.prepare('UPDATE users SET wallet_balance_inr = wallet_balance_inr + ?, updated_at = ? WHERE id = ?').run(
      Number(refund.amount_inr),
      now,
      String(refund.user_id)
    );
  });

  processRefund();

  createNotification(
    String(refund.user_id),
    `Refund ${String(refund.id)} Processed`,
    `₹${Number(refund.amount_inr).toLocaleString('en-IN')} credited to your verified balance and posted to the automated ledger.${gatewayRefundRef ? ` Gateway Refund ID: ${gatewayRefundRef}.` : ''}`,
    'refund'
  );
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_REFUND_PROCESSED',
    targetType: 'refund',
    targetId: String(refund.id),
    ipAddress: getClientIp(req),
    metadata: { gatewayRefundRef },
  });

  res.json({ ok: true, status: 'processed', gatewayRefundRef: gatewayRefundRef || undefined });
});

app.patch('/api/admin/upgrades/:id', requireAdmin, (req: AuthedRequest, res) => {
  const { status } = req.body ?? {};
  const upg = db.prepare('SELECT * FROM plan_upgrades WHERE id = ?').get(req.params.id) as
    | Record<string, unknown>
    | undefined;
  if (!upg) {
    res.status(404).json({ error: 'Upgrade record not found.' });
    return;
  }
  if (upg.status !== 'pending_payment') {
    res.status(409).json({ error: `Cannot modify upgrade in status ${String(upg.status)}.` });
    return;
  }
  if (status !== 'cancelled') {
    res.status(400).json({ error: 'Only cancelling pending upgrades is permitted.' });
    return;
  }

  const now = new Date().toISOString();
  db.prepare("UPDATE plan_upgrades SET status = 'cancelled', updated_at = ? WHERE id = ?").run(now, req.params.id);
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_UPGRADE_CANCELLED',
    targetType: 'plan_upgrade',
    targetId: req.params.id,
    ipAddress: getClientIp(req),
  });
  res.json({ ok: true, status: 'cancelled' });
});

app.post('/api/admin/withdrawals/:id/process', requireAdmin, async (req: AuthedRequest, res) => {
  const { decision, adminNote, rejectionReason, utr } = req.body ?? {};
  if (decision !== 'pending' && decision !== 'approve' && decision !== 'reject' && decision !== 'settle') {
    res.status(400).json({ error: 'Decision must be pending, approve, reject, or settle.' });
    return;
  }

  const wr = db.prepare('SELECT * FROM withdrawal_requests WHERE id = ?').get(req.params.id) as
    | Record<string, unknown>
    | undefined;
  if (!wr) {
    res.status(404).json({ error: 'Withdrawal request not found.' });
    return;
  }
  if (wr.status === 'settled' || wr.status === 'rejected' || wr.status === 'payout_pending') {
    res.status(409).json({ error: `Withdrawal request already ${String(wr.status)}.` });
    return;
  }

  const now = new Date().toISOString();
  const note = typeof adminNote === 'string' ? adminNote.trim() : String(wr.admin_note || '');
  const rejNote = typeof rejectionReason === 'string' ? rejectionReason.trim() : '';
  const requestType = String(wr.request_type || 'wallet');
  const subscriptionId = String(wr.subscription_id || '');
  const isPlanWithdrawal = (requestType === 'plan_maturity' || requestType === 'early_withdrawal') && Boolean(subscriptionId);

  if (decision === 'reject') {
    const finalReason = rejNote || note || 'Declined after compliance review.';
    db.transaction(() => {
      db.prepare(
        "UPDATE withdrawal_requests SET status = 'rejected', rejection_reason = ?, admin_note = ?, processed_by = ?, updated_at = ? WHERE id = ?"
      ).run(finalReason, note || finalReason, req.user!.id, now, req.params.id);
      if (isPlanWithdrawal) {
        db.prepare("UPDATE plan_subscriptions SET withdrawal_status = 'rejected' WHERE id = ?").run(subscriptionId);
      }
    })();
    createNotification(
      String(wr.user_id),
      `Withdrawal ${String(wr.id)} Rejected`,
      finalReason,
      'payout'
    );
    createAuditLog({
      actorUserId: req.user!.id,
      actorRole: req.user!.role,
      action: 'ADMIN_WITHDRAWAL_REJECTED',
      targetType: 'withdrawal_request',
      targetId: req.params.id,
      ipAddress: getClientIp(req),
      metadata: { requestType, subscriptionId, note: finalReason },
    });
    res.json({ ok: true, status: 'rejected' });
    return;
  }

  if (decision === 'pending') {
    db.transaction(() => {
      db.prepare(
        "UPDATE withdrawal_requests SET status = 'pending', admin_note = ?, processed_by = ?, updated_at = ? WHERE id = ?"
      ).run(note || 'Marked pending additional compliance / reconciliation check.', req.user!.id, now, req.params.id);
      if (isPlanWithdrawal) {
        db.prepare("UPDATE plan_subscriptions SET withdrawal_status = 'pending' WHERE id = ?").run(subscriptionId);
      }
    })();
    createNotification(
      String(wr.user_id),
      `Withdrawal ${String(wr.id)} Pending Review`,
      note || 'Your withdrawal request is currently pending verification by ZENTRADO Compliance.',
      'payout'
    );
    createAuditLog({
      actorUserId: req.user!.id,
      actorRole: req.user!.role,
      action: 'ADMIN_WITHDRAWAL_MARKED_PENDING',
      targetType: 'withdrawal_request',
      targetId: req.params.id,
      ipAddress: getClientIp(req),
      metadata: { requestType, subscriptionId, note },
    });
    res.json({ ok: true, status: 'pending' });
    return;
  }

  if (decision === 'approve') {
    db.transaction(() => {
      db.prepare(
        "UPDATE withdrawal_requests SET status = 'approved', admin_note = ?, processed_by = ?, updated_at = ? WHERE id = ?"
      ).run(note || 'Approved pending verified bank settlement.', req.user!.id, now, req.params.id);
      if (isPlanWithdrawal) {
        db.prepare("UPDATE plan_subscriptions SET withdrawal_status = 'approved' WHERE id = ?").run(subscriptionId);
      }
    })();
    createNotification(
      String(wr.user_id),
      `Withdrawal ${String(wr.id)} Approved`,
      'Your withdrawal review passed administrative approval and awaits bank settlement clearance.',
      'payout'
    );
    createAuditLog({
      actorUserId: req.user!.id,
      actorRole: req.user!.role,
      action: 'ADMIN_WITHDRAWAL_APPROVED',
      targetType: 'withdrawal_request',
      targetId: req.params.id,
      ipAddress: getClientIp(req),
      metadata: { requestType, subscriptionId, note },
    });
    res.json({ ok: true, status: 'approved' });
    return;
  }

  // decision === 'settle': Strictly enforce payment provider + legal compliance + KYC + account ownership
  const gates = getComplianceGates();
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(String(wr.user_id)) as
    | AuthenticatedUser
    | undefined;

  const linkedBank = wr.bank_account_id
    ? (db.prepare('SELECT * FROM bank_accounts WHERE id = ? AND user_id = ?').get(String(wr.bank_account_id), String(wr.user_id)) as
        | Record<string, unknown>
        | undefined)
    : undefined;

  const ownershipOk = Boolean(user?.account_ownership_verified) || linkedBank?.verification_status === 'verified';
  const linkedBankBlocked = Boolean(wr.bank_account_id && (!linkedBank || linkedBank.verification_status !== 'verified'));

  if (
    !gates.paymentProviderVerified ||
    !gates.legalComplianceVerified ||
    !user ||
    user.kyc_status !== 'verified' ||
    !ownershipOk ||
    linkedBankBlocked
  ) {
    createAuditLog({
      actorUserId: req.user!.id,
      actorRole: req.user!.role,
      action: 'WITHDRAWAL_SETTLE_BLOCKED_COMPLIANCE',
      targetType: 'withdrawal_request',
      targetId: req.params.id,
      ipAddress: getClientIp(req),
      riskFlag: 'elevated',
    });
    res.status(403).json({
      error: 'Cannot settle withdrawal: live payment provider, legal compliance, verified KYC, and verified bank account ownership are required.',
    });
    return;
  }

  const rpx = getRazorpayXConfig();
  if (!rpx.configured) {
    res.status(503).json({
      error:
        'Live RazorpayX payout credentials are not configured on this server (RAZORPAYX_KEY_ID / RAZORPAYX_KEY_SECRET / RAZORPAYX_ACCOUNT_NUMBER missing). Automated bank payout settlement cannot execute.',
      payoutProviderMode: 'unconfigured',
    });
    return;
  }

  let acctNo = '';
  let ifscCode = '';
  let acctHolder = user.full_name;
  if (linkedBank) {
    acctNo = decryptSensitive(String(linkedBank.encrypted_account_number));
    ifscCode = String(linkedBank.ifsc_code);
    acctHolder = String(linkedBank.account_holder);
  } else if (user.encrypted_payout_details) {
    try {
      const parsed = JSON.parse(decryptSensitive(user.encrypted_payout_details)) as {
        upiOrIban?: string;
        accountLabel?: string;
      };
      acctNo = parsed.upiOrIban || '';
    } catch {
      acctNo = '';
    }
  }
  if (!acctNo || !ifscCode) {
    res.status(400).json({ error: 'Verified bank account with IFSC required for live RazorpayX payout.' });
    return;
  }

  const amount = Number(wr.amount_inr);
  const payoutId = `PAYOUT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  const idempKey = `wdr-${req.params.id}`;

  const existingPayout = db.prepare('SELECT id, status FROM payouts WHERE idempotency_key = ?').get(idempKey) as
    | { id: string; status: string }
    | undefined;
  if (existingPayout && existingPayout.status !== 'failed' && existingPayout.status !== 'reversed') {
    res.status(409).json({ error: `Payout ${existingPayout.id} already initiated (${existingPayout.status}).` });
    return;
  }

  try {
    db.transaction(() => {
      if (isPlanWithdrawal) {
        const subUpd = db
          .prepare(
            "UPDATE plan_subscriptions SET payment_status = 'withdrawn', withdrawal_status = 'approved' WHERE id = ? AND user_id = ? AND payment_status = 'verified' AND funding_source = 'cash_gateway'"
          )
          .run(subscriptionId, user.id);
        if (subUpd.changes === 0) {
          throw new Error('Plan subscription is no longer eligible or already withdrawn.');
        }
      } else {
        const upd = db
          .prepare('UPDATE users SET wallet_balance_inr = wallet_balance_inr - ?, updated_at = ? WHERE id = ? AND wallet_balance_inr >= ?')
          .run(amount, now, user.id, amount);
        if (upd.changes === 0) {
          throw new Error('Insufficient verified balance for withdrawal settlement.');
        }
      }

      db.prepare("UPDATE withdrawal_requests SET status = 'payout_pending', processed_by = ?, updated_at = ? WHERE id = ?").run(
        req.user!.id,
        now,
        req.params.id
      );

      db.prepare(`
        INSERT INTO payouts (id, idempotency_key, reference_type, reference_id, user_id, bank_account_id, amount_inr, provider, status, created_at, updated_at)
        VALUES (?, ?, 'withdrawal', ?, ?, ?, ?, 'razorpayx', 'initiated', ?, ?)
      `).run(
        payoutId,
        idempKey,
        req.params.id,
        user.id,
        linkedBank ? String(linkedBank.id) : null,
        amount,
        now,
        now
      );
    })();

    const restoreLockedSource = () => {
      if (isPlanWithdrawal) {
        db.prepare(
          "UPDATE plan_subscriptions SET payment_status = 'verified', withdrawal_status = 'approved' WHERE id = ?"
        ).run(subscriptionId);
      } else {
        db.prepare('UPDATE users SET wallet_balance_inr = wallet_balance_inr + ?, updated_at = ? WHERE id = ?').run(
          amount,
          now,
          user.id
        );
      }
    };

    const rpxRes = await createRazorpayXPayout({
      idempotencyKey: idempKey,
      amountInr: amount,
      accountHolder: acctHolder,
      accountNumber: acctNo,
      ifscCode,
      referenceId: req.params.id,
    });

    if (!rpxRes.ok || rpxRes.status === 'failed') {
      db.transaction(() => {
        restoreLockedSource();
        db.prepare("UPDATE withdrawal_requests SET status = 'failed', rejection_reason = ?, updated_at = ? WHERE id = ?").run(
          rpxRes.error || 'RazorpayX payout failed',
          now,
          req.params.id
        );
        db.prepare("UPDATE payouts SET status = 'reversed', failure_reason = ?, updated_at = ? WHERE id = ?").run(
          rpxRes.error || 'RazorpayX payout failed',
          now,
          payoutId
        );
      })();
      res.status(502).json({ error: rpxRes.error || 'RazorpayX payout execution failed; funds safely preserved.' });
      return;
    }

    const providerPayoutId = rpxRes.providerPayoutId || '';
    const finalUtr = rpxRes.utr || (typeof utr === 'string' ? utr.trim() : '');
    const finalPayoutStatus: 'processed' | 'pending' = rpxRes.status === 'processed' ? 'processed' : 'pending';
    const finalWrStatus: 'settled' | 'payout_pending' = rpxRes.status === 'processed' ? 'settled' : 'payout_pending';

    const settledAt = new Date().toISOString();
    const candidateTxId =
      typeof wr.tx_id === 'string' && wr.tx_id.trim()
        ? wr.tx_id.trim()
        : `ZNT-TX-WDR-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;
    const existingTxId = db.prepare('SELECT id FROM transactions WHERE id = ?').get(candidateTxId);
    const txId = existingTxId ? `ZNT-TX-WDR-${crypto.randomUUID().slice(0, 6).toUpperCase()}` : candidateTxId;

    db.transaction(() => {
      db.prepare(
        'UPDATE payouts SET provider_payout_id = ?, utr = ?, status = ?, reconciled_at = ?, updated_at = ? WHERE id = ?'
      ).run(
        providerPayoutId || payoutId,
        finalUtr,
        finalPayoutStatus,
        finalPayoutStatus === 'processed' ? settledAt : null,
        settledAt,
        payoutId
      );

      db.prepare(
        'UPDATE withdrawal_requests SET tx_id = ?, status = ?, payout_ref = ?, admin_note = ?, processed_by = ?, updated_at = ? WHERE id = ?'
      ).run(
        txId,
        finalWrStatus,
        finalUtr || providerPayoutId,
        note || 'Settled via RazorpayX',
        req.user!.id,
        settledAt,
        req.params.id
      );

      if (isPlanWithdrawal) {
        db.prepare('UPDATE plan_subscriptions SET withdrawal_status = ? WHERE id = ?').run(
          finalWrStatus === 'settled' ? 'settled' : 'approved',
          subscriptionId
        );
      }

      db.prepare(`
        INSERT INTO transactions (id, idempotency_key, user_id, reference_type, reference_id, amount_inr, currency, gateway_provider, gateway_order_id, gateway_payment_id, payment_method, status, reconciled, reconciled_at, created_at, updated_at)
        VALUES (?, ?, ?, 'bank_transfer', ?, ?, 'INR', 'razorpayx', ?, ?, 'withdrawal_settlement', 'captured', 1, ?, ?, ?)
      `).run(
        txId,
        `tx-${idempKey}`,
        user.id,
        req.params.id,
        amount,
        req.params.id,
        finalUtr || providerPayoutId,
        settledAt,
        settledAt,
        settledAt
      );

      db.prepare(`
        INSERT INTO ledger_entries (id, transaction_id, user_id, entry_type, account_bucket, amount_inr, description, reconciliation_status, created_at)
        VALUES (?, ?, ?, 'debit', 'bank_transfer_settlement', ?, ?, 'reconciled', ?)
      `).run(
        `LED-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
        txId,
        user.id,
        amount,
        `Authorized ${requestType} withdrawal ${req.params.id} settled to ${String(wr.destination_masked)} (UTR: ${finalUtr || 'PENDING'})`,
        settledAt
      );
    })();

    createNotification(
      user.id,
      `Withdrawal ${String(wr.id)} ${finalWrStatus === 'settled' ? 'Settled' : 'Dispatched'}`,
      `₹${amount.toLocaleString('en-IN')} ${finalWrStatus === 'settled' ? 'settled' : 'dispatched'} to ${String(wr.destination_masked)}${finalUtr ? ` (UTR: ${finalUtr})` : ''}.`,
      'payout'
    );
    createAuditLog({
      actorUserId: req.user!.id,
      actorRole: req.user!.role,
      action: 'ADMIN_WITHDRAWAL_SETTLED',
      targetType: 'withdrawal_request',
      targetId: req.params.id,
      ipAddress: getClientIp(req),
      metadata: { txId, requestType, subscriptionId, amountInr: amount, payoutId, utr: finalUtr, status: finalWrStatus },
    });

    res.json({ ok: true, txId, status: finalWrStatus, payoutId, utr: finalUtr });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Settlement failed.' });
  }
});

app.post('/api/webhooks/razorpayx-payout', (req: AuthedRequest, res) => {
  const sig = String(req.headers['x-razorpay-signature'] || '');
  const rawBody = req.rawBody || JSON.stringify(req.body ?? {});
  if (!verifyRazorpayWebhookSignature(rawBody, sig)) {
    res.status(401).json({ error: 'Invalid RazorpayX webhook signature.' });
    return;
  }

  const eventId = String(req.headers['x-razorpay-event-id'] || sha256Hex(rawBody));
  if (db.prepare('SELECT id FROM webhook_events WHERE event_id = ?').get(eventId)) {
    res.json({ received: true, duplicate: true });
    return;
  }

  const body = req.body as Record<string, unknown>;
  const eventType = String(body.event || '');
  const entity = ((body.payload as Record<string, unknown> | undefined)?.payout as
    | { entity?: Record<string, unknown> }
    | undefined)?.entity;
  const providerPayoutId = typeof entity?.id === 'string' ? entity.id : '';
  const utr = typeof entity?.utr === 'string' ? entity.utr : '';
  const now = new Date().toISOString();

  if (providerPayoutId) {
    const payout = db
      .prepare('SELECT * FROM payouts WHERE provider_payout_id = ?')
      .get(providerPayoutId) as Record<string, unknown> | undefined;
    if (payout) {
      if (eventType === 'payout.processed') {
        db.transaction(() => {
          db.prepare("UPDATE payouts SET status = 'processed', utr = ?, reconciled_at = ?, updated_at = ? WHERE id = ?").run(
            utr,
            now,
            now,
            String(payout.id)
          );
          db.prepare("UPDATE withdrawal_requests SET status = 'settled', payout_ref = ?, updated_at = ? WHERE id = ?").run(
            utr || providerPayoutId,
            now,
            String(payout.reference_id)
          );
        })();
      } else if (
        (eventType === 'payout.reversed' || eventType === 'payout.rejected' || eventType === 'payout.failed') &&
        payout.status !== 'reversed'
      ) {
        const failReason = String(entity?.failure_reason || eventType);
        db.transaction(() => {
          const upd = db
            .prepare("UPDATE payouts SET status = 'reversed', failure_reason = ?, updated_at = ? WHERE id = ? AND status != 'reversed'")
            .run(failReason, now, String(payout.id));
          if (upd.changes > 0) {
            db.prepare("UPDATE withdrawal_requests SET status = 'failed', rejection_reason = ?, updated_at = ? WHERE id = ?").run(
              failReason,
              now,
              String(payout.reference_id)
            );
            db.prepare('UPDATE users SET wallet_balance_inr = wallet_balance_inr + ?, updated_at = ? WHERE id = ?').run(
              Number(payout.amount_inr),
              now,
              String(payout.user_id)
            );
          }
        })();
      }
    }
  }

  db.prepare(`
    INSERT INTO webhook_events (id, provider, event_id, event_type, signature_verified, payload_sha256, status, processed_at, created_at)
    VALUES (?, 'razorpayx', ?, ?, 1, ?, 'processed', ?, ?)
  `).run(`WHK-${crypto.randomUUID().slice(0, 8).toUpperCase()}`, eventId, eventType, sha256Hex(rawBody), now, now);

  res.json({ received: true });
});

app.patch('/api/admin/tickets/:id', requireAdmin, (req: AuthedRequest, res) => {
  const { status, adminReply } = req.body ?? {};
  const ticket = db.prepare('SELECT * FROM support_tickets WHERE id = ?').get(req.params.id) as
    | Record<string, unknown>
    | undefined;
  if (!ticket) {
    res.status(404).json({ error: 'Ticket not found.' });
    return;
  }
  const nextStatus = ['open', 'in_review', 'resolved'].includes(status) ? status : String(ticket.status);
  const nextReply = typeof adminReply === 'string' ? adminReply.trim() : String(ticket.admin_reply);
  const now = new Date().toISOString();

  db.prepare('UPDATE support_tickets SET status = ?, admin_reply = ?, updated_at = ? WHERE id = ?').run(
    nextStatus,
    nextReply,
    now,
    req.params.id
  );

  if (ticket.user_id) {
    createNotification(
      String(ticket.user_id),
      `Support Ticket ${String(ticket.id)} Updated`,
      `Status: ${nextStatus.toUpperCase()}${nextReply ? ` — ${nextReply}` : ''}`,
      'support'
    );
  }
  createAuditLog({
    actorUserId: req.user!.id,
    actorRole: req.user!.role,
    action: 'ADMIN_TICKET_UPDATED',
    targetType: 'support_ticket',
    targetId: req.params.id,
    ipAddress: getClientIp(req),
    metadata: { nextStatus },
  });
  res.json({ ok: true });
});

// 11. WAL-Safe SQLite Binary Backup, SHA-256 Integrity Verify & Restore
app.post('/api/admin/backups', requireAdmin, async (req: AuthedRequest, res) => {
  try {
    const result = await createVerifiedBackup(req.user!.id, 'manual');
    res.status(201).json({
      backupId: result.id,
      fileName: result.fileName,
      jsonFileName: result.jsonFileName,
      sha256Hash: result.sha256Hash,
      fileSizeBytes: result.fileSizeBytes,
      backupType: result.backupType,
      counts: result.counts,
      createdAt: result.createdAt,
    });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Backup creation failed.' });
  }
});

app.get('/api/admin/backups/:id/verify', requireAdmin, (req: AuthedRequest, res) => {
  const result = verifyBackupIntegrity(req.params.id);
  if (!result.ok) {
    res.status(400).json({ ok: false, error: result.error });
    return;
  }
  res.json({
    ok: true,
    isSqliteBinary: result.isSqliteBinary,
    computedSha256: result.computedSha256,
    expectedSha256: result.expectedSha256,
  });
});

app.get('/api/admin/backups/:id/download', requireAdmin, (req: AuthedRequest, res) => {
  const bkp = db.prepare('SELECT * FROM backups WHERE id = ?').get(req.params.id) as
    | { id: string; file_name: string }
    | undefined;
  if (!bkp) {
    res.status(404).json({ error: 'Backup not found.' });
    return;
  }
  const wantJson = req.query.format === 'json' && bkp.file_name.endsWith('.db');
  const targetName = wantJson ? bkp.file_name.replace(/\.db$/, '.json') : bkp.file_name;
  const resolved = resolveSafeBackupPath(targetName);
  if (!resolved || !fs.existsSync(resolved)) {
    res.status(404).json({ error: 'Backup file unavailable.' });
    return;
  }
  res.download(resolved, targetName);
});

app.post('/api/admin/backups/:id/restore', requireAdmin, (req: AuthedRequest, res) => {
  const result = restoreFromVerifiedBackup(req.params.id, req.user!.id, getClientIp(req));
  if (!result.ok) {
    res.status(400).json({ error: result.error || 'Backup restore failed.' });
    return;
  }
  res.json({ ok: true, restoredBackupId: req.params.id, restoredTables: result.restoredTables });
});

app.use('/api/*', (_req, res) => {
  res.status(404).json({ error: 'API endpoint not found.' });
});

app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
  const status =
    typeof (err as { status?: number })?.status === 'number' ? (err as { status: number }).status : 500;
  const message =
    status < 500 && err instanceof Error ? err.message : 'Internal server error.';
  if (req.path.startsWith('/api/')) {
    res.status(status).json({ error: message });
    return;
  }
  res.status(status).send(message);
});

// ---------- VITE / PRODUCTION STATIC SERVING ----------

async function startServer() {
  const PORT = 3000;
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  startScheduledBackups();

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ZENTRADO server running on http://0.0.0.0:${PORT}`);
  });
}

const isMainEntry =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMainEntry && process.env.ZENTRADO_NO_LISTEN !== '1') {
  startServer();
}
