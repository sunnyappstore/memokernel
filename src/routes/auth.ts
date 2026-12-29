import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import { Router } from 'express';
import { z } from 'zod';
import { IMemoryStore } from '../db/store.js';
import { SemanticMemoryCache } from '../cache/memoryCache.js';
import { config, isAdminEmail } from '../config.js';
import { requireAuth, signAccessToken } from '../middleware/auth.js';
import { isValidTimezone } from '../reminders/timezone.js';

const RegisterSchema = z.object({
  email: z.string().email().max(120),
  password: z.string().min(8).max(128),
  name: z.string().max(80).optional(),
  bio: z.string().max(240).optional().default(''),
  timezone: z.string().max(64).optional(),
});

const UpdateProfileSchema = z.object({
  name: z.string().trim().min(2).max(80).optional(),
  bio: z.string().trim().max(240).optional(),
});

function generateDefaultDisplayName(email: string): string {
  const localPart = email.split('@')[0] ?? '';
  const cleaned = localPart
    .replace(/[._-]+/g, ' ')
    .replace(/[^a-zA-Z\s]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (cleaned.length >= 2) {
    return cleaned
      .split(' ')
      .slice(0, 3)
      .map((part) => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase())
      .join(' ')
      .slice(0, 40);
  }
  const suffix = Math.floor(1000 + Math.random() * 9000);
  return `MemoUser ${suffix}`;
}

const LoginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
  timezone: z.string().max(64).optional(),
});

const UpdateTimezoneSchema = z.object({
  timezone: z.string().min(2).max(64),
});

const ForgotPasswordSchema = z.object({
  email: z.string().email().max(120),
});

const ResetPasswordSchema = z.object({
  email: z.string().email().max(120),
  code: z.string().trim().regex(/^\d{6}$/, 'Reset code must be 6 digits'),
  newPassword: z.string().min(8).max(128),
});

const GoogleAuthSchema = z
  .object({
    idToken: z.string().min(20).optional(),
    accessToken: z.string().min(20).optional(),
    timezone: z.string().max(64).optional(),
  })
  .refine((d) => Boolean(d.idToken || d.accessToken), {
    message: 'Either idToken or accessToken is required',
  });

async function fetchJsonWithRetry(
  url: string,
  init?: RequestInit,
  attempts = 3
): Promise<{ ok: boolean; status: number; data: Record<string, unknown> }> {
  let lastErr: unknown;
  for (let i = 0; i < attempts; i++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      const resp = await fetch(url, { ...init, signal: controller.signal });
      clearTimeout(timer);
      const data = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
      // Retry on 5xx transient Google errors; return immediately on 2xx or 4xx
      if (resp.status >= 500 && i < attempts - 1) {
        await new Promise((r) => setTimeout(r, 250 * (i + 1)));
        continue;
      }
      return { ok: resp.ok, status: resp.status, data };
    } catch (err) {
      clearTimeout(timer);
      lastErr = err;
      if (i < attempts - 1) {
        await new Promise((r) => setTimeout(r, 250 * (i + 1)));
      }
    }
  }
  throw lastErr ?? new Error('Google OAuth verification network timeout');
}

function hashResetCode(email: string, code: string): string {
  return crypto
    .createHash('sha256')
    .update(`${email.trim().toLowerCase()}:${code.trim()}:${config.JWT_SECRET}`)
    .digest('hex');
}

async function sendPasswordResetEmail(toEmail: string, code: string): Promise<boolean> {
  const apiKey = config.RESEND_API_KEY.trim();
  if (!apiKey) return false;
  const resp = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from: config.EMAIL_FROM,
      to: [toEmail],
      subject: 'Your MemoKernel password reset code',
      html: `
        <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 480px; margin: 0 auto; padding: 24px; background: #f8faf9; border-radius: 16px;">
          <h2 style="color: #15803d; margin-top: 0;">MemoKernel Password Reset</h2>
          <p style="color: #1f2937; font-size: 15px; line-height: 1.5;">
            Use the 6-digit verification code below to reset your password. This code expires in <strong>15 minutes</strong>.
          </p>
          <div style="background: #ffffff; border: 1px solid #d1fae5; border-radius: 12px; padding: 18px; text-align: center; margin: 20px 0;">
            <span style="font-size: 32px; font-weight: 800; letter-spacing: 8px; color: #065f46;">${code}</span>
          </div>
          <p style="color: #6b7280; font-size: 13px;">
            If you did not request a password reset, you can safely ignore this email.
          </p>
        </div>
      `,
    }),
  });
  return resp.ok;
}

export function createAuthRouter(deps: {
  store: IMemoryStore;
  cache: SemanticMemoryCache;
}) {
  const api = Router();
  const { store, cache } = deps;

  api.get('/auth/config', (_req, res) => {
    return res.json({
      googleClientId: config.GOOGLE_CLIENT_ID.trim() || null,
    });
  });

  api.post('/auth/register', async (req, res) => {
    const parsed = RegisterSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid registration payload', details: parsed.error.flatten() });
    }

    const { email, password, name, bio, timezone } = parsed.data;
    const resolvedName =
      name && name.trim().length >= 2 ? name.trim() : generateDefaultDisplayName(email);
    const existing = await store.getUserByEmail(email);
    if (existing) {
      return res.status(409).json({ error: 'An account with this email already exists', code: 'EMAIL_EXISTS' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const user = await store.createUser({
      email,
      passwordHash,
      name: resolvedName,
      role: isAdminEmail(email) ? 'admin' : 'user',
      bio,
      avatarColor: '#15803d',
      timezone: isValidTimezone(timezone) ? timezone.trim() : 'UTC',
    });

    const token = signAccessToken(user);
    return res.status(201).json({ token, user });
  });

  api.post('/auth/login', async (req, res) => {
    const parsed = LoginSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid login payload', details: parsed.error.flatten() });
    }

    const { email, password, timezone } = parsed.data;
    const userRecord = await store.getUserByEmail(email);
    if (!userRecord || !userRecord.passwordHash) {
      return res.status(401).json({ error: 'Invalid email or password', code: 'INVALID_CREDENTIALS' });
    }

    const valid = await bcrypt.compare(password, userRecord.passwordHash);
    if (!valid) {
      return res.status(401).json({ error: 'Invalid email or password', code: 'INVALID_CREDENTIALS' });
    }
    if (userRecord.isSuspended) {
      return res.status(403).json({
        error: 'This account has been suspended. Please contact support.',
        code: 'ACCOUNT_SUSPENDED',
      });
    }

    if (isValidTimezone(timezone) && timezone.trim() !== userRecord.timezone) {
      await store.updateUserTimezone(userRecord.id, timezone.trim());
      userRecord.timezone = timezone.trim();
    }

    const { passwordHash: _ph, ...rawUser } = userRecord;
    const user = isAdminEmail(rawUser.email) ? { ...rawUser, role: 'admin' as const } : rawUser;
    const token = signAccessToken(user);
    return res.json({ token, user });
  });

  api.post('/auth/forgot-password', async (req, res) => {
    const parsed = ForgotPasswordSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Please enter a valid email address' });
    }
    const email = parsed.data.email.trim().toLowerCase();
    const userRecord = await store.getUserByEmail(email);

    // Generic response prevents leaking whether an email is registered.
    const genericOk = {
      ok: true,
      message: 'If an account exists for this email, a 6-digit reset code has been sent.',
    };

    if (!userRecord) {
      return res.json(genericOk);
    }

    const code = crypto.randomInt(100000, 1000000).toString();
    const codeHash = hashResetCode(email, code);
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();

    if (!config.RESEND_API_KEY.trim()) {
      if (config.NODE_ENV === 'production') {
        return res.status(503).json({
          error: 'Password reset email service is not configured yet. Please contact support.',
          code: 'EMAIL_NOT_CONFIGURED',
        });
      }
      await store.savePasswordResetCode(email, codeHash, expiresAt);
      console.info(`[MemoKernel DEV] Password reset code for ${email}: ${code}`);
      return res.json(genericOk);
    }

    try {
      const sent = await sendPasswordResetEmail(email, code);
      if (!sent) {
        return res.status(502).json({
          error: 'Unable to send reset email right now. Please try again shortly.',
          code: 'EMAIL_SEND_FAILED',
        });
      }
      await store.savePasswordResetCode(email, codeHash, expiresAt);
      return res.json(genericOk);
    } catch {
      return res.status(502).json({
        error: 'Unable to send reset email right now. Please try again shortly.',
        code: 'EMAIL_SEND_FAILED',
      });
    }
  });

  api.post('/auth/reset-password', async (req, res) => {
    const parsed = ResetPasswordSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({
        error: 'Provide a valid email, 6-digit code, and new password (min 8 characters).',
        details: parsed.error.flatten(),
      });
    }
    const email = parsed.data.email.trim().toLowerCase();
    const userRecord = await store.getUserByEmail(email);
    if (!userRecord) {
      return res.status(400).json({ error: 'Invalid or expired reset code', code: 'INVALID_RESET_CODE' });
    }
    const codeHash = hashResetCode(email, parsed.data.code);
    const consumed = await store.consumePasswordResetCode(email, codeHash);
    if (!consumed) {
      return res.status(400).json({ error: 'Invalid or expired reset code', code: 'INVALID_RESET_CODE' });
    }
    const passwordHash = await bcrypt.hash(parsed.data.newPassword, 10);
    await store.updateUserPassword(userRecord.id, passwordHash);
    return res.json({
      ok: true,
      message: 'Password updated successfully. You can now sign in with your new password.',
    });
  });

  api.post('/auth/google', async (req, res) => {
    const parsed = GoogleAuthSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid Google sign-in payload' });
    }
    const allowedClientIds = [
      config.GOOGLE_CLIENT_ID,
      config.GOOGLE_ANDROID_CLIENT_ID,
      config.GOOGLE_IOS_CLIENT_ID,
    ]
      .map((id) => id.trim())
      .filter(Boolean);

    if (allowedClientIds.length === 0) {
      return res.status(503).json({
        error: 'Google Sign-In is not configured on the server yet.',
        code: 'GOOGLE_AUTH_NOT_CONFIGURED',
      });
    }

    let email = '';
    let emailVerified = false;
    let googleDisplayName = '';
    let verifiedAudience = false;
    let networkFailure = false;

    // 1. Primary path: verify Google ID token
    if (parsed.data.idToken) {
      try {
        const idResp = await fetchJsonWithRetry(
          `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(parsed.data.idToken)}`
        );
        if (idResp.ok) {
          const aud = String(idResp.data.aud ?? '').trim();
          const azp = String(idResp.data.azp ?? '').trim();
          if (allowedClientIds.includes(aud) || allowedClientIds.includes(azp)) {
            verifiedAudience = true;
            email = String(idResp.data.email ?? '').trim().toLowerCase();
            emailVerified =
              idResp.data.email_verified === 'true' || idResp.data.email_verified === true;
            googleDisplayName = String(idResp.data.name ?? '').trim();
          } else if (!parsed.data.accessToken) {
            return res
              .status(401)
              .json({ error: 'Google token audience mismatch', code: 'INVALID_GOOGLE_AUDIENCE' });
          }
        }
      } catch {
        networkFailure = true;
      }
    }

    // 2. Fallback path: verify Google OAuth accessToken (handles expired/missing idToken on Android OEMs)
    if ((!verifiedAudience || !email) && parsed.data.accessToken) {
      try {
        const [tokenResp, profileResp] = await Promise.all([
          fetchJsonWithRetry(
            `https://oauth2.googleapis.com/tokeninfo?access_token=${encodeURIComponent(parsed.data.accessToken)}`
          ),
          fetchJsonWithRetry('https://www.googleapis.com/oauth2/v3/userinfo', {
            headers: { Authorization: `Bearer ${parsed.data.accessToken}` },
          }),
        ]);

        if (tokenResp.ok && profileResp.ok) {
          const aud = String(tokenResp.data.aud ?? '').trim();
          const azp = String(tokenResp.data.azp ?? '').trim();
          if (!allowedClientIds.includes(aud) && !allowedClientIds.includes(azp)) {
            return res
              .status(401)
              .json({ error: 'Google token audience mismatch', code: 'INVALID_GOOGLE_AUDIENCE' });
          }
          verifiedAudience = true;
          networkFailure = false;
          email = String(profileResp.data.email ?? tokenResp.data.email ?? '')
            .trim()
            .toLowerCase();
          emailVerified =
            profileResp.data.email_verified === true ||
            profileResp.data.email_verified === 'true' ||
            tokenResp.data.email_verified === 'true';
          googleDisplayName = String(profileResp.data.name ?? '').trim();
        }
      } catch {
        networkFailure = true;
      }
    }

    if (!verifiedAudience) {
      if (networkFailure) {
        return res
          .status(502)
          .json({ error: 'Unable to verify Google account right now. Please try again.' });
      }
      return res
        .status(401)
        .json({ error: 'Invalid or expired Google token. Please try signing in again.', code: 'INVALID_GOOGLE_TOKEN' });
    }

    if (!email || !emailVerified) {
      return res
        .status(401)
        .json({ error: 'Google account email must be verified', code: 'EMAIL_NOT_VERIFIED' });
    }

    const { timezone } = parsed.data;
    const existing = await store.getUserByEmail(email);
    if (existing) {
      if (existing.isSuspended) {
        return res.status(403).json({
          error: 'This account has been suspended. Please contact support.',
          code: 'ACCOUNT_SUSPENDED',
        });
      }
      if (isValidTimezone(timezone) && timezone.trim() !== existing.timezone) {
        await store.updateUserTimezone(existing.id, timezone.trim());
        existing.timezone = timezone.trim();
      }
      const { passwordHash: _ph, ...rawUser } = existing;
      const user = isAdminEmail(rawUser.email) ? { ...rawUser, role: 'admin' as const } : rawUser;
      const token = signAccessToken(user);
      return res.json({ token, user });
    }

    const displayName =
      googleDisplayName.length >= 2
        ? googleDisplayName.slice(0, 80)
        : generateDefaultDisplayName(email);
    const randomPasswordHash = await bcrypt.hash(crypto.randomBytes(32).toString('hex'), 10);
    const user = await store.createUser({
      email,
      passwordHash: randomPasswordHash,
      name: displayName,
      role: isAdminEmail(email) ? 'admin' : 'user',
      bio: '',
      avatarColor: '#15803d',
      timezone: isValidTimezone(timezone) ? timezone.trim() : 'UTC',
    });
    const token = signAccessToken(user);
    return res.status(201).json({ token, user });
  });

  api.get('/auth/me', requireAuth, async (req, res) => {
    const user = await store.getUser(req.authUser!.sub);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }
    return res.json({ user });
  });

  api.patch('/auth/me', requireAuth, async (req, res) => {
    const parsed = UpdateProfileSchema.safeParse(req.body);
    if (!parsed.success || (parsed.data.name === undefined && parsed.data.bio === undefined)) {
      return res.status(400).json({
        error: 'Provide a valid name (2-80 chars) or bio (max 240 chars)',
        details: parsed.success ? undefined : parsed.error.flatten(),
      });
    }
    const updated = await store.updateUserProfile(req.authUser!.sub, parsed.data);
    if (!updated) {
      return res.status(404).json({ error: 'User not found' });
    }
    return res.json({ user: updated });
  });

  api.patch('/auth/me/timezone', requireAuth, async (req, res) => {
    const parsed = UpdateTimezoneSchema.safeParse(req.body);
    if (!parsed.success || !isValidTimezone(parsed.data.timezone)) {
      return res.status(400).json({ error: 'Invalid IANA timezone (e.g. Asia/Dhaka, America/New_York)' });
    }
    const tz = parsed.data.timezone.trim();
    await store.updateUserTimezone(req.authUser!.sub, tz);
    return res.json({ timezone: tz });
  });

  /**
   * GDPR / CCPA "Right to be Forgotten"
   * Permanently purges user profile, conversations, messages, vector memories, entities, audit logs, and Redis cache.
   */
  api.delete('/auth/me', requireAuth, async (req, res) => {
    const userId = req.authUser!.sub;
    const purged = await store.purgeUserData(userId);
    await cache.invalidateUser(userId);
    if (!purged) {
      return res.status(404).json({ error: 'User not found' });
    }
    return res.json({
      purged: true,
      userId,
      compliance: 'GDPR_ARTICLE_17_ERASURE_COMPLETE',
      timestamp: new Date().toISOString(),
    });
  });

  return api;
}
