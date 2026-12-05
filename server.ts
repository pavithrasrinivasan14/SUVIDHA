import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';
import { GoogleGenAI } from '@google/genai';

import {
  buildBengaluruSeedStore,
  hashPassword,
  verifyPassword,
} from './src/shared/bengaluruSeed';
import {
  applyTokenDelay,
  canRequestMissedRecovery,
  computeFrontOrderKey,
  computeOrderKey,
  computeOrderKeyAfterNextN,
  estimateWaitBreakdown,
  evaluatePriorityEligibility,
  getActiveDelayMinutes,
  selectNextTokenForCounter,
  shouldTriggerStartMoving,
  sortWaitingQueue,
} from './src/shared/queueEngine';
import {
  buildRagSystemPrompt,
  checkChatbotGuardrails,
  retrieveRagContext,
} from './src/shared/ragEngine';
import type {
  CitizenNotification,
  CitizenPreferences,
  CounterStatus,
  DisabilityMode,
  LanguageCode,
  PublicTokenView,
  QueueToken,
  ServiceId,
  SuvidhaStore,
  UserAccount,
  UserRole,
  WaitLocation,
} from './src/shared/types';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.resolve(__dirname, 'data');
const STORE_PATH = path.join(DATA_DIR, 'suvidha-store.json');
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

// Ensure data directory exists
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

function loadStore(): SuvidhaStore {
  try {
    if (fs.existsSync(STORE_PATH)) {
      const raw = fs.readFileSync(STORE_PATH, 'utf8');
      const parsed = JSON.parse(raw) as SuvidhaStore;
      if (parsed && Array.isArray(parsed.services) && Array.isArray(parsed.users)) {
        return parsed;
      }
    }
  } catch (err) {
    console.warn('Could not load persisted store, seeding fresh Bengaluru demo store:', err);
  }
  const seeded = buildBengaluruSeedStore();
  persistStore(seeded);
  return seeded;
}

function persistStore(data: SuvidhaStore): void {
  const tmpPath = `${STORE_PATH}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmpPath, STORE_PATH);
}

let store: SuvidhaStore = loadStore();

// SSE clients
const sseClients = new Set<Response>();

function broadcastRealtime(payload: {
  event: string;
  serviceId?: ServiceId;
  centreId?: string;
  tokenId?: string;
  ts: number;
}) {
  const dataStr = `data: ${JSON.stringify(payload)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(dataStr);
    } catch {
      sseClients.delete(res);
    }
  }
}

function saveAndBroadcast(
  event: string,
  meta?: { serviceId?: ServiceId; centreId?: string; tokenId?: string }
) {
  persistStore(store);
  broadcastRealtime({ event, ...meta, ts: Date.now() });
}

// HMAC-SHA256 Bearer session tokens
interface SessionClaims {
  userId: string;
  role: UserRole;
  exp: number;
}

function signSessionToken(claims: SessionClaims): string {
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  return `${payload}.${sig}`;
}

function verifySessionToken(token: string): SessionClaims | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expected = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as SessionClaims;
    if (!parsed.userId || !parsed.exp || parsed.exp < Date.now()) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

interface AuthedRequest extends Request {
  authUser?: UserAccount;
}

function sanitizeUser(user: UserAccount) {
  const { passwordHash: _omit, ...safe } = user;
  return safe;
}

function getAuthUserFromHeader(req: Request): UserAccount | undefined {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return undefined;
  const token = header.slice(7).trim();
  const claims = verifySessionToken(token);
  if (!claims) return undefined;
  return store.users.find((u) => u.id === claims.userId);
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  const user = getAuthUserFromHeader(req);
  if (!user) {
    res.status(401).json({ error: 'Authentication required. Please log in.' });
    return;
  }
  req.authUser = user;
  next();
}

function requireRole(...roles: UserRole[]) {
  return (req: AuthedRequest, res: Response, next: NextFunction) => {
    const user = getAuthUserFromHeader(req);
    if (!user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    if (!roles.includes(user.role)) {
      res.status(403).json({ error: `Access restricted to ${roles.join(' or ')} accounts.` });
      return;
    }
    req.authUser = user;
    next();
  };
}

function getTodayStr(): string {
  return new Date().toISOString().slice(0, 10);
}

function computeTokenBreakdown(token: QueueToken) {
  const svc = store.services.find((s) => s.id === token.serviceId);
  const groupTokens = store.tokens.filter(
    (t) =>
      t.serviceId === token.serviceId &&
      t.centreId === token.centreId &&
      t.departmentId === token.departmentId &&
      t.date === token.date
  );
  const groupCounters = store.counters.filter(
    (c) =>
      c.serviceId === token.serviceId &&
      c.centreId === token.centreId &&
      c.departmentId === token.departmentId
  );
  const activeDelayMinutes = getActiveDelayMinutes(
    store.broadcasts,
    token.serviceId,
    token.centreId
  );
  const recent =
    store.history.recentCompletionsByCentreDept[`${token.centreId}:${token.departmentId}`] || [];
  return estimateWaitBreakdown({
    targetToken: token,
    groupTokens,
    groupCounters,
    historicalAvgMinutes: svc?.avgServiceMinutes ?? 10,
    recentCompletions: recent,
    activeDelayMinutes,
  });
}

function getNotificationChannelsForUser(user?: UserAccount): string[] {
  if (!user?.preferences) return ['In-App Live Banner'];
  const p = user.preferences;
  const channels: string[] = [];
  if (p.notifications.voice) {
    channels.push(`Voice guidance (${p.language}-IN)`);
  }
  if (p.notifications.flash) {
    channels.push(`Flashing full-screen alert (${p.notifications.flashIntensity})`);
  }
  if (p.notifications.vibration) {
    channels.push('Vibration');
  }
  if (p.notifications.text) {
    channels.push('Text banner');
  }
  if (p.notifications.caretakerAlerts && p.caretakerConsent && p.caretakerPhone) {
    channels.push(`Caretaker SMS alert (demo → ${p.caretakerName || p.caretakerPhone})`);
  }
  return channels.length > 0 ? channels : ['In-App Live Banner'];
}

function evaluateQueueNotificationsForGroup(
  serviceId: ServiceId,
  centreId: string,
  departmentId: string,
  date: string
) {
  const groupTokens = store.tokens.filter(
    (t) =>
      t.serviceId === serviceId &&
      t.centreId === centreId &&
      t.departmentId === departmentId &&
      t.date === date
  );
  const waitingSorted = sortWaitingQueue(groupTokens);
  const svc = store.services.find((s) => s.id === serviceId);
  const centre = store.centres.find((c) => c.id === centreId);

  waitingSorted.forEach((tok) => {
    if (!tok.citizenId) return;
    const citizen = store.users.find((u) => u.id === tok.citizenId);
    if (!citizen?.preferences) return;
    const breakdown = computeTokenBreakdown(tok);
    const channels = getNotificationChannelsForUser(citizen);

    // Position alerts at 5, 3, 2, or 1 ahead
    if (
      breakdown.peopleAhead === 5 ||
      breakdown.peopleAhead === 3 ||
      breakdown.peopleAhead === 2 ||
      breakdown.peopleAhead === 1
    ) {
      const marker = `${tok.id}-ahead-${breakdown.peopleAhead}`;
      const alreadySent = store.notifications.some(
        (n) => n.citizenId === citizen.id && n.tokenId === tok.id && n.title.includes(marker)
      );
      if (!alreadySent) {
        store.notifications.unshift({
          id: `notif-${crypto.randomUUID().slice(0, 8)}`,
          citizenId: citizen.id,
          tokenId: tok.id,
          timestamp: Date.now(),
          title: `${breakdown.peopleAhead} ${breakdown.peopleAhead === 1 ? 'person' : 'people'} ahead (${tok.tokenNumber})`,
          body: `${svc?.name.en ?? serviceId} at ${centre?.name ?? centreId}: ${breakdown.peopleAhead} ${breakdown.peopleAhead === 1 ? 'person' : 'people'} ahead. Est. wait ${breakdown.estimatedMinutes} min. [${marker}]`,
          channels,
          kind: 'approaching',
          read: false,
        });
      }
    }

    // Start moving lead time alert
    const leadTime = citizen.preferences.leadTimeMinutes ?? 20;
    if (
      (citizen.preferences.needs.includes('mobility') ||
        citizen.preferences.needs.includes('senior') ||
        tok.virtualQueue) &&
      shouldTriggerStartMoving(breakdown.estimatedMinutes, leadTime, tok.startMovingNotified)
    ) {
      tok.startMovingNotified = true;
      store.notifications.unshift({
        id: `notif-${crypto.randomUUID().slice(0, 8)}`,
        citizenId: citizen.id,
        tokenId: tok.id,
        timestamp: Date.now(),
        title: `Time to start moving — ${tok.tokenNumber}`,
        body: `Your estimated wait at ${centre?.name ?? centreId} is now ${breakdown.estimatedMinutes} min (within your ${leadTime} min travel lead time).`,
        channels,
        kind: 'start_moving',
        read: false,
      });
    }
  });
}

function getHandlingTips(needs: DisabilityMode[]): string[] {
  const tips: string[] = [];
  if (needs.includes('visual')) {
    tips.push('Speak clearly, state your name and counter number, and guide verbally.');
  }
  if (needs.includes('hearing')) {
    tips.push('Face the citizen directly, speak clearly, and use text chat / visual display.');
  }
  if (needs.includes('mobility')) {
    tips.push('Serve at low-height Accessible Counter; check remote waiting location.');
  }
  if (needs.includes('speech')) {
    tips.push('Use text chat and tap-card replies; do not require spoken responses.');
  }
  if (needs.includes('senior')) {
    tips.push('Allow extra time, offer seating, and coordinate with linked caretaker if present.');
  }
  return tips;
}

function toPublicTokenView(tok: QueueToken): PublicTokenView {
  const breakdown = tok.status === 'waiting' ? computeTokenBreakdown(tok) : undefined;
  return {
    id: tok.id,
    tokenNumber: tok.tokenNumber,
    serviceId: tok.serviceId,
    centreId: tok.centreId,
    departmentId: tok.departmentId,
    status: tok.status,
    priorityEligible: tok.priorityEligible,
    accessibleSlot: tok.accessibleSlot,
    counterNumber: tok.counterNumber,
    estimatedWaitMinutes: breakdown?.estimatedMinutes,
    slotLabel: tok.slotLabel,
  };
}

function maskUdid(raw?: string): string | undefined {
  if (!raw) return undefined;
  const digits = raw.replace(/\D/g, '');
  if (digits.length < 4) return undefined;
  return `XXXX-XXXX-${digits.slice(-4)}`;
}

function nextTokenNumber(centreId: string, serviceId: ServiceId, date: string): string {
  const svc = store.services.find((s) => s.id === serviceId)!;
  const key = `${centreId}:${serviceId}:${date}`;
  const next = (store.tokenSeq[key] ?? 0) + 1;
  store.tokenSeq[key] = next;
  return `${svc.prefix}-${String(next).padStart(3, '0')}`;
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  // --- SSE STREAM ---
  app.get('/api/events/stream', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();
    res.write(`data: ${JSON.stringify({ event: 'connected', ts: Date.now() })}\n\n`);
    sseClients.add(res);

    const heartbeat = setInterval(() => {
      try {
        res.write(': ping\n\n');
      } catch {
        clearInterval(heartbeat);
        sseClients.delete(res);
      }
    }, 25_000);

    req.on('close', () => {
      clearInterval(heartbeat);
      sseClients.delete(res);
    });
  });

  // --- PUBLIC ENDPOINTS (NO PII) ---
  app.get('/api/public/services', (_req, res) => {
    const today = getTodayStr();
    const centreMetrics = store.centres.map((c) => {
      const cCounters = store.counters.filter((ctr) => ctr.centreId === c.id);
      const waiting = store.tokens.filter(
        (t) => t.centreId === c.id && t.date === today && t.status === 'waiting'
      );
      const svc = store.services.find((s) => s.id === c.serviceId)!;
      const openCount = Math.max(1, cCounters.filter((ctr) => ctr.status === 'open').length);
      const delay = getActiveDelayMinutes(store.broadcasts, c.serviceId, c.id);
      const predictedWait = Math.max(
        3,
        Math.round((waiting.length * svc.avgServiceMinutes) / openCount + delay)
      );
      const crowdLevel: 'Low' | 'Moderate' | 'Busy' =
        waiting.length <= 2 ? 'Low' : waiting.length <= 5 ? 'Moderate' : 'Busy';

      return {
        ...c,
        counters: cCounters,
        waitingCount: waiting.length,
        openCountersCount: cCounters.filter((ctr) => ctr.status === 'open').length,
        accessibleCountersCount: cCounters.filter((ctr) => ctr.status === 'open' && ctr.accessible).length,
        predictedWaitMinutes: predictedWait,
        crowdLevel,
      };
    });

    res.json({
      services: store.services,
      centres: centreMetrics,
      activeBroadcasts: store.broadcasts.filter((b) => b.active),
    });
  });

  app.get('/api/public/display', (req, res) => {
    const serviceId = req.query.serviceId as ServiceId | undefined;
    const centreId = req.query.centreId as string | undefined;
    const departmentId = req.query.departmentId as string | undefined;
    const counterId = req.query.counterId as string | undefined;

    const counters = store.counters.filter((c) => {
      if (serviceId && c.serviceId !== serviceId) return false;
      if (centreId && c.centreId !== centreId) return false;
      if (departmentId && c.departmentId !== departmentId) return false;
      if (counterId && c.id !== counterId) return false;
      return true;
    });

    const filteredTokens = store.tokens.filter((t) => {
      if (serviceId && t.serviceId !== serviceId) return false;
      if (centreId && t.centreId !== centreId) return false;
      if (departmentId && t.departmentId !== departmentId) return false;
      return true;
    });

    const serving = filteredTokens
      .filter((t) => t.status === 'serving')
      .sort((a, b) => (b.calledAt ?? 0) - (a.calledAt ?? 0))
      .map(toPublicTokenView);

    const upNext = sortWaitingQueue(filteredTokens).slice(0, 12).map(toPublicTokenView);

    const recentlyServed = filteredTokens
      .filter((t) => t.status === 'completed')
      .sort((a, b) => (b.completedAt ?? 0) - (a.completedAt ?? 0))
      .slice(0, 8)
      .map(toPublicTokenView);

    const broadcasts = store.broadcasts.filter(
      (b) => b.active && (!serviceId || b.serviceId === serviceId) && (!centreId || !b.centreId || b.centreId === centreId)
    );

    const accessibleCount = counters.filter((c) => c.accessible && c.status === 'open').length;
    const closedCount = counters.filter((c) => c.status === 'closed').length;

    res.json({
      serverTime: Date.now(),
      services: store.services,
      centres: store.centres,
      counters,
      serving,
      upNext,
      recentlyServed,
      broadcasts,
      summary: {
        accessibleCountersOpen: accessibleCount,
        closedCounters: closedCount,
        emergencyNumbers: ['112 (Emergency)', '108 (Ambulance)', '1967 (Bengaluru Civic Helpline)'],
      },
    });
  });

  // Web Push VAPID public key + subscription endpoint for iOS 16.4+ PWA & Android Chrome
  const vapidKeys = (() => {
    try {
      const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const jwk = publicKey.export({ format: 'jwk' }) as { x: string; y: string };
      const raw = Buffer.concat([
        Buffer.from([0x04]),
        Buffer.from(jwk.x, 'base64url'),
        Buffer.from(jwk.y, 'base64url'),
      ]);
      return { publicKey: raw.toString('base64url') };
    } catch {
      return { publicKey: '' };
    }
  })();

  const pushSubscriptions = new Map<string, unknown>();

  app.get('/api/notifications/push-config', (_req, res) => {
    res.json({
      vapidPublicKey: vapidKeys.publicKey,
      supported: Boolean(vapidKeys.publicKey),
    });
  });

  app.post('/api/notifications/subscribe', requireAuth, (req: AuthedRequest, res) => {
    const sub = req.body?.subscription;
    if (!sub || typeof sub !== 'object') {
      res.status(400).json({ error: 'Valid push subscription object is required.' });
      return;
    }
    pushSubscriptions.set(req.authUser!.id, sub);
    res.json({ ok: true });
  });

  // --- AUTH ROUTES ---
  app.post('/api/auth/login', (req, res) => {
    const { identifier, password, expectedRole } = req.body as {
      identifier?: string;
      password?: string;
      expectedRole?: UserRole;
    };
    const idTrimmed = (identifier ?? '').trim().toLowerCase();
    if (!idTrimmed || !password) {
      res.status(400).json({ error: 'Username/phone and password are required.' });
      return;
    }

    const user = store.users.find(
      (u) => u.username.toLowerCase() === idTrimmed || u.phone === idTrimmed
    );
    if (!user || !verifyPassword(password, user.passwordHash)) {
      res.status(401).json({ error: 'Invalid credentials. Please check your username/phone and password.' });
      return;
    }
    if (expectedRole && user.role !== expectedRole) {
      res.status(403).json({
        error: `This account belongs to the ${user.role.toUpperCase()} portal. Please log in through the matching portal.`,
      });
      return;
    }

    const token = signSessionToken({
      userId: user.id,
      role: user.role,
      exp: Date.now() + 24 * 60 * 60_000,
    });

    res.json({ token, user: sanitizeUser(user) });
  });

  app.post('/api/auth/register', (req, res) => {
    const { fullName, username, phone, password, confirmPassword } = req.body as {
      fullName?: string;
      username?: string;
      phone?: string;
      password?: string;
      confirmPassword?: string;
    };

    const nameTrim = (fullName ?? '').trim();
    const phoneTrim = (phone ?? '').replace(/\D/g, '');
    const userTrim = (username ?? '').trim().toLowerCase() || `cit${phoneTrim.slice(-4)}`;

    if (nameTrim.length < 2) {
      res.status(400).json({ error: 'Please enter your full name.' });
      return;
    }
    if (phoneTrim.length < 10) {
      res.status(400).json({ error: 'Please enter a valid 10-digit mobile number.' });
      return;
    }
    if (!password || password.length < 4) {
      res.status(400).json({ error: 'Password must be at least 4 characters.' });
      return;
    }
    if (password !== confirmPassword) {
      res.status(400).json({ error: 'Password and confirmation do not match.' });
      return;
    }
    if (store.users.some((u) => u.phone === phoneTrim || u.username.toLowerCase() === userTrim)) {
      res.status(409).json({ error: 'An account with this phone number or username already exists.' });
      return;
    }

    const newUser: UserAccount = {
      id: `cit-${crypto.randomUUID().slice(0, 8)}`,
      username: userTrim,
      phone: phoneTrim,
      fullName: nameTrim,
      role: 'citizen',
      passwordHash: hashPassword(password),
      onboardingCompleted: false,
    };

    store.users.push(newUser);
    persistStore(store);

    const token = signSessionToken({
      userId: newUser.id,
      role: 'citizen',
      exp: Date.now() + 24 * 60 * 60_000,
    });

    res.status(201).json({ token, user: sanitizeUser(newUser) });
  });

  app.post('/api/auth/forgot-password', (req, res) => {
    const phoneTrim = ((req.body?.phone as string) ?? '').replace(/\D/g, '');
    const user = store.users.find((u) => u.role === 'citizen' && u.phone === phoneTrim);
    if (!user) {
      res.status(404).json({ error: 'No citizen account found with this mobile number.' });
      return;
    }
    res.json({
      ok: true,
      demoCodeHint: '246810',
      message: 'Demo mode: no real SMS is sent. Use verification code 246810.',
    });
  });

  app.post('/api/auth/reset-password', (req, res) => {
    const { phone, code, newPassword } = req.body as {
      phone?: string;
      code?: string;
      newPassword?: string;
    };
    const phoneTrim = (phone ?? '').replace(/\D/g, '');
    if (code !== '246810') {
      res.status(400).json({ error: 'Invalid verification code. In this demo, enter 246810.' });
      return;
    }
    if (!newPassword || newPassword.length < 4) {
      res.status(400).json({ error: 'New password must be at least 4 characters.' });
      return;
    }
    const user = store.users.find((u) => u.role === 'citizen' && u.phone === phoneTrim);
    if (!user) {
      res.status(404).json({ error: 'Account not found.' });
      return;
    }
    user.passwordHash = hashPassword(newPassword);
    persistStore(store);
    res.json({ ok: true, message: 'Password updated. You can now log in.' });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
    res.json({ user: sanitizeUser(req.authUser!) });
  });

  // --- CITIZEN ONBOARDING & PREFERENCES ---
  app.put('/api/citizen/onboarding', requireRole('citizen'), (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const body = req.body as Partial<CitizenPreferences> & {
      udidInput?: string;
    };

    const needs: DisabilityMode[] = Array.isArray(body.needs) ? body.needs : [];
    const hasVisual = needs.includes('visual');
    const hasHearing = needs.includes('hearing');
    const hasMobility = needs.includes('mobility');
    const hasSpeech = needs.includes('speech');
    const hasSenior = needs.includes('senior') || body.profileType === 'senior';

    const prefs: CitizenPreferences = {
      needs,
      profileType: body.profileType || (hasSenior ? 'senior' : 'general'),
      dependentName: body.dependentName?.trim() || undefined,
      dependentRelation: body.dependentRelation?.trim() || undefined,
      age: body.age ? Number(body.age) : undefined,
      language: body.language || 'en',
      city: body.city?.trim() || 'Bengaluru',
      udidMasked: maskUdid(body.udidInput || body.udidMasked),
      emergencyContactName: body.emergencyContactName?.trim() || undefined,
      emergencyContactPhone: body.emergencyContactPhone?.trim() || undefined,
      caretakerName: body.caretakerName?.trim() || undefined,
      caretakerPhone: body.caretakerPhone?.trim() || undefined,
      caretakerConsent: Boolean(body.caretakerConsent),
      notifications: {
        voice: hasVisual,
        vibration: hasHearing || hasVisual || hasMobility,
        flash: hasHearing || hasSpeech,
        flashIntensity: hasHearing ? 'high' : 'medium',
        text: true,
        caretakerAlerts: Boolean(body.caretakerConsent && body.caretakerPhone),
      },
      leadTimeMinutes: hasSenior || hasMobility ? 25 : 20,
      display: {
        largeText: hasVisual || hasSenior,
        highContrast: hasVisual,
        reducedMotion: false,
        easyRead: hasSenior || hasSpeech,
        voiceCommands: hasVisual,
        screenReaderAnnouncements: hasVisual,
      },
      virtualQueueDefault: hasMobility || hasSenior,
    };

    user.preferences = prefs;
    user.onboardingCompleted = true;
    persistStore(store);

    res.json({ user: sanitizeUser(user) });
  });

  app.put('/api/citizen/preferences', requireRole('citizen'), (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const incoming = req.body as CitizenPreferences & { udidInput?: string };
    const updated: CitizenPreferences = {
      ...incoming,
      udidMasked: maskUdid(incoming.udidInput || incoming.udidMasked),
    };
    user.preferences = updated;
    user.onboardingCompleted = true;
    persistStore(store);
    res.json({ user: sanitizeUser(user) });
  });

  // --- CITIZEN PORTAL ROUTES (OWNERSHIP ENFORCED) ---
  app.get('/api/citizen/dashboard', requireRole('citizen'), (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const myTokens = store.tokens
      .filter((t) => t.citizenId === user.id)
      .sort((a, b) => b.createdAt - a.createdAt)
      .map((t) => {
        const breakdown = computeTokenBreakdown(t);
        const centre = store.centres.find((c) => c.id === t.centreId);
        const groupServing = store.tokens.filter(
          (o) =>
            o.serviceId === t.serviceId &&
            o.centreId === t.centreId &&
            o.departmentId === t.departmentId &&
            o.date === t.date &&
            o.status === 'serving'
        );
        return {
          token: t,
          breakdown,
          centre,
          nowServing: groupServing.map((s) => `${s.tokenNumber} (Counter ${s.counterNumber})`),
        };
      });

    const myNotifications = store.notifications
      .filter((n) => n.citizenId === user.id)
      .sort((a, b) => b.timestamp - a.timestamp)
      .slice(0, 20);

    const myMessages = store.messages
      .filter((m) => m.citizenId === user.id || myTokens.some((mt) => mt.token.id === m.tokenId))
      .sort((a, b) => a.timestamp - b.timestamp);

    const mySos = store.sosRequests.filter((s) => s.citizenId === user.id);

    res.json({
      tokens: myTokens,
      notifications: myNotifications,
      messages: myMessages,
      sosRequests: mySos,
      activeBroadcasts: store.broadcasts.filter((b) => b.active),
    });
  });

  app.post('/api/citizen/book', requireRole('citizen'), (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const {
      serviceId,
      centreId,
      departmentId,
      date,
      slotLabel,
      isScheduledSlot,
      virtualQueue,
      waitLocation,
      companionToken,
      accessibleSlot,
      docsCheckedNames,
    } = req.body as {
      serviceId: ServiceId;
      centreId: string;
      departmentId: string;
      date?: string;
      slotLabel?: string;
      isScheduledSlot?: boolean;
      virtualQueue?: boolean;
      waitLocation?: WaitLocation;
      companionToken?: boolean;
      accessibleSlot?: boolean;
      docsCheckedNames?: string[];
    };

    const svc = store.services.find((s) => s.id === serviceId);
    const centre = store.centres.find((c) => c.id === centreId && c.serviceId === serviceId);
    if (!svc || !centre) {
      res.status(400).json({ error: 'Invalid service or Bengaluru centre selected.' });
      return;
    }
    const dept = svc.departments.find((d) => d.id === departmentId) ?? svc.departments[0];
    const targetDate = date || getTodayStr();

    // Check Sunday closure
    const dObj = new Date(`${targetDate}T10:00:00`);
    if (dObj.getDay() === 0) {
      res.status(400).json({ error: 'Public service centres are closed on Sundays.' });
      return;
    }

    const needs = user.preferences?.needs ?? [];
    const eligibility = evaluatePriorityEligibility(needs, svc.priorityPolicy);
    const now = Date.now();
    const orderKey = computeOrderKey(now, eligibility.eligible, svc.priorityPolicy);
    const tokenNumber = nextTokenNumber(centre.id, svc.id, targetDate);

    const categoryParts: string[] = [];
    if (user.preferences?.profileType === 'senior' || needs.includes('senior')) categoryParts.push('Senior');
    if (needs.includes('visual')) categoryParts.push('Visual');
    if (needs.includes('hearing')) categoryParts.push('Hearing');
    if (needs.includes('mobility')) categoryParts.push('Mobility');
    if (needs.includes('speech')) categoryParts.push('Speech');
    if (user.preferences?.profileType === 'caretaker') categoryParts.push('Caretaker');

    const newToken: QueueToken = {
      id: `tok-${crypto.randomUUID().slice(0, 8)}`,
      tokenNumber,
      serviceId: svc.id,
      centreId: centre.id,
      departmentId: dept.id,
      date: targetDate,
      slotLabel: slotLabel || 'Live Queue',
      isScheduledSlot: Boolean(isScheduledSlot),
      citizenId: user.id,
      citizenName:
        user.preferences?.profileType === 'caretaker' && user.preferences.dependentName
          ? `${user.preferences.dependentName} (Caretaker: ${user.fullName})`
          : user.fullName,
      citizenCategory: categoryParts.length ? categoryParts.join(' + ') : 'General Citizen',
      needs,
      priorityEligible: eligibility.eligible,
      priorityReason: eligibility.reason,
      companionToken: eligibility.eligible ? Boolean(companionToken) : false,
      accessibleSlot: needs.includes('mobility') || Boolean(accessibleSlot && eligibility.eligible),
      virtualQueue: Boolean(virtualQueue ?? user.preferences?.virtualQueueDefault),
      waitLocation: waitLocation || (needs.includes('mobility') ? 'home' : 'seating'),
      status: isScheduledSlot ? 'scheduled' : 'waiting',
      createdAt: now,
      orderKey,
      docsChecklist: svc.documents.map((doc) => ({
        name: doc,
        checked: Array.isArray(docsCheckedNames) ? docsCheckedNames.includes(doc) : false,
      })),
      delayedOnce: false,
      delayAddedMinutes: 0,
      recoveryRequested: false,
      notificationChannels: getNotificationChannelsForUser(user),
    };

    store.tokens.push(newToken);
    store.notifications.unshift({
      id: `notif-${crypto.randomUUID().slice(0, 8)}`,
      citizenId: user.id,
      tokenId: newToken.id,
      timestamp: now,
      title: `Appointment Booked — ${newToken.tokenNumber}`,
      body: `${svc.name.en} (${dept.name.en}) at ${centre.name} confirmed for ${targetDate} (${newToken.slotLabel}).`,
      channels: newToken.notificationChannels,
      kind: 'staff',
      read: false,
    });
    store.events.unshift({
      id: `evt-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: now,
      serviceId: svc.id,
      centreId: centre.id,
      tokenId: newToken.id,
      tokenNumber: newToken.tokenNumber,
      type: 'BOOKED',
      message: `${newToken.tokenNumber} booked at ${centre.name} (${dept.name.en}).`,
    });

    const breakdown = computeTokenBreakdown(newToken);
    evaluateQueueNotificationsForGroup(svc.id, centre.id, dept.id, targetDate);
    saveAndBroadcast('token_booked', { serviceId: svc.id, centreId: centre.id, tokenId: newToken.id });

    res.status(201).json({ token: newToken, breakdown, centre });
  });

  app.post('/api/citizen/tokens/:id/delay', requireRole('citizen'), (req: AuthedRequest, res) => {
    const tok = store.tokens.find((t) => t.id === req.params.id && t.citizenId === req.authUser!.id);
    if (!tok) {
      res.status(404).json({ error: 'Token not found.' });
      return;
    }
    const groupWaiting = store.tokens.filter(
      (t) =>
        t.serviceId === tok.serviceId &&
        t.centreId === tok.centreId &&
        t.departmentId === tok.departmentId &&
        t.date === tok.date
    );
    const result = applyTokenDelay(tok, groupWaiting);
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }
    Object.assign(tok, result.updated);
    store.events.unshift({
      id: `evt-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: Date.now(),
      serviceId: tok.serviceId,
      centreId: tok.centreId,
      tokenId: tok.id,
      tokenNumber: tok.tokenNumber,
      type: 'DELAYED',
      message: `${tok.tokenNumber} delayed by 15 minutes by citizen.`,
    });
    saveAndBroadcast('token_delayed', { serviceId: tok.serviceId, centreId: tok.centreId, tokenId: tok.id });
    res.json({ token: tok, breakdown: computeTokenBreakdown(tok) });
  });

  app.post('/api/citizen/tokens/:id/cancel', requireRole('citizen'), (req: AuthedRequest, res) => {
    const tok = store.tokens.find((t) => t.id === req.params.id && t.citizenId === req.authUser!.id);
    if (!tok) {
      res.status(404).json({ error: 'Token not found.' });
      return;
    }
    if (tok.status === 'completed' || tok.status === 'cancelled') {
      res.status(400).json({ error: 'Token is already completed or cancelled.' });
      return;
    }
    tok.status = 'cancelled';
    if (tok.counterId) {
      const ctr = store.counters.find((c) => c.id === tok.counterId);
      if (ctr && ctr.currentTokenId === tok.id) ctr.currentTokenId = undefined;
    }
    store.events.unshift({
      id: `evt-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: Date.now(),
      serviceId: tok.serviceId,
      centreId: tok.centreId,
      tokenId: tok.id,
      tokenNumber: tok.tokenNumber,
      type: 'CANCELLED',
      message: `${tok.tokenNumber} cancelled by citizen.`,
    });
    saveAndBroadcast('token_cancelled', { serviceId: tok.serviceId, centreId: tok.centreId, tokenId: tok.id });
    res.json({ token: tok });
  });

  app.post('/api/citizen/tokens/:id/checkin', requireRole('citizen'), (req: AuthedRequest, res) => {
    const tok = store.tokens.find((t) => t.id === req.params.id && t.citizenId === req.authUser!.id);
    if (!tok) {
      res.status(404).json({ error: 'Token not found.' });
      return;
    }
    if (tok.status !== 'scheduled') {
      res.status(400).json({ error: 'Only scheduled appointments can check in.' });
      return;
    }
    const svc = store.services.find((s) => s.id === tok.serviceId)!;
    const now = Date.now();
    tok.status = 'waiting';
    tok.createdAt = now;
    tok.orderKey = computeOrderKey(now, tok.priorityEligible, svc.priorityPolicy);
    saveAndBroadcast('token_checkin', { serviceId: tok.serviceId, centreId: tok.centreId, tokenId: tok.id });
    res.json({ token: tok, breakdown: computeTokenBreakdown(tok) });
  });

  app.post('/api/citizen/tokens/:id/docs-ready', requireRole('citizen'), (req: AuthedRequest, res) => {
    const tok = store.tokens.find((t) => t.id === req.params.id && t.citizenId === req.authUser!.id);
    if (!tok) {
      res.status(404).json({ error: 'Token not found.' });
      return;
    }
    if (tok.status !== 'docs_pending') {
      res.status(400).json({ error: 'Token is not awaiting documents.' });
      return;
    }
    const groupWaiting = store.tokens.filter(
      (t) =>
        t.serviceId === tok.serviceId &&
        t.centreId === tok.centreId &&
        t.departmentId === tok.departmentId &&
        t.date === tok.date
    );
    tok.orderKey = computeOrderKeyAfterNextN(groupWaiting, tok.id, 2, Date.now());
    tok.status = 'waiting';
    tok.docsChecklist = tok.docsChecklist.map((d) => ({ ...d, checked: true }));
    store.events.unshift({
      id: `evt-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: Date.now(),
      serviceId: tok.serviceId,
      centreId: tok.centreId,
      tokenId: tok.id,
      tokenNumber: tok.tokenNumber,
      type: 'DOCS_READY',
      message: `${tok.tokenNumber} marked documents ready — rejoined after next 2 citizens.`,
    });
    saveAndBroadcast('docs_ready', { serviceId: tok.serviceId, centreId: tok.centreId, tokenId: tok.id });
    res.json({ token: tok, breakdown: computeTokenBreakdown(tok) });
  });

  app.post('/api/citizen/tokens/:id/recover', requireRole('citizen'), (req: AuthedRequest, res) => {
    const tok = store.tokens.find((t) => t.id === req.params.id && t.citizenId === req.authUser!.id);
    if (!tok) {
      res.status(404).json({ error: 'Token not found.' });
      return;
    }
    const check = canRequestMissedRecovery(tok, Date.now());
    if (!check.ok) {
      res.status(400).json({ error: check.error });
      return;
    }
    tok.recoveryRequested = true;
    store.events.unshift({
      id: `evt-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: Date.now(),
      serviceId: tok.serviceId,
      centreId: tok.centreId,
      tokenId: tok.id,
      tokenNumber: tok.tokenNumber,
      type: 'RECOVERY_REQUESTED',
      message: `${tok.tokenNumber} requested missed-turn recovery (${check.minutesRemaining}m left in window).`,
    });
    saveAndBroadcast('recovery_requested', { serviceId: tok.serviceId, centreId: tok.centreId, tokenId: tok.id });
    res.json({ token: tok, minutesRemaining: check.minutesRemaining });
  });

  app.patch('/api/citizen/tokens/:id/docs', requireRole('citizen'), (req: AuthedRequest, res) => {
    const tok = store.tokens.find((t) => t.id === req.params.id && t.citizenId === req.authUser!.id);
    if (!tok) {
      res.status(404).json({ error: 'Token not found.' });
      return;
    }
    const { docsChecklist } = req.body as { docsChecklist: { name: string; checked: boolean }[] };
    if (Array.isArray(docsChecklist)) {
      tok.docsChecklist = docsChecklist;
      saveAndBroadcast('docs_updated', { serviceId: tok.serviceId, centreId: tok.centreId, tokenId: tok.id });
    }
    res.json({ token: tok });
  });

  app.patch('/api/citizen/tokens/:id/wait-location', requireRole('citizen'), (req: AuthedRequest, res) => {
    const tok = store.tokens.find((t) => t.id === req.params.id && t.citizenId === req.authUser!.id);
    if (!tok) {
      res.status(404).json({ error: 'Token not found.' });
      return;
    }
    const { waitLocation, virtualQueue } = req.body as {
      waitLocation?: WaitLocation;
      virtualQueue?: boolean;
    };
    if (waitLocation) tok.waitLocation = waitLocation;
    if (typeof virtualQueue === 'boolean') tok.virtualQueue = virtualQueue;
    saveAndBroadcast('wait_location_updated', { serviceId: tok.serviceId, centreId: tok.centreId, tokenId: tok.id });
    res.json({ token: tok });
  });

  app.post('/api/citizen/tokens/:id/feedback', requireRole('citizen'), (req: AuthedRequest, res) => {
    const tok = store.tokens.find((t) => t.id === req.params.id && t.citizenId === req.authUser!.id);
    if (!tok) {
      res.status(404).json({ error: 'Token not found.' });
      return;
    }
    const { rating, comment } = req.body as { rating: number; comment?: string };
    const cleanRating = Math.min(5, Math.max(1, Number(rating || 5)));
    tok.feedbackRating = cleanRating;
    tok.feedbackComment = (comment ?? '').trim();
    store.feedbacks.unshift({
      id: `fb-${crypto.randomUUID().slice(0, 8)}`,
      tokenId: tok.id,
      serviceId: tok.serviceId,
      centreId: tok.centreId,
      rating: cleanRating,
      comment: tok.feedbackComment,
      createdAt: Date.now(),
    });
    saveAndBroadcast('feedback_submitted', { serviceId: tok.serviceId, centreId: tok.centreId });
    res.json({ ok: true, token: tok });
  });

  app.post('/api/citizen/sos', requireRole('citizen'), (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const { serviceId, centreId, tokenNumber, waitLocation, needType, message } = req.body as {
      serviceId: ServiceId;
      centreId: string;
      tokenNumber?: string;
      waitLocation?: WaitLocation;
      needType: string;
      message?: string;
    };
    const sos = {
      id: `sos-${crypto.randomUUID().slice(0, 8)}`,
      citizenId: user.id,
      citizenName: user.fullName,
      tokenNumber,
      serviceId,
      centreId,
      waitLocation: waitLocation || 'seating',
      needType: needType || 'Immediate staff assistance',
      message: message?.trim(),
      status: 'open' as const,
      createdAt: Date.now(),
    };
    store.sosRequests.unshift(sos);
    store.events.unshift({
      id: `evt-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: Date.now(),
      serviceId,
      centreId,
      tokenNumber,
      type: 'SOS',
      message: `SOS Alert from ${user.fullName}${tokenNumber ? ` (${tokenNumber})` : ''}: ${sos.needType} at ${sos.waitLocation}.`,
    });
    saveAndBroadcast('sos_created', { serviceId, centreId });
    res.status(201).json({ sos });
  });

  // Tap-to-communicate cards & chatbot quick alerts to counter staff
  app.post('/api/citizen/tap-card', requireRole('citizen'), (req: AuthedRequest, res) => {
    const user = req.authUser!;
    const { tokenId, text, raiseAlert } = req.body as {
      tokenId?: string;
      text: string;
      raiseAlert?: boolean;
    };
    const activeToken =
      (tokenId && store.tokens.find((t) => t.id === tokenId && t.citizenId === user.id)) ||
      store.tokens.find(
        (t) =>
          t.citizenId === user.id &&
          t.status !== 'completed' &&
          t.status !== 'cancelled'
      );

    if (!activeToken) {
      res.status(400).json({ error: 'Book or select an active token first so we know which counter to notify.' });
      return;
    }

    const msg = {
      id: `msg-${crypto.randomUUID().slice(0, 8)}`,
      tokenId: activeToken.id,
      citizenId: user.id,
      serviceId: activeToken.serviceId,
      centreId: activeToken.centreId,
      senderRole: 'citizen' as const,
      senderName: user.fullName,
      text: text.trim(),
      isAlert: Boolean(raiseAlert),
      timestamp: Date.now(),
    };
    store.messages.push(msg);

    if (raiseAlert) {
      store.sosRequests.unshift({
        id: `sos-${crypto.randomUUID().slice(0, 8)}`,
        citizenId: user.id,
        citizenName: user.fullName,
        tokenNumber: activeToken.tokenNumber,
        serviceId: activeToken.serviceId,
        centreId: activeToken.centreId,
        waitLocation: activeToken.waitLocation,
        needType: text.trim(),
        status: 'open',
        createdAt: Date.now(),
      });
    }

    saveAndBroadcast('citizen_message', {
      serviceId: activeToken.serviceId,
      centreId: activeToken.centreId,
      tokenId: activeToken.id,
    });
    res.status(201).json({ message: msg });
  });

  // --- RAG + GUARDRAIL MULTILINGUAL CHATBOT ---
  app.post('/api/chat', async (req, res) => {
    const authUser = getAuthUserFromHeader(req) ?? null;
    const { message, language, history } = req.body as {
      message?: string;
      language?: LanguageCode;
      history?: { role: 'user' | 'assistant'; text: string }[];
    };

    const lang: LanguageCode =
      language && ['en', 'hi', 'kn', 'ta'].includes(language)
        ? language
        : authUser?.preferences?.language ?? 'en';

    const queryText = (message ?? '').trim();
    const guardrail = checkChatbotGuardrails(queryText, lang);
    if (guardrail.blocked) {
      res.json({
        reply: guardrail.safeReply,
        blocked: true,
        guardrailReason: guardrail.reason,
        sources: [],
      });
      return;
    }

    const chunks = retrieveRagContext(queryText, store, authUser, 6);
    const savedCity = authUser?.preferences?.city || 'Bengaluru';
    const systemInstruction = buildRagSystemPrompt(
      lang,
      authUser?.fullName,
      savedCity,
      chunks
    );

    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
      res.status(503).json({
        error:
          'GEMINI_API_KEY is not configured in Secrets. Please set GEMINI_API_KEY in AI Studio Secrets to enable live RAG chatbot responses.',
        code: 'API_KEY_MISSING',
        sources: chunks.map((c) => ({ id: c.id, title: c.sourceTitle, category: c.category })),
      });
      return;
    }

    try {
      const ai = new GoogleGenAI({
        apiKey,
        httpOptions: {
          headers: {
            'User-Agent': 'aistudio-build',
          },
        },
      });

      const recentHistory = Array.isArray(history)
        ? history
            .slice(-6)
            .map((h) => `${h.role === 'user' ? 'Citizen' : 'Assistant'}: ${h.text}`)
            .join('\n')
        : '';

      const promptContents = recentHistory
        ? `Conversation so far:\n${recentHistory}\n\nCurrent Citizen Question: ${queryText}`
        : queryText;

      const response = await ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: promptContents,
        config: {
          systemInstruction,
        },
      });

      const replyText =
        response.text?.trim() ||
        'Please contact the service centre for confirmation.';

      res.json({
        reply: replyText,
        blocked: false,
        sources: chunks.map((c) => ({ id: c.id, title: c.sourceTitle, category: c.category })),
      });
    } catch (err) {
      console.error('Gemini RAG chatbot error:', err);
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Unable to reach Gemini service right now.',
        code: 'GEMINI_UPSTREAM_ERROR',
      });
    }
  });

  // --- STAFF PORTAL ROUTES (CENTRE-SCOPED ROLE SEPARATION) ---
  app.get('/api/staff/console', requireRole('staff'), (req: AuthedRequest, res) => {
    const staff = req.authUser!;
    const allowedCentres = store.centres.filter((c) =>
      staff.assignedCentreIds?.includes(c.id)
    );
    const requestedCentreId = req.query.centreId as string | undefined;
    const activeCentre =
      allowedCentres.find((c) => c.id === requestedCentreId) ?? allowedCentres[0];

    if (!activeCentre) {
      res.status(403).json({ error: 'No centres assigned to this staff account.' });
      return;
    }

    const service = store.services.find((s) => s.id === activeCentre.serviceId)!;
    const counters = store.counters.filter((c) => c.centreId === activeCentre.id);
    const tokens = store.tokens
      .filter((t) => t.centreId === activeCentre.id)
      .map((t) => ({
        ...t,
        handlingTips: getHandlingTips(t.needs),
        breakdown: computeTokenBreakdown(t),
      }));

    const sosAlerts = store.sosRequests.filter(
      (s) => s.centreId === activeCentre.id && s.status !== 'resolved'
    );
    const messages = store.messages
      .filter((m) => m.centreId === activeCentre.id)
      .sort((a, b) => a.timestamp - b.timestamp);

    const broadcasts = store.broadcasts.filter(
      (b) =>
        b.active &&
        b.serviceId === activeCentre.serviceId &&
        (!b.centreId || b.centreId === activeCentre.id)
    );

    const recoveryRequests = tokens.filter(
      (t) => t.status === 'missed' && t.recoveryRequested
    );

    res.json({
      service,
      assignedCentres: allowedCentres,
      activeCentre,
      counters,
      tokens,
      sosAlerts,
      messages,
      broadcasts,
      recoveryRequests,
    });
  });

  function assertStaffCentre(staff: UserAccount, centreId: string): boolean {
    return Boolean(staff.assignedCentreIds?.includes(centreId));
  }

  app.post('/api/staff/counters/:id/status', requireRole('staff'), (req: AuthedRequest, res) => {
    const ctr = store.counters.find((c) => c.id === req.params.id);
    if (!ctr || !assertStaffCentre(req.authUser!, ctr.centreId)) {
      res.status(403).json({ error: 'Counter not found in your assigned centres.' });
      return;
    }
    const status = req.body?.status as CounterStatus;
    if (!['open', 'paused', 'closed'].includes(status)) {
      res.status(400).json({ error: 'Invalid counter status.' });
      return;
    }
    ctr.status = status;
    saveAndBroadcast('counter_status_changed', {
      serviceId: ctr.serviceId,
      centreId: ctr.centreId,
    });
    res.json({ counter: ctr });
  });

  app.post('/api/staff/counters/:id/next', requireRole('staff'), (req: AuthedRequest, res) => {
    const ctr = store.counters.find((c) => c.id === req.params.id);
    if (!ctr || !assertStaffCentre(req.authUser!, ctr.centreId)) {
      res.status(403).json({ error: 'Counter not found in your assigned centres.' });
      return;
    }
    if (ctr.status !== 'open') {
      res.status(400).json({ error: 'Open this counter before calling the next citizen.' });
      return;
    }

    // Complete currently serving token if still active
    if (ctr.currentTokenId) {
      const prevTok = store.tokens.find((t) => t.id === ctr.currentTokenId);
      if (prevTok && prevTok.status === 'serving') {
        prevTok.status = 'completed';
        prevTok.completedAt = Date.now();
        const durMin = Math.max(
          2,
          Math.round(((prevTok.completedAt - (prevTok.calledAt ?? prevTok.createdAt)) / 60_000))
        );
        const key = `${ctr.centreId}:${ctr.departmentId}`;
        store.history.recentCompletionsByCentreDept[key] = [
          ...(store.history.recentCompletionsByCentreDept[key] || []).slice(-9),
          durMin,
        ];
      }
      ctr.currentTokenId = undefined;
    }

    const svc = store.services.find((s) => s.id === ctr.serviceId)!;
    const groupCounters = store.counters.filter(
      (c) =>
        c.serviceId === ctr.serviceId &&
        c.centreId === ctr.centreId &&
        c.departmentId === ctr.departmentId
    );
    const nextTok = selectNextTokenForCounter(
      store.tokens,
      ctr,
      groupCounters,
      svc.priorityPolicy
    );

    if (!nextTok) {
      saveAndBroadcast('counter_cleared', { serviceId: ctr.serviceId, centreId: ctr.centreId });
      res.json({ calledToken: null, message: 'No eligible waiting citizens in this queue.' });
      return;
    }

    const now = Date.now();
    nextTok.status = 'serving';
    nextTok.calledAt = now;
    nextTok.counterId = ctr.id;
    nextTok.counterNumber = ctr.number;
    ctr.currentTokenId = nextTok.id;
    ctr.consecutivePriorityCalls = nextTok.priorityEligible
      ? ctr.consecutivePriorityCalls + 1
      : 0;

    const citizen = nextTok.citizenId
      ? store.users.find((u) => u.id === nextTok.citizenId)
      : undefined;
    const channels = getNotificationChannelsForUser(citizen);
    nextTok.notificationChannels = channels;

    if (citizen) {
      store.notifications.unshift({
        id: `notif-${crypto.randomUUID().slice(0, 8)}`,
        citizenId: citizen.id,
        tokenId: nextTok.id,
        timestamp: now,
        title: `YOUR TURN HAS ARRIVED — ${nextTok.tokenNumber}`,
        body: `Please proceed to Counter ${ctr.number}${ctr.accessible ? ' (Accessible Counter)' : ''}.`,
        channels,
        kind: 'turn',
        read: false,
      });
    }

    store.events.unshift({
      id: `evt-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: now,
      serviceId: ctr.serviceId,
      centreId: ctr.centreId,
      tokenId: nextTok.id,
      tokenNumber: nextTok.tokenNumber,
      type: 'CALLED',
      message: `Called ${nextTok.tokenNumber} to Counter ${ctr.number} — notified via ${channels.join(', ')}.`,
      channels,
    });

    evaluateQueueNotificationsForGroup(
      ctr.serviceId,
      ctr.centreId,
      ctr.departmentId,
      nextTok.date
    );

    saveAndBroadcast('token_called', {
      serviceId: ctr.serviceId,
      centreId: ctr.centreId,
      tokenId: nextTok.id,
    });

    res.json({
      calledToken: nextTok,
      channelsUsed: channels,
      toast: `Called ${nextTok.tokenNumber} — notified via ${channels.join(', ')}`,
    });
  });

  app.post('/api/staff/counters/:id/complete', requireRole('staff'), (req: AuthedRequest, res) => {
    const ctr = store.counters.find((c) => c.id === req.params.id);
    if (!ctr || !assertStaffCentre(req.authUser!, ctr.centreId)) {
      res.status(403).json({ error: 'Counter not found in your assigned centres.' });
      return;
    }
    if (!ctr.currentTokenId) {
      res.status(400).json({ error: 'No citizen currently at this counter.' });
      return;
    }
    const tok = store.tokens.find((t) => t.id === ctr.currentTokenId);
    if (tok) {
      tok.status = 'completed';
      tok.completedAt = Date.now();
      const durMin = Math.max(
        2,
        Math.round(((tok.completedAt - (tok.calledAt ?? tok.createdAt)) / 60_000))
      );
      const key = `${ctr.centreId}:${ctr.departmentId}`;
      store.history.recentCompletionsByCentreDept[key] = [
        ...(store.history.recentCompletionsByCentreDept[key] || []).slice(-9),
        durMin,
      ];
      if (tok.citizenId) {
        const citizen = store.users.find((u) => u.id === tok.citizenId);
        store.notifications.unshift({
          id: `notif-${crypto.randomUUID().slice(0, 8)}`,
          citizenId: tok.citizenId,
          tokenId: tok.id,
          timestamp: Date.now(),
          title: `Visit Completed — ${tok.tokenNumber}`,
          body: `Your visit at Counter ${ctr.number} is marked completed. Thank you for using SUVIDHA.`,
          channels: getNotificationChannelsForUser(citizen),
          kind: 'staff',
          read: false,
        });
      }
      store.events.unshift({
        id: `evt-${crypto.randomUUID().slice(0, 8)}`,
        timestamp: Date.now(),
        serviceId: ctr.serviceId,
        centreId: ctr.centreId,
        tokenId: tok.id,
        tokenNumber: tok.tokenNumber,
        type: 'COMPLETED',
        message: `${tok.tokenNumber} completed at Counter ${ctr.number}.`,
      });
    }
    ctr.currentTokenId = undefined;
    evaluateQueueNotificationsForGroup(
      ctr.serviceId,
      ctr.centreId,
      ctr.departmentId,
      tok?.date || getTodayStr()
    );
    saveAndBroadcast('token_completed', { serviceId: ctr.serviceId, centreId: ctr.centreId, tokenId: tok?.id });
    res.json({ completedToken: tok });
  });

  app.post('/api/staff/tokens/:id/action', requireRole('staff'), (req: AuthedRequest, res) => {
    const tok = store.tokens.find((t) => t.id === req.params.id);
    if (!tok || !assertStaffCentre(req.authUser!, tok.centreId)) {
      res.status(403).json({ error: 'Token not found in your assigned centres.' });
      return;
    }
    const { action, note } = req.body as {
      action:
        | 'recall'
        | 'docs_required'
        | 'hold'
        | 'resume'
        | 'no_show'
        | 'requeue_docs'
        | 'approve_recovery'
        | 'deny_recovery';
      note?: string;
    };
    const now = Date.now();
    const citizen = tok.citizenId ? store.users.find((u) => u.id === tok.citizenId) : undefined;
    const channels = getNotificationChannelsForUser(citizen);

    const clearCounter = () => {
      if (tok.counterId) {
        const ctr = store.counters.find((c) => c.id === tok.counterId);
        if (ctr && ctr.currentTokenId === tok.id) ctr.currentTokenId = undefined;
      }
    };

    const groupTokens = store.tokens.filter(
      (t) =>
        t.serviceId === tok.serviceId &&
        t.centreId === tok.centreId &&
        t.departmentId === tok.departmentId &&
        t.date === tok.date
    );

    if (action === 'recall') {
      tok.lastAlertAt = now;
      if (citizen) {
        store.notifications.unshift({
          id: `notif-${crypto.randomUUID().slice(0, 8)}`,
          citizenId: citizen.id,
          tokenId: tok.id,
          timestamp: now,
          title: `RECALL: ${tok.tokenNumber} to Counter ${tok.counterNumber || '01'}`,
          body: `Staff re-announced your token ${tok.tokenNumber}. Please proceed to Counter ${tok.counterNumber || '01'}.`,
          channels,
          kind: 'turn',
          read: false,
        });
      }
      store.events.unshift({
        id: `evt-${crypto.randomUUID().slice(0, 8)}`,
        timestamp: now,
        serviceId: tok.serviceId,
        centreId: tok.centreId,
        tokenId: tok.id,
        tokenNumber: tok.tokenNumber,
        type: 'RECALLED',
        message: `Recalled ${tok.tokenNumber} at Counter ${tok.counterNumber || '01'}.`,
      });
    } else if (action === 'docs_required') {
      clearCounter();
      tok.status = 'docs_pending';
      tok.docsNote = note?.trim() || 'Additional supporting document requested by counter staff.';
      if (citizen) {
        store.notifications.unshift({
          id: `notif-${crypto.randomUUID().slice(0, 8)}`,
          citizenId: citizen.id,
          tokenId: tok.id,
          timestamp: now,
          title: `Documents Required — ${tok.tokenNumber}`,
          body: tok.docsNote,
          channels,
          kind: 'staff',
          read: false,
        });
      }
      store.events.unshift({
        id: `evt-${crypto.randomUUID().slice(0, 8)}`,
        timestamp: now,
        serviceId: tok.serviceId,
        centreId: tok.centreId,
        tokenId: tok.id,
        tokenNumber: tok.tokenNumber,
        type: 'DOCS_REQUIRED',
        message: `${tok.tokenNumber} marked Documents Required: ${tok.docsNote}`,
      });
    } else if (action === 'hold') {
      clearCounter();
      tok.status = 'on_hold';
      if (citizen) {
        store.notifications.unshift({
          id: `notif-${crypto.randomUUID().slice(0, 8)}`,
          citizenId: citizen.id,
          tokenId: tok.id,
          timestamp: now,
          title: `Token Placed On Hold — ${tok.tokenNumber}`,
          body: `Staff placed your token ${tok.tokenNumber} on hold temporarily. You will be alerted when resumed.`,
          channels,
          kind: 'staff',
          read: false,
        });
      }
      store.events.unshift({
        id: `evt-${crypto.randomUUID().slice(0, 8)}`,
        timestamp: now,
        serviceId: tok.serviceId,
        centreId: tok.centreId,
        tokenId: tok.id,
        tokenNumber: tok.tokenNumber,
        type: 'HELD',
        message: `${tok.tokenNumber} placed on hold.`,
      });
    } else if (action === 'resume') {
      tok.orderKey = computeFrontOrderKey(groupTokens, now);
      tok.status = 'waiting';
      if (citizen) {
        store.notifications.unshift({
          id: `notif-${crypto.randomUUID().slice(0, 8)}`,
          citizenId: citizen.id,
          tokenId: tok.id,
          timestamp: now,
          title: `Token Resumed at Front — ${tok.tokenNumber}`,
          body: `Your token has been resumed from hold and placed at the front of the queue.`,
          channels,
          kind: 'staff',
          read: false,
        });
      }
      store.events.unshift({
        id: `evt-${crypto.randomUUID().slice(0, 8)}`,
        timestamp: now,
        serviceId: tok.serviceId,
        centreId: tok.centreId,
        tokenId: tok.id,
        tokenNumber: tok.tokenNumber,
        type: 'RESUMED',
        message: `${tok.tokenNumber} resumed from hold to front of queue.`,
      });
    } else if (action === 'requeue_docs') {
      tok.orderKey = computeOrderKeyAfterNextN(groupTokens, tok.id, 2, now);
      tok.status = 'waiting';
      store.events.unshift({
        id: `evt-${crypto.randomUUID().slice(0, 8)}`,
        timestamp: now,
        serviceId: tok.serviceId,
        centreId: tok.centreId,
        tokenId: tok.id,
        tokenNumber: tok.tokenNumber,
        type: 'DOCS_READY',
        message: `${tok.tokenNumber} re-queued after next 2 citizens.`,
      });
    } else if (action === 'no_show') {
      clearCounter();
      tok.status = 'missed';
      tok.missedAt = now;
      if (citizen) {
        store.notifications.unshift({
          id: `notif-${crypto.randomUUID().slice(0, 8)}`,
          citizenId: citizen.id,
          tokenId: tok.id,
          timestamp: now,
          title: `Turn Missed — ${tok.tokenNumber}`,
          body: `You missed your call. You may request recovery once within 30 minutes.`,
          channels,
          kind: 'recovery',
          read: false,
        });
      }
      store.events.unshift({
        id: `evt-${crypto.randomUUID().slice(0, 8)}`,
        timestamp: now,
        serviceId: tok.serviceId,
        centreId: tok.centreId,
        tokenId: tok.id,
        tokenNumber: tok.tokenNumber,
        type: 'NO_SHOW',
        message: `${tok.tokenNumber} marked missed (30-min recovery window started).`,
      });
    } else if (action === 'approve_recovery') {
      const check = canRequestMissedRecovery({ ...tok, recoveryRequested: false }, now);
      if (!check.ok && (!tok.missedAt || (now - tok.missedAt) / 60_000 > 30)) {
        res.status(400).json({ error: '30-minute missed-turn recovery window has expired.' });
        return;
      }
      tok.orderKey = computeOrderKeyAfterNextN(groupTokens, tok.id, 2, now);
      tok.status = 'waiting';
      tok.recoveryApproved = true;
      if (citizen) {
        store.notifications.unshift({
          id: `notif-${crypto.randomUUID().slice(0, 8)}`,
          citizenId: citizen.id,
          tokenId: tok.id,
          timestamp: now,
          title: `Recovery Approved — ${tok.tokenNumber}`,
          body: `Your missed token has been restored after the next 2 people in queue.`,
          channels,
          kind: 'recovery',
          read: false,
        });
      }
      store.events.unshift({
        id: `evt-${crypto.randomUUID().slice(0, 8)}`,
        timestamp: now,
        serviceId: tok.serviceId,
        centreId: tok.centreId,
        tokenId: tok.id,
        tokenNumber: tok.tokenNumber,
        type: 'RECOVERY_APPROVED',
        message: `${tok.tokenNumber} recovery verified — restored after next 2 people.`,
      });
    } else if (action === 'deny_recovery') {
      tok.recoveryApproved = false;
      tok.status = 'cancelled';
    }

    saveAndBroadcast(`staff_${action}`, {
      serviceId: tok.serviceId,
      centreId: tok.centreId,
      tokenId: tok.id,
    });
    res.json({ token: tok });
  });

  app.post('/api/staff/walkin', requireRole('staff'), (req: AuthedRequest, res) => {
    const staff = req.authUser!;
    const { centreId, departmentId, citizenName, needs, docsChecked } = req.body as {
      centreId: string;
      departmentId: string;
      citizenName: string;
      needs?: DisabilityMode[];
      docsChecked?: boolean;
    };
    if (!assertStaffCentre(staff, centreId)) {
      res.status(403).json({ error: 'Centre not assigned to this staff account.' });
      return;
    }
    const centre = store.centres.find((c) => c.id === centreId)!;
    const svc = store.services.find((s) => s.id === centre.serviceId)!;
    const cleanNeeds: DisabilityMode[] = Array.isArray(needs) ? needs : [];
    const eligibility = evaluatePriorityEligibility(cleanNeeds, svc.priorityPolicy);
    const now = Date.now();
    const today = getTodayStr();
    const tokenNumber = nextTokenNumber(centre.id, svc.id, today);

    const newTok: QueueToken = {
      id: `tok-${crypto.randomUUID().slice(0, 8)}`,
      tokenNumber,
      serviceId: svc.id,
      centreId: centre.id,
      departmentId: departmentId || svc.departments[0].id,
      date: today,
      slotLabel: 'Walk-In',
      isScheduledSlot: false,
      citizenName: (citizenName ?? '').trim() || 'Walk-In Citizen',
      citizenCategory: cleanNeeds.length ? cleanNeeds.join(' + ') : 'Walk-In General',
      needs: cleanNeeds,
      priorityEligible: eligibility.eligible,
      priorityReason: eligibility.reason,
      companionToken: cleanNeeds.length > 0,
      accessibleSlot: cleanNeeds.includes('mobility'),
      virtualQueue: false,
      waitLocation: 'counter',
      status: 'waiting',
      createdAt: now,
      orderKey: computeOrderKey(now, eligibility.eligible, svc.priorityPolicy),
      docsChecklist: svc.documents.map((name) => ({ name, checked: Boolean(docsChecked) })),
      delayedOnce: false,
      delayAddedMinutes: 0,
      recoveryRequested: false,
      notificationChannels: ['Public TV & Counter Call'],
      isWalkIn: true,
    };

    store.tokens.push(newTok);
    store.events.unshift({
      id: `evt-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: now,
      serviceId: svc.id,
      centreId: centre.id,
      tokenId: newTok.id,
      tokenNumber: newTok.tokenNumber,
      type: 'WALKIN',
      message: `Walk-in token ${newTok.tokenNumber} issued for ${newTok.citizenName}.`,
    });

    saveAndBroadcast('walkin_created', { serviceId: svc.id, centreId: centre.id, tokenId: newTok.id });
    res.status(201).json({ token: newTok });
  });

  app.post('/api/staff/delay-broadcast', requireRole('staff'), (req: AuthedRequest, res) => {
    const staff = req.authUser!;
    const { centreId, minutes, message } = req.body as {
      centreId: string;
      minutes: number;
      message: string;
    };
    if (!assertStaffCentre(staff, centreId)) {
      res.status(403).json({ error: 'Centre not assigned to this staff account.' });
      return;
    }
    const centre = store.centres.find((c) => c.id === centreId)!;
    const mins = Math.max(0, Math.min(180, Number(minutes || 15)));
    const bcast = {
      id: `bcast-${crypto.randomUUID().slice(0, 8)}`,
      serviceId: centre.serviceId,
      centreId: centre.id,
      minutes: mins,
      message: message?.trim() || `${centre.name}: +${mins} min delay announced.`,
      active: mins > 0,
      createdAt: Date.now(),
      createdBy: staff.username,
    };
    store.broadcasts.unshift(bcast);

    // Notify waiting citizens at this centre
    const waitingCitizens = store.tokens.filter(
      (t) => t.centreId === centre.id && t.status === 'waiting' && t.citizenId
    );
    for (const tok of waitingCitizens) {
      store.notifications.unshift({
        id: `notif-${crypto.randomUUID().slice(0, 8)}`,
        citizenId: tok.citizenId!,
        tokenId: tok.id,
        timestamp: Date.now(),
        title: `Delay Announcement (+${mins} min)`,
        body: bcast.message,
        channels: tok.notificationChannels,
        kind: 'delay',
        read: false,
      });
    }

    saveAndBroadcast('delay_broadcast', { serviceId: centre.serviceId, centreId: centre.id });
    res.status(201).json({ broadcast: bcast });
  });

  app.post('/api/staff/sos/:id/acknowledge', requireRole('staff'), (req: AuthedRequest, res) => {
    const sos = store.sosRequests.find((s) => s.id === req.params.id);
    if (!sos || !assertStaffCentre(req.authUser!, sos.centreId)) {
      res.status(403).json({ error: 'SOS not found in your assigned centres.' });
      return;
    }
    sos.status = 'acknowledged';
    sos.acknowledgedBy = req.authUser!.fullName;
    if (sos.citizenId) {
      store.notifications.unshift({
        id: `notif-${crypto.randomUUID().slice(0, 8)}`,
        citizenId: sos.citizenId,
        timestamp: Date.now(),
        title: 'Help is on the way',
        body: `${req.authUser!.fullName} has acknowledged your assistance request at ${sos.waitLocation}.`,
        channels: ['In-App Live Banner'],
        kind: 'staff',
        read: false,
      });
    }
    saveAndBroadcast('sos_acknowledged', { serviceId: sos.serviceId, centreId: sos.centreId });
    res.json({ sos });
  });

  app.post('/api/staff/sos/:id/resolve', requireRole('staff'), (req: AuthedRequest, res) => {
    const sos = store.sosRequests.find((s) => s.id === req.params.id);
    if (!sos || !assertStaffCentre(req.authUser!, sos.centreId)) {
      res.status(403).json({ error: 'SOS not found in your assigned centres.' });
      return;
    }
    sos.status = 'resolved';
    sos.resolvedAt = Date.now();
    saveAndBroadcast('sos_resolved', { serviceId: sos.serviceId, centreId: sos.centreId });
    res.json({ sos });
  });

  app.post('/api/staff/reply', requireRole('staff'), (req: AuthedRequest, res) => {
    const staff = req.authUser!;
    const { tokenId, text } = req.body as { tokenId: string; text: string };
    const tok = store.tokens.find((t) => t.id === tokenId);
    if (!tok || !assertStaffCentre(staff, tok.centreId)) {
      res.status(403).json({ error: 'Token not found in your assigned centres.' });
      return;
    }
    const msg = {
      id: `msg-${crypto.randomUUID().slice(0, 8)}`,
      tokenId: tok.id,
      citizenId: tok.citizenId,
      serviceId: tok.serviceId,
      centreId: tok.centreId,
      senderRole: 'staff' as const,
      senderName: staff.fullName,
      text: text.trim(),
      timestamp: Date.now(),
    };
    store.messages.push(msg);
    if (tok.citizenId) {
      store.notifications.unshift({
        id: `notif-${crypto.randomUUID().slice(0, 8)}`,
        citizenId: tok.citizenId,
        tokenId: tok.id,
        timestamp: Date.now(),
        title: `Message from Counter Staff (${tok.tokenNumber})`,
        body: msg.text,
        channels: tok.notificationChannels,
        kind: 'staff',
        read: false,
      });
    }
    saveAndBroadcast('staff_reply', { serviceId: tok.serviceId, centreId: tok.centreId, tokenId: tok.id });
    res.status(201).json({ message: msg });
  });

  // --- ADMIN PORTAL ROUTES ---
  app.get('/api/admin/dashboard', requireRole('admin'), (req, res) => {
    const filterService = req.query.serviceId as ServiceId | 'all' | undefined;
    const matchesService = (sid: ServiceId) =>
      !filterService || filterService === 'all' || sid === filterService;

    const tokens = store.tokens.filter((t) => matchesService(t.serviceId));
    const counters = store.counters.filter((c) => matchesService(c.serviceId));
    const centres = store.centres.filter((c) => matchesService(c.serviceId));
    const services = store.services.filter((s) => matchesService(s.id));

    const waitingTokens = tokens.filter((t) => t.status === 'waiting');
    const completedTokens = tokens.filter((t) => t.status === 'completed');
    const onHoldTokens = tokens.filter((t) => t.status === 'on_hold');

    const waitTimes = waitingTokens.map((t) => computeTokenBreakdown(t).estimatedMinutes);
    const predictedWaitAvg =
      waitTimes.length > 0
        ? Math.round(waitTimes.reduce((a, b) => a + b, 0) / waitTimes.length)
        : 12;

    const durations = completedTokens.map((t) =>
      t.completedAt && t.calledAt ? Math.max(3, Math.round((t.completedAt - t.calledAt) / 60_000)) : 8
    );
    const avgDuration =
      durations.length > 0
        ? Number((durations.reduce((a, b) => a + b, 0) / durations.length).toFixed(1))
        : 9.2;

    const kpis = {
      totalVisitors: tokens.length + (filterService && filterService !== 'all' ? 42 : 284),
      activeAppointments: tokens.filter((t) => ['scheduled', 'waiting', 'serving'].includes(t.status)).length,
      citizensWaiting: waitingTokens.length,
      averageWait: Math.max(8, Math.round(predictedWaitAvg * 0.9)),
      predictedWait: predictedWaitAvg,
      completedServices: completedTokens.length + (filterService && filterService !== 'all' ? 18 : 134),
      avgServiceDuration: avgDuration,
      accessibilityRequests: tokens.filter((t) => t.needs.length > 0).length + store.sosRequests.length,
      seniorCitizensServed: tokens.filter((t) => t.needs.includes('senior')).length + 28,
      pwdServed: tokens.filter((t) => t.needs.some((n) => n !== 'senior')).length + 34,
      openCounters: counters.filter((c) => c.status === 'open').length,
      totalCounters: counters.length,
      tokensOnHold: onHoldTokens.length,
    };

    const visitorsByService = store.services.map((svc) => {
      const svcTokens = store.tokens.filter((t) => t.serviceId === svc.id);
      const histSum = store.history.hourlyByService[svc.id].reduce((a, b) => a + b, 0);
      return {
        service: svc.prefix,
        name: svc.name.en.replace('Government ', '').replace(' Services', ''),
        visitors: svcTokens.length + Math.round(histSum * 0.25),
        waiting: svcTokens.filter((t) => t.status === 'waiting').length,
      };
    });

    const waitComparisonByService = store.services.map((svc) => {
      const svcWaiting = store.tokens.filter((t) => t.serviceId === svc.id && t.status === 'waiting');
      const pred =
        svcWaiting.length > 0
          ? Math.round(
              svcWaiting.reduce((acc, t) => acc + computeTokenBreakdown(t).estimatedMinutes, 0) /
                svcWaiting.length
            )
          : svc.avgServiceMinutes;
      return {
        name: svc.id.toUpperCase(),
        averageWait: svc.avgServiceMinutes + 3,
        predictedWait: pred,
      };
    });

    const hourLabels = ['9 AM', '10 AM', '11 AM', '12 PM', '1 PM', '2 PM', '3 PM', '4 PM', '5 PM'];
    const peakHeatmap = store.services.map((svc) => ({
      serviceId: svc.id,
      serviceName: svc.name.en,
      hours: hourLabels.map((label, idx) => ({
        hour: label,
        load: store.history.hourlyByService[svc.id][idx] || 20,
      })),
    }));

    const peakLineData = hourLabels.map((hour, idx) => {
      const total = services.reduce(
        (sum, s) => sum + (store.history.hourlyByService[s.id][idx] || 0),
        0
      );
      return { hour, visitors: total };
    });

    const centreCrowdData = centres.slice(0, 9).map((c) => {
      const w = store.tokens.filter((t) => t.centreId === c.id && t.status === 'waiting').length;
      const cap = Math.max(1, store.counters.filter((ctr) => ctr.centreId === c.id && ctr.status === 'open').length * 4);
      return {
        centre: c.area.split('/')[0].trim(),
        waiting: w,
        loadPct: Math.min(100, Math.round(((w + 2) / cap) * 55)),
      };
    });

    const disabledVsGeneralWait = store.services.map((svc) => {
      const general = svc.avgServiceMinutes + 9;
      const disabled = Math.max(4, Math.round(general * (svc.priorityPolicy.enabled ? 0.52 : 0.95)));
      return {
        service: svc.id.toUpperCase(),
        generalWait: general,
        disabledWait: disabled,
      };
    });

    const accessibilityAudit = centres.map((c) => {
      const checks: [keyof typeof c.facilities, string][] = [
        ['wheelchair', 'Wheelchair'],
        ['ramp', 'Ramp access'],
        ['lift', 'Lift'],
        ['accessibleToilet', 'Accessible toilet'],
        ['seating', 'Priority seating'],
        ['assistanceDesk', 'Assistance desk'],
      ];
      const gaps = checks.filter(([k]) => !c.facilities[k]).map(([, label]) => label);
      return {
        centreId: c.id,
        centreName: c.name,
        area: c.area,
        serviceId: c.serviceId,
        rating: 6 - gaps.length,
        gaps,
        facilities: c.facilities,
      };
    });

    const staffList = store.users
      .filter((u) => u.role === 'staff')
      .map(sanitizeUser);

    res.json({
      kpis,
      charts: {
        visitorsByService,
        waitComparisonByService,
        peakHeatmap,
        peakLineData,
        centreCrowdData,
        disabledVsGeneralWait,
        thirtyDayTrend: store.history.thirtyDayTrend,
      },
      accessibilityAudit,
      services: store.services,
      centres: store.centres,
      counters: store.counters,
      staff: staffList,
      broadcasts: store.broadcasts,
      sosRequests: store.sosRequests,
      feedbacks: store.feedbacks,
    });
  });

  app.patch('/api/admin/centres/:id/facilities', requireRole('admin'), (req, res) => {
    const centre = store.centres.find((c) => c.id === req.params.id);
    if (!centre) {
      res.status(404).json({ error: 'Centre not found.' });
      return;
    }
    centre.facilities = { ...centre.facilities, ...req.body };
    saveAndBroadcast('admin_facilities_updated', { serviceId: centre.serviceId, centreId: centre.id });
    res.json({ centre });
  });

  app.patch('/api/admin/counters/:id', requireRole('admin'), (req, res) => {
    const ctr = store.counters.find((c) => c.id === req.params.id);
    if (!ctr) {
      res.status(404).json({ error: 'Counter not found.' });
      return;
    }
    if (typeof req.body.accessible === 'boolean') ctr.accessible = req.body.accessible;
    if (['open', 'paused', 'closed'].includes(req.body.status)) ctr.status = req.body.status;
    saveAndBroadcast('admin_counter_updated', { serviceId: ctr.serviceId, centreId: ctr.centreId });
    res.json({ counter: ctr });
  });

  app.post('/api/admin/staff', requireRole('admin'), (req, res) => {
    const { fullName, username, password, assignedServiceId, assignedCentreIds } = req.body as {
      fullName: string;
      username: string;
      password: string;
      assignedServiceId: ServiceId;
      assignedCentreIds: string[];
    };
    const uname = (username ?? '').trim().toLowerCase();
    if (!fullName?.trim() || !uname || !password || password.length < 4) {
      res.status(400).json({ error: 'Name, username, and password (min 4 chars) are required.' });
      return;
    }
    if (store.users.some((u) => u.username.toLowerCase() === uname)) {
      res.status(409).json({ error: 'Staff username already exists.' });
      return;
    }
    const svc = store.services.find((s) => s.id === assignedServiceId) ?? store.services[0];
    const staffUser: UserAccount = {
      id: `staff-${crypto.randomUUID().slice(0, 8)}`,
      username: uname,
      phone: '080-22001999',
      fullName: fullName.trim(),
      role: 'staff',
      passwordHash: hashPassword(password),
      onboardingCompleted: true,
      assignedServiceId: svc.id,
      assignedCentreIds: Array.isArray(assignedCentreIds) && assignedCentreIds.length > 0
        ? assignedCentreIds
        : store.centres.filter((c) => c.serviceId === svc.id).map((c) => c.id),
      staffTitle: svc.staffRoleLabel,
    };
    store.users.push(staffUser);
    saveAndBroadcast('admin_staff_added', { serviceId: svc.id });
    res.status(201).json({ staff: sanitizeUser(staffUser) });
  });

  app.delete('/api/admin/staff/:id', requireRole('admin'), (req, res) => {
    const idx = store.users.findIndex((u) => u.id === req.params.id && u.role === 'staff');
    if (idx < 0) {
      res.status(404).json({ error: 'Staff account not found.' });
      return;
    }
    store.users.splice(idx, 1);
    saveAndBroadcast('admin_staff_removed');
    res.json({ ok: true });
  });

  app.put('/api/admin/services/:id/policy', requireRole('admin'), (req, res) => {
    const svc = store.services.find((s) => s.id === req.params.id);
    if (!svc) {
      res.status(404).json({ error: 'Service not found.' });
      return;
    }
    svc.priorityPolicy = {
      ...svc.priorityPolicy,
      enabled: Boolean(req.body.enabled),
      windowMinutes: Math.max(5, Math.min(60, Number(req.body.windowMinutes ?? svc.priorityPolicy.windowMinutes))),
      maxConsecutive: Math.max(1, Math.min(5, Number(req.body.maxConsecutive ?? svc.priorityPolicy.maxConsecutive))),
      eligibleGroups: Array.isArray(req.body.eligibleGroups)
        ? req.body.eligibleGroups
        : svc.priorityPolicy.eligibleGroups,
    };
    // Re-evaluate waiting tokens' priority orderKeys immediately
    for (const tok of store.tokens) {
      if (tok.serviceId === svc.id && tok.status === 'waiting') {
        const elig = evaluatePriorityEligibility(tok.needs, svc.priorityPolicy);
        tok.priorityEligible = elig.eligible;
        tok.priorityReason = elig.reason;
        tok.orderKey = computeOrderKey(tok.createdAt, elig.eligible, svc.priorityPolicy);
      }
    }
    saveAndBroadcast('admin_policy_updated', { serviceId: svc.id });
    res.json({ service: svc });
  });

  app.post('/api/admin/broadcast', requireRole('admin'), (req: AuthedRequest, res) => {
    const { serviceId, centreId, minutes, message } = req.body as {
      serviceId: ServiceId;
      centreId?: string;
      minutes: number;
      message: string;
    };
    const bcast = {
      id: `bcast-${crypto.randomUUID().slice(0, 8)}`,
      serviceId,
      centreId: centreId || undefined,
      minutes: Math.max(0, Number(minutes || 10)),
      message: message?.trim() || `Admin notice for ${serviceId}`,
      active: true,
      createdAt: Date.now(),
      createdBy: req.authUser!.username,
    };
    store.broadcasts.unshift(bcast);
    saveAndBroadcast('admin_broadcast', { serviceId, centreId });
    res.status(201).json({ broadcast: bcast });
  });

  app.get('/api/admin/reports/csv', requireRole('admin'), (req, res) => {
    const reportType = (req.query.type as string) || 'daily';
    const rows: string[] = [];

    if (reportType === 'monthly') {
      rows.push('Date,Total_Visitors,Avg_Wait_Minutes,Disabled_Priority_Wait_Minutes');
      for (const row of store.history.thirtyDayTrend) {
        rows.push(`"${row.day}",${row.visitors},${row.avgWait},${row.disabledWait}`);
      }
    } else if (reportType === 'centre') {
      rows.push('Centre_ID,Centre_Name,Area,Service,Open_Counters,Waiting_Tokens,Accessibility_Score_Out_Of_6');
      for (const c of store.centres) {
        const openC = store.counters.filter((ctr) => ctr.centreId === c.id && ctr.status === 'open').length;
        const waitT = store.tokens.filter((t) => t.centreId === c.id && t.status === 'waiting').length;
        const score = Object.values(c.facilities).filter(Boolean).length;
        rows.push(`"${c.id}","${c.name}","${c.area}","${c.serviceId}",${openC},${waitT},${score}`);
      }
    } else {
      rows.push('Token,Service,Centre,Department,Status,Priority_Eligible,Needs,Wait_Location,Slot');
      for (const t of store.tokens) {
        rows.push(
          `"${t.tokenNumber}","${t.serviceId}","${t.centreId}","${t.departmentId}","${t.status}",${t.priorityEligible},"${t.needs.join('+')}","${t.waitLocation}","${t.slotLabel}"`
        );
      }
    }

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="suvidha-${reportType}-report.csv"`);
    res.send(rows.join('\n'));
  });

  app.post('/api/admin/reset-demo', requireRole('admin'), (_req, res) => {
    store = buildBengaluruSeedStore();
    saveAndBroadcast('demo_reset');
    res.json({ ok: true, message: 'Bengaluru demo data reset to initial state.' });
  });

  // --- VITE / STATIC SERVING ---
  if (process.env.NODE_ENV === 'production' && fs.existsSync(path.resolve(__dirname, 'dist'))) {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SUVIDHA server listening on http://localhost:${PORT}`);
  });
}

startServer();
