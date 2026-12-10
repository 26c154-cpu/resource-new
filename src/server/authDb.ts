import Database from 'better-sqlite3';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { isMainCreatorEmail } from '../data/mockData.ts';
import type { LoginEvent, RegisteredAccount } from '../types/index.ts';
import { resolveDataDir } from './kvStore.ts';

export interface StoredAuthSession {
  sessionId: string;
  tokenHash: string;
  expiresAt: number;
  refreshTokenHash?: string;
  refreshExpiresAt?: number;
  prevRefreshTokenHash?: string;
  prevRefreshGraceUntil?: number;
  userId: string;
  email: string;
  name: string;
  department: RegisteredAccount['department'];
  role: 'student' | 'admin';
  loginAt: string;
  lastActiveAt: number;
  lastHeartbeatAt?: number;
  deviceLabel?: string;
  ip?: string;
}

export interface StoredPasswordReset {
  codeHash: string;
  expiresAt: number;
  attempts: number;
  requestedAt?: string;
  adminCode?: string;
}

export interface AuthDbSnapshot {
  registeredAccounts: RegisteredAccount[];
  sessions: StoredAuthSession[];
  revokedTokens: Array<{ tokenHash: string; expiresAt: number }>;
  passwordResets: Record<string, StoredPasswordReset>;
  loginEvents: LoginEvent[];
}

const MAX_LOGIN_EVENTS = 5000;

let dbInstance: Database.Database | null = null;
let dbInitFailed = false;

function openSqliteCandidate(): Database.Database | null {
  const candidates = [
    path.join(resolveDataDir(), 'resource-auth.db'),
    path.join(os.tmpdir(), 'resource-psgitech-data', 'resource-auth.db'),
    ':memory:',
  ];
  for (const candidate of candidates) {
    try {
      if (candidate !== ':memory:') {
        fs.mkdirSync(path.dirname(candidate), { recursive: true });
      }
      const db = new Database(candidate);
      if (candidate !== ':memory:') {
        db.pragma('journal_mode = WAL');
      }
      db.pragma('synchronous = NORMAL');
      db.pragma('foreign_keys = ON');
      db.pragma('busy_timeout = 5000');
      return db;
    } catch {
      // Try next fallback candidate
    }
  }
  return null;
}

function getAuthDb(): Database.Database | null {
  if (dbInstance) return dbInstance;
  if (dbInitFailed) return null;

  try {
    const db = openSqliteCandidate();
    if (!db) {
      dbInitFailed = true;
      return null;
    }

    db.exec(`
      CREATE TABLE IF NOT EXISTS registered_accounts (
        email TEXT PRIMARY KEY COLLATE NOCASE,
        id TEXT NOT NULL,
        name TEXT NOT NULL,
        reg_no TEXT NOT NULL,
        phone TEXT NOT NULL DEFAULT '',
        whatsapp TEXT NOT NULL DEFAULT '',
        department TEXT NOT NULL,
        academic_year TEXT NOT NULL,
        semester TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'student',
        verified INTEGER NOT NULL DEFAULT 1,
        green_points INTEGER NOT NULL DEFAULT 100,
        bio TEXT NOT NULL DEFAULT '',
        banned INTEGER NOT NULL DEFAULT 0,
        ban_reason TEXT,
        password_hash TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS auth_sessions (
        session_id TEXT PRIMARY KEY,
        token_hash TEXT NOT NULL,
        refresh_token_hash TEXT,
        prev_refresh_token_hash TEXT,
        prev_refresh_grace_until INTEGER,
        user_id TEXT NOT NULL,
        email TEXT NOT NULL COLLATE NOCASE,
        name TEXT NOT NULL,
        department TEXT NOT NULL,
        role TEXT NOT NULL,
        login_at TEXT NOT NULL,
        last_active_at INTEGER NOT NULL,
        last_heartbeat_at INTEGER,
        expires_at INTEGER NOT NULL,
        refresh_expires_at INTEGER,
        device_label TEXT,
        ip TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_auth_sessions_email ON auth_sessions(email);
      CREATE INDEX IF NOT EXISTS idx_auth_sessions_token_hash ON auth_sessions(token_hash);
      CREATE INDEX IF NOT EXISTS idx_auth_sessions_refresh_hash ON auth_sessions(refresh_token_hash);

      CREATE TABLE IF NOT EXISTS revoked_tokens (
        token_hash TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS password_resets (
        email TEXT PRIMARY KEY COLLATE NOCASE,
        code_hash TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        requested_at TEXT,
        admin_code TEXT
      );

      CREATE TABLE IF NOT EXISTS login_events (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL COLLATE NOCASE,
        name TEXT NOT NULL,
        department TEXT NOT NULL,
        event TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        device_label TEXT,
        ip TEXT,
        detail TEXT,
        seq INTEGER NOT NULL DEFAULT 0
      );

      CREATE INDEX IF NOT EXISTS idx_login_events_seq ON login_events(seq DESC);

      CREATE TABLE IF NOT EXISTS campus_documents (
        doc_key TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );
    `);

    dbInstance = db;
    return db;
  } catch (err) {
    dbInitFailed = true;
    console.warn('[RE:SOURCE AuthDB] Could not initialize SQLite database:', err instanceof Error ? err.message : err);
    return null;
  }
}

export function isAuthDbConnected(): boolean {
  const db = getAuthDb();
  if (!db) return false;
  try {
    const row = db.prepare('SELECT 1 AS ok').get() as { ok?: number } | undefined;
    return row?.ok === 1;
  } catch {
    return false;
  }
}

function rowToAccount(row: Record<string, unknown>): RegisteredAccount {
  const cleanEmail = String(row.email || '').trim().toLowerCase();
  const isMain = isMainCreatorEmail(cleanEmail);
  return {
    id: String(row.id || ''),
    name: String(row.name || ''),
    email: cleanEmail,
    regNo: String(row.reg_no || ''),
    phone: String(row.phone || ''),
    whatsapp: String(row.whatsapp || ''),
    department: String(row.department || 'CSE') as RegisteredAccount['department'],
    academicYear: String(row.academic_year || '2nd Year') as RegisteredAccount['academicYear'],
    semester: String(row.semester || 'Sem 4'),
    role: isMain ? 'admin' : 'student',
    verified: Boolean(row.verified),
    greenPoints: Number(row.green_points ?? 100),
    bio: row.bio ? String(row.bio) : '',
    banned: isMain ? false : Boolean(row.banned),
    ...(row.ban_reason ? { banReason: String(row.ban_reason) } : {}),
    ...(row.password_hash ? { passwordHash: String(row.password_hash) } : {}),
    createdAt: String(row.created_at || ''),
  };
}

function rowToSession(row: Record<string, unknown>): StoredAuthSession {
  return {
    sessionId: String(row.session_id || ''),
    tokenHash: String(row.token_hash || ''),
    ...(row.refresh_token_hash ? { refreshTokenHash: String(row.refresh_token_hash) } : {}),
    ...(row.prev_refresh_token_hash ? { prevRefreshTokenHash: String(row.prev_refresh_token_hash) } : {}),
    ...(typeof row.prev_refresh_grace_until === 'number'
      ? { prevRefreshGraceUntil: row.prev_refresh_grace_until }
      : {}),
    userId: String(row.user_id || ''),
    email: String(row.email || '').trim().toLowerCase(),
    name: String(row.name || ''),
    department: String(row.department || 'CSE') as RegisteredAccount['department'],
    role: row.role === 'admin' ? 'admin' : 'student',
    loginAt: String(row.login_at || ''),
    lastActiveAt: Number(row.last_active_at || Date.now()),
    ...(typeof row.last_heartbeat_at === 'number' ? { lastHeartbeatAt: row.last_heartbeat_at } : {}),
    expiresAt: Number(row.expires_at || Date.now()),
    ...(typeof row.refresh_expires_at === 'number' ? { refreshExpiresAt: row.refresh_expires_at } : {}),
    ...(row.device_label ? { deviceLabel: String(row.device_label) } : {}),
    ...(row.ip ? { ip: String(row.ip) } : {}),
  };
}

export function initAndLoadAuthDb(seedState: AuthDbSnapshot): AuthDbSnapshot {
  const db = getAuthDb();
  if (!db) return seedState;

  const insertAccStmt = db.prepare(`
    INSERT OR IGNORE INTO registered_accounts (
      email, id, name, reg_no, phone, whatsapp, department, academic_year,
      semester, role, verified, green_points, bio, banned, ban_reason, password_hash, created_at
    ) VALUES (
      @email, @id, @name, @reg_no, @phone, @whatsapp, @department, @academic_year,
      @semester, @role, @verified, @green_points, @bio, @banned, @ban_reason, @password_hash, @created_at
    )
  `);

  const insertSessStmt = db.prepare(`
    INSERT OR IGNORE INTO auth_sessions (
      session_id, token_hash, refresh_token_hash, prev_refresh_token_hash, prev_refresh_grace_until,
      user_id, email, name, department, role, login_at, last_active_at, last_heartbeat_at,
      expires_at, refresh_expires_at, device_label, ip
    ) VALUES (
      @session_id, @token_hash, @refresh_token_hash, @prev_refresh_token_hash, @prev_refresh_grace_until,
      @user_id, @email, @name, @department, @role, @login_at, @last_active_at, @last_heartbeat_at,
      @expires_at, @refresh_expires_at, @device_label, @ip
    )
  `);

  const insertRevokedStmt = db.prepare(`
    INSERT OR IGNORE INTO revoked_tokens (token_hash, expires_at)
    VALUES (@token_hash, @expires_at)
  `);

  const insertResetStmt = db.prepare(`
    INSERT OR IGNORE INTO password_resets (email, code_hash, expires_at, attempts, requested_at, admin_code)
    VALUES (@email, @code_hash, @expires_at, @attempts, @requested_at, @admin_code)
  `);

  const insertEventStmt = db.prepare(`
    INSERT OR IGNORE INTO login_events (id, email, name, department, event, timestamp, device_label, ip, detail, seq)
    VALUES (@id, @email, @name, @department, @event, @timestamp, @device_label, @ip, @detail, @seq)
  `);

  const migrateTx = db.transaction(() => {
    for (const acc of seedState.registeredAccounts) {
      if (!acc?.email) continue;
      const cleanEmail = acc.email.trim().toLowerCase();
      insertAccStmt.run({
        email: cleanEmail,
        id: acc.id,
        name: acc.name,
        reg_no: acc.regNo,
        phone: acc.phone || '',
        whatsapp: acc.whatsapp || '',
        department: acc.department || 'CSE',
        academic_year: acc.academicYear || '2nd Year',
        semester: acc.semester || 'Sem 4',
        role: isMainCreatorEmail(cleanEmail) ? 'admin' : 'student',
        verified: acc.verified ? 1 : 0,
        green_points: acc.greenPoints ?? 100,
        bio: acc.bio || '',
        banned: isMainCreatorEmail(cleanEmail) ? 0 : acc.banned ? 1 : 0,
        ban_reason: acc.banReason ?? null,
        password_hash: acc.passwordHash ?? null,
        created_at: acc.createdAt || new Date().toISOString().slice(0, 10),
      });
    }

    for (const s of seedState.sessions) {
      if (!s?.sessionId || !s?.tokenHash) continue;
      insertSessStmt.run({
        session_id: s.sessionId,
        token_hash: s.tokenHash,
        refresh_token_hash: s.refreshTokenHash ?? null,
        prev_refresh_token_hash: s.prevRefreshTokenHash ?? null,
        prev_refresh_grace_until: s.prevRefreshGraceUntil ?? null,
        user_id: s.userId,
        email: s.email.trim().toLowerCase(),
        name: s.name,
        department: s.department,
        role: s.role,
        login_at: s.loginAt,
        last_active_at: s.lastActiveAt,
        last_heartbeat_at: s.lastHeartbeatAt ?? s.lastActiveAt,
        expires_at: s.expiresAt,
        refresh_expires_at: s.refreshExpiresAt ?? null,
        device_label: s.deviceLabel ?? null,
        ip: s.ip ?? null,
      });
    }

    for (const r of seedState.revokedTokens) {
      if (!r?.tokenHash) continue;
      insertRevokedStmt.run({ token_hash: r.tokenHash, expires_at: r.expiresAt });
    }

    for (const [email, rec] of Object.entries(seedState.passwordResets || {})) {
      if (!email || !rec?.codeHash) continue;
      insertResetStmt.run({
        email: email.trim().toLowerCase(),
        code_hash: rec.codeHash,
        expires_at: rec.expiresAt,
        attempts: rec.attempts ?? 0,
        requested_at: rec.requestedAt ?? null,
        admin_code: rec.adminCode ?? null,
      });
    }

    const totalEvts = seedState.loginEvents.length;
    seedState.loginEvents.forEach((ev, idx) => {
      if (!ev?.id) return;
      insertEventStmt.run({
        id: ev.id,
        email: ev.email.trim().toLowerCase(),
        name: ev.name,
        department: ev.department,
        event: ev.event,
        timestamp: ev.timestamp,
        device_label: ev.deviceLabel ?? null,
        ip: ev.ip ?? null,
        detail: ev.detail ?? null,
        seq: totalEvts - idx,
      });
    });
  });

  migrateTx();

  return loadAuthSnapshotFromDb();
}

export function loadAuthSnapshotFromDb(): AuthDbSnapshot {
  const db = getAuthDb();
  if (!db) {
    return {
      registeredAccounts: [],
      sessions: [],
      revokedTokens: [],
      passwordResets: {},
      loginEvents: [],
    };
  }

  const accRows = db.prepare('SELECT * FROM registered_accounts ORDER BY rowid DESC').all() as Record<
    string,
    unknown
  >[];
  const sessRows = db.prepare('SELECT * FROM auth_sessions ORDER BY last_active_at DESC').all() as Record<
    string,
    unknown
  >[];
  const revokedRows = db.prepare('SELECT token_hash, expires_at FROM revoked_tokens').all() as Array<{
    token_hash: string;
    expires_at: number;
  }>;
  const resetRows = db.prepare('SELECT * FROM password_resets').all() as Record<string, unknown>[];
  const eventRows = db
    .prepare('SELECT * FROM login_events ORDER BY seq DESC, rowid DESC LIMIT ?')
    .all(MAX_LOGIN_EVENTS) as Record<string, unknown>[];

  const passwordResets: Record<string, StoredPasswordReset> = {};
  for (const row of resetRows) {
    const email = String(row.email || '').trim().toLowerCase();
    if (!email) continue;
    passwordResets[email] = {
      codeHash: String(row.code_hash || ''),
      expiresAt: Number(row.expires_at || 0),
      attempts: Number(row.attempts || 0),
      ...(row.requested_at ? { requestedAt: String(row.requested_at) } : {}),
      ...(row.admin_code ? { adminCode: String(row.admin_code) } : {}),
    };
  }

  const loginEvents: LoginEvent[] = eventRows.map((row) => ({
    id: String(row.id || ''),
    email: String(row.email || '').trim().toLowerCase(),
    name: String(row.name || ''),
    department: String(row.department || 'CSE') as LoginEvent['department'],
    event: String(row.event || 'login') as LoginEvent['event'],
    timestamp: String(row.timestamp || ''),
    ...(row.device_label ? { deviceLabel: String(row.device_label) } : {}),
    ...(row.ip ? { ip: String(row.ip) } : {}),
    ...(row.detail ? { detail: String(row.detail) } : {}),
  }));

  return {
    registeredAccounts: accRows.map(rowToAccount),
    sessions: sessRows.map(rowToSession),
    revokedTokens: revokedRows.map((r) => ({ tokenHash: r.token_hash, expiresAt: r.expires_at })),
    passwordResets,
    loginEvents,
  };
}

export function dbFindAccountByEmail(email: string): RegisteredAccount | null {
  const db = getAuthDb();
  if (!db) return null;
  const cleanEmail = email.trim().toLowerCase();
  const row = db.prepare('SELECT * FROM registered_accounts WHERE email = ?').get(cleanEmail) as
    | Record<string, unknown>
    | undefined;
  return row ? rowToAccount(row) : null;
}

export function syncAuthSnapshotToDb(snapshot: AuthDbSnapshot): boolean {
  const db = getAuthDb();
  if (!db) return false;

  const upsertAcc = db.prepare(`
    INSERT INTO registered_accounts (
      email, id, name, reg_no, phone, whatsapp, department, academic_year,
      semester, role, verified, green_points, bio, banned, ban_reason, password_hash, created_at
    ) VALUES (
      @email, @id, @name, @reg_no, @phone, @whatsapp, @department, @academic_year,
      @semester, @role, @verified, @green_points, @bio, @banned, @ban_reason, @password_hash, @created_at
    )
    ON CONFLICT(email) DO UPDATE SET
      id = excluded.id,
      name = excluded.name,
      reg_no = excluded.reg_no,
      phone = excluded.phone,
      whatsapp = excluded.whatsapp,
      department = excluded.department,
      academic_year = excluded.academic_year,
      semester = excluded.semester,
      role = excluded.role,
      verified = excluded.verified,
      green_points = excluded.green_points,
      bio = excluded.bio,
      banned = excluded.banned,
      ban_reason = excluded.ban_reason,
      password_hash = COALESCE(excluded.password_hash, registered_accounts.password_hash)
  `);

  const upsertSess = db.prepare(`
    INSERT INTO auth_sessions (
      session_id, token_hash, refresh_token_hash, prev_refresh_token_hash, prev_refresh_grace_until,
      user_id, email, name, department, role, login_at, last_active_at, last_heartbeat_at,
      expires_at, refresh_expires_at, device_label, ip
    ) VALUES (
      @session_id, @token_hash, @refresh_token_hash, @prev_refresh_token_hash, @prev_refresh_grace_until,
      @user_id, @email, @name, @department, @role, @login_at, @last_active_at, @last_heartbeat_at,
      @expires_at, @refresh_expires_at, @device_label, @ip
    )
    ON CONFLICT(session_id) DO UPDATE SET
      token_hash = excluded.token_hash,
      refresh_token_hash = excluded.refresh_token_hash,
      prev_refresh_token_hash = excluded.prev_refresh_token_hash,
      prev_refresh_grace_until = excluded.prev_refresh_grace_until,
      last_active_at = excluded.last_active_at,
      last_heartbeat_at = excluded.last_heartbeat_at,
      expires_at = excluded.expires_at,
      refresh_expires_at = excluded.refresh_expires_at,
      device_label = excluded.device_label,
      ip = excluded.ip
  `);

  const upsertRevoked = db.prepare(`
    INSERT INTO revoked_tokens (token_hash, expires_at)
    VALUES (@token_hash, @expires_at)
    ON CONFLICT(token_hash) DO UPDATE SET expires_at = excluded.expires_at
  `);

  const upsertReset = db.prepare(`
    INSERT INTO password_resets (email, code_hash, expires_at, attempts, requested_at, admin_code)
    VALUES (@email, @code_hash, @expires_at, @attempts, @requested_at, @admin_code)
    ON CONFLICT(email) DO UPDATE SET
      code_hash = excluded.code_hash,
      expires_at = excluded.expires_at,
      attempts = excluded.attempts,
      requested_at = excluded.requested_at,
      admin_code = excluded.admin_code
  `);

  const insertEvent = db.prepare(`
    INSERT OR IGNORE INTO login_events (id, email, name, department, event, timestamp, device_label, ip, detail, seq)
    VALUES (@id, @email, @name, @department, @event, @timestamp, @device_label, @ip, @detail, @seq)
  `);

  try {
    const syncTx = db.transaction(() => {
      const currentEmails = new Set<string>();
      for (const acc of snapshot.registeredAccounts) {
        if (!acc?.email) continue;
        const cleanEmail = acc.email.trim().toLowerCase();
        currentEmails.add(cleanEmail);
        upsertAcc.run({
          email: cleanEmail,
          id: acc.id,
          name: acc.name,
          reg_no: acc.regNo,
          phone: acc.phone || '',
          whatsapp: acc.whatsapp || '',
          department: acc.department || 'CSE',
          academic_year: acc.academicYear || '2nd Year',
          semester: acc.semester || 'Sem 4',
          role: isMainCreatorEmail(cleanEmail) ? 'admin' : 'student',
          verified: acc.verified ? 1 : 0,
          green_points: acc.greenPoints ?? 100,
          bio: acc.bio || '',
          banned: isMainCreatorEmail(cleanEmail) ? 0 : acc.banned ? 1 : 0,
          ban_reason: acc.banReason ?? null,
          password_hash: acc.passwordHash ?? null,
          created_at: acc.createdAt || new Date().toISOString().slice(0, 10),
        });
      }

      const existingAccRows = db.prepare('SELECT email FROM registered_accounts').all() as Array<{ email: string }>;
      const delAcc = db.prepare('DELETE FROM registered_accounts WHERE email = ?');
      for (const row of existingAccRows) {
        if (!currentEmails.has(row.email.toLowerCase())) {
          delAcc.run(row.email);
        }
      }

      const currentSessionIds = new Set<string>();
      for (const s of snapshot.sessions) {
        if (!s?.sessionId || !s?.tokenHash) continue;
        currentSessionIds.add(s.sessionId);
        upsertSess.run({
          session_id: s.sessionId,
          token_hash: s.tokenHash,
          refresh_token_hash: s.refreshTokenHash ?? null,
          prev_refresh_token_hash: s.prevRefreshTokenHash ?? null,
          prev_refresh_grace_until: s.prevRefreshGraceUntil ?? null,
          user_id: s.userId,
          email: s.email.trim().toLowerCase(),
          name: s.name,
          department: s.department,
          role: s.role,
          login_at: s.loginAt,
          last_active_at: s.lastActiveAt,
          last_heartbeat_at: s.lastHeartbeatAt ?? s.lastActiveAt,
          expires_at: s.expiresAt,
          refresh_expires_at: s.refreshExpiresAt ?? null,
          device_label: s.deviceLabel ?? null,
          ip: s.ip ?? null,
        });
      }

      const existingSessRows = db.prepare('SELECT session_id FROM auth_sessions').all() as Array<{
        session_id: string;
      }>;
      const delSess = db.prepare('DELETE FROM auth_sessions WHERE session_id = ?');
      for (const row of existingSessRows) {
        if (!currentSessionIds.has(row.session_id)) {
          delSess.run(row.session_id);
        }
      }

      const currentRevoked = new Set<string>();
      for (const r of snapshot.revokedTokens) {
        if (!r?.tokenHash) continue;
        currentRevoked.add(r.tokenHash);
        upsertRevoked.run({ token_hash: r.tokenHash, expires_at: r.expiresAt });
      }
      const existingRevokedRows = db.prepare('SELECT token_hash FROM revoked_tokens').all() as Array<{
        token_hash: string;
      }>;
      const delRevoked = db.prepare('DELETE FROM revoked_tokens WHERE token_hash = ?');
      for (const row of existingRevokedRows) {
        if (!currentRevoked.has(row.token_hash)) {
          delRevoked.run(row.token_hash);
        }
      }

      const currentResetEmails = new Set<string>();
      for (const [email, rec] of Object.entries(snapshot.passwordResets || {})) {
        if (!email || !rec?.codeHash) continue;
        const cleanEmail = email.trim().toLowerCase();
        currentResetEmails.add(cleanEmail);
        upsertReset.run({
          email: cleanEmail,
          code_hash: rec.codeHash,
          expires_at: rec.expiresAt,
          attempts: rec.attempts ?? 0,
          requested_at: rec.requestedAt ?? null,
          admin_code: rec.adminCode ?? null,
        });
      }
      const existingResetRows = db.prepare('SELECT email FROM password_resets').all() as Array<{ email: string }>;
      const delReset = db.prepare('DELETE FROM password_resets WHERE email = ?');
      for (const row of existingResetRows) {
        if (!currentResetEmails.has(row.email.toLowerCase())) {
          delReset.run(row.email);
        }
      }

      const totalEvts = snapshot.loginEvents.length;
      snapshot.loginEvents.slice(0, MAX_LOGIN_EVENTS).forEach((ev, idx) => {
        if (!ev?.id) return;
        insertEvent.run({
          id: ev.id,
          email: ev.email.trim().toLowerCase(),
          name: ev.name,
          department: ev.department,
          event: ev.event,
          timestamp: ev.timestamp,
          device_label: ev.deviceLabel ?? null,
          ip: ev.ip ?? null,
          detail: ev.detail ?? null,
          seq: Date.now() + (totalEvts - idx),
        });
      });
    });

    syncTx();
    return true;
  } catch (err) {
    console.warn('[RE:SOURCE AuthDB] Failed to sync auth snapshot to SQLite:', err instanceof Error ? err.message : err);
    return false;
  }
}

export function dbLoadCampusDocument<T>(docKey: string): T | null {
  const db = getAuthDb();
  if (!db) return null;
  try {
    const row = db
      .prepare('SELECT payload_json FROM campus_documents WHERE doc_key = ?')
      .get(docKey) as { payload_json?: string } | undefined;
    if (!row?.payload_json) return null;
    return JSON.parse(row.payload_json) as T;
  } catch (err) {
    console.warn(`[RE:SOURCE AuthDB] Failed to load campus document "${docKey}":`, err instanceof Error ? err.message : err);
    return null;
  }
}

export function dbSaveCampusDocument(docKey: string, payload: unknown): boolean {
  const db = getAuthDb();
  if (!db) return false;
  try {
    db.prepare(`
      INSERT INTO campus_documents (doc_key, payload_json, updated_at_ms)
      VALUES (?, ?, ?)
      ON CONFLICT(doc_key) DO UPDATE SET
        payload_json = excluded.payload_json,
        updated_at_ms = excluded.updated_at_ms
    `).run(docKey, JSON.stringify(payload), Date.now());
    return true;
  } catch (err) {
    console.warn(`[RE:SOURCE AuthDB] Failed to save campus document "${docKey}":`, err instanceof Error ? err.message : err);
    return false;
  }
}

