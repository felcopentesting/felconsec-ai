import Database from 'better-sqlite3';
import path from 'path';
import { app } from 'electron';
import { Session, Finding, Credential, PentestPhase } from '../shared/types';

let db: Database.Database | null = null;

export function initDatabase(): Database.Database {
  const dbPath = path.join(app.getPath('userData'), 'pentest-triad.db');
  db = new Database(dbPath);

  db.exec(`
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      target TEXT NOT NULL,
      model TEXT NOT NULL,
      status TEXT DEFAULT 'active',
      currentPhase TEXT DEFAULT 'pre-recon',
      createdAt INTEGER NOT NULL,
      updatedAt INTEGER NOT NULL,
      scopeTarget TEXT NOT NULL,
      allowedTools TEXT NOT NULL,
      requireApproval INTEGER DEFAULT 1,
      offScopeRefusal INTEGER DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS findings (
      id TEXT PRIMARY KEY,
      sessionId TEXT NOT NULL,
      severity TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      evidence TEXT,
      tool TEXT NOT NULL,
      cwe TEXT,
      cvss REAL,
      createdAt INTEGER NOT NULL,
      phase TEXT NOT NULL,
      FOREIGN KEY (sessionId) REFERENCES sessions(id)
    );

    CREATE TABLE IF NOT EXISTS credentials (
      id TEXT PRIMARY KEY,
      sessionId TEXT NOT NULL,
      service TEXT NOT NULL,
      username TEXT,
      password TEXT,
      hash TEXT,
      source TEXT NOT NULL,
      createdAt INTEGER NOT NULL,
      FOREIGN KEY (sessionId) REFERENCES sessions(id)
    );

    CREATE TABLE IF NOT EXISTS chat_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sessionId TEXT NOT NULL,
      role TEXT NOT NULL,
      content TEXT NOT NULL,
      timestamp INTEGER NOT NULL,
      metadata TEXT,
      FOREIGN KEY (sessionId) REFERENCES sessions(id)
    );

    CREATE INDEX IF NOT EXISTS idx_findings_session ON findings(sessionId);
    CREATE INDEX IF NOT EXISTS idx_credentials_session ON credentials(sessionId);
    CREATE INDEX IF NOT EXISTS idx_chat_session ON chat_history(sessionId);
  `);

  return db;
}

export function getDb(): Database.Database {
  if (!db) throw new Error('Database not initialized');
  return db;
}

export function createSession(session: Session): void {
  const stmt = getDb().prepare(`
    INSERT INTO sessions (id, target, model, status, currentPhase, createdAt, updatedAt, scopeTarget, allowedTools, requireApproval, offScopeRefusal)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  stmt.run(
    session.id,
    session.target,
    session.model,
    session.status,
    session.currentPhase,
    session.createdAt,
    session.updatedAt,
    session.scope.target,
    JSON.stringify(session.scope.allowedTools),
    session.scope.requireApproval ? 1 : 0,
    session.scope.offScopeRefusal ? 1 : 0
  );
}

export function getSession(id: string): Session | null {
  const row = getDb().prepare('SELECT * FROM sessions WHERE id = ?').get(id) as any;
  if (!row) return null;

  return {
    id: row.id,
    target: row.target,
    model: row.model,
    status: row.status,
    currentPhase: row.currentPhase as PentestPhase,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    scope: {
      target: row.scopeTarget,
      allowedTools: JSON.parse(row.allowedTools),
      requireApproval: !!row.requireApproval,
      offScopeRefusal: !!row.offScopeRefusal,
    }
  };
}

export function listSessions(): Session[] {
  const rows = getDb().prepare('SELECT * FROM sessions ORDER BY createdAt DESC').all() as any[];
  return rows.map(row => ({
    id: row.id,
    target: row.target,
    model: row.model,
    status: row.status,
    currentPhase: row.currentPhase as PentestPhase,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    scope: {
      target: row.scopeTarget,
      allowedTools: JSON.parse(row.allowedTools),
      requireApproval: !!row.requireApproval,
      offScopeRefusal: !!row.offScopeRefusal,
    }
  }));
}

export function updateSessionPhase(id: string, phase: PentestPhase): void {
  getDb().prepare(
    'UPDATE sessions SET currentPhase = ?, updatedAt = ? WHERE id = ?'
  ).run(phase, Date.now(), id);
}

export function addFinding(finding: Omit<Finding, 'id' | 'createdAt'>): Finding {
  const id = crypto.randomUUID();
  const createdAt = Date.now();

  getDb().prepare(`
    INSERT INTO findings (id, sessionId, severity, title, description, evidence, tool, cwe, cvss, createdAt, phase)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id, finding.sessionId, finding.severity, finding.title,
    finding.description, finding.evidence || '', finding.tool,
    finding.cwe || null, finding.cvss || null, createdAt, finding.phase
  );

  return { ...finding, id, createdAt };
}

export function getFindings(sessionId: string): Finding[] {
  return getDb().prepare(
    'SELECT * FROM findings WHERE sessionId = ? ORDER BY createdAt DESC'
  ).all(sessionId) as Finding[];
}

export function addCredential(cred: Omit<Credential, 'id' | 'createdAt'>): Credential {
  const id = crypto.randomUUID();
  const createdAt = Date.now();

  getDb().prepare(`
    INSERT INTO credentials (id, sessionId, service, username, password, hash, source, createdAt)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(id, cred.sessionId, cred.service, cred.username || null, cred.password || null, cred.hash || null, cred.source, createdAt);

  return { ...cred, id, createdAt };
}

export function getCredentials(sessionId: string): Credential[] {
  return getDb().prepare(
    'SELECT * FROM credentials WHERE sessionId = ? ORDER BY createdAt DESC'
  ).all(sessionId) as Credential[];
}

export function addChatMessage(sessionId: string, role: string, content: string, metadata?: Record<string, any>): void {
  getDb().prepare(`
    INSERT INTO chat_history (sessionId, role, content, timestamp, metadata)
    VALUES (?, ?, ?, ?, ?)
  `).run(sessionId, role, content, Date.now(), metadata ? JSON.stringify(metadata) : null);
}

export function getChatHistory(sessionId: string): Array<{role: string, content: string, timestamp: number, metadata?: any}> {
  const rows = getDb().prepare(
    'SELECT role, content, timestamp, metadata FROM chat_history WHERE sessionId = ? ORDER BY timestamp ASC'
  ).all(sessionId) as any[];

  return rows.map(r => ({
    role: r.role,
    content: r.content,
    timestamp: r.timestamp,
    metadata: r.metadata ? JSON.parse(r.metadata) : undefined
  }));
}
