import { DatabaseSync } from 'node:sqlite';

export interface SubmissionRecord {
  id: number;
  origin: string;
  public_key: string;
  expected_manifest_sha256: string;
  status: 'pending' | 'auditing' | 'awaiting_human' | 'approved' | 'rejected';
  reject_reason: string | null;
  created_at: string;
  updated_at: string;
}

export interface CrawlStateRecord {
  origin: string;
  anchored_public_key: string;
  last_etag: string | null;
  last_manifest_sha256: string;
  last_checked_at: string;
  consecutive_failures: number;
}

export interface AuditRunRecord {
  id: number;
  submission_id: number;
  origin: string;
  verdict: string;
  report_json: string;
  created_at: string;
}

/**
 * 极简 3 张表 SQLite 过程态存储（基于 Node 24 原生 node:sqlite，零 Prisma、零原生编译依赖）。
 */
export class AuditorDatabase {
  readonly db: DatabaseSync;
  private closed = false;

  constructor(filename = ':memory:') {
    this.db = new DatabaseSync(filename);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.initSchema();
  }

  get isClosed(): boolean {
    return this.closed;
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS submissions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        origin TEXT NOT NULL,
        public_key TEXT NOT NULL,
        expected_manifest_sha256 TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        reject_reason TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS crawl_state (
        origin TEXT PRIMARY KEY,
        anchored_public_key TEXT NOT NULL,
        last_etag TEXT,
        last_manifest_sha256 TEXT NOT NULL,
        last_checked_at TEXT NOT NULL,
        consecutive_failures INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS audit_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        submission_id INTEGER NOT NULL REFERENCES submissions(id),
        origin TEXT NOT NULL,
        verdict TEXT NOT NULL,
        report_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
    `);
  }

  enqueueSubmission(input: {
    origin: string;
    publicKey: string;
    expectedManifestSha256: string;
  }): number {
    const now = new Date().toISOString();
    const stmt = this.db.prepare(`
      INSERT INTO submissions (origin, public_key, expected_manifest_sha256, status, created_at, updated_at)
      VALUES (?, ?, ?, 'pending', ?, ?)
    `);
    const result = stmt.run(
      input.origin,
      input.publicKey,
      input.expectedManifestSha256,
      now,
      now,
    );
    return Number(result.lastInsertRowid);
  }

  updateSubmissionStatus(
    id: number,
    status: SubmissionRecord['status'],
    rejectReason: string | null = null,
    metadata?: { origin?: string; publicKey?: string; expectedManifestSha256?: string },
  ): void {
    const now = new Date().toISOString();
    if (metadata) {
      const existing = this.getSubmission(id);
      if (!existing) return;
      const stmt = this.db.prepare(`
        UPDATE submissions
        SET origin = ?, public_key = ?, expected_manifest_sha256 = ?, status = ?, reject_reason = ?, updated_at = ?
        WHERE id = ?
      `);
      stmt.run(
        metadata.origin ?? existing.origin,
        metadata.publicKey ?? existing.public_key,
        metadata.expectedManifestSha256 ?? existing.expected_manifest_sha256,
        status,
        rejectReason,
        now,
        id,
      );
      return;
    }

    const stmt = this.db.prepare(`
      UPDATE submissions
      SET status = ?, reject_reason = ?, updated_at = ?
      WHERE id = ?
    `);
    stmt.run(status, rejectReason, now, id);
  }

  getSubmission(id: number): SubmissionRecord | undefined {
    const stmt = this.db.prepare('SELECT * FROM submissions WHERE id = ?');
    return stmt.get(id) as SubmissionRecord | undefined;
  }

  getAnchoredPublicKey(origin: string): string | undefined {
    const stmt = this.db.prepare('SELECT anchored_public_key FROM crawl_state WHERE origin = ?');
    const row = stmt.get(origin) as { anchored_public_key: string } | undefined;
    return row?.anchored_public_key;
  }

  getCrawlState(origin: string): CrawlStateRecord | undefined {
    const stmt = this.db.prepare('SELECT * FROM crawl_state WHERE origin = ?');
    return stmt.get(origin) as CrawlStateRecord | undefined;
  }

  upsertCrawlState(input: {
    origin: string;
    anchoredPublicKey: string;
    lastEtag?: string | null;
    lastManifestSha256: string;
    consecutiveFailures?: number;
  }): void {
    const now = new Date().toISOString();
    const stmt = this.db.prepare(`
      INSERT INTO crawl_state (
        origin,
        anchored_public_key,
        last_etag,
        last_manifest_sha256,
        last_checked_at,
        consecutive_failures
      )
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(origin) DO UPDATE SET
        anchored_public_key = excluded.anchored_public_key,
        last_etag = excluded.last_etag,
        last_manifest_sha256 = excluded.last_manifest_sha256,
        last_checked_at = excluded.last_checked_at,
        consecutive_failures = excluded.consecutive_failures
    `);
    stmt.run(
      input.origin,
      input.anchoredPublicKey,
      input.lastEtag ?? null,
      input.lastManifestSha256,
      now,
      input.consecutiveFailures ?? 0,
    );
  }

  recordCrawlFailure(origin: string): void {
    const now = new Date().toISOString();
    const stmt = this.db.prepare(`
      UPDATE crawl_state
      SET consecutive_failures = consecutive_failures + 1,
          last_checked_at = ?
      WHERE origin = ?
    `);
    stmt.run(now, origin);
  }

  recordAuditRun(input: {
    submissionId: number;
    origin: string;
    verdict: string;
    report: unknown;
  }): number {
    const now = new Date().toISOString();
    const stmt = this.db.prepare(`
      INSERT INTO audit_runs (submission_id, origin, verdict, report_json, created_at)
      VALUES (?, ?, ?, ?, ?)
    `);
    const result = stmt.run(
      input.submissionId,
      input.origin,
      input.verdict,
      JSON.stringify(input.report),
      now,
    );
    return Number(result.lastInsertRowid);
  }

  getAuditRuns(origin?: string): AuditRunRecord[] {
    if (origin) {
      const stmt = this.db.prepare('SELECT * FROM audit_runs WHERE origin = ? ORDER BY id ASC');
      return stmt.all(origin) as unknown as AuditRunRecord[];
    }
    const stmt = this.db.prepare('SELECT * FROM audit_runs ORDER BY id ASC');
    return stmt.all() as unknown as AuditRunRecord[];
  }

  close(): void {
    if (!this.closed) {
      this.closed = true;
      this.db.close();
    }
  }
}
