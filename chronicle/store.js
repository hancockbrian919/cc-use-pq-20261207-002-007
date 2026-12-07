import { DatabaseSync } from 'node:sqlite';
import { schema } from './schema.js';
import { must } from './input.js';
import { hash,keyed } from './crypto.js';

export function store(location, publicMaterial, auditKey, admin, wallTime) {
  const db = new DatabaseSync(location);
  let epoch;
  try {
    db.exec('PRAGMA foreign_keys=ON; PRAGMA busy_timeout=3000; PRAGMA synchronous=FULL;');
    db.exec('PRAGMA journal_mode=WAL; BEGIN IMMEDIATE;');
    const { user_version: version } = db.prepare('PRAGMA user_version').get();
    must(version === 0 || version === 1, 500, 'DATABASE_FORMAT');
    if (version === 0) {
      db.exec(schema);
      db.prepare("INSERT INTO meta VALUES ('authority',?)").run(hash(publicMaterial));
      db.prepare("INSERT INTO meta VALUES ('audit',?)").run(keyed(auditKey,'audit-key','database'));
    }
    const existing = db.prepare("SELECT value FROM meta WHERE name='authority'").get();
    must(existing?.value === hash(publicMaterial), 500, 'AUTHORITY_KEY_CHANGED');
    const pinnedAudit = db.prepare("SELECT value FROM meta WHERE name='audit'").get();
    must(pinnedAudit?.value === keyed(auditKey,'audit-key','database'),500,'AUDIT_KEY_CHANGED');
    const token=db.prepare("SELECT token FROM staff WHERE id='admin'").get();
    must(!token || typeof admin==='string' && token.token===hash(admin),500,'ADMIN_TOKEN_CHANGED');
    epoch = Number(db.prepare('INSERT INTO epochs(started_at) VALUES (?)').run(wallTime).lastInsertRowid);
    db.exec('COMMIT');
  } catch (error) {
    db.close();
    throw error;
  }
  let active = false;
  return {
    epoch,
    one(sql, ...args) { return db.prepare(sql).get(...args); },
    rows(sql, ...args) { return db.prepare(sql).all(...args); },
    write(sql, ...args) { return db.prepare(sql).run(...args); },
    transaction(callback) {
      must(!active, 500, 'NESTED_TRANSACTION');
      db.exec('BEGIN IMMEDIATE');
      active = true;
      try {
        must(db.prepare('SELECT max(id) AS epoch FROM epochs').get().epoch === epoch, 503, 'AUTHORITY_SUPERSEDED');
        const next = callback();
        must(typeof next?.then !== 'function', 500, 'ASYNC_TRANSACTION');
        db.exec('COMMIT');
        return next;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      } finally {
        active = false;
      }
    },
    close() { db.close(); }
  };
}
