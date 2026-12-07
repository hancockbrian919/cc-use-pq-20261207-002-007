import { canonical, keyed } from '../crypto.js';
import { numeric, must } from '../input.js';

const origin = '0'.repeat(64);

export function log(db, key, at, actor, kind, target, data = {}) {
  const latest = db.one('SELECT seq,mac FROM ledger ORDER BY seq DESC LIMIT 1');
  const entry = { seq:(latest?.seq ?? 0)+1, epoch:db.epoch, at, actor, kind, target,
    data:canonical(data), previous:latest?.mac ?? origin };
  const mac = keyed(key,'ledger',entry);
  db.write('INSERT INTO ledger VALUES (?,?,?,?,?,?,?,?,?)',
    entry.seq,entry.epoch,at,actor,kind,target,entry.data,entry.previous,mac);
}

export function audit(db,key) {
  let seq = 0;
  let previous = origin;
  for (;;) {
    const page = db.rows('SELECT * FROM ledger WHERE seq>? ORDER BY seq LIMIT 200', seq);
    for (const {mac,...body} of page) {
      must(body.seq === seq+1 && body.previous === previous && mac === keyed(key,'ledger',body),
        500,'AUDIT_MISMATCH',{seq:body.seq});
      seq = body.seq;
      previous = mac;
    }
    if (page.length < 200) return {seq,commitment:previous};
  }
}

export function history(db,after,limit) {
  numeric(after,'after');
  numeric(limit,'limit',1,100);
  const rows = db.rows('SELECT * FROM ledger WHERE seq>? ORDER BY seq LIMIT ?',after,limit+1);
  const entries = rows.slice(0,limit).map(row=>({...row,data:JSON.parse(row.data)}));
  return {entries,next:rows.length>limit?entries.at(-1).seq:null};
}
