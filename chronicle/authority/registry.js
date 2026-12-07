import { credential, hash, publicKey } from '../crypto.js';
import { existing, must, numeric, shape, word } from '../input.js';
import { log } from './audit.js';

const tokenPattern = /^[A-Za-z0-9_-]{32,128}$/;
const validToken = input => typeof input === 'string' && tokenPattern.test(input);

export function bootstrap(ctx, token, now) {
  const { db, auditKey } = ctx;
  must(validToken(token), 500, 'INVALID_ADMIN_TOKEN');
  const row = db.one("SELECT token FROM staff WHERE id='admin'");
  if (row) {
    must(row.token === hash(token), 500, 'ADMIN_TOKEN_CHANGED');
    return;
  }
  db.write("INSERT INTO staff(id,role,token) VALUES ('admin','admin',?)", hash(token));
  log(db,auditKey,now,'admin','management.initialized','admin');
}

export function identify(db, token, roles) {
  must(validToken(token),401,'CREDENTIAL_REQUIRED');
  const digest = hash(token);
  const staff = db.one('SELECT id,role,revoked FROM staff WHERE token=?',digest);
  if (staff) {
    must(staff.revoked === null,401,'CREDENTIAL_DISABLED');
    must(roles.includes(staff.role),403,'ROLE_DENIED');
    return staff;
  }
  const device = existing(db.one('SELECT * FROM endpoints WHERE token=?',digest),401,'CREDENTIAL_UNKNOWN');
  must(device.disabled === null,401,'CREDENTIAL_DISABLED');
  must(roles.includes(device.kind),403,'ROLE_DENIED');
  return {...device,role:device.kind};
}

export function staff(ctx, actor, body, now) {
  const { db, auditKey } = ctx;
  shape(body,['id','role']);
  const id = word(body.id,'staff');
  must(['operator','reviewer','auditor'].includes(body.role),422,'INVALID_ROLE');
  must(!db.one('SELECT 1 FROM staff WHERE id=?',id),409,'STAFF_EXISTS');
  const token = credential();
  db.write('INSERT INTO staff(id,role,token) VALUES (?,?,?)',id,body.role,hash(token));
  log(db,auditKey,now,actor.id,'staff.enrolled',id,{role:body.role});
  return {id,role:body.role,token};
}

export function enroll(ctx, actor, body, now) {
  const { db, auditKey }=ctx;
  shape(body,['id','kind','publicKey'],['domain','maxError']);
  const id = word(body.id,'endpoint');
  must(['station','terminal'].includes(body.kind),422,'INVALID_ENDPOINT_KIND');
  if (body.kind === 'station') {
    word(body.domain,'domain');
    numeric(body.maxError,'maxError',1,2000);
  } else {
    must(body.domain===undefined && body.maxError===undefined,422,'UNEXPECTED_STATION_FIELDS');
  }
  publicKey(body.publicKey);
  must(!db.one('SELECT 1 FROM endpoints WHERE id=? OR public_key=?',id,body.publicKey),409,'ENDPOINT_EXISTS');
  const token = credential();
  db.write(`INSERT INTO endpoints(id,kind,domain,public_key,token,enrolled,max_error)
    VALUES (?,?,?,?,?,?,?)`,id,body.kind,body.domain??null,body.publicKey,hash(token),now,body.maxError??null);
  log(db,auditKey,now,actor.id,'endpoint.enrolled',id,{kind:body.kind,domain:body.domain??null});
  return {id,kind:body.kind,domain:body.domain??null,token};
}

export function endpoint(db,id,kind) {
  const found = existing(db.one('SELECT * FROM endpoints WHERE id=?',word(id,'endpoint')),404,'ENDPOINT_UNKNOWN');
  must(found.kind === kind,404,'ENDPOINT_UNKNOWN');
  return found;
}

export function disable(ctx, actor, id, now) {
  const {db,auditKey}=ctx;
  const row = existing(db.one('SELECT * FROM endpoints WHERE id=?',word(id,'endpoint')),404,'ENDPOINT_UNKNOWN');
  if (row.disabled !== null) return {id,disabledAt:row.disabled,repeated:true};
  db.write('UPDATE endpoints SET disabled=? WHERE id=?',now,id);
  log(db,auditKey,now,actor.id,'endpoint.disabled',id,{kind:row.kind,domain:row.domain});
  return {id,disabledAt:now,repeated:false};
}

export function activeRoster(db) {
  return db.rows('SELECT id,kind,domain,enrolled,disabled,max_error FROM endpoints ORDER BY kind,id').map(row=>({
    id:row.id,kind:row.kind,domain:row.domain,enrolledAt:row.enrolled,disabledAt:row.disabled,
    maximumError:row.max_error
  }));
}
