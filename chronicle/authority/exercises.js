import { authenticate, canonical, commitment, signed } from '../crypto.js';
import { existing, level as parseLevel, must, numeric, shape, timestamp, word } from '../input.js';
import { endpoint } from './registry.js';
import { log } from './audit.js';
import { inspectProof, proofBody } from './proofs.js';

function load(db,id) {
  return existing(db.one('SELECT * FROM exercises WHERE id=?',word(id,'exercise')),404,'EXERCISE_UNKNOWN');
}
function view(row) {
  const status=row.revoked_by?'revoked':row.approved_by?'approved':'pending';
  return {id:row.id,terminal:row.terminal,service:row.service,starts:row.starts,ends:row.ends,
    level:row.level,
    requestedBy:row.author,approvedBy:row.approved_by,revokedBy:row.revoked_by,status};
}
export function exerciseStatus(ctx,id) {
  return view(load(ctx.db,id));
}

export function propose(ctx,actor,input,at) {
  const {db,auditKey}=ctx;
  shape(input,['id','terminal','service','starts','ends'],['level']);
  const id=word(input.id,'exercise');
  const terminal=endpoint(db,input.terminal,'terminal');
  must(terminal.disabled===null,409,'TERMINAL_DISABLED');
  const service=word(input.service,'service');
  const level=input.level===undefined?'standard':parseLevel(input.level);
  const starts=timestamp(input.starts,'starts');
  const ends=timestamp(input.ends,'ends');
  must(ends>starts && ends-starts<=3600000,422,'INVALID_EXERCISE_WINDOW');
  must(!db.one('SELECT 1 FROM exercises WHERE id=?',id),409,'EXERCISE_EXISTS');
  db.write(`INSERT INTO exercises(id,terminal,service,starts,ends,level,author,created)
    VALUES (?,?,?,?,?,?,?,?)`,id,terminal.id,service,starts,ends,level,actor.id,at);
  log(db,auditKey,at,actor.id,'exercise.proposed',id,{terminal:terminal.id,service,starts,ends,level});
  return view(load(db,id));
}

export function approve(ctx,actor,id,at) {
  const {db,auditKey}=ctx;
  const row=load(db,id);
  must(row.revoked_by===null,409,'EXERCISE_REVOKED');
  if (row.approved_by) {
    must(row.approved_by===actor.id,409,'EXERCISE_ALREADY_APPROVED');
    return {...view(row),repeated:true};
  }
  endpoint(db,row.terminal,'terminal');
  db.write('UPDATE exercises SET approved_by=? WHERE id=?',actor.id,id);
  log(db,auditKey,at,actor.id,'exercise.approved',id);
  return {...view(load(db,id)),repeated:false};
}

export function revoke(ctx,actor,id,at) {
  const {db,auditKey}=ctx;
  const row=load(db,id);
  if (row.revoked_by) return {...view(row),repeated:true};
  db.write('UPDATE exercises SET revoked_by=? WHERE id=?',actor.id,id);
  log(db,auditKey,at,actor.id,'exercise.revoked',id);
  return {...view(load(db,id)),repeated:false};
}

export function verdict(interval,row) {
  if (interval.upper<row.starts) return 'before_window';
  if (interval.lower>=row.ends) return 'after_window';
  if (interval.lower<row.starts || interval.upper>=row.ends) return 'uncertain_overlap';
  return 'admitted';
}

export function requestAccess(ctx,actor,input,at) {
  const {db,auditKey,authority}=ctx;
  shape(input,['body','signature']);
  const body=shape(input.body,['exercise','service','request','proof']);
  const request=word(body.request,'request');
  const row=load(db,body.exercise);
  must(row.terminal===actor.id && row.service===word(body.service,'service'),404,'EXERCISE_UNKNOWN');
  const show=proofBody(body.proof);
  authenticate(actor.public_key,'exercise-access',input);
  const digest=commitment(input);
  const last=db.one('SELECT response FROM accesses WHERE exercise=? AND request=?',row.id,request);
  if (last) {
    const result=JSON.parse(last.response);
    must(result.digest===digest,409,'REQUEST_CONFLICT');
    return {...result,repeated:true};
  }
  must(row.revoked_by===null && row.approved_by!==null,409,'EXERCISE_INACTIVE');
  const bound=inspectProof(ctx,actor,body.proof,at);
  // A precision service needs a genuine precision proof; standard (or downgraded) evidence
  // can never be promoted into a precision admission.
  must(row.level==='standard' || (bound.level==='precision' && bound.downgraded===false),
    409,'PROOF_LEVEL_INSUFFICIENT');
  must(!db.one('SELECT 1 FROM accesses WHERE proof=?',show.id),409,'PROOF_ALREADY_USED');
  const outcome=verdict(bound,row);
  const interval={lower:bound.lower,upper:bound.upper};
  const result={exercise:row.id,terminal:actor.id,service:row.service,request,digest,proof:show.id,
    interval,outcome,level:bound.level,downgraded:bound.downgraded,
    serviceLevel:row.level,epoch:db.epoch,observedAt:at};
  const certificate=signed(authority,'decision',{
    ...result,window:{starts:row.starts,ends:row.ends},approvedBy:row.approved_by
  });
  db.write('INSERT INTO accesses VALUES (?,?,?,?,?)',row.id,request,show.id,canonical(result),canonical(certificate));
  log(db,auditKey,at,actor.id,'exercise.decided',row.id,{request,outcome,digest,proof:show.id,
    level:bound.level,downgraded:bound.downgraded,serviceLevel:row.level});
  return {...result,repeated:false};
}

export function accessHistory(ctx,id,limit=50,after='') {
  load(ctx.db,id);
  numeric(limit,'limit',1,100);
  if (after!=='') word(after,'after');
  return ctx.db.rows('SELECT response FROM accesses WHERE exercise=? AND request>? ORDER BY request LIMIT ?',
    id,after,limit).map(row=>JSON.parse(row.response));
}
