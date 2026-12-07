import { authenticate, canonical, commitment, randomId, signed } from '../crypto.js';
import { existing, hex, must, numeric, shape, word } from '../input.js';
import { elapsed, forward, validateInterval } from './intervals.js';
import { log } from './audit.js';

export function requestBody(input) {
  shape(input,['body','signature']);
  const body=shape(input.body,['round','terminal','nonce','maxWidth']);
  hex(body.round,'round');
  word(body.terminal,'terminal');
  hex(body.nonce,'nonce');
  numeric(body.maxWidth,'maxWidth',10,20000);
  return body;
}

export function liveEstimate(db, id, at) {
  const estimate=existing(db.one(`SELECT e.*,r.epoch FROM estimates e JOIN rounds r ON r.id=e.round
    WHERE e.round=?`,id),404,'ESTIMATE_UNKNOWN');
  must(estimate.epoch===db.epoch && at<estimate.expires,410,'ESTIMATE_EXPIRED');
  const basis=JSON.parse(estimate.envelope).body.evidence;
  const active=basis.every(source=>db.one('SELECT disabled FROM endpoints WHERE id=?',source.station)?.disabled===null);
  must(active,410,'ESTIMATE_SOURCE_RETIRED');
  return estimate;
}

function proofView(row) {
  return JSON.parse(row.envelope);
}

export function issueProof(ctx,actor,input,at) {
  const {db,auditKey,authority}=ctx;
  const request=requestBody(input);
  must(request.terminal===actor.id,403,'TERMINAL_BINDING');
  authenticate(actor.public_key,'proof-request',input);
  const current=liveEstimate(db,request.round,at);
  const duration=elapsed(current.sealed,at);
  const interval=forward({lower:current.low,upper:current.high},duration);
  const technicalLifetime=Math.min(5000,current.expires-at);
  const old=db.one('SELECT * FROM time_proofs WHERE nonce=?',request.nonce);
  if (old) {
    const match=proofView(old);
    must(match.body.request===commitment(input),409,'NONCE_ALREADY_USED');
    must(old.expires>at,410,'PROOF_EXPIRED');
    return {proof:match,repeated:true};
  }
  must(interval.upper-interval.lower<=request.maxWidth,409,'TERMINAL_PRECISION_UNAVAILABLE');
  const id=randomId();
  const body={id,terminal:actor.id,nonce:request.nonce,round:request.round,epoch:db.epoch,
    lower:interval.lower,upper:interval.upper,lifetime:technicalLifetime,request:commitment(input),
    estimate:current.digest};
  const proof=signed(authority,'time-proof',body);
  db.write('INSERT INTO time_proofs VALUES (?,?,?,?,?,?,?)',id,request.round,actor.id,request.nonce,
    canonical(proof),at,at+technicalLifetime);
  log(db,auditKey,at,actor.id,'proof.issued',id,{round:request.round,estimate:current.digest});
  return {proof,repeated:false};
}

export function proofBody(proof) {
  shape(proof,['body','signature']);
  const value=shape(proof.body,['id','terminal','nonce','round','epoch','lower','upper','lifetime','request','estimate']);
  for (const field of ['id','nonce','round','request','estimate']) hex(value[field],field);
  word(value.terminal,'terminal');
  numeric(value.epoch,'epoch',1);
  numeric(value.lifetime,'lifetime',1,5000);
  validateInterval(value);
  return value;
}

export function inspectProof(ctx,actor,proof,at) {
  const {db,authorityPublic}=ctx;
  const body=proofBody(proof);
  authenticate(authorityPublic,'time-proof',proof);
  must(body.terminal===actor.id,403,'PROOF_TERMINAL_BINDING');
  const row=existing(db.one('SELECT * FROM time_proofs WHERE id=?',body.id),404,'PROOF_UNKNOWN');
  must(row.envelope===canonical(proof),409,'PROOF_ARCHIVE_MISMATCH');
  must(body.epoch===db.epoch && at<row.expires,410,'PROOF_EXPIRED');
  liveEstimate(db,body.round,at);
  return forward(body,elapsed(row.issued,at));
}
