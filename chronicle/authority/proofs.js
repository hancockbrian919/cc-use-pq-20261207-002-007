import { authenticate, canonical, commitment, randomId, signed } from '../crypto.js';
import { existing, hex, level as parseLevel, must, numeric, shape, word } from '../input.js';
import { elapsed, forward, validateInterval } from './intervals.js';
import { levelBasis, levelInterval, levelLive, liveLevelEstimate } from './levels.js';
import { log } from './audit.js';

const downgradeCodes = new Set(['PRECISION_LEVEL_UNAVAILABLE','ESTIMATE_SOURCE_RETIRED']);

export function requestBody(input) {
  shape(input,['body','signature']);
  const body=shape(input.body,['round','terminal','nonce','maxWidth'],['level','acceptDowngrade']);
  hex(body.round,'round');
  word(body.terminal,'terminal');
  hex(body.nonce,'nonce');
  numeric(body.maxWidth,'maxWidth',10,20000);
  const level=body.level===undefined ? 'standard' : parseLevel(body.level);
  must(body.acceptDowngrade===undefined || typeof body.acceptDowngrade==='boolean',
    422,'INVALID_BOOLEAN',{field:'acceptDowngrade'});
  // Downgrade is only meaningful for a precision request; standard cannot be lowered.
  must(level==='precision' || body.acceptDowngrade===undefined,422,'DOWNGRADE_WITHOUT_PRECISION');
  const acceptDowngrade=body.acceptDowngrade===true;
  return {round:body.round,terminal:body.terminal,nonce:body.nonce,maxWidth:body.maxWidth,
    level,acceptDowngrade};
}

function proofView(row) {
  return JSON.parse(row.envelope);
}

function selectBasis(db,request,at) {
  if(request.level!=='precision') {
    return {basis:liveLevelEstimate(db,request.round,'standard',at),delivered:'standard',downgraded:false};
  }
  try {
    return {basis:liveLevelEstimate(db,request.round,'precision',at),delivered:'precision',downgraded:false};
  } catch(error) {
    if(!request.acceptDowngrade || !downgradeCodes.has(error.message)) throw error;
    return {basis:liveLevelEstimate(db,request.round,'standard',at),delivered:'standard',downgraded:true};
  }
}

export function issueProof(ctx,actor,input,at) {
  const {db,auditKey,authority}=ctx;
  const request=requestBody(input);
  must(request.terminal===actor.id,403,'TERMINAL_BINDING');
  authenticate(actor.public_key,'proof-request',input);
  const {basis,delivered,downgraded}=selectBasis(db,request,at);
  const interval=levelInterval(basis,at);
  const technicalLifetime=Math.min(5000,basis.expires-at);
  const old=db.one('SELECT * FROM time_proofs WHERE nonce=?',request.nonce);
  if (old) {
    const match=proofView(old);
    must(match.body.request===commitment(input),409,'NONCE_ALREADY_USED');
    must(old.expires>at,410,'PROOF_EXPIRED');
    return {proof:match,repeated:true,downgraded:old.downgraded===1,level:old.level};
  }
  // Width is enforced against both the station's requirement and the level's approved width.
  must(interval.upper-interval.lower<=request.maxWidth,409,'TERMINAL_PRECISION_UNAVAILABLE');
  must(interval.upper-interval.lower<=basis.maxWidth,410,'LEVEL_PRECISION_LOST');
  const id=randomId();
  const body={id,terminal:actor.id,nonce:request.nonce,round:request.round,epoch:db.epoch,
    lower:interval.lower,upper:interval.upper,lifetime:technicalLifetime,request:commitment(input),
    estimate:basis.digest,level:delivered,requestedLevel:request.level,downgraded};
  const proof=signed(authority,'time-proof',body);
  db.write(`INSERT INTO time_proofs(id,round,terminal,nonce,envelope,level,downgraded,issued,expires)
    VALUES (?,?,?,?,?,?,?,?,?)`,
    id,request.round,actor.id,request.nonce,canonical(proof),delivered,downgraded?1:0,at,at+technicalLifetime);
  log(db,auditKey,at,actor.id,'proof.issued',id,{round:request.round,estimate:basis.digest,
    level:delivered,requestedLevel:request.level,downgraded});
  return {proof,repeated:false,level:delivered,downgraded};
}

export function proofBody(proof) {
  shape(proof,['body','signature']);
  const value=shape(proof.body,['id','terminal','nonce','round','epoch','lower','upper','lifetime',
    'request','estimate','level','requestedLevel','downgraded']);
  for(const field of ['id','nonce','round','request','estimate']) hex(value[field],field);
  word(value.terminal,'terminal');
  parseLevel(value.level,'level');
  parseLevel(value.requestedLevel,'requestedLevel');
  must(typeof value.downgraded==='boolean',422,'INVALID_BOOLEAN',{field:'downgraded'});
  must(value.level==='precision'
    ? value.downgraded===false && value.requestedLevel==='precision'
    : value.requestedLevel==='standard' || value.downgraded===true,422,'PROOF_LEVEL_BINDING');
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
  must(row.level===body.level && (row.downgraded===1)===body.downgraded,409,'PROOF_LEVEL_BINDING');
  must(body.epoch===db.epoch && at<row.expires,410,'PROOF_EXPIRED');
  const estimateRow=existing(db.one(`SELECT e.*,r.epoch FROM estimates e JOIN rounds r ON r.id=e.round
    WHERE e.round=?`,body.round),404,'ESTIMATE_UNKNOWN');
  must(estimateRow.epoch===db.epoch,410,'ESTIMATE_EXPIRED');
  const basis=levelBasis(estimateRow,body.level);
  const {live,retired}=levelLive(db,basis);
  must(live,410,'ESTIMATE_SOURCE_RETIRED');
  const interval=forward(body,elapsed(row.issued,at));
  // Precision is evaluated at the step where the proof is actually consumed, including wait time.
  must(interval.upper-interval.lower<=basis.maxWidth,410,'LEVEL_PRECISION_LOST');
  return {...interval,level:body.level,downgraded:body.downgraded,maxWidth:basis.maxWidth,retired};
}
