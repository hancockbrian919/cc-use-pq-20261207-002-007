import { authenticate, canonical, commitment } from '../crypto.js';
import { existing, hex, must, numeric, shape, word } from '../input.js';
import { elapsed, evidenceInterval, forward, quorumEnvelope, validateInterval } from './intervals.js';
import { verdict } from './exercises.js';
import { proofBody } from './proofs.js';

export function exportBundle(db,id) {
  const e=existing(db.one(`SELECT est.*,r.epoch,r.quorum,r.max_width,r.max_rtt,r.expires AS round_end,
    r.precision_quorum,r.precision_width
    FROM estimates est JOIN rounds r ON r.id=est.round WHERE round=?`,hex(id,'round')),404,'ESTIMATE_UNKNOWN');
  const estimate=JSON.parse(e.envelope);
  const samples=estimate.body.evidence.map(source=>{
    const row=db.one(`SELECT c.station,c.domain,c.sent,e.public_key,e.max_error,e.precision_qualified,e.qualified_at,
      e.standard_eligible,r.received,r.signed_body,r.signature
      FROM readings r JOIN challenges c ON c.challenge=r.challenge JOIN endpoints e ON e.id=c.station
      WHERE c.round=? AND r.digest=?`,id,source.digest);
    must(row,500,'EVIDENCE_MISSING');
    must(row.standard_eligible===1,500,'EVIDENCE_STANDARD_POOL');
    return {
      station:row.station,domain:row.domain,publicKey:row.public_key,maxError:row.max_error,
      precisionQualified:row.precision_qualified!==null,qualifiedAt:row.qualified_at,
      standardEligible:true,
      sent:row.sent,received:row.received,reading:{body:JSON.parse(row.signed_body),signature:row.signature}
    };
  });
  return {estimate,
    limits:{maxRtt:e.max_rtt,maxWidth:e.max_width,
      ...(e.precision_quorum===null?{}:{precisionQuorum:e.precision_quorum,precisionWidth:e.precision_width})},
    sealedAt:e.sealed,roundEndsAt:e.round_end,samples,
    precisionSamples:precisionSampleRows(db,id,estimate)};
}

function precisionSampleRows(db,id,estimate) {
  const block=estimate.body.precision;
  if(!block || !block.available) return [];
  return block.evidence.map(source=>{
    const row=db.one(`SELECT c.station,c.domain,c.sent,e.public_key,e.max_error,e.precision_qualified,e.qualified_at,
      e.standard_eligible,r.received,r.signed_body,r.signature
      FROM readings r JOIN challenges c ON c.challenge=r.challenge JOIN endpoints e ON e.id=c.station
      WHERE c.round=? AND r.digest=?`,id,source.digest);
    must(row,500,'EVIDENCE_MISSING');
    return {
      station:row.station,domain:row.domain,publicKey:row.public_key,maxError:row.max_error,
      precisionQualified:row.precision_qualified!==null,qualifiedAt:row.qualified_at,
      standardEligible:row.standard_eligible===1,
      sent:row.sent,received:row.received,reading:{body:JSON.parse(row.signed_body),signature:row.signature}
    };
  });
}

function verifySample(source,ref,estimate,limits,sealedAt,roster,{precisionOnly=false}={}) {
  shape(source,['station','domain','publicKey','maxError','sent','received','reading',
    'precisionQualified','standardEligible'],['qualifiedAt']);
  word(source.station,'station');
  word(source.domain,'domain');
  const pin=existing(roster.get(source.station),403,'EVIDENCE_UNPINNED');
  must(pin.publicKey===source.publicKey && pin.domain===source.domain && pin.maxError===source.maxError,
    403,'EVIDENCE_ROSTER_MISMATCH');
  const pinQualified=pin.precisionQualified===true;
  must(source.precisionQualified===pinQualified,403,'EVIDENCE_QUALIFICATION_MISMATCH');
  must(source.standardEligible===pin.standardEligible,403,'EVIDENCE_STANDARD_POOL');
  if(precisionOnly){
    // Precision evidence may come from precision-only stations or dual-role qualified stations;
    // what matters here is the audited precision qualification and an exact eligibility match.
    must(pinQualified,403,'EVIDENCE_PRECISION_ONLY');
  }else{
    must(pin.standardEligible===true && source.standardEligible===true,403,'EVIDENCE_STANDARD_POOL');
  }
  must(source.standardEligible===pin.standardEligible,403,'EVIDENCE_STANDARD_POOL');
  shape(source.reading,['body','signature']);
  const body=shape(source.reading.body,['round','station','challenge','utc','error','epoch']);
  hex(body.challenge,'challenge');
  numeric(body.utc,'utc');
  numeric(body.error,'error',pin.maxError,2000);
  authenticate(pin.publicKey,'sample',source.reading);
  must(body.round===estimate.round && body.epoch===estimate.epoch && body.station===source.station &&
    ref.station===source.station && ref.domain===source.domain && ref.digest===commitment(source.reading) &&
    ref.sent===source.sent && ref.received===source.received &&
    ref.precisionQualified===source.precisionQualified &&
    ref.standardEligible===source.standardEligible,
  403,'EVIDENCE_MISMATCH');
  numeric(source.sent,'sent');
  numeric(source.received,'received',source.sent,sealedAt);
  const duration=elapsed(source.sent,source.received);
  must(duration<=limits.maxRtt,409,'EVIDENCE_ROUND_TRIP');
  return forward(evidenceInterval(body.utc,body.error,duration),elapsed(source.received,sealedAt));
}

export function verifyBundle(bundle,authority,roster) {
  shape(bundle,['estimate','limits','sealedAt','roundEndsAt','samples'],['precisionSamples']);
  shape(bundle.estimate,['body','signature']);
  const body=shape(bundle.estimate.body,
    ['round','epoch','lower','upper','quorum','maxRtt','maxWidth','sealedAt','roundEndsAt','evidence','precision']);
  shape(bundle.limits,['maxRtt','maxWidth'],['precisionQuorum','precisionWidth']);
  hex(body.round,'round');
  numeric(body.epoch,'epoch',1);
  validateInterval(body);
  numeric(body.quorum,'quorum',2,9);
  numeric(bundle.limits.maxRtt,'maxRtt',10,5000);
  numeric(bundle.limits.maxWidth,'maxWidth',10,20000);
  numeric(bundle.sealedAt,'sealedAt');
  numeric(bundle.roundEndsAt,'roundEndsAt',bundle.sealedAt+1);
  must(body.maxRtt===bundle.limits.maxRtt && body.maxWidth===bundle.limits.maxWidth &&
    body.sealedAt===bundle.sealedAt && body.roundEndsAt===bundle.roundEndsAt,403,'BUNDLE_LIMIT_BINDING');
  must(roster instanceof Map,422,'ROSTER_REQUIRED');
  authenticate(authority,'estimate',bundle.estimate);
  must(Array.isArray(bundle.samples) && Array.isArray(body.evidence) &&
    bundle.samples.length===body.evidence.length && bundle.samples.length<=15,409,'EVIDENCE_COUNT');
  const intervals=bundle.samples.map((sample,index)=>{
    const reference=shape(body.evidence[index],
      ['station','domain','digest','sent','received','precisionQualified','standardEligible']);
    return {interval:verifySample(sample,reference,body,bundle.limits,bundle.sealedAt,roster),
      precisionQualified:sample.precisionQualified};
  });
  must(new Set(bundle.samples.map(item=>item.domain)).size===bundle.samples.length,
    409,'EVIDENCE_DOMAIN_DUPLICATE');
  const result=quorumEnvelope(intervals.map(item=>item.interval),body.quorum,bundle.limits.maxWidth);
  must(result.ok && result.lower===body.lower && result.upper===body.upper,409,'ESTIMATE_RECONSTRUCTION');
  let precision=null;
  if(bundle.limits.precisionQuorum===undefined) {
    must(body.precision===null,403,'PRECISION_LIMIT_BINDING');
    must(bundle.precisionSamples===undefined || bundle.precisionSamples.length===0,
      409,'PRECISION_SAMPLES_REQUIRED');
  } else {
    numeric(bundle.limits.precisionQuorum,'precisionQuorum',2,9);
    numeric(bundle.limits.precisionWidth,'precisionWidth',10,20000);
    const block=shape(body.precision,['quorum','maxWidth','available','reason','lower','upper','highest','evidence']);
    must(block.quorum===bundle.limits.precisionQuorum && block.maxWidth===bundle.limits.precisionWidth,
      403,'PRECISION_LIMIT_BINDING');
    const domains=new Set(bundle.samples.map(item=>item.domain));
    for(const ref of block.evidence) {
      shape(ref,['station','domain','digest','sent','received','precisionQualified','standardEligible']);
      must(!domains.has(ref.domain),409,'EVIDENCE_DOMAIN_DUPLICATE');
      domains.add(ref.domain);
    }
    if(block.available) {
      const stored=bundle.precisionSamples??[];
      must(Array.isArray(stored) && stored.length===block.evidence.length && stored.length>0,
        409,'PRECISION_SAMPLES_REQUIRED');
      const precisionIntervals=stored.map((sample,index)=>verifySample(
        sample,block.evidence[index],body,bundle.limits,bundle.sealedAt,roster,{precisionOnly:true}));
      const precisionResult=quorumEnvelope(precisionIntervals,block.quorum,block.maxWidth);
      must(precisionResult.ok && precisionResult.lower===block.lower && precisionResult.upper===block.upper &&
        block.reason===null,409,'PRECISION_RECONSTRUCTION');
      precision={lower:block.lower,upper:block.upper,available:true,maxWidth:block.maxWidth,quorum:block.quorum};
    } else {
      must(block.lower===null && block.upper===null && block.reason!==null &&
        block.evidence.length===0,409,'PRECISION_RECONSTRUCTION');
      precision={lower:null,upper:null,available:false,maxWidth:block.maxWidth,quorum:block.quorum};
    }
  }
  return {round:body.round,epoch:body.epoch,lower:body.lower,upper:body.upper,precision,
    status:'historically_verified'};
}

export function proofArchive(db,id) {
  const row=existing(db.one('SELECT * FROM time_proofs WHERE id=?',hex(id,'proof')),404,'PROOF_UNKNOWN');
  const verification=db.one('SELECT certificate FROM accesses WHERE proof=?',id);
  return {
    proof:JSON.parse(row.envelope),issuedAt:row.issued,expiresAt:row.expires,
    decision:verification?JSON.parse(verification.certificate):null
  };
}

export function verifyArchive(archive,bundle,authority,roster) {
  shape(archive,['proof','issuedAt','expiresAt','decision']);
  const estimate=verifyBundle(bundle,authority,roster);
  const proof=proofBody(archive.proof);
  authenticate(authority,'time-proof',archive.proof);
  must(proof.estimate===commitment(bundle.estimate) && proof.round===estimate.round && proof.epoch===estimate.epoch,
    403,'ARCHIVE_ANCESTOR_MISMATCH');
  numeric(archive.issuedAt,'issuedAt',bundle.sealedAt);
  numeric(archive.expiresAt,'expiresAt',archive.issuedAt+1);
  const basis=proof.level==='precision'
    ? {lower:estimate.precision.lower,upper:estimate.precision.upper,maxWidth:estimate.precision.maxWidth}
    : {lower:estimate.lower,upper:estimate.upper,maxWidth:estimate.maxWidth};
  const bounds=forward(basis,elapsed(bundle.sealedAt,archive.issuedAt));
  must(bounds.lower===proof.lower && bounds.upper===proof.upper &&
    archive.expiresAt-archive.issuedAt===proof.lifetime,409,'ARCHIVE_TIME_MISMATCH');
  const decision=archive.decision===null?null:verifyDecision(archive.decision,proof,archive,authority);
  return {proof:proof.id,round:proof.round,epoch:proof.epoch,terminal:proof.terminal,
    level:proof.level,downgraded:proof.downgraded,
    status:'historically_verified',interval:bounds,decision};
}

function verifyDecision(envelope,proof,archive,authority) {
  shape(envelope,['body','signature']);
  const body=shape(envelope.body,['exercise','terminal','service','request','digest','proof',
    'interval','outcome','level','downgraded','serviceLevel','epoch','observedAt','window','approvedBy']);
  authenticate(authority,'decision',envelope);
  for (const key of ['exercise','terminal','service','request','approvedBy']) word(body[key],key);
  hex(body.digest,'digest');
  must(body.proof===proof.id && body.terminal===proof.terminal && body.epoch===proof.epoch &&
    body.level===proof.level && body.downgraded===proof.downgraded,
    403,'ARCHIVE_DECISION_BINDING');
  must(body.serviceLevel==='standard' || (body.level==='precision' && body.downgraded===false),
    403,'ARCHIVE_DECISION_LEVEL');
  numeric(body.observedAt,'observedAt',archive.issuedAt,archive.expiresAt-1);
  shape(body.window,['starts','ends']);
  numeric(body.window.starts,'starts');
  numeric(body.window.ends,'ends',body.window.starts+1);
  shape(body.interval,['lower','upper']);
  validateInterval(body.interval);
  const interval=forward(proof,elapsed(archive.issuedAt,body.observedAt));
  must(canonical(body.interval)===canonical(interval) && body.outcome===verdict(interval,body.window),
    409,'ARCHIVE_DECISION_INTERVAL');
  return {exercise:body.exercise,service:body.service,request:body.request,outcome:body.outcome,
    level:body.level,downgraded:body.downgraded,serviceLevel:body.serviceLevel,interval};
}
