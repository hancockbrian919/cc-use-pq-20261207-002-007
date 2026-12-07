import { authenticate, canonical, commitment } from '../crypto.js';
import { must } from '../input.js';
import { verdict } from './exercises.js';
import { elapsed, evidenceInterval, forward, quorumEnvelope } from './intervals.js';

function check(condition, kind, subject) {
  must(condition,500,'INTEGRITY_FAILURE',{kind,subject});
}

function verifySample(db,item) {
  const station=db.one('SELECT * FROM endpoints WHERE id=?',item.station);
  const envelope={body:JSON.parse(item.signed_body),signature:item.signature};
  const body=envelope.body;
  authenticate(station.public_key,'sample',envelope);
  check(body.round===item.round && body.challenge===item.challenge && body.station===item.station &&
    body.epoch===item.epoch && body.error>=station.max_error && station.domain===item.domain &&
    commitment(envelope)===item.digest,'reading_binding',item.challenge);
  const duration=elapsed(item.sent,item.received);
  const bounds=evidenceInterval(body.utc,body.error,duration);
  check(item.received<item.expires && duration<=item.max_rtt &&
    bounds.lower===item.low && bounds.upper===item.high,'reading_interval',item.challenge);
}
function verifyEstimate(db,publicMaterial,item) {
  const envelope=JSON.parse(item.envelope);
  const body=envelope.body;
  authenticate(publicMaterial,'estimate',envelope);
  check(body.round===item.round && body.epoch===item.epoch &&
    body.lower===item.low && body.upper===item.high &&
    body.quorum===item.quorum && body.maxRtt===item.max_rtt && body.maxWidth===item.max_width &&
    body.sealedAt===item.sealed && body.roundEndsAt===item.round_expiry && commitment(envelope)===item.digest &&
    item.sealed<item.round_expiry && item.expires===item.sealed+15000,'estimate_binding',item.round);
  const all=body.evidence.map(source=>{
    const row=db.one(`SELECT c.station,c.domain,c.sent,r.received,r.low,r.high,e.standard_eligible
      FROM readings r JOIN challenges c ON c.challenge=r.challenge JOIN endpoints e ON e.id=c.station
      WHERE c.round=? AND r.digest=?`,item.round,source.digest);
    check(row?.station===source.station && row.domain===source.domain && row.sent===source.sent && row.received===source.received,'estimate_evidence',item.round);
    check(row.standard_eligible===1 && source.standardEligible===true,'estimate_standard_pool',item.round);
    return {station:row.station,domain:row.domain,precisionQualified:source.precisionQualified,
      standardEligible:source.standardEligible,
      interval:forward({lower:row.low,upper:row.high},elapsed(row.received,item.sealed))};
  });
  check(new Set(body.evidence.map(source=>source.domain)).size===all.length,
    'estimate_diversity',item.round);
  check(all.every((entry,index)=>entry.precisionQualified===
    (db.one('SELECT precision_qualified FROM endpoints WHERE id=?',body.evidence[index].station)?.precision_qualified!==null)),
    'estimate_precision_pin',item.round);
  const standardBounds=quorumEnvelope(all.map(entry=>entry.interval),item.quorum,item.max_width);
  check(standardBounds.ok && standardBounds.lower===item.low && standardBounds.upper===item.high,
    'estimate_interval',item.round);
  if(item.precision_quorum===null) {
    check(body.precision===null && item.precision_low===null && item.precision_high===null,
      'precision_absent',item.round);
  } else {
    check(body.precision && body.precision.quorum===item.precision_quorum &&
      body.precision.maxWidth===item.precision_width,'precision_binding',item.round);
    const qualified=body.precision.available?body.precision.evidence.map(ref=>{
      const row=db.one(`SELECT r.low,r.high,r.received,c.station,c.domain FROM readings r
        JOIN challenges c ON c.challenge=r.challenge WHERE c.round=? AND r.digest=?`,item.round,ref.digest);
      check(row?.station===ref.station && row.domain===ref.domain && ref.precisionQualified===true &&
        ref.standardEligible!==undefined,'precision_evidence',item.round);
      const pin=db.one('SELECT precision_qualified FROM endpoints WHERE id=?',ref.station);
      check(pin?.precision_qualified!==null,'precision_pin',item.round);
      return {station:row.station,interval:forward({lower:row.low,upper:row.high},
        elapsed(row.received,item.sealed))};
    }):[];
    const precisionBounds=quorumEnvelope(qualified.map(entry=>entry.interval),
      item.precision_quorum,item.precision_width);
    if(body.precision.available) {
      check(precisionBounds.ok && precisionBounds.lower===item.precision_low &&
        precisionBounds.upper===item.precision_high &&
        body.precision.lower===item.precision_low && body.precision.upper===item.precision_high,
        'precision_interval',item.round);
    } else {
      check(!precisionBounds.ok && item.precision_low===null && item.precision_high===null &&
        body.precision.lower===null && body.precision.upper===null &&
        body.precision.reason===precisionBounds.reason,'precision_unavailable',item.round);
    }
  }
}

function verifyProof(db,material,item) {
  const envelope=JSON.parse(item.envelope);
  const body=envelope.body;
  authenticate(material,'time-proof',envelope);
  const ancestor=db.one(`SELECT e.*,r.epoch FROM estimates e JOIN rounds r ON r.id=e.round
    WHERE e.round=?`,item.round);
  check(body.id===item.id && body.nonce===item.nonce && body.terminal===item.terminal &&
    body.round===item.round && body.estimate===ancestor.digest && body.epoch===ancestor.epoch &&
    item.level===body.level && (item.downgraded===1)===body.downgraded &&
    item.issued<item.expires && item.expires<=ancestor.expires &&
    item.expires-item.issued===body.lifetime,'proof_binding',item.id);
  check(body.level==='precision'
    ? body.downgraded===false && body.requestedLevel==='precision'
    : body.requestedLevel!==undefined && (body.downgraded||body.requestedLevel==='standard'),
    'proof_level_binding',item.id);
  const estimateBody=JSON.parse(ancestor.envelope).body;
  const low=body.level==='precision'?ancestor.precision_low:ancestor.low;
  const high=body.level==='precision'?ancestor.precision_high:ancestor.high;
  check(low!==null && high!==null,'proof_level_estimate',item.id);
  const bound=forward({lower:low,upper:high},elapsed(ancestor.sealed,item.issued));
  check(body.lower===bound.lower && body.upper===bound.upper &&
    bound.upper-bound.lower<=estimateBody.maxWidth,'proof_interval',item.id);
}

function verifyAccess(material,row) {
  const decision=JSON.parse(row.response);
  const evidence=JSON.parse(row.envelope).body;
  const certificate=JSON.parse(row.certificate);
  authenticate(material,'decision',certificate);
  check(canonical(certificate.body)===canonical({...decision,
    window:{starts:row.starts,ends:row.ends},approvedBy:row.approved_by}),'access_certificate',row.proof);
  check(decision.proof===row.proof && decision.exercise===row.exercise && decision.request===row.request &&
    decision.terminal===row.terminal && decision.terminal===evidence.terminal &&
    decision.service===row.service && decision.epoch===evidence.epoch &&
    decision.level===evidence.level && decision.downgraded===evidence.downgraded &&
    decision.serviceLevel===row.level &&
    decision.observedAt>=row.issued && decision.observedAt<row.expires,'access_binding',row.proof);
  check((row.level!=='precision') || (evidence.level==='precision' && evidence.downgraded===false),
    'access_level_binding',row.proof);
  const bound=forward(evidence,elapsed(row.issued,decision.observedAt));
  check(decision.interval.lower===bound.lower && decision.interval.upper===bound.upper,'access_interval',row.proof);
  check(decision.outcome===verdict(bound,row),'access_outcome',row.proof);
}

export function integrity(db,material) {
  check(db.rows('PRAGMA foreign_key_check').length===0,'foreign_keys','db');
  const readings=db.rows(`SELECT x.*,c.station,c.round,c.domain,c.sent,r.epoch,r.expires,r.max_rtt FROM readings x
    JOIN challenges c ON c.challenge=x.challenge JOIN rounds r ON r.id=c.round`);
  for (const row of readings) verifySample(db,row);
  const estimates=db.rows(`SELECT e.*,r.epoch,r.quorum,r.max_width,r.max_rtt,r.expires AS round_expiry,
    r.precision_quorum,r.precision_width FROM estimates e
    JOIN rounds r ON r.id=e.round`);
  for (const row of estimates) verifyEstimate(db,material,row);
  const proofs=db.rows('SELECT * FROM time_proofs');
  for (const row of proofs) verifyProof(db,material,row);
  const accesses=db.rows(`SELECT a.*,p.envelope,p.issued,p.expires,e.service,e.terminal,e.level,e.starts,e.ends,e.approved_by
    FROM accesses a JOIN time_proofs p ON p.id=a.proof JOIN exercises e ON e.id=a.exercise`);
  for (const row of accesses) verifyAccess(material,row);
  return {readings:readings.length,estimates:estimates.length,proofs:proofs.length,decisions:accesses.length};
}
