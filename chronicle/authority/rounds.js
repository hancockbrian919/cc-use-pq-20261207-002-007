import { commitment, authenticate, canonical, randomId, signed } from '../crypto.js';
import { hex, existing, must, numeric, shape, timestamp, word } from '../input.js';
import { elapsed, evidenceInterval, forward, quorumEnvelope } from './intervals.js';
import { log } from './audit.js';
import { endpoint } from './registry.js';

export function roundRow(db,id) {
  return existing(db.one('SELECT * FROM rounds WHERE id=?',hex(id,'round')),404,'ROUND_UNKNOWN');
}

function roundView(row) {
  return {id:row.id,epoch:row.epoch,state:row.state,created:row.created,expires:row.expires,
    quorum:row.quorum,maxRtt:row.max_rtt,maxWidth:row.max_width,
    precisionQuorum:row.precision_quorum,precisionWidth:row.precision_width,
    levels:{standard:{quorum:row.quorum,maxWidth:row.max_width},
      ...(row.precision_quorum===null?{}:{precision:{quorum:row.precision_quorum,maxWidth:row.precision_width}})}};
}

export function createRound(ctx,actor,input,at) {
  const { db, auditKey } = ctx;
  must(input && typeof input==='object' && !Array.isArray(input),422,'OBJECT_EXPECTED');
  const allowed=['quorum','windowMs','maxRtt','maxWidth','precisionQuorum','precisionWidth'];
  for(const name of Object.keys(input)) must(allowed.includes(name),422,'FIELD_UNEXPECTED',{field:name});
  for(const name of ['quorum','windowMs','maxRtt','maxWidth'])
    must(Object.hasOwn(input,name),422,'FIELD_MISSING',{field:name});
  const maxRtt = numeric(input.maxRtt,'maxRtt',10,5000);
  const window = numeric(input.windowMs,'windowMs',maxRtt,30000);
  const quorum = numeric(input.quorum,'quorum',2,9);
  const width = numeric(input.maxWidth,'maxWidth',10,20000);
  let precisionQuorum=null;
  let precisionWidth=null;
  must((input.precisionQuorum===undefined)===(input.precisionWidth===undefined),
    422,'PRECISION_LIMITS_PAIR_REQUIRED');
  if(input.precisionQuorum!==undefined){
    precisionQuorum=numeric(input.precisionQuorum,'precisionQuorum',2,9);
    precisionWidth=numeric(input.precisionWidth,'precisionWidth',10,20000);
  }
  const id = randomId();
  db.write(`INSERT INTO rounds(id,epoch,created,expires,quorum,max_rtt,max_width,precision_quorum,precision_width,state)
    VALUES (?,?,?,?,?,?,?,?,?,'collecting')`,
    id,db.epoch,at,at+window,quorum,maxRtt,width,precisionQuorum,precisionWidth);
  log(db,auditKey,at,actor.id,'round.created',id,
    {quorum,maxRtt,width,window,precisionQuorum,precisionWidth});
  return roundView(roundRow(db,id));
}

function live(db,row,at) {
  must(row.epoch===db.epoch && row.expires>at,410,'ROUND_EXPIRED');
  must(row.state==='collecting',409,'ROUND_FINAL');
}

function challengeView(db,row,round) {
  return {round:round.id,challenge:row.challenge,station:row.station,
    epoch:db.epoch,maxRtt:round.max_rtt};
}

export function issueChallenge(ctx, actor, roundId, input, at) {
  const {db,auditKey}=ctx;
  const round=roundRow(db,roundId);
  live(db,round,at);
  shape(input,['station']);
  const station=endpoint(db,input.station,'station');
  must(station.disabled===null,409,'STATION_DISABLED');
  const before=db.one('SELECT * FROM challenges WHERE round=? AND station=?',roundId,station.id);
  if (before) return {...challengeView(db,before,round),repeated:true};
  must(!db.one('SELECT 1 FROM challenges WHERE round=? AND domain=?',roundId,station.domain),409,'DOMAIN_ALREADY_USED');
  const count=db.one('SELECT count(*) AS n FROM challenges WHERE round=?',roundId).n;
  must(count<15,409,'ROUND_STATION_LIMIT');
  const challenge=randomId();
  db.write('INSERT INTO challenges VALUES (?,?,?,?,?)',roundId,station.id,station.domain,challenge,at);
  log(db,auditKey,at,actor.id,'challenge.issued',roundId,{station:station.id,domain:station.domain});
  const row=db.one('SELECT * FROM challenges WHERE challenge=?',challenge);
  return {...challengeView(db,row,round),repeated:false};
}

export function stationChallenges(ctx,actor,at) {
  const {db}=ctx;
  return db.rows(`SELECT c.*,r.epoch,r.max_rtt FROM challenges c JOIN rounds r ON r.id=c.round
    LEFT JOIN readings x ON x.challenge=c.challenge WHERE c.station=? AND r.epoch=?
    AND r.state='collecting' AND r.expires>? AND c.sent+r.max_rtt>=? AND x.challenge IS NULL
    ORDER BY c.sent,c.challenge LIMIT 20`,actor.id,db.epoch,at,at).map(row=>({
    round:row.round,station:row.station,challenge:row.challenge,epoch:row.epoch,maxRtt:row.max_rtt
  }));
}

function parseReading(input) {
  shape(input,['body','signature']);
  const body=shape(input.body,['round','station','challenge','utc','error','epoch']);
  hex(body.round,'round');
  hex(body.challenge,'challenge');
  word(body.station,'station');
  timestamp(body.utc,'utc');
  numeric(body.error,'error',1,2000);
  numeric(body.epoch,'epoch',1);
  return body;
}

export function collect(ctx,actor,input,at) {
  const {db,auditKey}=ctx;
  const body=parseReading(input);
  must(body.station===actor.id,403,'STATION_BINDING');
  const round=roundRow(db,body.round);
  must(body.epoch===round.epoch,403,'EPOCH_BINDING');
  const row=existing(db.one('SELECT * FROM challenges WHERE challenge=? AND round=? AND station=?',
    body.challenge,body.round,body.station),404,'CHALLENGE_UNKNOWN');
  authenticate(actor.public_key,'sample',input);
  const digest=commitment(input);
  const old=db.one('SELECT * FROM readings WHERE challenge=?',row.challenge);
  if (old) {
    must(old.digest===digest,409,'READING_CONFLICT');
    return {round:round.id,digest,repeated:true};
  }
  live(db,round,at);
  must(body.error>=actor.max_error,422,'ERROR_BOUND_TOO_SMALL');
  const duration=elapsed(row.sent,at);
  must(duration<=round.max_rtt,410,'ROUND_TRIP_TOO_LONG');
  const interval=evidenceInterval(body.utc,body.error,duration);
  db.write('INSERT INTO readings VALUES (?,?,?,?,?,?,?)',
    row.challenge,canonical(body),input.signature,digest,at,interval.lower,interval.upper);
  log(db,auditKey,at,actor.id,'reading.accepted',round.id,{digest,station:actor.id,roundTrip:duration});
  return {round:round.id,digest,repeated:false};
}

export function usableSamples(db,round) {
  return db.rows(`SELECT c.station,c.domain,c.sent,e.disabled,e.precision_qualified,e.standard_eligible,r.*
    FROM readings r JOIN challenges c
    ON c.challenge=r.challenge JOIN endpoints e ON e.id=c.station WHERE c.round=? AND e.disabled IS NULL
    ORDER BY c.station`,round);
}

function forwardedIntervals(samples,at) {
  return samples.map(item=>forward({lower:item.low,upper:item.high},elapsed(item.received,at)));
}

function levelEnvelope(samples,quorum,maxWidth,at) {
  if(quorum===null) return {configured:false};
  const result=quorumEnvelope(forwardedIntervals(samples,at),quorum,maxWidth);
  return {configured:true,...result};
}

function evidenceView(sample) {
  return {station:sample.station,domain:sample.domain,digest:sample.digest,
    sent:sample.sent,received:sample.received,
    precisionQualified:sample.precision_qualified!==null,
    standardEligible:sample.standard_eligible===1};
}
export function closeRound(ctx,actor,id,at) {
  const {db,auditKey,authority}=ctx;
  const row=roundRow(db,id);
  const old=db.one('SELECT * FROM estimates WHERE round=?',id);
  if (old) return {estimate:JSON.parse(old.envelope),repeated:true};
  live(db,row,at);
  const samples=usableSamples(db,id);
  // General and precision evidence pools are independently sourced. A station dedicated to
  // precision (standardEligible=false) never widens or votes in the general envelope.
  const standardSamples=samples.filter(item=>item.standard_eligible===1);
  const precisionSamples=samples.filter(item=>item.precision_qualified!==null);
  const standard=levelEnvelope(standardSamples,row.quorum,row.max_width,at);
  const precision=levelEnvelope(precisionSamples,row.precision_quorum,row.precision_width,at);
  if (!standard.ok) {
    db.write("UPDATE rounds SET state='rejected' WHERE id=?",id);
    log(db,auditKey,at,actor.id,'round.rejected',id,{reason:standard.reason,highest:standard.highest});
    return {state:'rejected',reason:standard.reason,highest:standard.highest};
  }
  const precisionBlock=precision.configured
    ? {quorum:row.precision_quorum,maxWidth:row.precision_width,
       available:precision.ok,reason:precision.ok?null:precision.reason,
       lower:precision.ok?precision.lower:null,upper:precision.ok?precision.upper:null,
       highest:precision.highest,
       evidence:precision.ok?precisionSamples.map(evidenceView):[]}
    : null;
  const body={round:id,epoch:db.epoch,lower:standard.lower,upper:standard.upper,
    quorum:row.quorum,maxRtt:row.max_rtt,maxWidth:row.max_width,sealedAt:at,roundEndsAt:row.expires,
    evidence:standardSamples.map(evidenceView),precision:precisionBlock};
  const estimate=signed(authority,'estimate',body);
  const digest=commitment(estimate);
  db.write(`INSERT INTO estimates(round,envelope,digest,low,high,precision_low,precision_high,sealed,expires)
    VALUES (?,?,?,?,?,?,?,?,?)`,
    id,canonical(estimate),digest,standard.lower,standard.upper,
    precision.ok?precision.lower:null,precision.ok?precision.upper:null,at,at+15000);
  db.write("UPDATE rounds SET state='sealed' WHERE id=?",id);
  log(db,auditKey,at,actor.id,'round.sealed',id,{
    digest,quorum:row.quorum,sources:samples.length,
    precisionAvailable:precision.configured?precision.ok:null,
    precisionSources:precisionSamples.length});
  return {estimate,repeated:false};
}

export function roundStatus(db,id) {
  const round=roundRow(db,id);
  const inputs=db.rows(`SELECT c.station,c.domain,c.sent,r.received,r.digest,e.disabled,e.precision_qualified,e.standard_eligible
    FROM challenges c
    JOIN endpoints e ON e.id=c.station LEFT JOIN readings r ON r.challenge=c.challenge
    WHERE c.round=? ORDER BY c.station`,id);
  const sealed=db.one('SELECT envelope FROM estimates WHERE round=?',id);
  return {...roundView(round),inputs:inputs.map(item=>({
    station:item.station,domain:item.domain,answered:item.digest!==null,digest:item.digest,
    roundTrip:item.received===null?null:item.received-item.sent,disabled:item.disabled!==null,
    precisionQualified:item.precision_qualified!==null,
    standardEligible:item.standard_eligible===1
  })),estimate:sealed?JSON.parse(sealed.envelope):null};
}
