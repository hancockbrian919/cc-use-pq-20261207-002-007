import { existing, hex, must, numeric, word } from '../input.js';
import { roundRow, usableSamples } from './rounds.js';
import { elapsed, forward, quorumEnvelope } from './intervals.js';
import { levelBasis, levelLive } from './levels.js';

function asRound(row, now, epoch) {
  let status=row.state;
  if (status==='collecting' && (row.epoch!==epoch || row.expires<=now)) status='expired';
  return {round:row.id,epoch:row.epoch,status,createdAt:row.created,roundEndsAt:row.expires,
    quorum:row.quorum,maximumWidth:row.max_width,
    precisionQuorum:row.precision_quorum,precisionWidth:row.precision_width,
    submittedSamples:row.sample_count};
}

export function recentRounds(db,at,limit,epoch) {
  numeric(limit,'limit',1,100);
  numeric(epoch,'epoch',0);
  const rows=db.rows(`SELECT r.*, (SELECT count(*) FROM readings x JOIN challenges c ON
    c.challenge=x.challenge WHERE c.round=r.id) AS sample_count
    FROM rounds r WHERE (?=0 OR epoch=?) ORDER BY epoch DESC,created DESC,id LIMIT ?`,epoch,epoch,limit);
  return {currentEpoch:db.epoch,rounds:rows.map(row=>asRound(row,at,db.epoch))};
}

function projected(samples,quorum,maxWidth,at) {
  if(quorum===null) return {configured:false};
  const bounds=samples.map(sample=>forward({lower:sample.low,upper:sample.high},elapsed(sample.received,at)));
  const result=quorumEnvelope(bounds,quorum,maxWidth);
  return {configured:true,...result};
}

export function preview(ctx,id,at) {
  const {db}=ctx;
  const row=roundRow(db,id);
  const state=row.state!=='collecting'?row.state:row.epoch!==db.epoch || at>=row.expires?'expired':'collecting';
  const observed=db.rows(`SELECT c.station,c.domain,c.sent,e.disabled,e.precision_qualified,e.standard_eligible,x.received
    FROM challenges c JOIN endpoints e ON e.id=c.station
    LEFT JOIN readings x ON x.challenge=c.challenge WHERE c.round=? ORDER BY c.sent,c.station`,id);
  const sources=observed.map(source=>{
    let status='waiting';
    if(source.disabled!==null)status='disabled';
    else if(source.received!==null)status='answered';
    else if(state!=='collecting' || at-source.sent>row.max_rtt)status='closed_without_answer';
    return {station:source.station,domain:source.domain,status,
      precisionQualified:source.precision_qualified!==null,
      standardEligible:source.standard_eligible===1};
  });
  if(state!=='collecting') return {round:id,status:state,sources,fresh:false};
  const inputs=usableSamples(db,id);
  const standardInputs=inputs.filter(sample=>sample.standard_eligible===1);
  const standard=projected(standardInputs,row.quorum,row.max_width,at);
  const precisionInputs=inputs.filter(sample=>sample.precision_qualified!==null);
  const precision=projected(precisionInputs,row.precision_quorum,row.precision_width,at);
  return {round:id,status:state,sources,fresh:true,
    eligible:standard.ok,reason:standard.reason??null,mostSupport:standard.highest,
    lower:standard.lower??null,upper:standard.upper??null,
    precision:precision.configured?{
      eligible:precision.ok,reason:precision.reason??null,mostSupport:precision.highest,
      lower:precision.lower??null,upper:precision.upper??null,
      qualifiedSources:precisionInputs.length
    }:null};
}

export function stationSummary(db,station,limit) {
  const id=word(station,'station');
  const entry=existing(db.one(
    "SELECT id,domain,enrolled,disabled,max_error,precision_qualified,qualified_at,standard_eligible FROM endpoints WHERE id=? AND kind='station'",id),
    404,'ENDPOINT_UNKNOWN');
  numeric(limit,'limit',1,100);
  const samples=db.rows(`SELECT c.round,c.sent,r.epoch,r.state,x.received,x.digest,e.digest AS estimate
    FROM challenges c JOIN rounds r ON r.id=c.round LEFT JOIN readings x ON x.challenge=c.challenge
    LEFT JOIN estimates e ON e.round=c.round WHERE station=? ORDER BY r.epoch DESC,c.sent DESC,c.round LIMIT ?`,
  id,limit);
  return {
    station:id,domain:entry.domain,minimumError:entry.max_error,disabled:entry.disabled!==null,
    precisionQualified:entry.precision_qualified!==null,qualifiedAt:entry.qualified_at,
    standardEligible:entry.standard_eligible===1,
    observations:samples.map(row=>({
      round:row.round,epoch:row.epoch,status:row.state,roundTrip:row.received===null?null:row.received-row.sent,
      submitted:row.digest!==null,estimate:row.estimate
    }))
  };
}

function levelReadiness(db,basisRow,round,now,level) {
  if(!basisRow) return {available:false,blocker:'estimate_missing'};
  if(round.epoch!==db.epoch || basisRow.expires<=now) return {available:false,blocker:'estimate_expired'};
  let basis;
  try {
    basis=levelBasis(basisRow,level);
  } catch(error) {
    return {available:false,blocker:error.message,retiredSources:[]};
  }
  const {live,retired}=levelLive(db,basis);
  if(!live) return {available:false,blocker:'estimate_sources_disabled',retiredSources:retired};
  const interval=forward({lower:basis.low,upper:basis.high},elapsed(basisRow.sealed,now));
  return {available:true,interval,retiredSources:[],maxWidth:basis.maxWidth};
}

export function readiness(db,terminal,id,now) {
  const device=existing(db.one("SELECT * FROM endpoints WHERE id=? AND kind='terminal'",word(terminal,'terminal')),
    404,'ENDPOINT_UNKNOWN');
  const round=roundRow(db,hex(id,'round'));
  const item=db.one('SELECT * FROM estimates WHERE round=?',round.id);
  const standard=levelReadiness(db,item,round,now,'standard');
  const precision=levelReadiness(db,item,round,now,'precision');
  const blockers=[];
  if(device.disabled!==null)blockers.push('terminal_disabled');
  if(!standard.available)blockers.push(standard.blocker);
  const precisionBlockers=[];
  if(round.precision_quorum===null)precisionBlockers.push('precision_not_configured');
  else if(!precision.available)precisionBlockers.push(precision.blocker);
  return {
    terminal:device.id,round:round.id,
    eligible:blockers.length===0,blockers,
    interval:standard.interval??null,
    remainingMs:!item || round.epoch!==db.epoch?0:Math.max(0,item.expires-now),
    levels:{
      standard:{eligible:blockers.length===0,
        retiredSources:standard.retiredSources??[],maxWidth:standard.maxWidth??round.max_width,
        interval:standard.interval??null},
      precision:{eligible:precisionBlockers.length===0,blockers:precisionBlockers,
        retiredSources:precision.retiredSources??[],maxWidth:precision.maxWidth??round.precision_width,
        interval:precision.interval??null}
    },
    // Backwards-compatible aggregate fields.
    retiredSources:standard.retiredSources??[]
  };
}
