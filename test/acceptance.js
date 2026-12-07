import assert from 'node:assert/strict';
import { fixture,fails } from './fixture.js';
import { verifyArchive } from '../chronicle/authority/bundle.js';

let cleanup;
const f=await fixture({after(fn){cleanup=fn;}});
try{
  const first=await f.operator().open({quorum:2,windowMs:2000,maxWidth:90,maxRtt:100},['north','south']);
  assert.equal(first.errors.length,0);
  assert.equal(first.challenged.length,2);
  f.advance(4);
  await f.stationClient('north').drain();
  f.advance(4);
  await f.stationClient('south').drain();
  const {estimate}=await f.operator().seal(first.round.id);
  const now=f.base+f.tick();
  await f.propose('open',{starts:now-100,ends:now+120});
  await f.propose('border',{starts:now-120,ends:now});
  await f.approve('open');
  await f.approve('border');
  const device=f.edge();
  const p=await device.time(first.round.id,100);
  const ok=await device.use('open','log-view','entry',p.id);
  assert.equal(ok.outcome,'admitted');
  const p2=await device.time(first.round.id,100);
  assert.equal((await device.use('border','log-view','other',p2.id)).outcome,'uncertain_overlap');
  const historical=(await f.proof(first.round)).proof;
  await f.disabled('north');
  await fails(f.access(historical,'open','blocked'),410,'ESTIMATE_SOURCE_RETIRED');
  await f.reopen();
  await fails(f.proof(first.round),410,'ESTIMATE_EXPIRED');
  const archive=await f.req('audit','proofs/'+p.id+'/archive');
  const evidence=await f.req('audit','rounds/'+first.round.id+'/evidence');
  const checked=verifyArchive(archive,evidence,f.authorityPublic,f.roster);
  assert.equal(checked.decision.outcome,'admitted');
  const current=await f.setClock({},['south','east']);
  const next=(await f.proof(current.round)).proof;
  assert.equal((await f.access(next,'open','after-restart')).outcome,'admitted');

  // Two-level round: general stations plus dedicated, audited precision stations.
  await f.enroll('fine','station','rack-e',2,true,false);
  await f.enroll('sharp','station','rack-f',2,true,false);
  const dual=await f.create({quorum:2,maxWidth:120,precisionQuorum:2,precisionWidth:40});
  const levelSources=['south','east','fine','sharp'];
  for(const source of levelSources) await f.challenge(dual,source);
  for(const source of levelSources){
    f.advance(3);
    const item=(await f.req(source,'station/challenges')).find(c=>c.round===dual.id);
    await f.submit(item);
  }
  const dualSeal=await f.seal(dual);
  assert.equal(dualSeal.estimate.body.precision.available,true);
  await f.propose('patrol');
  await f.approve('patrol');
  await f.propose('sample',{level:'precision'});
  await f.approve('sample');
  const patrolDevice=f.edge();
  const patrolTicket=await patrolDevice.time(dual.id,120);
  const patrolDecision=await patrolDevice.use('patrol','log-view','patrol-run',patrolTicket.id);
  assert.equal(patrolDecision.level,'standard');
  assert.equal(patrolDecision.serviceLevel,'standard');
  assert.equal(patrolDecision.downgraded,false);
  const fineDevice=f.edge();
  const fineTicket=await fineDevice.time(dual.id,40,{level:'precision'});
  assert.equal(fineTicket.level,'precision');
  const fineDecision=await fineDevice.use('sample','log-view','fine-run',fineTicket.id);
  assert.equal(fineDecision.level,'precision');
  assert.equal(fineDecision.serviceLevel,'precision');
  // Standard evidence cannot satisfy the precision service even with a fresh standard proof.
  // A precision-only source going offline leaves the general patrol independently serviceable.
  await f.disabled('fine');
  assert.equal((await f.req('watch','rounds/'+dual.id+'/readiness/bench')).levels.standard.eligible,true);
  const downDevice=f.edge();
  const downgraded=await downDevice.time(dual.id,120,{level:'precision',acceptDowngrade:true});
  assert.equal(downgraded.level,'standard');
  assert.equal(downgraded.downgraded,true);
  const downgradeDecision=await downDevice.use('patrol','log-view','down-run',downgraded.id);
  assert.equal(downgradeDecision.level,'standard');
  // A fresh downgraded proof still cannot be promoted into the precision service.
  const downDevice2=f.edge();
  const downgraded2=await downDevice2.time(dual.id,120,{level:'precision',acceptDowngrade:true});
  assert.equal(downgraded2.level,'standard');
  await fails(downDevice2.use('sample','log-view','rejected-run',downgraded2.id),409,'PROOF_LEVEL_INSUFFICIENT');

  const report=await f.req('audit','integrity');
  assert.equal(report.state.decisions,6);
  console.log(JSON.stringify({previousEpoch:estimate.body.epoch,currentEpoch:f.epoch(),
    original:checked.decision.outcome,boundary:'uncertain_overlap',historical:checked.status,
    levels:{patrol:patrolDecision.level,fine:fineDecision.level,downgraded:downgradeDecision.level},
    ledger:report},null,2));
}finally{
  await cleanup();
}
