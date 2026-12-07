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
  const report=await f.req('audit','integrity');
  assert.equal(report.state.decisions,3);
  console.log(JSON.stringify({previousEpoch:estimate.body.epoch,currentEpoch:f.epoch(),
    original:checked.decision.outcome,boundary:'uncertain_overlap',historical:checked.status,
    ledger:report},null,2));
}finally{
  await cleanup();
}
