import assert from 'node:assert/strict';
import test from 'node:test';
import { fixture, fails } from './fixture.js';
import { randomId, signed } from '../chronicle/crypto.js';

async function precisionRound(f, {sources=['north','south','east','west'],
  precisionQuorum=2, precisionWidth=40, standardQuorum=2, standardWidth=120}={}) {
  const round=await f.create({quorum:standardQuorum,maxWidth:standardWidth,
    precisionQuorum,precisionWidth});
  const challenged=[];
  for(const source of sources) challenged.push(await f.challenge(round,source));
  for(const item of challenged){
    f.advance(3);
    await f.submit(item);
  }
  const sealed=await f.seal(round);
  return {round,sealed};
}

test('one sealed round independently supports standard and precision envelopes',async t=>{
  const f=await fixture(t);
  await f.enroll('west','station','rack-d',2,false);
  await f.qualify('north');
  await f.qualify('south');
  const {round,sealed}=await precisionRound(f);
  const body=sealed.estimate.body;
  assert.equal(body.precision.available,true);
  assert.ok(body.precision.lower>=body.lower && body.precision.upper<=body.upper);
  assert.deepEqual(body.precision.evidence.map(s=>s.station).sort(),['north','south']);
  assert.equal(body.evidence.length,4);
  const status=await f.req('watch','rounds/'+round.id);
  assert.deepEqual(status.inputs.filter(i=>i.precisionQualified).map(i=>i.station),['north','south']);
  const readiness=await f.req('watch','rounds/'+round.id+'/readiness/bench');
  assert.equal(readiness.levels.standard.eligible,true);
  assert.equal(readiness.levels.precision.eligible,true);
  assert.ok(readiness.levels.precision.interval.lower<=body.precision.lower);
  assert.ok(readiness.levels.precision.interval.upper>=body.precision.upper);
});

test('precision requires audited source qualification and never borrows standard votes',async t=>{
  const f=await fixture(t);
  // Only north is precision-qualified, so precision quorum of 2 cannot be met.
  await f.enroll('west','station','rack-d',2,false);
  await f.qualify('north');
  const {round}=await precisionRound(f);
  const sealed=await f.req('watch','rounds/'+round.id);
  assert.equal(sealed.state,'sealed');
  assert.equal(sealed.estimate.body.precision.available,false);
  assert.equal(sealed.estimate.body.precision.reason,'no_quorum_overlap');
  await f.propose('patrol');
  await f.approve('patrol');
  await f.propose('sample',{level:'precision'});
  await f.approve('sample');
  // Standard still works from the common evidence.
  const standard=(await f.proof(round)).proof;
  assert.equal(standard.body.level,'standard');
  assert.equal((await f.access(standard,'patrol','std')).outcome,'admitted');
  // Precision cannot be issued, and a standard proof cannot satisfy a precision service.
  await fails(f.proof(round,'bench',undefined,40,{level:'precision'}),410,'PRECISION_LEVEL_UNAVAILABLE');
  await fails(f.access(standard,'sample','fine'),409,'PROOF_LEVEL_INSUFFICIENT');
});

test('disabling a precision source leaves the standard service independently running',async t=>{
  const f=await fixture(t);
  await f.enroll('west','station','rack-d',2,false);
  await f.enroll('fine','station','rack-e',2,true,false);
  await f.enroll('sharp','station','rack-f',2,true,false);
  const sources=['north','south','east','west','fine','sharp'];
  const {round}=await precisionRound(f,{sources,precisionQuorum:2,precisionWidth:40});
  await f.propose('patrol');
  await f.approve('patrol');
  await f.propose('sample',{level:'precision'});
  await f.approve('sample');
  const fine=(await f.proof(round,'bench',undefined,40,{level:'precision'})).proof;
  assert.equal(fine.body.level,'precision');
  await f.disabled('fine'); // a precision-only source goes offline
  // Standard patrol keeps going on its own independent evidence (fine never backed it).
  const patrol=(await f.proof(round)).proof;
  assert.equal((await f.access(patrol,'patrol','still-open')).outcome,'admitted');
  // Precision can no longer be issued or admitted (only sharp still qualifies).
  await fails(f.proof(round,'bench',undefined,40,{level:'precision'}),410,'ESTIMATE_SOURCE_RETIRED');
  await fails(f.access(fine,'sample','fine-blocked'),410,'ESTIMATE_SOURCE_RETIRED');
  const readiness=await f.req('watch','rounds/'+round.id+'/readiness/bench');
  assert.equal(readiness.levels.standard.eligible,true);
  assert.equal(readiness.levels.precision.eligible,false);
  assert.deepEqual(readiness.levels.precision.retiredSources,['fine']);
});

test('a precision applicant may accept an explicit downgrade only for standard services',async t=>{
  const f=await fixture(t);
  await f.enroll('west','station','rack-d',2,false);
  await f.enroll('fine','station','rack-e',2,true,false);
  await f.enroll('sharp','station','rack-f',2,true,false);
  const sources=['north','south','east','west','fine','sharp'];
  const {round}=await precisionRound(f,{sources,precisionQuorum:2,precisionWidth:40});
  await f.propose('patrol');
  await f.approve('patrol');
  await f.propose('sample',{level:'precision'});
  await f.approve('sample');
  // Without the downgrade flag, retiring fine blocks the precision request outright.
  await f.disabled('fine');
  await fails(f.proof(round,'bench',undefined,120,{level:'precision'}),410,'ESTIMATE_SOURCE_RETIRED');
  // With the flag, the same request gets an explicit standard downgrade.
  const downgraded=(await f.proof(round,'bench',undefined,120,
    {level:'precision',acceptDowngrade:true})).proof;
  assert.equal(downgraded.body.level,'standard');
  assert.equal(downgraded.body.requestedLevel,'precision');
  assert.equal(downgraded.body.downgraded,true);
  // The downgraded proof can deliver the approved standard service...
  const decision=await f.access(downgraded,'patrol','downgraded-ok');
  assert.equal(decision.outcome,'admitted');
  assert.equal(decision.level,'standard');
  assert.equal(decision.downgraded,true);
  // ...but can never be promoted into the precision service.
  await fails(f.access(downgraded,'sample','downgraded-denied'),409,'PROOF_LEVEL_INSUFFICIENT');
});

test('precision width is enforced at the actual use step including transit and wait',async t=>{
  const f=await fixture(t);
  await f.enroll('west','station','rack-d',2,true);
  await f.qualify('north');
  await f.qualify('south');
  const {round}=await precisionRound(f,{precisionWidth:40});
  await f.propose('sample',{level:'precision'});
  await f.approve('sample');
  const device=f.edge();
  const ticket=await device.time(round.id,40,{level:'precision'});
  assert.equal(ticket.level,'precision');
  // Waiting widens the interval; the edge reports the grown uncertainty before use.
  f.advance(4);
  const grown=device.interval(ticket.id);
  assert.ok(grown.upper-grown.lower>ticket.interval.upper-ticket.interval.lower);
  const decision=await device.use('sample','log-view','fine-use',ticket.id);
  assert.equal(decision.level,'precision');
  assert.equal(decision.downgraded,false);
  assert.equal(decision.outcome,'admitted');
});

test('a precision proof that drifts past the approved width is refused at admission',async t=>{
  const f=await fixture(t);
  await f.enroll('west','station','rack-d',2,true);
  await f.qualify('north');
  await f.qualify('south');
  // A narrow precision envelope: drift over the proof lifetime eventually exceeds its width.
  const {round}=await precisionRound(f,{precisionWidth:30});
  await f.propose('sample',{level:'precision',
    starts:f.base+f.tick()-2000,ends:f.base+f.tick()+2000});
  await f.approve('sample');
  const fine=(await f.proof(round,'bench',undefined,30,{level:'precision'})).proof;
  // Hold the proof until forwarding plus wait pushes the interval beyond the precision width.
  f.advance(30);
  await fails(f.access(fine,'sample','too-late'),410,'LEVEL_PRECISION_LOST');
  // A standard service with a wider envelope can still use a fresh standard proof.
  await f.propose('patrol');
  await f.approve('patrol');
  const patrol=(await f.proof(round)).proof;
  assert.equal((await f.access(patrol,'patrol','on-time')).outcome,'admitted');
});

test('a round seals standard while recording that precision could not be established',async t=>{
  const f=await fixture(t);
  await f.enroll('west','station','rack-d',2,false);
  // No station is precision-qualified, so precision is unavailable but standard still seals.
  const round=await f.create({quorum:2,maxWidth:120,precisionQuorum:2,precisionWidth:40});
  const challenged=[];
  for(const source of ['north','south','east','west'])
    challenged.push(await f.challenge(round,source));
  for(const item of challenged){ f.advance(3); await f.submit(item); }
  const sealed=await f.seal(round);
  assert.equal(sealed.estimate.body.precision.available,false);
  assert.equal(sealed.estimate.body.precision.reason,'no_quorum_overlap');
  const readiness=await f.req('watch','rounds/'+round.id+'/readiness/bench');
  assert.equal(readiness.levels.standard.eligible,true);
  assert.deepEqual(readiness.levels.precision.blockers,['PRECISION_LEVEL_UNAVAILABLE']);
  await fails(f.proof(round,'bench',undefined,40,{level:'precision'}),410,'PRECISION_LEVEL_UNAVAILABLE');
});

test('a station loses and regains precision qualification through independent admin actions',async t=>{
  const f=await fixture(t);
  const again=await f.qualify('north');
  assert.equal(again.precisionQualified,true);
  assert.equal((await f.qualify('north')).repeated,true);
  const roster=await f.req('audit','endpoints');
  assert.equal(roster.find(e=>e.id==='north').precisionQualified,true);
  const removed=await f.disqualify('north');
  assert.equal(removed.precisionQualified,false);
  assert.equal((await f.req('audit','stations/north/history')).precisionQualified,false);
  // A terminal cannot be qualified; only stations carry source eligibility.
  await fails(f.req('admin','endpoints/bench/qualify','POST'),422,'ENDPOINT_NOT_STATION');
});

test('precision limits must be configured as a pair and stay within numeric bounds',async t=>{
  const f=await fixture(t);
  await fails(f.req('watch','rounds','POST',
    {quorum:2,windowMs:3000,maxRtt:100,maxWidth:120,presentation:2}),422,'FIELD_UNEXPECTED');
  await fails(f.req('watch','rounds','POST',
    {quorum:2,windowMs:3000,maxRtt:100,maxWidth:120,precisionQuorum:2}),422,'PRECISION_LIMITS_PAIR_REQUIRED');
  await fails(f.req('watch','rounds','POST',
    {quorum:2,windowMs:3000,maxRtt:100,maxWidth:120,precisionWidth:40}),422,'PRECISION_LIMITS_PAIR_REQUIRED');
  await fails(f.req('watch','rounds','POST',
    {quorum:2,windowMs:3000,maxRtt:100,maxWidth:120,precisionQuorum:1,precisionWidth:40}),
    422,'INVALID_INTEGER');
  await fails(f.req('watch','rounds','POST',
    {quorum:2,windowMs:3000,maxRtt:100,maxWidth:120,precisionQuorum:2,precisionWidth:999999}),
    422,'INVALID_INTEGER');
  const round=await f.create({precisionQuorum:2,precisionWidth:40});
  assert.equal(round.levels.precision.quorum,2);
  assert.equal(round.levels.precision.maxWidth,40);
});

test('signed proof request expresses the level and replies are bound to the delivered promise',async t=>{
  const f=await fixture(t);
  await f.enroll('west','station','rack-d',2,true);
  await f.qualify('north');
  await f.qualify('south');
  const {round}=await precisionRound(f);
  const device=f.edge();
  const fine=await device.time(round.id,40,{level:'precision'});
  assert.equal(fine.level,'precision');
  assert.equal(fine.downgraded,false);
  const plain=await device.time(round.id,120);
  assert.equal(plain.level,'standard');
  assert.equal(plain.downgraded,false);
  // Nonce reuse with a different level is rejected rather than silently re-served.
  const nonce=randomId();
  await f.req('bench','terminal/proofs','POST',
    f.requestProof(round,'bench',nonce,40,{level:'precision'}));
  await fails(f.req('bench','terminal/proofs','POST',
    f.requestProof(round,'bench',nonce,40)),409,'NONCE_ALREADY_USED');
});

test('a downgrade flag is only accepted on precision requests',async t=>{
  const f=await fixture(t);
  const {round}=await f.setClock();
  const misplaced=signed(f.endpoints.bench.key,'proof-request',
    {terminal:'bench',round:round.id,nonce:randomId(),maxWidth:70,acceptDowngrade:true});
  await fails(f.req('bench','terminal/proofs','POST',misplaced),422,'DOWNGRADE_WITHOUT_PRECISION');
  // An invalid level value is rejected rather than treated as the default.
  await fails(f.req('bench','terminal/proofs','POST',
    signed(f.endpoints.bench.key,'proof-request',
      {terminal:'bench',round:round.id,nonce:randomId(),maxWidth:70,level:'platinum'})),422,'INVALID_LEVEL');
});
