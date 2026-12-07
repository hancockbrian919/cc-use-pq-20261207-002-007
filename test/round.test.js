import assert from 'node:assert/strict';
import test from 'node:test';
import { fixture,fails } from './fixture.js';
import { authenticate,commitment } from '../chronicle/crypto.js';
import { evidenceInterval,forward,quorumEnvelope } from '../chronicle/authority/intervals.js';

test('a conservative envelope includes every supported quorum range',()=>{
  const intervals=[{lower:10,upper:12},{lower:10,upper:11},{lower:20,upper:30},{lower:25,upper:30}];
  assert.deepEqual(quorumEnvelope(intervals,2,100),{ok:true,lower:10,upper:30,highest:2});
  assert.deepEqual(quorumEnvelope(intervals,2,19),{ok:false,reason:'interval_too_wide',highest:2,lower:10,upper:30});
  assert.deepEqual(quorumEnvelope(intervals,3,100),{ok:false,reason:'no_quorum_overlap',highest:2});
  assert.deepEqual(quorumEnvelope([{lower:10,upper:15},{lower:15,upper:20}],2,10),
    {ok:true,lower:15,upper:15,highest:2});
  assert.deepEqual(evidenceInterval(1000,5,21),{lower:992,upper:1029});
  assert.deepEqual(forward({lower:990,upper:1020},20),{lower:1007,upper:1043});
});

test('round carries independent domains and the station client receives only its challenges',async t=>{
  const f=await fixture(t);
  await f.enroll('north-copy','station','rack-a');
  const round=await f.create();
  const a=await f.challenge(round,'north');
  const b=await f.challenge(round,'south');
  assert.deepEqual(await f.req('east','station/challenges'),[]);
  assert.equal((await f.req('north','station/challenges'))[0].challenge,a.challenge);
  assert.equal((await f.req('south','station/challenges'))[0].challenge,b.challenge);
  await fails(f.challenge(round,'north-copy'),409,'DOMAIN_ALREADY_USED');
  assert.equal((await f.challenge(round,'north')).repeated,true);
  assert.equal((await f.challenge(round,'north')).challenge,a.challenge);
  assert.deepEqual((await f.req('watch','rounds/'+round.id+'/preview')).sources.map(s=>s.status),
    ['waiting','waiting']);
  f.advance(3);
  assert.equal((await f.stationClient('north').drain()).accepted.length,1);
  assert.equal((await f.req('watch','rounds/'+round.id+'/preview')).eligible,false);
  f.advance(3);
  const reply=await f.stationClient('south').report(b.challenge);
  assert.equal(reply.round,round.id);
  assert.deepEqual(await f.req('north','station/challenges'),[]);
  const preview=await f.req('watch','rounds/'+round.id+'/preview');
  assert.equal(preview.eligible,true);
  const result=await f.seal(round);
  assert.equal(result.estimate.body.lower,preview.lower);
  assert.equal(result.estimate.body.upper,preview.upper);
  authenticate(f.authorityPublic,'estimate',result.estimate);
  assert.equal((await f.seal(round)).repeated,true);
  assert.equal((await f.req('watch','stations/north/history')).observations[0].estimate,
    commitment(result.estimate));
});

test('signed readings are request-bound and exact retransmission never adds another vote',async t=>{
  const f=await fixture(t);
  const a=await f.create();
  const b=await f.create();
  const first=await f.challenge(a,'north');
  await f.challenge(b,'north');
  const original=f.reading(first);
  await fails(f.req('south','station/readings','POST',original),403,'STATION_BINDING');
  await fails(f.req('north','station/readings','POST',{...original,body:{...original.body,utc:0}}),
    403,'INVALID_SIGNATURE');
  const valid=await f.req('north','station/readings','POST',original);
  assert.equal(valid.repeated,false);
  const again=await f.req('north','station/readings','POST',original);
  assert.equal(again.digest,valid.digest);
  assert.equal(again.repeated,true);
  f.advance(10);
  await fails(f.submit(first),409,'READING_CONFLICT');
  const altered=f.reading({...first,round:b.id});
  await fails(f.req('north','station/readings','POST',altered),404,'CHALLENGE_UNKNOWN');
  assert.equal((await f.req('watch','rounds/'+a.id)).inputs[0].answered,true);
  assert.equal((await f.req('watch','rounds/'+b.id)).inputs[0].answered,false);
});

test('long delays and unjustified precision cannot be used by sealing',async t=>{
  const f=await fixture(t);
  const round=await f.create({maxRtt:10});
  const a=await f.challenge(round,'north');
  const b=await f.challenge(round,'south');
  await fails(f.submit(a,undefined,1),422,'ERROR_BOUND_TOO_SMALL');
  await f.submit(a);
  f.advance(11);
  await fails(f.submit(b),410,'ROUND_TRIP_TOO_LONG');
  const preview=await f.req('watch','rounds/'+round.id+'/preview');
  assert.equal(preview.eligible,false);
  assert.equal(preview.mostSupport,1);
  assert.equal(preview.sources.find(s=>s.station==='south').status,'closed_without_answer');
  const result=await f.seal(round);
  assert.equal(result.reason,'no_quorum_overlap');
  assert.equal((await f.req('watch','rounds/'+round.id)).state,'rejected');
  await fails(f.challenge(round,'east'),409,'ROUND_FINAL');
});

test('independent inconsistent domains do not form a false estimate',async t=>{
  const f=await fixture(t);
  const round=await f.create({quorum:2,maxWidth:70});
  const a=await f.challenge(round,'north');
  const b=await f.challenge(round,'south');
  const c=await f.challenge(round,'east');
  await f.submit(a,f.base+f.tick());
  await f.submit(b,f.base+f.tick()+1500);
  await f.submit(c,f.base+f.tick()-1500);
  const sealed=await f.seal(round);
  assert.equal(sealed.state,'rejected');
  assert.equal(sealed.highest,1);
  await fails(f.proof(round),404,'ESTIMATE_UNKNOWN');
  assert.deepEqual((await f.req('audit','integrity')).state,
    {readings:3,estimates:0,proofs:0,decisions:0});
});

test('station disable fences active evidence but leaves unrelated sources and prior audits available',async t=>{
  const f=await fixture(t);
  const {round}=await f.setClock();
  assert.equal((await f.req('watch','rounds/'+round.id+'/readiness/bench')).eligible,true);
  await f.disabled('north');
  await fails(f.proof(round),410,'ESTIMATE_SOURCE_RETIRED');
  const readiness=await f.req('watch','rounds/'+round.id+'/readiness/bench');
  assert.deepEqual(readiness.retiredSources,['north']);
  assert.deepEqual(readiness.blockers,['estimate_sources_disabled']);
  const fresh=await f.setClock({},['south','east']);
  assert.ok((await f.proof(fresh.round)).proof);
  const old=await f.req('audit','rounds/'+round.id+'/evidence');
  assert.equal(old.samples.length,2);
  assert.equal((await f.req('audit','integrity')).state.estimates,2);
});
