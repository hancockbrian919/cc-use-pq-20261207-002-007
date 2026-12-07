import assert from 'node:assert/strict';
import test from 'node:test';
import { fixture,fails } from './fixture.js';
import { randomId,signed } from '../chronicle/crypto.js';

test('an independent approval and a fresh exact proof are required for admission',async t=>{
  const f=await fixture(t);
  const {round}=await f.setClock();
  await f.propose();
  const p=(await f.proof(round)).proof;
  await fails(f.access(p),409,'EXERCISE_INACTIVE');
  await fails(f.req('watch','exercises/reading/approve','POST'),403,'ROLE_DENIED');
  await f.approve('reading');
  const declared=await f.req('watch','exercises/reading');
  assert.equal(declared.status,'approved');
  assert.equal(declared.approvedBy,'review');
  const first=await f.access(p);
  assert.equal(first.outcome,'admitted');
  assert.equal(first.repeated,false);
  assert.ok(first.interval.lower>=declared.starts);
  assert.ok(first.interval.upper<declared.ends);
  const same=await f.access(p);
  assert.equal(same.digest,first.digest);
  assert.equal(same.repeated,true);
  await fails(f.access(p,'reading','run-b'),409,'PROOF_ALREADY_USED');
  const p2=(await f.proof(round)).proof;
  await fails(f.access(p2),409,'REQUEST_CONFLICT');
  assert.equal((await f.req('watch','exercises/reading/decisions')).length,1);
});

test('window boundaries use the whole interval rather than its midpoint',async t=>{
  const f=await fixture(t);
  const {round}=await f.setClock();
  const center=f.base+f.tick();
  const cases=[
    ['before',{starts:center+200,ends:center+400},'before_window'],
    ['after',{starts:center-400,ends:center-200},'after_window'],
    ['start',{starts:center,ends:center+200},'uncertain_overlap'],
    ['end',{starts:center-200,ends:center},'uncertain_overlap'],
    ['safe',{starts:center-100,ends:center+100},'admitted']
  ];
  for(const [id,range,want] of cases){
    await f.propose(id,range);
    await f.approve(id);
    assert.equal((await f.access((await f.proof(round)).proof,id)).outcome,want);
  }
  assert.equal((await f.req('audit','integrity')).state.decisions,cases.length);
});

test('proof challenge and access identities must not cross terminals or services',async t=>{
  const f=await fixture(t);
  const {round}=await f.setClock();
  await f.propose();
  await f.approve('reading');
  const request=f.requestProof(round);
  await fails(f.req('spare','terminal/proofs','POST',request),403,'TERMINAL_BINDING');
  const reply=await f.req('bench','terminal/proofs','POST',request);
  await fails(f.req('bench','terminal/proofs','POST',
    f.requestProof(round,'bench',request.body.nonce,80)),409,'NONCE_ALREADY_USED');
  assert.equal((await f.req('bench','terminal/proofs','POST',request)).repeated,true);
  await fails(f.access(reply.proof,'reading','run-a','spare'),404,'EXERCISE_UNKNOWN');
  await fails(f.access(reply.proof,'reading','run-b','bench','other'),404,'EXERCISE_UNKNOWN');
  await f.propose('other',{},'spare');
  await f.approve('other');
  await fails(f.access(reply.proof,'other','run-c','spare'),403,'PROOF_TERMINAL_BINDING');
  const cross=signed(f.endpoints.spare.key,'exercise-access',f.requestAccess(reply.proof).body);
  await fails(f.req('bench','terminal/access','POST',cross),403,'INVALID_SIGNATURE');
  assert.equal((await f.access(reply.proof)).outcome,'admitted');
});

test('a renewed exercise decision does not re-open a revoked approval',async t=>{
  const f=await fixture(t);
  const {round}=await f.setClock();
  await f.propose();
  await f.approve('reading');
  const accepted=await f.proof(round);
  const first=await f.access(accepted.proof);
  await f.req('review','exercises/reading/revoke','POST');
  const duplicate=await f.access(accepted.proof);
  assert.equal(duplicate.repeated,true);
  assert.equal(duplicate.observedAt,first.observedAt);
  const later=await f.proof(round);
  await fails(f.access(later.proof,'reading','run-new'),409,'EXERCISE_INACTIVE');
  assert.equal((await f.req('watch','exercises/reading/decisions')).length,1);
});

test('proof expiration follows elapsed time and does not depend on the wall clock',async t=>{
  const f=await fixture(t);
  const {round}=await f.setClock();
  await f.propose('reading',{ends:f.base+f.tick()+20000});
  await f.approve('reading');
  const nonce=randomId();
  const p=(await f.proof(round,'bench',nonce)).proof;
  f.advance(5000);
  await fails(f.access(p),410,'PROOF_EXPIRED');
  await fails(f.proof(round,'bench',nonce),410,'PROOF_EXPIRED');
  const fresh=await f.proof(round);
  assert.equal((await f.access(fresh.proof)).outcome,'admitted');
  f.advance(10000);
  await fails(f.proof(round),410,'ESTIMATE_EXPIRED');
});

test('terminal validates response to its own request and uses a monotonic interval',async t=>{
  const f=await fixture(t);
  const {round}=await f.setClock();
  const chosen=await f.proof(round);
  const counterfeit={
    request(){ return chosen; }
  };
  await fails(f.edge('bench',counterfeit).time(round.id,70),403,'PROOF_REPLY_BINDING');
  const real=f.link('bench');
  const slow={
    async request(...args){
      const response=await real.request(...args);
      f.advance(50);
      return response;
    }
  };
  await fails(f.edge('bench',slow,{maxTransit:10}).time(round.id,120),410,'PROOF_TRANSIT_TOO_LONG');
  const device=f.edge();
  const p=await device.time(round.id,100);
  f.advance(4);
  const range=device.interval(p.id);
  assert.ok(range.upper>p.interval.upper);
  await f.propose();
  await f.approve('reading');
  assert.equal((await device.use('reading','log-view','run-good',p.id)).outcome,'admitted');
  assert.throws(()=>device.interval(p.id),/LOCAL_PROOF_EXPIRED/);
});
