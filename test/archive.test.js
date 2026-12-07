import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fixture,fails,keys } from './fixture.js';
import { start } from '../chronicle/main.js';
import { verifyArchive,verifyBundle } from '../chronicle/authority/bundle.js';
import { credential } from '../chronicle/crypto.js';

test('pinned offline verifier reconstructs exact source and exercise decisions',async t=>{
  const f=await fixture(t);
  const {round}=await f.setClock();
  await f.propose();
  await f.approve('reading');
  const {proof}=await f.proof(round);
  const access=await f.access(proof);
  const evidence=await f.req('audit','rounds/'+round.id+'/evidence');
  const archive=await f.req('audit','proofs/'+proof.body.id+'/archive');
  const result=verifyArchive(archive,evidence,f.authorityPublic,f.roster);
  assert.equal(result.status,'historically_verified');
  assert.equal(result.proof,proof.body.id);
  assert.equal(result.decision.outcome,'admitted');
  assert.deepEqual(result.decision.interval,access.interval);
  assert.equal(verifyBundle(evidence,f.authorityPublic,f.roster).lower,evidence.estimate.body.lower);
  assert.throws(()=>verifyBundle({...evidence,sealedAt:evidence.sealedAt+1},f.authorityPublic,f.roster),
    /BUNDLE_LIMIT_BINDING/);
  const smaller=new Map(f.roster);
  smaller.delete('north');
  assert.throws(()=>verifyBundle(evidence,f.authorityPublic,smaller),/EVIDENCE_UNPINNED/);
  const altered=structuredClone(archive);
  altered.decision.body.outcome='before_window';
  assert.throws(()=>verifyArchive(altered,evidence,f.authorityPublic,f.roster),/INVALID_SIGNATURE/);
  const changed=structuredClone(evidence);
  changed.samples[0].sent--;
  assert.throws(()=>verifyBundle(changed,f.authorityPublic,f.roster),/EVIDENCE_MISMATCH/);
});

test('new process epoch can continue but old estimates and waiting challenges cannot',async t=>{
  const f=await fixture(t);
  const sealed=await f.setClock();
  const round=await f.create();
  const pending=await f.challenge(round,'east');
  await f.propose();
  await f.approve('reading');
  const first=(await f.proof(sealed.round)).proof;
  const result=await f.access(first);
  const spare=(await f.proof(sealed.round)).proof;
  const previous=f.epoch();
  await f.reopen();
  assert.equal(f.epoch(),previous+1);
  await fails(f.proof(sealed.round),410,'ESTIMATE_EXPIRED');
  await fails(f.submit(pending),410,'ROUND_EXPIRED');
  await fails(f.access(spare,'reading','post-restart'),410,'PROOF_EXPIRED');
  assert.equal((await f.access(first)).observedAt,result.observedAt);
  const status=await f.req('watch','rounds?epoch='+previous);
  assert.equal(status.rounds.find(item=>item.round===round.id).status,'expired');
  const current=await f.setClock();
  const next=await f.access((await f.proof(current.round)).proof,'reading','post-restart');
  assert.equal(next.outcome,'admitted');
  assert.equal(next.epoch,previous+1);
  assert.equal((await f.req('audit','integrity')).state.decisions,2);
});

test('one proof is consumed in an atomic operation even under simultaneous decisions',async t=>{
  const f=await fixture(t);
  const {round}=await f.setClock();
  await f.propose();
  await f.approve('reading');
  const {proof}=await f.proof(round);
  const response=await Promise.allSettled([
    f.access(proof,'reading','a'),f.access(proof,'reading','b')
  ]);
  const won=response.find(item=>item.status==='fulfilled');
  const lost=response.find(item=>item.status==='rejected');
  assert.equal(won.value.outcome,'admitted');
  assert.equal(lost.reason.message,'PROOF_ALREADY_USED');
  const again=await f.access(proof,'reading',won.value.request);
  assert.equal(again.observedAt,won.value.observedAt);
  assert.equal((await f.audit()).filter(item=>item.kind==='exercise.decided').length,1);
});

test('edge safely retries only the same signed request after a confirmation response loss',async t=>{
  const f=await fixture(t);
  const {round}=await f.setClock();
  await f.propose();
  await f.approve('reading');
  const actual=f.link('bench');
  let lost=false;
  const unreliable={
    async request(path,method,payload){
      const received=await actual.request(path,method,payload);
      if(path==='/v1/terminal/access'&&!lost){
        lost=true;
        throw new Error('response lost');
      }
      return received;
    }
  };
  const client=f.edge('bench',unreliable);
  const newTime=await client.time(round.id,80);
  await assert.rejects(client.use('reading','log-view','retry',newTime.id),/response lost/);
  await fails(client.use('reading','other','retry',newTime.id),409,'LOCAL_REQUEST_CONFLICT');
  const confirmed=await client.use('reading','log-view','retry',newTime.id);
  assert.equal(confirmed.repeated,true);
  const previous=await f.req('watch','exercises/reading/decisions');
  assert.equal(previous.length,1);
  assert.equal(previous[0].digest,confirmed.digest);
});

test('database trust pins are checked before a new authority takes ownership',async t=>{
  const f=await fixture(t);
  await f.setClock();
  const current=f.epoch();
  const args={location:f.location,authority:f.authority,auditSecret:f.auditSecret,admin:f.admin};
  await fails(start({...args,authority:keys()}),500,'AUTHORITY_KEY_CHANGED');
  await fails(start({...args,auditSecret:credential()}),500,'AUDIT_KEY_CHANGED');
  await fails(start({...args,admin:credential()}),500,'ADMIN_TOKEN_CHANGED');
  assert.equal((await f.req('watch','rounds')).currentEpoch,current);
  const next=await start(args);
  try {
    assert.equal(next.epoch,current+1);
    await fails(f.req('watch','rounds'),503,'AUTHORITY_SUPERSEDED');
  } finally {
    await next.close();
  }
});

test('restart detects invalid historical evidence even when the journal has not changed',async t=>{
  const f=await fixture(t);
  const {round}=await f.setClock();
  await f.propose();
  await f.approve('reading');
  await f.access((await f.proof(round)).proof);
  await f.stop();
  const db=new DatabaseSync(f.location);
  try{
    db.prepare("UPDATE accesses SET response=json_set(response,'$.observedAt',0)")
      .run();
  } finally {
    db.close();
  }
  await fails(start({location:f.location,authority:f.authority,auditSecret:f.auditSecret,admin:f.admin}),
    500,'INTEGRITY_FAILURE');
});

test('audit permissions and export never include credentials or authority private data',async t=>{
  const f=await fixture(t);
  const {round}=await f.setClock();
  await fails(f.req('bench','rounds/'+round.id+'/evidence'),403,'ROLE_DENIED');
  await fails(f.req('watch','audit'),403,'ROLE_DENIED');
  await fails(f.req('audit','audit?limit=1&limit=2'),400,'INVALID_QUERY');
  const ledger=await f.audit();
  const status=await f.req('audit','integrity');
  assert.equal(ledger.at(-1).mac,status.audit.commitment);
  assert.equal(ledger.length,status.audit.seq);
  assert.ok(ledger.some(entry=>entry.kind==='reading.accepted'));
  const view=JSON.stringify({ledger,roster:await f.req('audit','endpoints')});
  assert.equal(view.includes(f.tokens.north),false);
  assert.equal(view.includes(f.admin),false);
  assert.equal(view.includes(f.auditSecret),false);
});

test('audit integrity detects edited ledger rows and does not serve the store',async t=>{
  const f=await fixture(t);
  await f.setClock();
  await f.stop();
  const db=new DatabaseSync(f.location);
  try{
    db.prepare("UPDATE ledger SET data='{}' WHERE kind='round.sealed'").run();
  }finally{
    db.close();
  }
  await fails(start({location:f.location,authority:f.authority,auditSecret:f.auditSecret,admin:f.admin}),
    500,'AUDIT_MISMATCH');
});

test('the decision cursor keeps prior records stable and limits archival responses',async t=>{
  const f=await fixture(t);
  const {round}=await f.setClock();
  await f.propose();
  await f.approve('reading');
  for(const request of ['page-c','page-a','page-b']){
    const {proof}=await f.proof(round);
    assert.equal((await f.access(proof,'reading',request)).outcome,'admitted');
  }
  const first=await f.req('audit','exercises/reading/decisions?limit=2');
  assert.deepEqual(first.map(item=>item.request),['page-a','page-b']);
  const after=await f.req('audit','exercises/reading/decisions?limit=2&after=page-b');
  assert.deepEqual(after.map(item=>item.request),['page-c']);
  await fails(f.req('audit','exercises/reading/decisions?after=page-a&after=page-b'),400,'INVALID_QUERY');
  const signedHistory=await f.req('audit','proofs/'+after[0].proof+'/archive');
  assert.equal(signedHistory.decision.body.request,'page-c');
});

test('terminal can abandon a definitively refused request and retry with a new proof',async t=>{
  const f=await fixture(t);
  const {round}=await f.setClock();
  await f.propose();
  const client=f.edge();
  const first=await client.time(round.id,100);
  await fails(client.use('reading','log-view','same-request',first.id),409,'EXERCISE_INACTIVE');
  await f.approve('reading');
  const second=await client.time(round.id,100);
  const accepted=await client.use('reading','log-view','same-request',second.id);
  assert.equal(accepted.outcome,'admitted');
  assert.equal(accepted.proof,second.id);
});
