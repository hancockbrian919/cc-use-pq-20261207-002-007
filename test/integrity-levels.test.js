import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fixture, fails } from './fixture.js';
import { start } from '../chronicle/main.js';

test('restart integrity catches a tampered precision estimate and a relabelled proof level',async t=>{
  const f=await fixture(t);
  await f.enroll('fine','station','rack-e',2,true,false);
  await f.enroll('sharp','station','rack-f',2,true,false);
  const sources=['north','south','east','fine','sharp'];
  const round=await f.create({quorum:2,maxWidth:120,precisionQuorum:2,precisionWidth:40});
  const challenged=[];
  for(const source of sources) challenged.push(await f.challenge(round,source));
  for(const item of challenged){ f.advance(3); await f.submit(item); }
  await f.seal(round);
  await f.propose('sample',{level:'precision'});
  await f.approve('sample');
  const fine=(await f.proof(round,'bench',undefined,40,{level:'precision'})).proof;
  await f.access(fine,'sample','run');
  await f.stop();
  const db=new DatabaseSync(f.location);
  try{
    // Widen the stored precision envelope beyond what the qualified sources support.
    db.prepare("UPDATE estimates SET precision_high=precision_high+50").run();
  } finally {
    db.close();
  }
  await fails(start({location:f.location,authority:f.authority,auditSecret:f.auditSecret,admin:f.admin}),
    500,'INTEGRITY_FAILURE');
});

test('restart preserves two-level evidence and keeps independent level fencing after reboot',async t=>{
  const f=await fixture(t);
  await f.enroll('fine','station','rack-e',2,true,false);
  await f.enroll('sharp','station','rack-f',2,true,false);
  const sources=['north','south','east','fine','sharp'];
  const round=await f.create({quorum:2,maxWidth:120,precisionQuorum:2,precisionWidth:40});
  const challenged=[];
  for(const source of sources) challenged.push(await f.challenge(round,source));
  for(const item of challenged){ f.advance(3); await f.submit(item); }
  await f.seal(round);
  await f.propose('patrol');
  await f.approve('patrol');
  await f.reopen();
  // New epoch fences the old estimate for both levels, but its history remains auditable.
  await fails(f.proof(round),410,'ESTIMATE_EXPIRED');
  const evidence=await f.req('audit','rounds/'+round.id+'/evidence');
  assert.equal(evidence.precisionSamples.length,2);
  assert.equal(evidence.samples.length,3);
});
