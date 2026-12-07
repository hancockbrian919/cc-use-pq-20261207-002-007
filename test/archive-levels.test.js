import assert from 'node:assert/strict';
import test from 'node:test';
import { fixture, fails } from './fixture.js';
import { verifyArchive, verifyBundle } from '../chronicle/authority/bundle.js';

async function twoLevelRound(f) {
  await f.enroll('west','station','rack-d',2,false);
  await f.enroll('fine','station','rack-e',2,true,false);
  await f.enroll('sharp','station','rack-f',2,true,false);
  const sources=['north','south','east','west','fine','sharp'];
  const round=await f.create({quorum:2,maxWidth:120,precisionQuorum:2,precisionWidth:40});
  const challenged=[];
  for(const source of sources) challenged.push(await f.challenge(round,source));
  for(const item of challenged){ f.advance(3); await f.submit(item); }
  await f.seal(round);
  return round;
}

test('offline bundle reconstructs both independent level envelopes',async t=>{
  const f=await fixture(t);
  const round=await twoLevelRound(f);
  const evidence=await f.req('audit','rounds/'+round.id+'/evidence');
  // General pool excludes precision-only stations.
  assert.deepEqual(evidence.samples.map(s=>s.station).sort(),
    ['east','north','south','west']);
  assert.deepEqual(evidence.precisionSamples.map(s=>s.station).sort(),['fine','sharp']);
  const result=verifyBundle(evidence,f.authorityPublic,f.roster);
  assert.equal(result.status,'historically_verified');
  assert.equal(result.precision.available,true);
  assert.ok(result.precision.upper-result.precision.lower<=40);
  // Removing a precision pin invalidates the precision reconstruction.
  const smaller=new Map(f.roster);
  smaller.delete('fine');
  assert.throws(()=>verifyBundle(evidence,f.authorityPublic,smaller),/EVIDENCE_UNPINNED/);
});

test('offline archive recomputes the exact standard and precision decisions and downgrade',async t=>{
  const f=await fixture(t);
  const round=await twoLevelRound(f);
  await f.propose('patrol');
  await f.approve('patrol');
  await f.propose('sample',{level:'precision'});
  await f.approve('sample');
  const fine=(await f.proof(round,'bench',undefined,40,{level:'precision'})).proof;
  const fineDecision=await f.access(fine,'sample','fine-run');
  const plain=(await f.proof(round)).proof;
  const plainDecision=await f.access(plain,'patrol','plain-run');
  const evidence=await f.req('audit','rounds/'+round.id+'/evidence');
  const fineArchive=await f.req('audit','proofs/'+fine.body.id+'/archive');
  const checkedFine=verifyArchive(fineArchive,evidence,f.authorityPublic,f.roster);
  assert.equal(checkedFine.level,'precision');
  assert.equal(checkedFine.decision.outcome,'admitted');
  assert.equal(checkedFine.decision.serviceLevel,'precision');
  assert.deepEqual(checkedFine.decision.interval,fineDecision.interval);
  const plainArchive=await f.req('audit','proofs/'+plain.body.id+'/archive');
  const checkedPlain=verifyArchive(plainArchive,evidence,f.authorityPublic,f.roster);
  assert.equal(checkedPlain.level,'standard');
  assert.equal(checkedPlain.decision.serviceLevel,'standard');
  assert.deepEqual(checkedPlain.decision.interval,plainDecision.interval);
  // A forged service level on the decision breaks the signature.
  const tampered=structuredClone(fineArchive);
  tampered.decision.body.serviceLevel='standard';
  assert.throws(()=>verifyArchive(tampered,evidence,f.authorityPublic,f.roster),/INVALID_SIGNATURE/);
});

test('a downgraded precision request archives as a standard-only delivered promise',async t=>{
  const f=await fixture(t);
  const round=await twoLevelRound(f);
  await f.propose('patrol');
  await f.approve('patrol');
  await f.propose('sample',{level:'precision'});
  await f.approve('sample');
  await f.disabled('fine');
  const downgraded=(await f.proof(round,'bench',undefined,120,
    {level:'precision',acceptDowngrade:true})).proof;
  const decision=await f.access(downgraded,'patrol','down');
  assert.equal(decision.level,'standard');
  assert.equal(decision.downgraded,true);
  const evidence=await f.req('audit','rounds/'+round.id+'/evidence');
  const archive=await f.req('audit','proofs/'+downgraded.body.id+'/archive');
  const checked=verifyArchive(archive,evidence,f.authorityPublic,f.roster);
  assert.equal(checked.level,'standard');
  assert.equal(checked.downgraded,true);
  assert.equal(checked.decision.serviceLevel,'standard');
});
