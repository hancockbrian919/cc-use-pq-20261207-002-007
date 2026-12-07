import { authenticate, commitment, randomId, signed } from '../crypto.js';
import { hex, level as parseLevel, must, numeric, word } from '../input.js';
import { arrival, elapsed, forward } from '../authority/intervals.js';
import { proofBody } from '../authority/proofs.js';

export function terminal({client,key,authority,id,clock,maxTransit=500}) {
  word(id,'terminal');
  numeric(maxTransit,'maxTransit',5,5000);
  const tickets=new Map();
  const outstanding=new Map();
  let pendingTime=0;

  function prune(now) {
    for(const [event,ticket] of tickets){
      if(now>=ticket.deadline)tickets.delete(event);
    }
  }

  async function time(round,maxWidth,options={}) {
    const start=clock();
    prune(start);
    must(tickets.size+pendingTime<100,409,'TOO_MANY_LOCAL_PROOFS');
    const level=options.level===undefined?'standard':parseLevel(options.level);
    must(options.acceptDowngrade===undefined || typeof options.acceptDowngrade==='boolean',
      422,'INVALID_BOOLEAN',{field:'acceptDowngrade'});
    pendingTime++;
    try {
      return await requestTime(round,maxWidth,start,level,options.acceptDowngrade===true);
    } finally {
      pendingTime--;
    }
  }

  async function requestTime(round,maxWidth,start,level,acceptDowngrade) {
    const nonce=randomId();
    const requestBody={
      terminal:id,round:hex(round,'round'),nonce,
      maxWidth:numeric(maxWidth,'maxWidth',10,20000),level
    };
    if(level==='precision') requestBody.acceptDowngrade=acceptDowngrade;
    const envelope=signed(key,'proof-request',requestBody);
    const response=await client.request('/v1/terminal/proofs','POST',envelope);
    const finish=clock();
    const transit=elapsed(start,finish);
    const body=proofBody(response.proof);
    authenticate(authority,'time-proof',response.proof);
    must(body.nonce===nonce && body.request===commitment(envelope) &&
      body.terminal===id && body.round===round,403,'PROOF_REPLY_BINDING');
    must(body.requestedLevel===level,403,'PROOF_LEVEL_BINDING');
    must(response.level===body.level && response.downgraded===body.downgraded,502,'PROOF_LEVEL_BINDING');
    // A precision request only yields precision unless an explicit downgrade was offered.
    if(level==='precision') {
      must(body.level==='precision' || (acceptDowngrade && body.level==='standard' && body.downgraded),
        403,'PROOF_LEVEL_BINDING');
    } else {
      must(body.level==='standard' && body.downgraded===false,403,'PROOF_LEVEL_BINDING');
    }
    must(transit<=maxTransit && transit<body.lifetime,410,'PROOF_TRANSIT_TOO_LONG');
    const first=arrival(body,transit);
    // Precision takes effect at this step: the whole uncertainty including transit must fit.
    must(first.upper-first.lower<=maxWidth,409,'LOCAL_PRECISION_UNAVAILABLE');
    const deadline=finish+body.lifetime-transit;
    tickets.set(body.id,{proof:response.proof,received:finish,deadline,interval:first,
      level:body.level,downgraded:body.downgraded});
    return {id:body.id,interval:first,deadline,level:body.level,downgraded:body.downgraded};
  }

  async function use(exercise,service,request,proofId) {
    const handle=exercise+'/'+request;
    let plan=outstanding.get(handle);
    if(plan){
      must(plan.id===proofId && plan.service===service,409,'LOCAL_REQUEST_CONFLICT');
    }else{
      prune(clock());
      const ticket=tickets.get(proofId);
      must(ticket,410,'LOCAL_PROOF_EXPIRED');
      must(outstanding.size<100,409,'TOO_MANY_LOCAL_REQUESTS');
      plan={id:proofId,service,envelope:signed(key,'exercise-access',{
        exercise:word(exercise,'exercise'),service:word(service,'service'),request:word(request,'request'),
        proof:ticket.proof
      })};
      outstanding.set(handle,plan);
      tickets.delete(proofId);
    }
    let response;
    try {
      response=await client.request('/v1/terminal/access','POST',plan.envelope);
    } catch (error) {
      if (error.status>=400 && error.status<500 && error.status!==429) {
        outstanding.delete(handle);
      }
      throw error;
    }
    must(response.request===request && response.exercise===exercise && response.terminal===id &&
      response.service===service && response.proof===proofId && response.digest===commitment(plan.envelope),
    502,'ACCESS_REPLY_BINDING');
    // The receipt must reveal which promise was actually delivered.
    const delivered=proofBody(plan.envelope.body.proof);
    must(response.level===delivered.level && response.downgraded===delivered.downgraded,
      502,'ACCESS_REPLY_BINDING');
    outstanding.delete(handle);
    return response;
  }

  return {
    time,use,
    interval(proofId){
      const now=clock();
      prune(now);
      const ticket=tickets.get(proofId);
      must(ticket,410,'LOCAL_PROOF_EXPIRED');
      return forward(ticket.interval,elapsed(ticket.received,now));
    }
  };
}
