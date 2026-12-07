import { staff,enroll,disable,activeRoster,qualifyStation,disqualifyStation } from '../authority/registry.js';
import { collect,closeRound,createRound,issueChallenge,roundStatus,stationChallenges } from '../authority/rounds.js';
import { issueProof } from '../authority/proofs.js';
import { accessHistory,approve,exerciseStatus,propose,requestAccess,revoke } from '../authority/exercises.js';
import { audit,history } from '../authority/audit.js';
import { exportBundle,proofArchive } from '../authority/bundle.js';
import { integrity } from '../authority/integrity.js';
import { preview,readiness,recentRounds,stationSummary } from '../authority/inspection.js';
import { must, numeric } from '../input.js';

const id = '([a-z][a-z0-9-]{0,47})';
const digest = '([a-f0-9]{64})';
const managers=['operator','reviewer','auditor','admin'];

function route(method,path,roles,handle,{json=false,query=[]}={}) {
  return {method,path:new RegExp('^/v1'+path+'$'),roles,handle,json,query};
}

function param(url,key,fallback) {
  const list=url.searchParams.getAll(key);
  if (list.length===0) return fallback;
  must(list.length===1 && /^(0|[1-9]\d*)$/.test(list[0]),400,'INVALID_QUERY');
  return numeric(Number(list[0]),key);
}

export function routes(ctx) {
  return [
    route('POST','/staff',['admin'],({actor,body,at})=>staff(ctx,actor,body,at),{json:true}),
    route('POST','/endpoints',['admin'],({actor,body,at})=>enroll(ctx,actor,body,at),{json:true}),
    route('POST','/endpoints/'+id+'/disable',['admin'],({actor,args:[name],at})=>disable(ctx,actor,name,at)),
    route('POST','/endpoints/'+id+'/qualify',['admin'],({actor,args:[name],at})=>qualifyStation(ctx,actor,name,at)),
    route('POST','/endpoints/'+id+'/disqualify',['admin'],({actor,args:[name],at})=>disqualifyStation(ctx,actor,name,at)),
    route('GET','/endpoints',managers,()=>activeRoster(ctx.db)),
    route('GET','/rounds',managers,({url,at})=>
      recentRounds(ctx.db,at,param(url,'limit',50),param(url,'epoch',0)),{query:['limit','epoch']}),
    route('GET','/rounds/'+digest+'/preview',managers,({args:[id],at})=>preview(ctx,id,at)),
    route('GET','/stations/'+id+'/history',managers,({args:[station],url})=>
      stationSummary(ctx.db,station,param(url,'limit',50)),{query:['limit']}),
    route('GET','/rounds/'+digest+'/readiness/'+id,managers,({args:[round,id],at})=>
      readiness(ctx.db,id,round,at)),
    route('POST','/rounds',['operator'],({actor,body,at})=>createRound(ctx,actor,body,at),{json:true}),
    route('POST','/rounds/'+digest+'/challenge',['operator'],({actor,args:[round],body,at})=>
      issueChallenge(ctx,actor,round,body,at),{json:true}),
    route('POST','/rounds/'+digest+'/seal',['operator'],({actor,args:[round],at})=>closeRound(ctx,actor,round,at)),
    route('GET','/rounds/'+digest,managers,({args:[round]})=>roundStatus(ctx.db,round)),
    route('GET','/station/challenges',['station'],({actor,at})=>stationChallenges(ctx,actor,at)),
    route('POST','/station/readings',['station'],({actor,body,at})=>collect(ctx,actor,body,at),{json:true}),
    route('POST','/terminal/proofs',['terminal'],({actor,body,at})=>issueProof(ctx,actor,body,at),{json:true}),
    route('POST','/exercises',['operator'],({actor,body,at})=>propose(ctx,actor,body,at),{json:true}),
    route('POST','/exercises/'+id+'/approve',['reviewer'],({actor,args:[exercise],at})=>approve(ctx,actor,exercise,at)),
    route('POST','/exercises/'+id+'/revoke',['reviewer'],({actor,args:[exercise],at})=>revoke(ctx,actor,exercise,at)),
    route('GET','/exercises/'+id,managers,({args:[exercise]})=>exerciseStatus(ctx,exercise)),
    route('GET','/exercises/'+id+'/decisions',managers,({args:[exercise],url})=>{
      const after=url.searchParams.getAll('after');
      must(after.length<=1,400,'INVALID_QUERY');
      return accessHistory(ctx,exercise,param(url,'limit',50),after[0]??'');
    },{query:['after','limit']}),
    route('POST','/terminal/access',['terminal'],({actor,body,at})=>requestAccess(ctx,actor,body,at),{json:true}),
    route('GET','/rounds/'+digest+'/evidence',['admin','auditor'],({args:[round]})=>exportBundle(ctx.db,round)),
    route('GET','/proofs/'+digest+'/archive',['admin','auditor'],({args:[proof]})=>proofArchive(ctx.db,proof)),
    route('GET','/audit',['admin','auditor'],({url})=>
      history(ctx.db,param(url,'after',0),param(url,'limit',50)),{query:['after','limit']}),
    route('GET','/integrity',['admin','auditor'],()=>({
      audit:audit(ctx.db,ctx.auditKey),state:integrity(ctx.db,ctx.authorityPublic)
    }))
  ];
}
