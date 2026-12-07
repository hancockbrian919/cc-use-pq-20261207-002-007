import { hex,must,numeric,word } from '../input.js';

export function roundOperator(client) {
  return {
    async open(options,stations) {
      must(Array.isArray(stations) && stations.length<=15 && stations.length>=2,
        422,'STATION_SET_INVALID');
      const names=stations.map(name=>word(name,'station'));
      must(new Set(names).size===names.length,422,'DUPLICATE_STATION');
      const round=await client.request('/v1/rounds','POST',options);
      const id=hex(round.id,'round');
      const responses=await Promise.allSettled(names.map(station=>
        client.request('/v1/rounds/'+id+'/challenge','POST',{station})));
      const challenged=[];
      const errors=[];
      for(let index=0;index<responses.length;index++){
        const response=responses[index];
        const station=names[index];
        if(response.status==='rejected'){
          errors.push({station,code:response.reason.message});
          continue;
        }
        const challenge=response.value;
        must(challenge.round===id && challenge.station===station,502,'CHALLENGE_REPLY_BINDING');
        challenged.push(challenge);
      }
      return {round,challenged,errors};
    },
    async status(round){
      return client.request('/v1/rounds/'+hex(round,'round'));
    },
    async seal(round){
      const id=hex(round,'round');
      const result=await client.request('/v1/rounds/'+id+'/seal','POST');
      if(result.estimate){
        must(result.estimate.body.round===id,502,'ROUND_REPLY_BINDING');
      }
      return result;
    }
  };
}
