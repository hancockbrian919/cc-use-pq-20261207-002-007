import { signed } from '../crypto.js';
import { existing, hex, must, numeric, timestamp, word } from '../input.js';

export function sample(key,identity,challenge,utc,error) {
  must(challenge.station===word(identity,'station'),403,'STATION_BINDING');
  return signed(key,'sample',{
    round:hex(challenge.round,'round'),station:identity,challenge:hex(challenge.challenge,'challenge'),
    utc:timestamp(utc,'utc'),error:numeric(error,'error',1,2000),epoch:numeric(challenge.epoch,'epoch',1)
  });
}

export function station({client,key,id,clock=Date.now,error}) {
  word(id,'station');
  numeric(error,'error',1,2000);
  return {
    async report(challengeId) {
      const items=await client.request('/v1/station/challenges');
      const current=existing(items.find(item=>item.challenge===challengeId),404,'LOCAL_CHALLENGE_UNKNOWN');
      return client.request('/v1/station/readings','POST',sample(key,id,current,clock(),error));
    },
    async drain() {
      const work=await client.request('/v1/station/challenges');
      const result={accepted:[],errors:[]};
      for (const challenge of work) {
        try {
          const response=await client.request('/v1/station/readings','POST',sample(key,id,challenge,clock(),error));
          result.accepted.push(response);
        } catch (error) {
          result.errors.push({round:challenge.round,challenge:challenge.challenge,code:error.message});
        }
      }
      return result;
    }
  };
}
