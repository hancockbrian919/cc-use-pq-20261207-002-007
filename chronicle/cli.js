import { createPrivateKey } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { ticks } from './main.js';
import { must, numeric, shape } from './input.js';
import { connect } from './transport/client.js';
import { roundOperator } from './edge/round-operator.js';
import { station } from './edge/station.js';
import { terminal } from './edge/terminal.js';
import { verifyArchive,verifyBundle } from './authority/bundle.js';

const json=async name=>JSON.parse(await readFile(resolve(name),'utf8'));
function requireArgs(args,length){
  must(args.length===length,422,'INVALID_ARGUMENTS');
}
async function keyFile(){
  must(process.env.CHRONICLE_CLIENT_KEY,422,'CLIENT_KEY_REQUIRED');
  const key=createPrivateKey(await readFile(process.env.CHRONICLE_CLIENT_KEY));
  must(key.asymmetricKeyType==='ed25519',422,'INVALID_CLIENT_KEY');
  return key;
}
async function run([action,...args]){
  if(action==='verify'){
    must(args.length===3 || args.length===4,422,'INVALID_ARGUMENTS');
    const [bundlePath,authorityPath,rosterPath,archivePath]=args;
    const [bundle,authority,roster]=await Promise.all([json(bundlePath),json(authorityPath),json(rosterPath)]);
    shape(authority,['publicKey']);
    const pins=new Map(Object.entries(roster));
    return archivePath? verifyArchive(await json(archivePath),bundle,authority.publicKey,pins)
      :verifyBundle(bundle,authority.publicKey,pins);
  }
  const client=connect(process.env.CHRONICLE_URL??'http://127.0.0.1:8080',process.env.CHRONICLE_TOKEN);
  const operator=roundOperator(client);
  if(action==='open'){
    requireArgs(args,1);
    const input=shape(await json(args[0]),['options','stations']);
    return operator.open(input.options,input.stations);
  }
  if(action==='status' || action==='seal'){
    requireArgs(args,1);
    return operator[action](args[0]);
  }
  if(action==='station'){
    requireArgs(args,2);
    const clock=station({client,key:await keyFile(),id:args[0],error:numeric(Number(args[1]),'error',1,2000)});
    const result=await clock.drain();
    if(result.errors.length)process.exitCode=2;
    return result;
  }
  must(action==='admit',422,'UNKNOWN_ACTION');
  requireArgs(args,1);
  const input=shape(await json(args[0]),['id','authority','round','maxWidth','exercise','service','request'],
    ['level','acceptDowngrade']);
  const device=terminal({client,key:await keyFile(),id:input.id,authority:input.authority,clock:ticks});
  const proof=await device.time(input.round,input.maxWidth,
    {level:input.level,acceptDowngrade:input.acceptDowngrade});
  return device.use(input.exercise,input.service,input.request,proof.id);
}
run(process.argv.slice(2)).then(result=>console.log(JSON.stringify(result,null,2))).catch(error=>{
  console.error(error.message);
  process.exitCode=1;
});
