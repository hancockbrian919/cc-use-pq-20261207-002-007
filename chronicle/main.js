import { createPrivateKey } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { once } from 'node:events';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { encodePublic } from './crypto.js';
import { must,numeric } from './input.js';
import { store } from './store.js';
import { audit,log } from './authority/audit.js';
import { integrity } from './authority/integrity.js';
import { bootstrap } from './authority/registry.js';
import { routes } from './transport/routes.js';
import { server } from './transport/server.js';

export const ticks=()=>Number(process.hrtime.bigint()/1000000n);

function material(input) {
  must(typeof input==='string' && /^[A-Za-z0-9_-]{43}$/.test(input),500,'INVALID_AUDIT_KEY');
  const decoded=Buffer.from(input,'base64url');
  must(decoded.length===32 && decoded.toString('base64url')===input,500,'INVALID_AUDIT_KEY');
  return decoded;
}

export async function start({location,authority,auditSecret,admin,port=0,clock=ticks,
  wall=Date.now,onUnexpected=console.error}) {
  numeric(port,'port',0,65535);
  must(authority?.asymmetricKeyType==='ed25519' && authority.type==='private',500,'INVALID_AUTHORITY_KEY');
  const auditKey=material(auditSecret);
  const authorityPublic=encodePublic(authority);
  must(typeof admin==='string' && /^[A-Za-z0-9_-]{32,128}$/.test(admin),500,'INVALID_ADMIN_TOKEN');
  const db=store(location,authorityPublic,auditKey,admin,wall());
  const ctx={db,authorityPublic,authority,auditKey};
  try{
    db.transaction(()=>{
      audit(db,auditKey);
      integrity(db,authorityPublic);
      bootstrap(ctx,admin,clock());
      log(db,auditKey,clock(),'authority','epoch.started',String(db.epoch));
    });
    const service=server({db,routes:routes(ctx),clock,onUnexpected});
    service.listen(port,'127.0.0.1');
    await once(service,'listening');
    let closed;
    return {
      url:'http://127.0.0.1:'+service.address().port,authorityPublic,epoch:db.epoch,
      close(){
        closed??=new Promise((resolve,reject)=>service.close(err=>err?reject(err):resolve()))
          .finally(()=>db.close());
        return closed;
      }
    };
  }catch(error){
    db.close();
    throw error;
  }
}

async function main(){
  must(process.env.CHRONICLE_KEY_FILE,500,'AUTHORITY_KEY_FILE_REQUIRED');
  const authority=createPrivateKey(await readFile(process.env.CHRONICLE_KEY_FILE));
  const app=await start({
    location:resolve(process.env.CHRONICLE_DB??'chronicle.sqlite'),authority,
    auditSecret:process.env.CHRONICLE_AUDIT_KEY,admin:process.env.CHRONICLE_ADMIN_TOKEN,
    port:Number(process.env.CHRONICLE_PORT??8080)
  });
  console.log(app.url);
  const stop=()=>app.close().catch(error=>{
    console.error(error.message);
    process.exitCode=1;
  });
  process.once('SIGTERM',stop);
  process.once('SIGINT',stop);
}

if(process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  main().catch(error=>{
    console.error(error.message);
    process.exitCode=1;
  });
}
