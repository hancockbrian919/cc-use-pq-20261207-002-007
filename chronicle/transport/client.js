import { must, numeric } from '../input.js';

export class RemoteFault extends Error {
  constructor(status, code, detail) {
    super(code);
    this.status=status;
    this.detail=detail;
  }
}

async function readJson(response) {
  must(response.headers.get('content-type')?.startsWith('application/json'),502,'INVALID_RESPONSE_FORMAT');
  const chunks=[];
  let size=0;
  const stream=response.body.getReader();
  try {
    for (;;) {
      const {value,done}=await stream.read();
      if (done) break;
      size+=value.length;
      must(size<=524288,502,'RESPONSE_LIMIT');
      chunks.push(value);
    }
  } catch (error) {
    await stream.cancel().catch(()=>{});
    throw error;
  } finally {
    stream.releaseLock();
  }
  try {
    return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));
  } catch {
    must(false,502,'INVALID_RESPONSE_JSON');
  }
}

export function connect(url,token,{timeout=10000}={}) {
  const base=new URL(url);
  must((base.protocol==='https:' || base.protocol==='http:' && base.hostname==='127.0.0.1') &&
    base.pathname==='/' && !base.username && !base.password && !base.search && !base.hash,
  422,'INVALID_SERVER_ADDRESS');
  must(typeof token==='string' && /^[A-Za-z0-9_-]{32,128}$/.test(token),401,'CREDENTIAL_REQUIRED');
  numeric(timeout,'timeout',1000,30000);
  return {
    async request(path,method='GET',payload) {
      must(/^\/v1\/[a-z0-9/-]+(?:\?[a-z0-9=&-]+)?$/.test(path),422,'INVALID_REQUEST_PATH');
      const headers={authorization:'Bearer '+token};
      if (payload!==undefined) headers['content-type']='application/json';
      const response=await fetch(new URL(path,base),{method,headers,redirect:'error',
        signal:AbortSignal.timeout(timeout),body:payload===undefined?undefined:JSON.stringify(payload)});
      const detail=await readJson(response);
      if (!response.ok) throw new RemoteFault(response.status,detail.error,detail);
      return detail;
    }
  };
}
