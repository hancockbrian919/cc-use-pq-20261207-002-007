import { createServer } from 'node:http';
import { Fault,must } from '../input.js';
import { identify } from '../authority/registry.js';

function read(request,limit) {
  const declared=request.headers['content-length'];
  must(declared===undefined || /^\d+$/.test(declared) && Number(declared)<=limit,413,'BODY_LIMIT');
  return new Promise((resolve,reject)=>{
    const buffers=[];
    let total=0;
    request.on('data',part=>{
      total+=part.length;
      if(total>limit){
        buffers.length=0;
        reject(new Fault(413,'BODY_LIMIT'));
      }else buffers.push(part);
    });
    request.once('end',()=>{ if(total<=limit)resolve(Buffer.concat(buffers,total)); });
    request.once('error',reject);
    request.once('aborted',()=>reject(new Fault(400,'REQUEST_ABORTED')));
  });
}

async function body(request,wantsJson) {
  if(!wantsJson){
    must(!request.headers['transfer-encoding'] &&
      (!request.headers['content-length'] || request.headers['content-length']==='0'),
    400,'UNEXPECTED_BODY');
    return;
  }
  must(request.headers['content-type']?.split(';',1)[0].trim().toLowerCase()==='application/json' &&
    request.headers['content-encoding']===undefined,415,'UNSUPPORTED_CONTENT');
  const bytes=await read(request,32768);
  try {
    return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
  } catch {
    throw new Fault(400,'INVALID_JSON');
  }
}

function select(request,routes) {
  must(typeof request.url==='string' && request.url.length<=1000 &&
    /^\/v1\/[a-z0-9/-]+(?:\?[a-z0-9=&-]+)?$/.test(request.url),404,'ROUTE_UNKNOWN');
  const url=new URL(request.url,'http://chronicle.local');
  const options=routes.flatMap(route=>{
    const match=route.path.exec(url.pathname);
    return match?[{route,args:match.slice(1)}]:[];
  });
  must(options.length,404,'ROUTE_UNKNOWN');
  const found=options.find(item=>item.route.method===request.method);
  must(found,405,'METHOD_NOT_ALLOWED',{allow:options.map(item=>item.route.method).join(', ')});
  for(const key of url.searchParams.keys()){
    must(found.route.query.includes(key),400,'INVALID_QUERY');
  }
  return {...found,url};
}

function json(reply,code,value,headers={}){
  const bytes=Buffer.from(JSON.stringify(value));
  reply.writeHead(code,{'content-type':'application/json; charset=utf-8','cache-control':'no-store',
    'content-length':bytes.length,'x-content-type-options':'nosniff',...headers});
  reply.end(bytes);
}

export function server({db,routes,clock,onUnexpected}){
  let greatest=0;
  return createServer({requestTimeout:10000,headersTimeout:7000,keepAliveTimeout:3500,maxHeaderSize:8192},
    async(request,reply)=>{
      try{
        const { route,args,url }=select(request,routes);
        const token=/^Bearer ([A-Za-z0-9_-]+)$/.exec(request.headers.authorization??'')?.[1];
        identify(db,token,route.roles);
        const content=await body(request,route.json);
        const result=db.transaction(()=>{
          const actor=identify(db,token,route.roles);
          const at=clock();
          must(Number.isSafeInteger(at) && at>=greatest,503,'MONOTONIC_CLOCK_INVALID');
          greatest=at;
          return route.handle({actor,args,url,body:content,at});
        });
        json(reply,200,result);
      }catch(error){
        if(reply.destroyed || request.aborted)return;
        request.resume();
        const headers={connection:'close'};
        if(error instanceof Fault){
          if(error.status===401)headers['www-authenticate']='Bearer realm="chronicle"';
          if(error.status===405)headers.allow=error.detail.allow;
          json(reply,error.status,{error:error.message,...error.detail},headers);
        }else if(error.errcode===5 || error.errcode===6){
          json(reply,503,{error:'DATABASE_BUSY'},{...headers,'retry-after':'1'});
        }else{
          onUnexpected(error);
          json(reply,500,{error:'INTERNAL_FAILURE'},headers);
        }
      }
    });
}
