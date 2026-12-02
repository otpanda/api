// Exact per-run scratch resources only. Enumerate all D1 pages and validate API envelopes before any deletion.
const run=process.argv[2];if(!/^[0-9]+$/.test(run??''))throw Error('Run id required');
const account=process.env.CLOUDFLARE_ACCOUNT_ID;if(!['a04834f19f0dfd5dc4eb47515d15478d','ff51fc5d6d33158b991f803fc5d77515'].includes(account))throw Error('unexpected account');
if(process.env.CLOUDFLARE_ACCOUNT_ID!==account||!process.env.CLOUDFLARE_API_TOKEN)throw Error('Account configuration');
const name='otpanda-phone-qual-'+run,root='https://api.cloudflare.com/client/v4/accounts/'+account;
const headers={Authorization:'Bearer '+process.env.CLOUDFLARE_API_TOKEN};
async function call(path,method='GET',missing=false){
 const r=await fetch(root+path,{method,headers,signal:AbortSignal.timeout(20000)});
 if(missing&&r.status===404)return {status:404};
 let j;try{j=await r.json();}catch{throw Error('Unreadable Cloudflare response');}
 if(!r.ok||j.success!==true||j.errors?.length)throw Error('Cloudflare '+method+' HTTP '+r.status);
 return {status:r.status,...j};
}
async function list(){
 const found=[];
 for(let page=1;page<=100;page++){
  const j=await call('/d1/database?per_page=100&page='+page);
  if(!Array.isArray(j.result))throw Error('D1 list shape');
  found.push(...j.result.filter(x=>x.name===name));
  const pages=j.result_info?.total_pages;
  if(Number.isInteger(pages)&&pages>=0&&page>=pages)return found;
  if(j.result.length<100)return found;
 }
 throw Error('D1 list incomplete');
}
const databases=await list();
await call('/workers/scripts/'+name,'DELETE',true);
for(const db of databases){if(!/^[0-9a-f-]{36}$/.test(db.uuid))throw Error('D1 id shape');await call('/d1/database/'+db.uuid,'DELETE',true);}
const worker=await call('/workers/scripts/'+name,'GET',true),left=await list();
if(worker.status!==404||left.length)throw Error('Cleanup not proven');
console.log(JSON.stringify({scratchWorkerAbsent:true,scratchDatabasesAbsent:true}));
