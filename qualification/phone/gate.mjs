// Fail-closed dispatch-only gate for the phone CPU qualification. Runs before any scratch resource is created.
// Permission is checked outside this program. This program validates operational limits only.
const e=process.env,A=e.CLOUDFLARE_ACCOUNT_ID;
const stop=why=>{console.error('Phone qualification gate closed: '+why+'. No resources were created.');process.exit(1);};
if(e.GITHUB_EVENT_NAME!=='workflow_dispatch'||e.GITHUB_RUN_ATTEMPT!=='1')stop('only a first-attempt explicit dispatch may run this');
if(!['a04834f19f0dfd5dc4eb47515d15478d','ff51fc5d6d33158b991f803fc5d77515'].includes(A)||!e.CLOUDFLARE_API_TOKEN)stop('account configuration');
if(e.GATE_PLAN!=='workers-free')stop('observed plan must be exactly workers-free');
if(!/^[0-9a-f]{40}$/.test(e.GITHUB_SHA??'')||e.GATE_COMMIT!==e.GITHUB_SHA)stop('observation is not bound to this exact commit');
const day=t=>new Date(t).toISOString().slice(0,10),now=Date.now(),seen=Date.parse(e.GATE_OBSERVED_AT??'');
if(!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/.test(e.GATE_OBSERVED_AT??'')||!Number.isFinite(seen)||seen>now+120000||now-seen>1800000||day(seen)!==day(now))stop('observation stale, invalid or from another UTC day');
if(Date.parse(day(now)+'T00:00:00Z')+86400000-now<900000)stop('too close to the UTC daily reset');
// Conservative estimate, NOT measured remotely: migrations about 550 rows written and 8.5k read, seed about 60 rows, 3 rounds of about 20 requests.
const RUN={writes:2500,reads:30000},FREE={writes:100000,reads:5000000,dbs:10},HEADROOM=0.7;
const headers={Authorization:'Bearer '+e.CLOUDFLARE_API_TOKEN,'Content-Type':'application/json'};
async function call(path,body){let r,j;try{r=await fetch('https://api.cloudflare.com/client/v4/'+path,{method:body?'POST':'GET',headers,...(body?{body:JSON.stringify(body)}:{}),signal:AbortSignal.timeout(20000)});j=await r.json();}catch{stop('live read unavailable');}if(!r.ok||j.success===false||j.errors?.length)stop('live read refused');return j;}
const j=await call('graphql',{query:'query($a:String!,$d:Date!){viewer{accounts(filter:{accountTag:$a}){d1AnalyticsAdaptiveGroups(limit:1000,filter:{date_geq:$d,date_leq:$d}){sum{rowsRead rowsWritten}}}}}',variables:{a:A,d:day(now)}});
const groups=j?.data?.viewer?.accounts?.[0]?.d1AnalyticsAdaptiveGroups;
if(!Array.isArray(groups)||groups.length>=1000)stop('daily meter incomplete');
let reads=0,writes=0;for(const g of groups){for(const k of ['rowsRead','rowsWritten'])if(!Number.isSafeInteger(g.sum?.[k])||g.sum[k]<0)stop('daily meter invalid');reads+=g.sum.rowsRead;writes+=g.sum.rowsWritten;}
const databases=[];
for(let page=1;page<=100;page++){
 const d=await call('accounts/'+A+'/d1/database?per_page=100&page='+page);
 if(!Array.isArray(d.result))stop('database list invalid');
 databases.push(...d.result);
 const pages=d.result_info?.total_pages;
 if((Number.isInteger(pages)&&pages>=0&&page>=pages)||d.result.length<100)break;
 if(page===100)stop('database list incomplete');
}
if(databases.some(x=>/^otpanda-phone-qual-/.test(x.name)))stop('a previous phone qualification database still exists; clean it up first');
const o={writes,reads,databases:databases.length};
if(writes+RUN.writes>FREE.writes*HEADROOM)stop('daily rows written plus this run exceeds 70% of the Free cap');
if(reads+RUN.reads>FREE.reads*HEADROOM)stop('daily rows read plus this run exceeds 70% of the Free cap');
if(o.databases+1>FREE.dbs-2)stop('database count leaves fewer than 2 spare of the Free 10');
console.log('Phone qualification gate open: current daily usage plus conservative run budget preserves 30% headroom; at least two database slots remain.');
