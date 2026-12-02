// Read-only per-release gate. The Free plan is checked by the gate itself: it reads the account
// subscriptions (read-only) and stops on any non-free Workers/D1 plan. If the token cannot read
// subscriptions, the fixed RELEASE_PLAN=workers-free default in the qualification workflows' env (reviewed code,
// no sha or time expiry) is required instead. It holds no credentials.
// Live D1 analytics and database count are refreshed before each scratch suite.
const PROD='a04834f19f0dfd5dc4eb47515d15478d',TEST='ff51fc5d6d33158b991f803fc5d77515',e=process.env,A=e.CLOUDFLARE_ACCOUNT_ID;
const stop=why=>{console.error('Release qualification gate closed: '+why);process.exit(1);};
const fake=e.CLOUDFLARE_API_TOKEN==='ci-test-fake-token';
const now=fake&&e.GATE_TEST_NOW?Number(e.GATE_TEST_NOW):Date.now();
const base=fake&&e.CF_API_BASE?e.CF_API_BASE:'https://api.cloudflare.com/client/v4/';
// A manual dispatch is allowed only against the separate test account, so qualification can be proven before a release.
if(!(e.GITHUB_EVENT_NAME==='release'||(e.GITHUB_EVENT_NAME==='workflow_dispatch'&&e.CLOUDFLARE_ACCOUNT_ID===TEST))||e.GITHUB_RUN_ATTEMPT!=='1')stop('only a first-attempt published release is allowed');
if(![PROD,TEST].includes(A)||!e.CLOUDFLARE_API_TOKEN)stop('account configuration');
const day=t=>new Date(t).toISOString().slice(0,10);
if(Date.parse(day(now)+'T00:00:00Z')+86400000-now<600000)stop('daily reset too close');
const headers={Authorization:'Bearer '+e.CLOUDFLARE_API_TOKEN,'Content-Type':'application/json'};
async function call(path,body){let r,j;try{r=await fetch(base+path,{method:body?'POST':'GET',headers,...(body?{body:JSON.stringify(body)}:{}),signal:AbortSignal.timeout(20000)});j=await r.json();}catch{stop('live read unavailable');}if(!r.ok||j.success===false||j.errors?.length)stop('live read refused');return j;}
// Plan: read subscriptions first. A non-free Workers/D1 row always stops. If subscriptions are unreadable, the owner's static
// RELEASE_PLAN=workers-free is required. Output never includes plan details.
let planSource='subscriptions';
{let r,j;try{r=await fetch(base+'accounts/'+A+'/subscriptions',{headers,signal:AbortSignal.timeout(20000)});j=await r.json();}catch{r=undefined;}
 if(r&&r.ok&&j&&j.success!==false&&!j.errors?.length&&Array.isArray(j.result)){
  const paid=j.result.map(x=>String(x.rate_plan?.public_name??'')+' '+String(x.rate_plan?.id??'')).filter(x=>/workers|d1/i.test(x)&&!/free/i.test(x));
  if(paid.length)stop('a non-free Workers/D1 plan is present');
 }else{planSource='RELEASE_PLAN';if(e.RELEASE_PLAN!=='workers-free')stop('plan unreadable and RELEASE_PLAN is not workers-free');}}
const q={query:'query($a:String!,$d:Date!){viewer{accounts(filter:{accountTag:$a}){d1AnalyticsAdaptiveGroups(limit:1000,filter:{date_geq:$d,date_leq:$d}){sum{rowsRead rowsWritten}}}}}',variables:{a:A,d:day(now)}};
const j=await call('graphql',q),groups=j?.data?.viewer?.accounts?.[0]?.d1AnalyticsAdaptiveGroups;
if(!Array.isArray(groups)||groups.length>=1000)stop('daily meter incomplete');
let reads=0,writes=0;for(const g of groups){for(const k of ['rowsRead','rowsWritten'])if(!Number.isSafeInteger(g.sum?.[k])||g.sum[k]<0)stop('daily meter invalid');reads+=g.sum.rowsRead;writes+=g.sum.rowsWritten;}
const d=await call('accounts/'+A+'/d1/database?per_page=100&page=1');
if(!Array.isArray(d.result)||d.result.length>=100||(A===PROD&&!d.result.some(x=>x.uuid==='626cd908-0951-49cf-92a2-9a54cbbb40a8')))stop('database list incomplete');
// One finite suite at a time. Conservative envelope is not an absolute hard
// statement ceiling; Free enforcement plus large reserve prevents paid usage.
const observed={reads,writes,databases:d.result.length};
const reserve={reads:100000,writes:10000,databases:1},ceiling={reads:4000000,writes:80000,databases:8};
const exceeded=Object.keys(reserve).filter(k=>observed[k]+reserve[k]>ceiling[k]);
// Non-secret account-wide counters. Scratch databases are isolated from user
// data, but consume the same daily account quota. These envelopes remain
// conservative estimates, not measured per-suite hard upper bounds.
// Owner approved using more current-account free quota on Nov29. Keep 20%
// of actual daily free quota for live traffic, plus this per-suite envelope.
console.log('Release quota evidence: '+JSON.stringify({observed,reserve,ceiling,exceeded,live:{reads,writes,databases:d.result.length},plan:planSource}));
if(exceeded.length)stop('insufficient free reserve: '+exceeded.join(','));
console.log('Release qualification gate passed: Free plan check and live reserve.');
