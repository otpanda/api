// Read-only per-release gate. Positive Free plan evidence is supplied by a fresh
// authenticated-dashboard observation, bound to this exact release commit.
// Repository variables hold only non-secret plan/time/counters, never credentials.
// Live D1 analytics and database count are refreshed before each scratch suite.
const A='a04834f19f0dfd5dc4eb47515d15478d',e=process.env;
const stop=why=>{console.error('Release qualification gate closed: '+why);process.exit(1);};
const fake=e.CLOUDFLARE_API_TOKEN==='ci-test-fake-token';
const now=fake&&e.GATE_TEST_NOW?Number(e.GATE_TEST_NOW):Date.now();
const base=fake&&e.CF_API_BASE?e.CF_API_BASE:'https://api.cloudflare.com/client/v4/';
let p;try{p=JSON.parse(e.RELEASE_FREE_OBSERVATION);}catch{stop('fresh dashboard observation required');}
if(e.GITHUB_EVENT_NAME!=='release'||e.GITHUB_RUN_ATTEMPT!=='1')stop('only a first-attempt published release is allowed');
if(e.CLOUDFLARE_ACCOUNT_ID!==A||!e.CLOUDFLARE_API_TOKEN)stop('account configuration');
if(p?.plan!=='workers-free'||p.sha!==e.GITHUB_SHA||!/^[0-9a-f]{40}$/.test(p.sha))stop('plan or exact commit evidence missing');
const seen=Date.parse(p.at),day=t=>new Date(t).toISOString().slice(0,10);
if(!Number.isFinite(seen)||seen>now+120000||now-seen>1800000||day(seen)!==day(now))stop('observation is stale or invalid');
if(Date.parse(day(now)+'T00:00:00Z')+86400000-now<600000)stop('daily reset too close');
for(const k of ['reads','writes','databases'])if(!Number.isSafeInteger(p[k])||p[k]<0)stop('invalid observation counters');
const headers={Authorization:'Bearer '+e.CLOUDFLARE_API_TOKEN,'Content-Type':'application/json'};
async function call(path,body){let r,j;try{r=await fetch(base+path,{method:body?'POST':'GET',headers,...(body?{body:JSON.stringify(body)}:{}),signal:AbortSignal.timeout(20000)});j=await r.json();}catch{stop('live read unavailable');}if(!r.ok||j.success===false||j.errors?.length)stop('live read refused');return j;}
const q={query:'query($a:String!,$d:Date!){viewer{accounts(filter:{accountTag:$a}){d1AnalyticsAdaptiveGroups(limit:1000,filter:{date_geq:$d,date_leq:$d}){sum{rowsRead rowsWritten}}}}}',variables:{a:A,d:day(now)}};
const j=await call('graphql',q),groups=j?.data?.viewer?.accounts?.[0]?.d1AnalyticsAdaptiveGroups;
if(!Array.isArray(groups)||groups.length>=1000)stop('daily meter incomplete');
let reads=0,writes=0;for(const g of groups){for(const k of ['rowsRead','rowsWritten'])if(!Number.isSafeInteger(g.sum?.[k])||g.sum[k]<0)stop('daily meter invalid');reads+=g.sum.rowsRead;writes+=g.sum.rowsWritten;}
const d=await call('accounts/'+A+'/d1/database?per_page=100&page=1');
if(!Array.isArray(d.result)||d.result.length>=100||!d.result.some(x=>x.uuid==='626cd908-0951-49cf-92a2-9a54cbbb40a8'))stop('database list incomplete');
// One finite suite at a time. Conservative envelope is not an absolute hard
// statement ceiling; Free enforcement plus large reserve prevents paid usage.
const observed={reads:Math.max(reads,p.reads),writes:Math.max(writes,p.writes),databases:Math.max(d.result.length,p.databases)};
const reserve={reads:100000,writes:10000,databases:1},ceiling={reads:4000000,writes:80000,databases:8};
const exceeded=Object.keys(reserve).filter(k=>observed[k]+reserve[k]>ceiling[k]);
// Non-secret account-wide counters. Scratch databases are isolated from user
// data, but consume the same daily account quota. These envelopes remain
// conservative estimates, not measured per-suite hard upper bounds.
// Owner approved using more current-account free quota on Nov29. Keep 20%
// of actual daily free quota for live traffic, plus this per-suite envelope.
console.log('Release quota evidence: '+JSON.stringify({observed,reserve,ceiling,exceeded,live:{reads,writes,databases:d.result.length},dashboard:p}));
if(exceeded.length)stop('insufficient free reserve: '+exceeded.join(','));
console.log('Release qualification gate passed: fresh Free evidence and live reserve.');
