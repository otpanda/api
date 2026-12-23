import test from 'node:test';
import assert from 'node:assert/strict';
import {BROWSERS,SYSTEMS,parsePlatform,UNKNOWN_PLATFORM} from '../src/platform-report.js';
import {BROWSERS as describeBrowsers,SYSTEMS as describeSystems} from '../src/device-session-info-http.js';

test('parsePlatform: nothing sent is unknown; the exact three keys are required; closed families; name only for native',()=>{
 assert.equal(parsePlatform(undefined,{kind:'android'}),UNKNOWN_PLATFORM);
 assert.deepEqual({...parsePlatform({browser:null,os:'android',name:"Abraham's Pixel 8a"},{kind:'android'})},{browser:null,os:'android',name:"Abraham's Pixel 8a"});
 assert.deepEqual({...parsePlatform({browser:null,os:null,name:null},{kind:'android'})},{browser:null,os:null,name:null});
 assert.deepEqual({...parsePlatform({browser:'firefox',os:'linux',name:null},{kind:'web'})},{browser:'firefox',os:'linux',name:null});
 for(const bad of [null,[],'x',5,{},{os:'android'},{browser:null,os:'android'},{browser:null,os:'android',name:null,x:1},{browser:null,os:'beos',name:null},{browser:'netscape',os:null,name:null},{browser:null,os:'android',name:''},{browser:null,os:'android',name:5},{browser:null,os:'android',name:'a'.repeat(61)},{browser:null,os:'android',name:'x\u0000y'},{browser:'chrome',os:'android',name:null},{browser:null,os:'windows',name:null}])
  assert.equal(parsePlatform(bad,{kind:'android'}),null,JSON.stringify(bad));
 assert.equal(parsePlatform({browser:'chrome',os:'windows',name:'PC'},{kind:'web'}),null,'web carries no free-text name');
});

test('sign-in and legacy describe use one set of platform families',()=>{
 assert.equal(describeBrowsers,BROWSERS);
 assert.equal(describeSystems,SYSTEMS);
 for(const browser of BROWSERS)for(const os of SYSTEMS)
  assert.deepEqual(parsePlatform({browser,os,name:null},{kind:'web'}),{browser,os,name:null});
});

test('a missing legacy report and a report of no known values are both compatible',()=>{
 for(const kind of ['web','desktop','extension','android']){
  assert.equal(parsePlatform(undefined,{kind}),UNKNOWN_PLATFORM);
  assert.deepEqual(parsePlatform({browser:null,os:null,name:null},{kind}),UNKNOWN_PLATFORM);
 }
});
