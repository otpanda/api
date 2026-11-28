import test from 'node:test';
import assert from 'node:assert/strict';
import {database} from './sqlite-helper.js';
import {runChecks} from '../qualification/sharing/checks.js';
test('complete remote sharing harness passes D1-shaped SQLite adapter',async()=>{const db=database();try{const result=await runChecks(db);assert.equal(result.pass,true,JSON.stringify(result.checks.filter(c=>!c.pass)));assert.equal(result.checks.length,10);}finally{db.sqlite.close();}});
