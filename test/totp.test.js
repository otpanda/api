import test from 'node:test';
import assert from 'node:assert/strict';
import { decodeBase32, hotp, totp } from '../src/totp.js';
const ascii = value => new TextEncoder().encode(value);
const secret = ascii('12345678901234567890');
test('RFC 4226 all ten HOTP vectors', async () => {
  const expected = ['755224','287082','359152','969429','338314','254676','287922','162583','399871','520489'];
  for (let i=0;i<expected.length;i++) assert.equal(await hotp(secret, BigInt(i)), expected[i]);
});
const times = [59,1111111109,1111111111,1234567890,2000000000,20000000000];
const vectors = [
  ['SHA-1','12345678901234567890',['94287082','07081804','14050471','89005924','69279037','65353130']],
  ['SHA-256','12345678901234567890123456789012',['46119246','68084774','67062674','91819424','90698825','77737706']],
  ['SHA-512','1234567890123456789012345678901234567890123456789012345678901234',['90693936','25091201','99943326','93441116','38618901','47863826']],
];
for (const [algorithm,key,expected] of vectors) test(`RFC 6238 ${algorithm} vectors`, async () => {
  for (let i=0;i<times.length;i++) assert.equal(await totp(ascii(key), { unixSeconds: times[i], algorithm, digits: 8 }),expected[i]);
});
test('Base32 canonical decoding, padding and lowercase', () => {
  for (const encoded of ['MZXW6===','MZXW6','mzxw6']) assert.equal(new TextDecoder().decode(decodeBase32(encoded)),'foo');
  for (const encoded of ['', 'A', 'MZ', 'MZ======', 'MY=', 'MY======X', 'MY ======', '12']) assert.throws(()=>decodeBase32(encoded));
});
test('reject invalid time, counter, algorithm, key and digits', async () => {
  for (const unixSeconds of [-1,NaN,Infinity,1.5,undefined]) await assert.rejects(totp(secret,{unixSeconds}));
  await assert.rejects(hotp(secret,-1n));
  await assert.rejects(hotp(secret,1));
  await assert.rejects(hotp(secret,2n**64n));
  await assert.rejects(hotp(secret,0n,{digits:5}));
  await assert.rejects(hotp(secret,0n,{digits:11}));
  await assert.rejects(hotp(secret,0n,{algorithm:'MD5'}));
  await assert.rejects(hotp(new Uint8Array(0),0n));
});
test('period boundary changes only at next time step', async () => {
  assert.equal(await totp(secret,{unixSeconds:59}),await totp(secret,{unixSeconds:30}));
  assert.notEqual(await totp(secret,{unixSeconds:59}),await totp(secret,{unixSeconds:60}));
});
// Differential coverage for the @noble/hashes HMAC-SHA-1 fast path: every result must
// equal crypto.subtle byte for byte. Deterministic boundary fixtures, not randoms.
import { totpWindow } from '../src/totp.js';
const subtleHotp = async (secretBytes, counter, digits) => {
  const message = new Uint8Array(8);
  new DataView(message.buffer).setBigUint64(0, counter);
  const key = await crypto.subtle.importKey('raw', secretBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const digest = new Uint8Array(await crypto.subtle.sign('HMAC', key, message));
  const offset = digest.at(-1) & 15;
  return String((new DataView(digest.buffer).getUint32(offset) & 0x7fffffff) % 10 ** digits).padStart(digits, '0');
};
// Secret lengths: RFC 2104 block boundary (63/64/65), the HMAC-SHA-1 padding
// boundaries (55/56), the module minimum (10) and maximum (128).
const SECRET_LENGTHS = [10, 20, 32, 55, 56, 63, 64, 65, 100, 128];
// Counters: 0, 32-bit and 53-bit boundaries, and the maximum uint64.
const COUNTERS = [0n, 1n, 2n ** 32n - 1n, 2n ** 32n, 2n ** 53n - 1n, 2n ** 53n, 2n ** 64n - 1n];
const fixedSecret = length => Uint8Array.from({ length }, (_, i) => (i * 37 + length) & 255);
test('SHA-1 fast path matches crypto.subtle at boundary secrets, counters and digits', async () => {
  for (const length of SECRET_LENGTHS) {
    const secretBytes = fixedSecret(length);
    for (const digits of [6, 7, 8, 9, 10]) {
      for (const counter of COUNTERS) {
        assert.equal(await hotp(secretBytes, counter, { digits }), await subtleHotp(secretBytes, counter, digits),
          `length=${length} digits=${digits} counter=${counter}`);
      }
    }
  }
});
test('SHA-1 fast path matches crypto.subtle for offset views of the secret', async () => {
  for (const length of SECRET_LENGTHS) {
    const backing = new Uint8Array(length + 13);
    backing.set(fixedSecret(length), 7);
    const view = backing.subarray(7, 7 + length);
    assert.equal(view.byteOffset, 7);
    assert.equal(await hotp(view, 123456789n, { digits: 6 }), await subtleHotp(view, 123456789n, 6), `length=${length}`);
    const codes = await totpWindow(view, { unixSeconds: 1700000000, period: 30, digits: 6, count: 3 });
    const reference = await totpWindow(fixedSecret(length), { unixSeconds: 1700000000, period: 30, digits: 6, count: 3 });
    assert.deepEqual(codes, reference, `window length=${length}`);
  }
});
test('totpWindow SHA-1 matches per-code subtle reference at window boundaries and count limits', async () => {
  for (const period of [20, 30, 60]) {
    // unixSeconds exactly on a period boundary, and one second before it.
    for (const unixSeconds of [period * 56666666, period * 56666666 - 1]) {
      for (const count of [1, 64]) {
        const secretBytes = fixedSecret(20);
        const codes = await totpWindow(secretBytes, { unixSeconds, period, digits: 8, count });
        assert.equal(codes.length, count);
        const first = BigInt(Math.floor(unixSeconds / period));
        for (let i = 0; i < count; i++) {
          assert.equal(codes[i], await subtleHotp(secretBytes, first + BigInt(i), 8), `period=${period} t=${unixSeconds} i=${i}`);
        }
      }
    }
  }
});
test('totpWindow SHA-256/SHA-512 still match per-code subtle reference', async () => {
  for (const algorithm of ['SHA-256', 'SHA-512']) {
    const secretBytes = fixedSecret(32);
    const codes = await totpWindow(secretBytes, { unixSeconds: 1700000000, period: 30, digits: 8, algorithm, count: 4 });
    const key = await crypto.subtle.importKey('raw', secretBytes, { name: 'HMAC', hash: algorithm }, false, ['sign']);
    const first = Math.floor(1700000000 / 30);
    for (let i = 0; i < 4; i++) {
      const message = new Uint8Array(8);
      new DataView(message.buffer).setBigUint64(0, BigInt(first + i));
      const digest = new Uint8Array(await crypto.subtle.sign('HMAC', key, message));
      const offset = digest.at(-1) & 15;
      assert.equal(codes[i], String((new DataView(digest.buffer).getUint32(offset) & 0x7fffffff) % 10 ** 8).padStart(8, '0'));
    }
  }
});
