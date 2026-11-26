// secret.json의 내용을 열람번호로 암호화해서 index.html의 CONFIG.sealed에 넣어요.
// 사용법: node build.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { webcrypto as crypto } from 'node:crypto';

const ITER = 300000;
const secret = JSON.parse(readFileSync(new URL('./secret.json', import.meta.url), 'utf8'));
const pass = String(secret.passcode || '');
if (!/^\d+$/.test(pass)) throw new Error('secret.json의 passcode는 숫자여야 해요');

const salt = crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));
const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);
const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' },
                                          base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
const { passcode, ...content } = secret;                 // 열람번호 자체는 넣지 않음
const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(content))));
const b64 = u => Buffer.from(u).toString('base64');
const sealed = JSON.stringify({ iter: ITER, salt: b64(salt), iv: b64(iv), ct: b64(ct) });

const file = new URL('./index.html', import.meta.url);
const html = readFileSync(file, 'utf8');
const re = /\/\*SEALED\*\/[\s\S]*?\/\*END\*\//;
if (!re.test(html)) throw new Error('index.html에서 /*SEALED*/ 표시를 못 찾았어요');
writeFileSync(file, html.replace(re, `/*SEALED*/${sealed}/*END*/`));
if (String(CONFIG_LENGTH_CHECK()) !== String(pass.length)) console.warn(`⚠ index.html의 passLength(${CONFIG_LENGTH_CHECK()})와 열람번호 길이(${pass.length})가 달라요`);
console.log(`암호화 완료 (${ct.length} bytes)`);
function CONFIG_LENGTH_CHECK(){ return (html.match(/passLength:\s*(\d+)/) || [])[1]; }
