/* 학생 화면과 만들기 화면이 함께 쓰는 부분: 이름 정리, 잠그기, 열기 */
const ROUNDS = 600000; // 암호를 마구 넣어 보기 어렵게 일부러 느리게 만든다. 바꾸면 전에 만든 사진이 안 열린다.
const enc = new TextEncoder(), dec = new TextDecoder();
const hex = a => [...a].map(x => x.toString(16).padStart(2, '0')).join('');
const unhex = s => new Uint8Array(s.match(/../g).map(x => parseInt(x, 16)));

const cleanId = t => t.normalize('NFKC').replace(/[^0-9a-z]/gi, '').toLowerCase();
const cleanName = t => t.normalize('NFC').replace(/[\s\u200b-\u200f]/g, '').toLowerCase();

/* '20301 홍길동-1.jpg', '20301 홍길동 (1).jpg' → 학번과 이름. 이름 뒤에 붙은 숫자는 뗀다 */
function readName(file) {
  const t = file.normalize('NFC').replace(/\.[^.]+$/, '').replace(/[_+]+/g, ' ').replace(/\s+/g, ' ').trim();
  const m = /^(\d[\d\s-]*)(\D.*)$/.exec(t);
  let name = m ? m[2] : t, old;
  do { old = name; name = name.replace(/[\s\-–—~.]*(?:[([]\s*\d+\s*[)\]]|\d+|복사본|사본|copy)\s*$/i, '').replace(/[\s\-–—~.]+$/, ''); } while (name !== old);
  return m && name ? { sid: m[1].replace(/\D/g, ''), name } : { sid: '', name };
}

/* 학번과 이름으로 파일 이름과 열쇠를 만든다 */
async function keys(salt, sid, name) {
  const secret = JSON.stringify([cleanId(sid), cleanName(name)]);
  const base = await crypto.subtle.importKey('raw', enc.encode(secret), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-512', salt: unhex(salt), iterations: ROUNDS }, base, 512));
  return { id: hex(bits.slice(32)), key: await crypto.subtle.importKey('raw', bits.slice(0, 32), 'AES-GCM', false, ['encrypt', 'decrypt']) };
}

/* 한 사람의 사진 여러 장 → 잠긴 파일 하나 */
async function lock(key, photos) {
  const head = enc.encode(JSON.stringify(photos.map(p => ({ type: p.type, size: p.bytes.length }))));
  const all = new Uint8Array(4 + head.length + photos.reduce((n, p) => n + p.bytes.length, 0));
  new DataView(all.buffer).setUint32(0, head.length);
  all.set(head, 4);
  let at = 4 + head.length;
  for (const p of photos) { all.set(p.bytes, at); at += p.bytes.length; }
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const body = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, all));
  const out = new Uint8Array(12 + body.length);
  out.set(iv); out.set(body, 12);
  return out;
}

async function unlock(key, data) {
  const all = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.slice(0, 12) }, key, data.slice(12)));
  const n = new DataView(all.buffer).getUint32(0);
  let at = 4 + n;
  return JSON.parse(dec.decode(all.slice(4, at))).map(p => new Blob([all.slice(at, at += p.size)], { type: p.type }));
}
