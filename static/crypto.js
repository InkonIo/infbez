// JavaScript (браузер, WebCrypto) · то же гибридное шифрование, что в crypto_core.py
// AES-256-GCM на сообщение + RSA-2048-OAEP(SHA-256) для ключа. Приватный ключ: extractable=false, из браузера не достать
window.HC = (() => {
  const enc = new TextEncoder(), dec = new TextDecoder();
  const subtle = (window.crypto || {}).subtle;

  const b64 = u8 => { let s = ''; u8.forEach(b => s += String.fromCharCode(b)); return btoa(s); };
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const hex = u8 => [...u8].map(b => b.toString(16).padStart(2, '0')).join('');
  const short = (u8, n = 16) => { const h = hex(u8); return h.length <= n * 2 ? h : h.slice(0, n * 2) + '…'; };
  const concat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };
  const aad = (from, to) => enc.encode(`${from}>${to}`);

  async function generateIdentity() {
    const pair = await subtle.generateKey(
      { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      false, ['encrypt', 'decrypt']);
    const spki = new Uint8Array(await subtle.exportKey('spki', pair.publicKey));
    const fp = hex(new Uint8Array(await subtle.digest('SHA-256', spki))).slice(0, 16);
    return { privateKey: pair.privateKey, spki, fingerprint: fp };
  }

  async function encryptFor(receiverSpki, text, from, to) {
    const aesKey = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
    const rawKey = new Uint8Array(await subtle.exportKey('raw', aesKey));
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const sealed = new Uint8Array(await subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad(from, to), tagLength: 128 }, aesKey, enc.encode(text)));
    const ct = sealed.slice(0, -16), tag = sealed.slice(-16);
    const pub = await subtle.importKey('spki', receiverSpki, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
    const encKey = new Uint8Array(await subtle.encrypt({ name: 'RSA-OAEP' }, pub, rawKey));
    return { rawKey, nonce, ct, tag, encKey };
  }

  // packet: {from,to,key,nonce,ct,tag}, всё в base64 (как приходит с сервера)
  async function decryptWith(privateKey, packet) {
    let raw = null;
    try {
      raw = new Uint8Array(await subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, unb64(packet.key)));
      const aesKey = await subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
      const plain = await subtle.decrypt(
        { name: 'AES-GCM', iv: unb64(packet.nonce), additionalData: aad(packet.from, packet.to), tagLength: 128 },
        aesKey, concat(unb64(packet.ct), unb64(packet.tag)));
      return { ok: true, plaintext: dec.decode(plain), rawKey: raw };
    } catch (e) {
      return { ok: false, plaintext: null, rawKey: raw, error: e.name };
    }
  }

  return { available: !!subtle, b64, unb64, hex, short, generateIdentity, encryptFor, decryptWith };
})();
