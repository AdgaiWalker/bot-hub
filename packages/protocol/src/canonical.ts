/**
 * 确定性规范化、SHA-256、RFC 8785 (JCS) 与 Ed25519 签名验证（纯 WebCrypto，跨 Node 24 / CF Worker / 浏览器）。
 */

const textEncoder = new TextEncoder();
const strictUtf8Decoder = new TextDecoder('utf-8', { fatal: true });

export function normalizeLf(text: string): string {
  return text.replace(/\r\n?/g, '\n');
}

export function decodeStrictUtf8(input: Uint8Array | string): string {
  if (typeof input === 'string') return input;
  return strictUtf8Decoder.decode(input);
}

/** 严格 UTF-8 → 去可选 UTF-8 BOM → LF → Unicode NFC → 单尾部换行 */
export function canonicalizeMarkdown(input: Uint8Array | string): string {
  let text = decodeStrictUtf8(input);
  if (text.startsWith('\uFEFF')) {
    text = text.slice(1);
  }
  const normalized = normalizeLf(text).normalize('NFC').replace(/\n+$/, '');
  return `${normalized}\n`;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, '0');
  }
  return out;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;

export function base64UrlToBytes(input: string): Uint8Array {
  if (!BASE64URL_RE.test(input)) {
    throw new TypeError('Invalid base64url string');
  }
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export async function computePublicKeyFingerprint(publicKeyRawBase64Url: string): Promise<string> {
  const pubBytes = base64UrlToBytes(publicKeyRawBase64Url);
  if (pubBytes.byteLength !== 32) {
    throw new TypeError('Ed25519 raw public key must be exactly 32 bytes');
  }
  return sha256Prefixed(pubBytes);
}

export async function sha256Prefixed(input: Uint8Array | string): Promise<string> {
  const bytes = typeof input === 'string' ? textEncoder.encode(input) : input;
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', copy);
  return `sha256:${bytesToHex(new Uint8Array(digest))}`;
}

export async function hashCanonicalMarkdown(
  input: Uint8Array | string,
): Promise<{ canonical: string; canonicalSha256: string }> {
  const canonical = canonicalizeMarkdown(input);
  const canonicalSha256 = await sha256Prefixed(canonical);
  return { canonical, canonicalSha256 };
}

/** RFC 8785 (JCS) 确定性 JSON 序列化（按 UTF-16 代码单元排序键名） */
export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError('RFC 8785 forbids non-finite numbers');
    }
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? 'null' : canonicalizeJson(item))).join(',')}]`;
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((key) => record[key] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalizeJson(record[key])}`).join(',')}}`;
  }
  throw new TypeError(`Unsupported JSON value type: ${typeof value}`);
}

export interface Ed25519KeyPairEncoded {
  publicKey: string;
  privateKeyPkcs8: string;
}

export async function generateEd25519KeyPair(): Promise<Ed25519KeyPairEncoded> {
  const generated = await globalThis.crypto.subtle.generateKey(
    { name: 'Ed25519' },
    true,
    ['sign', 'verify'],
  );
  if (!('publicKey' in generated) || !('privateKey' in generated)) {
    throw new Error('Ed25519 generateKey did not return a key pair');
  }
  const rawPub = new Uint8Array(
    await globalThis.crypto.subtle.exportKey('raw', generated.publicKey),
  );
  const pkcs8Priv = new Uint8Array(
    await globalThis.crypto.subtle.exportKey('pkcs8', generated.privateKey),
  );
  return {
    publicKey: bytesToBase64Url(rawPub),
    privateKeyPkcs8: bytesToBase64Url(pkcs8Priv),
  };
}

export async function signCanonicalBytes(
  payload: Uint8Array | string,
  privateKeyPkcs8Base64Url: string,
): Promise<string> {
  const pkcs8 = base64UrlToBytes(privateKeyPkcs8Base64Url);
  const keyCopy = new Uint8Array(pkcs8.byteLength);
  keyCopy.set(pkcs8);
  const privateKey = await globalThis.crypto.subtle.importKey(
    'pkcs8',
    keyCopy,
    { name: 'Ed25519' },
    false,
    ['sign'],
  );
  const rawBytes = typeof payload === 'string' ? textEncoder.encode(payload) : payload;
  const dataCopy = new Uint8Array(rawBytes.byteLength);
  dataCopy.set(rawBytes);
  const sig = await globalThis.crypto.subtle.sign('Ed25519', privateKey, dataCopy);
  return bytesToBase64Url(new Uint8Array(sig));
}

export async function verifyCanonicalBytes(
  payload: Uint8Array | string,
  signatureBase64Url: string,
  publicKeyRawBase64Url: string,
): Promise<boolean> {
  try {
    const pubBytes = base64UrlToBytes(publicKeyRawBase64Url);
    if (pubBytes.byteLength !== 32) return false;
    const pubCopy = new Uint8Array(pubBytes.byteLength);
    pubCopy.set(pubBytes);
    const publicKey = await globalThis.crypto.subtle.importKey(
      'raw',
      pubCopy,
      { name: 'Ed25519' },
      false,
      ['verify'],
    );
    const sigBytes = base64UrlToBytes(signatureBase64Url);
    if (sigBytes.byteLength !== 64) return false;
    const sigCopy = new Uint8Array(sigBytes.byteLength);
    sigCopy.set(sigBytes);
    const rawBytes = typeof payload === 'string' ? textEncoder.encode(payload) : payload;
    const dataCopy = new Uint8Array(rawBytes.byteLength);
    dataCopy.set(rawBytes);
    return await globalThis.crypto.subtle.verify('Ed25519', publicKey, sigCopy, dataCopy);
  } catch {
    return false;
  }
}

export function buildKeyRotationPayload(
  origin: string,
  previousPublicKey: string,
  newPublicKey: string,
  rotatedAt: string,
): string {
  return canonicalizeJson({
    type: 'bot-node-key-rotation-v0.1',
    origin,
    previousPublicKey,
    newPublicKey,
    rotatedAt,
  });
}
