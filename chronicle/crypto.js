import { createHash, createHmac, createPublicKey, randomBytes, sign, verify } from 'node:crypto';
import { must } from './input.js';

export function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(
      key => JSON.stringify(key) + ':' + canonical(value[key])
    ).join(',') + '}';
  }
  const result = JSON.stringify(value);
  must(result !== undefined && (typeof value !== 'number' || Number.isSafeInteger(value)),
    422, 'INVALID_CANONICAL_VALUE');
  return result;
}

export const randomId = () => randomBytes(32).toString('hex');
export const credential = () => randomBytes(32).toString('base64url');
export const hash = data => createHash('sha256').update(data).digest('hex');
export const commitment = value => hash(canonical(value));

export function encodePublic(key) {
  return createPublicKey(key).export({ type: 'spki', format: 'der' }).toString('base64url');
}

function decode(input, limit) {
  must(typeof input === 'string' && input.length <= Math.ceil(limit * 4 / 3) &&
    /^[A-Za-z0-9_-]+$/.test(input), 422, 'INVALID_BASE64URL');
  const bytes = Buffer.from(input, 'base64url');
  must(bytes.toString('base64url') === input && bytes.length <= limit, 422, 'INVALID_BASE64URL');
  return bytes;
}

export function publicKey(value) {
  const bytes = decode(value, 64);
  let key;
  try {
    key = createPublicKey({ key: bytes, type: 'spki', format: 'der' });
  } catch {
    must(false, 422, 'INVALID_PUBLIC_KEY');
  }
  must(key.asymmetricKeyType === 'ed25519' &&
    key.export({ type: 'spki', format: 'der' }).equals(bytes), 422, 'INVALID_PUBLIC_KEY');
  return key;
}

function wire(kind, body) {
  return Buffer.from('chronicle/v1/' + kind + '\n' + canonical(body));
}

export function signed(privateKey, kind, body) {
  return { body, signature: sign(null, wire(kind, body), privateKey).toString('base64url') };
}

export function authenticate(publicMaterial, kind, envelope) {
  const sig = decode(envelope.signature, 64);
  must(sig.length === 64 && verify(null, wire(kind, envelope.body), publicKey(publicMaterial), sig),
    403, 'INVALID_SIGNATURE');
}

export function keyed(key, kind, value) {
  return createHmac('sha256', key).update(wire(kind, value)).digest('hex');
}
