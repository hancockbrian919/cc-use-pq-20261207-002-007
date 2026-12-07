export class Fault extends Error {
  constructor(status, code, detail = {}) {
    super(code);
    this.status = status;
    this.detail = detail;
  }
}

export function must(condition, status, code, detail) {
  if (!condition) throw new Fault(status, code, detail);
}

export function shape(value, required, optional = []) {
  must(value && typeof value === 'object' && !Array.isArray(value), 422, 'OBJECT_EXPECTED');
  for (const name of Object.keys(value)) {
    must(value[name] !== undefined &&
      (required.includes(name) || optional.includes(name)), 422, 'FIELD_UNEXPECTED', { field: name });
  }
  for (const name of required) {
    must(Object.hasOwn(value, name), 422, 'FIELD_MISSING', { field: name });
  }
  return value;
}

export function word(value, field) {
  must(typeof value === 'string' && /^[a-z][a-z0-9-]{0,47}$/.test(value),
    422, 'INVALID_NAME', { field });
  return value;
}

export function numeric(value, field, min = 0, max = Number.MAX_SAFE_INTEGER) {
  must(Number.isSafeInteger(value) && value >= min && value <= max,
    422, 'INVALID_INTEGER', { field });
  return value;
}

export function timestamp(value, field) {
  return numeric(value, field, 0, 8_640_000_000_000_000);
}

export function hex(value, field) {
  must(typeof value === 'string' && /^[a-f0-9]{64}$/.test(value),
    422, 'INVALID_DIGEST', { field });
  return value;
}

export function text(value, field) {
  must(typeof value === 'string' && value.length > 0 && value.length <= 160 &&
    value.trim() === value && !/[\u0000-\u001f\u007f]/u.test(value), 422, 'INVALID_TEXT', { field });
  return value;
}

export function existing(value, status, code) {
  must(value, status, code);
  return value;
}

export const levels = Object.freeze(['standard','precision']);

export function level(value, field = 'level') {
  must(typeof value === 'string' && levels.includes(value), 422, 'INVALID_LEVEL', { field });
  return value;
}
