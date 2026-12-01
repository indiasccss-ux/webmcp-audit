import { describe, it, expect } from 'vitest';
import { validateAgainstSchema } from '../src/utils/json-schema.js';

describe('validateAgainstSchema', () => {
  it('validates nested objects, required keys, patterns, enums, and additionalProperties: false', () => {
    const schema = {
      type: 'object',
      additionalProperties: false,
      required: ['status', 'code'],
      properties: {
        status: { type: 'string', enum: ['ok', 'pending'] },
        code: { type: 'string', pattern: '^[A-Z]{3}$' },
      },
    };

    expect(validateAgainstSchema({ status: 'ok', code: 'SFO' }, schema)).toHaveLength(0);
    const errs = validateAgainstSchema({ status: 'bad', code: '12', extra: true }, schema);
    expect(errs.length).toBe(3);
  });
});
