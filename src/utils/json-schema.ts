import type { JsonSchemaObject } from '../types.js';

export interface SchemaValidationError {
  path: string;
  message: string;
}

/** Zero-dependency recursive JSON Schema validator for Chrome 159+ outputSchema checks. */
export function validateAgainstSchema(
  value: unknown,
  schema: JsonSchemaObject,
  currentPath = '$'
): SchemaValidationError[] {
  const errors: SchemaValidationError[] = [];

  if (value === null) {
    const allowed = Array.isArray(schema.type) ? schema.type : schema.type ? [schema.type] : [];
    if (schema.nullable || allowed.includes('null') || allowed.length === 0) return errors;
    errors.push({ path: currentPath, message: `Expected ${allowed.join('|')}, received null` });
    return errors;
  }

  if (schema.type) {
    const allowedTypes = Array.isArray(schema.type) ? schema.type : [schema.type];
    const actualType = Array.isArray(value)
      ? 'array'
      : typeof value === 'number' && Number.isInteger(value) && allowedTypes.includes('integer')
        ? 'integer'
        : typeof value;
    if (!allowedTypes.includes(actualType)) {
      errors.push({
        path: currentPath,
        message: `Expected type ${allowedTypes.join('|')}, received ${actualType}`,
      });
      return errors;
    }
  }

  if (schema.enum && !schema.enum.some((v) => JSON.stringify(v) === JSON.stringify(value))) {
    errors.push({ path: currentPath, message: `Value not in allowed enum: ${JSON.stringify(schema.enum)}` });
  }

  if (typeof value === 'string') {
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      errors.push({ path: currentPath, message: `String length ${value.length} < minLength ${schema.minLength}` });
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      errors.push({ path: currentPath, message: `String length ${value.length} > maxLength ${schema.maxLength}` });
    }
    if (schema.pattern) {
      let matches = true;
      try {
        matches = new RegExp(schema.pattern).test(value);
      } catch {
        errors.push({ path: currentPath, message: `Schema pattern /${schema.pattern}/ is not a valid regular expression` });
      }
      if (!matches) errors.push({ path: currentPath, message: `String does not match pattern /${schema.pattern}/` });
    }
  }

  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) {
      errors.push({ path: currentPath, message: `Number ${value} < minimum ${schema.minimum}` });
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      errors.push({ path: currentPath, message: `Number ${value} > maximum ${schema.maximum}` });
    }
  }

  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      errors.push({ path: currentPath, message: `Array length ${value.length} < minItems ${schema.minItems}` });
    }
    if (schema.maxItems !== undefined && value.length > schema.maxItems) {
      errors.push({ path: currentPath, message: `Array length ${value.length} > maxItems ${schema.maxItems}` });
    }
    if (schema.items) {
      value.forEach((item, idx) => {
        errors.push(...validateAgainstSchema(item, schema.items!, `${currentPath}[${idx}]`));
      });
    }
  }

  if (typeof value === 'object' && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;
    for (const reqKey of schema.required ?? []) {
      if (!(reqKey in obj) || obj[reqKey] === undefined) {
        errors.push({ path: `${currentPath}.${reqKey}`, message: `Missing required property "${reqKey}"` });
      }
    }
    const props = schema.properties ?? {};
    for (const [k, v] of Object.entries(obj)) {
      if (props[k]) {
        errors.push(...validateAgainstSchema(v, props[k], `${currentPath}.${k}`));
      } else if (schema.additionalProperties === false) {
        errors.push({ path: `${currentPath}.${k}`, message: `Unexpected additional property "${k}"` });
      } else if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
        errors.push(...validateAgainstSchema(v, schema.additionalProperties, `${currentPath}.${k}`));
      }
    }
  }

  return errors;
}
