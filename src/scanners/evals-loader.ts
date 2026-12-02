import fs from 'node:fs/promises';
import type { DiscoveredTool, JsonSchemaObject, ToolAnnotations } from '../types.js';

export interface EvalsSchemaFile {
  tools: Array<{
    name: string;
    description?: string;
    inputSchema?: JsonSchemaObject;
    outputSchema?: JsonSchemaObject;
    annotations?: ToolAnnotations;
  }>;
}

export async function loadEvalsSchema(schemaPath: string): Promise<DiscoveredTool[]> {
  const raw = await fs.readFile(schemaPath, 'utf-8');
  let parsed: EvalsSchemaFile;
  try {
    parsed = JSON.parse(raw) as EvalsSchemaFile;
  } catch (err) {
    throw new Error(`Invalid webmcp-evals schema file at ${schemaPath}: ${(err as Error).message}`);
  }
  if (!parsed || !Array.isArray(parsed.tools)) {
    throw new Error(`Invalid webmcp-evals schema file at ${schemaPath}: expected { "tools": [...] }`);
  }
  parsed.tools.forEach((t, i) => {
    if (!t || typeof t.name !== 'string' || !t.name) {
      throw new Error(`Invalid webmcp-evals schema file at ${schemaPath}: tools[${i}] is missing a string "name"`);
    }
  });
  return parsed.tools.map((t) => ({
    name: t.name,
    description: t.description ?? '',
    source: 'evals-schema',
    filePath: schemaPath,
    line: 1,
    column: 1,
    inputSchema: t.inputSchema ?? null,
    outputSchema: t.outputSchema ?? null,
    annotations: t.annotations ?? null,
  }));
}
