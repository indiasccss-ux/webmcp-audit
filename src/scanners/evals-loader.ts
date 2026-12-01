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
  const parsed = JSON.parse(raw) as EvalsSchemaFile;
  if (!parsed || !Array.isArray(parsed.tools)) {
    throw new Error(`Invalid webmcp-evals schema file at ${schemaPath}: expected { "tools": [...] }`);
  }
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
