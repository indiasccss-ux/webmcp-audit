export async function registerViaWrapper(ac: AbortController) {
  const defineTool = (tool: Record<string, unknown>) =>
    (document as any).modelContext.registerTool(tool, { signal: ac.signal });

  await defineTool({
    name: 'get_sheet_cell',
    description: 'Read a single spreadsheet cell value.',
    annotations: { readOnlyHint: true },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: { cell: { type: 'string', maxLength: 16 } },
      required: ['cell'],
    },
    async execute(_input: { cell: string }, { signal }: { signal: AbortSignal }) {
      return { value: signal.aborted ? null : '42' };
    },
  });
}
