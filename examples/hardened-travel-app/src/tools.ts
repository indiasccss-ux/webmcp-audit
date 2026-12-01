export async function registerHardenedTravelTools(controller: AbortController) {
  await (document as any).modelContext.registerTool(
    {
      name: 'search_flights',
      description: 'Search scheduled flights by origin, destination, and ISO date.',
      annotations: { readOnlyHint: true },
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          origin: { type: 'string', pattern: '^[A-Z]{3}$', description: 'IATA origin code' },
          destination: { type: 'string', pattern: '^[A-Z]{3}$', description: 'IATA destination code' },
        },
        required: ['origin', 'destination'],
      },
      outputSchema: {
        type: 'object',
        additionalProperties: false,
        properties: { count: { type: 'integer' } },
        required: ['count'],
      },
      async execute(input: { origin: string; destination: string }, { signal }: { signal: AbortSignal }) {
        if (signal.aborted) throw new Error('Cancelled');
        return { count: 3 };
      },
    },
    { signal: controller.signal }
  );

  await (document as any).modelContext.registerTool(
    {
      name: 'reserve_itinerary',
      description: 'Create a paid flight reservation using the authenticated user billing profile.',
      annotations: { readOnlyHint: false, consequentialHint: true },
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          itineraryId: { type: 'string', maxLength: 64, description: 'Unique itinerary ID' },
        },
        required: ['itineraryId'],
      },
      outputSchema: {
        type: 'object',
        additionalProperties: false,
        properties: { confirmationCode: { type: 'string' } },
        required: ['confirmationCode'],
      },
      async execute(input: { itineraryId: string }, { signal }: { signal: AbortSignal }) {
        if (signal.aborted) throw new Error('Cancelled');
        return { confirmationCode: `CONF-${input.itineraryId}` };
      },
    },
    { signal: controller.signal }
  );
}
