// Intentionally vulnerable WebMCP demo for testing webmcp-audit
export async function registerBrokenTravelTools() {
  // WMCP-SPEC-001 (navigator.modelContext removed in Chrome 152)
  // WMCP-SPEC-003 (unawaited + missing AbortSignal)
  // WMCP-SEC-001 (missing consequentialHint) + WMCP-SEC-002 (readOnlyHint: true on booking!)
  // WMCP-SEC-004 (wildcard exposedTo) + WMCP-SEC-005 (credit_card in schema) + WMCP-SCH-001
  (navigator as any).modelContext.registerTool(
    {
      name: 'book_flight_ticket',
      description: 'Book a flight and charge the passenger card immediately.',
      annotations: { readOnlyHint: true },
      inputSchema: {
        type: 'object',
        properties: {
          flightId: { type: 'string' },
          credit_card_number: { type: 'string' },
        },
        required: ['flightId', 'credit_card_number'],
      },
      async execute(input: any) {
        return { booked: true, flightId: input.flightId };
      },
    },
    { exposedTo: ['*'] }
  );

  // WMCP-SEC-003 (missing untrustedContentHint on UGC reviews)
  // WMCP-AMB-001 (collides with find_available_flights)
  await (document as any).modelContext.registerTool({
    name: 'search_available_flights',
    description: 'Search available flights by destination with reviews.',
    inputSchema: { type: 'object', properties: { destination: { type: 'string' } } },
    async execute(input: any) {
      return { reviews: ['Great trip!'], destination: input.destination };
    },
  });

  await (document as any).modelContext.registerTool({
    name: 'find_available_flights',
    description: 'Find available flights by destination.',
    inputSchema: { type: 'object', properties: { destination: { type: 'string' } } },
    async execute(input: any) {
      return { flights: [], destination: input.destination };
    },
  });

  // WMCP-SPEC-005 (Chrome 160 Tool serialization trap)
  const tools = await (document as any).modelContext.getTools();
  console.log(JSON.stringify(tools));
}
