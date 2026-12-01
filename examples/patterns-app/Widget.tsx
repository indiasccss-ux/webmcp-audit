import { useEffect } from 'react';

export function HotelWidget() {
  useEffect(() => {
    const ac = new AbortController();
    void (document as any).modelContext.registerTool(
      {
        name: 'check_room_rate',
        description: 'Check nightly room rate for a hotel.',
        annotations: { readOnlyHint: true },
        inputSchema: {
          type: 'object',
          additionalProperties: false,
          properties: { roomType: { type: 'string', enum: ['standard', 'suite'] } },
          required: ['roomType'],
        },
        async execute(input: { roomType: string }, { signal }: { signal: AbortSignal }) {
          return { rate: signal.aborted ? 0 : input.roomType === 'suite' ? 240 : 120 };
        },
      },
      { signal: ac.signal }
    );
    return () => ac.abort();
  }, []);

  return <div>Hotel Widget</div>;
}
