import OpenAI from 'openai';

export async function POST(req: Request) {
  const { prompt, tenantId } = await req.json();
  const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
  const response = await client.responses.create({
    model: 'gpt-4o-mini',
    input: prompt,
  });
  return Response.json({ tenantId, output: response.output_text });
}
