// Test: does Groq return a bare array or a wrapped object in JSON mode?
import { readFileSync } from 'fs';
const env = readFileSync('.env', 'utf8');
const m = env.match(/^GROK_API_KEY=["']?([^"'\r\n]+)["']?/m);
const key = m[1];

// Test 1: Prompt asking for a bare JSON array
const r1 = await fetch('https://api.groq.com/openai/v1/chat/completions', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${key}` },
  body: JSON.stringify({
    model: 'llama-3.3-70b-versatile',
    messages: [
      { role: 'system', content: 'Respond only in valid JSON format.' },
      { role: 'user', content: 'Return a JSON array of 2 predictions. Each has "action", "probability", "mitreTactic", "reasoning". Example: [{"action":"x","probability":0.5,"mitreTactic":"y","reasoning":"z"}]' }
    ],
    temperature: 0.1,
    response_format: { type: 'json_object' }
  })
});
const d1 = await r1.json();
const text1 = d1.choices?.[0]?.message?.content;
console.log('=== Test 1: bare array prompt ===');
console.log('Status:', r1.status);
console.log('Raw content:', text1);
try {
  const parsed = JSON.parse(text1);
  console.log('Parsed type:', Array.isArray(parsed) ? 'ARRAY' : typeof parsed);
} catch (e) {
  console.log('Parse error:', e.message);
}

