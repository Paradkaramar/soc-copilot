// Read the GROK key from .env and test it directly against Groq
import { readFileSync } from 'fs';

const env = readFileSync('.env', 'utf8');
const m = env.match(/^GROK_API_KEY=["']?([^"'\r\n]+)["']?/m);
const key = m ? m[1] : 'NOT_FOUND';
console.log('GROK key prefix:', key.slice(0, 4), 'length:', key.length);

const r = await fetch('https://api.groq.com/openai/v1/chat/completions', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'Authorization': `Bearer ${key}`
  },
  body: JSON.stringify({
    model: 'llama-3.3-70b-versatile',
    messages: [{ role: 'user', content: 'Say "GROK_WORKS" in JSON format {"status":"GROK_WORKS"}' }],
    temperature: 0.1,
    response_format: { type: 'json_object' }
  })
});
const data = await r.json();
console.log('Status:', r.status);
if (r.ok) {
  console.log('✅ Groq works:', data.choices?.[0]?.message?.content);
} else {
  console.log('❌ Groq error:', JSON.stringify(data).slice(0, 300));
}

