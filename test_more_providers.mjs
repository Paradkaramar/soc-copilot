// Test which provider accepts this key
const key = 'lpH8Tv40PjFp1P60YORP98UOIi3uhVfak0Jeam1V53OlXg642dn1Yv7nTmPwWOPChj9nPwyOeVYEEiBU';

// Check if Fireworks accepts the key via their models endpoint
console.log('=== Fireworks list models ===');
let r = await fetch('https://api.fireworks.ai/inference/v1/models', {
  headers: { 'Authorization': `Bearer ${key}` }
});
console.log('Status:', r.status);
let body = await r.text();
console.log(body.slice(0, 500));

// Check if xAI accepts the key
console.log('\n=== xAI chat with grok-2 ===');
r = await fetch('https://api.x.ai/v1/chat/completions', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${key}` },
  body: JSON.stringify({
    model: 'grok-2',
    messages: [{ role: 'user', content: 'hi' }],
    max_tokens: 5
  })
});
console.log('Status:', r.status);
body = await r.text();
console.log(body.slice(0, 500));

// Try more Fireworks models
console.log('\n=== Fireworks popular models ===');
const fwModels = [
  'accounts/fireworks/models/llama-v3p3-70b-instruct',
  'accounts/fireworks/models/llama-v3p1-70b-instruct',
  'accounts/fireworks/models/llama-v3-70b-instruct',
  'accounts/fireworks/models/llama-v3-8b-instruct',
  'accounts/fireworks/models/mixtral-8x22b-instruct',
  'accounts/fireworks/models/mixtral-8x7b-instruct',
  'accounts/fireworks/models/mistral-7b-instruct',
];
for (const model of fwModels) {
  r = await fetch('https://api.fireworks.ai/inference/v1/chat/completions', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${key}` },
    body: JSON.stringify({ model, messages: [{ role: 'user', content: 'Say ok' }], max_tokens: 5 })
  });
  body = await r.text();
  if (r.ok) console.log(`✅ ${model} => ${body.slice(0, 200)}`);
  else console.log(`❌ ${r.status} | ${model} => ${body.slice(0, 200)}`);
}
