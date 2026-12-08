// Test xAI key with xai- prefix - find available models
const key = process.env.XAI_API_KEY || '';

// Try models endpoint
console.log('=== Models list ===');
try {
  const r = await fetch('https://api.x.ai/v1/models', {
    headers: { 'Authorization': `Bearer ${key}` }
  });
  console.log('Status:', r.status);
  const data = await r.json();
  console.log(JSON.stringify(data, null, 2));
} catch (e) {
  console.log('Error:', e.message);
}

// Try various model names
console.log('\n=== Testing models ===');
const models = [
  'grok-2',
  'grok-2-latest',
  'grok-2-1212',
  'grok-beta',
  'grok-2-mini',
  'grok-2-vision',
  'grok-2-vision-1212',
  'grok-2-text',
  'grok-2-text-1212',
  'grok-2-image',
  'grok-2-image-1212',  
  'grok-2-20241212',
  'grok-2-vision-20241212',
  'grok-2-text-20241212',
  'grok-2-image-20241212',
];

for (const model of models) {
  try {
    const response = await fetch('https://api.x.ai/v1/chat/completions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${key}` },
      body: JSON.stringify({ model, messages: [{ role: 'user', content: 'Say ok' }], max_tokens: 5 })
    });
    const data = await response.json();
    if (response.ok) {
      console.log(`✅ ${model} => ${data.choices?.[0]?.message?.content || 'OK'}`);
    } else {
      const err = data.error || '';
      if (err.includes('Model not found')) {
        // skip
      } else if (err.includes('Incorrect API key')) {
        console.log(`🔑 ${model} => ${err.slice(0, 100)}`);
      } else {
        console.log(`❗ ${response.status} | ${model} => ${err.slice(0, 100)}`);
      }
    }
  } catch (e) {
    console.log(`ERR | ${model} => ${e.message}`);
  }
}
console.log('Done.');
