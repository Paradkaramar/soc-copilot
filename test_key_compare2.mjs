// The key works with xAI (auth passes). Let's find the correct model.
const key = 'lpH8Tv40PjFp1P60YORP98UOIi3uhVfak0Jeam1V53OlXg642dn1Yv7nTmPwWOPChj9nPwyOeVYEEiBU';

// Try xAI with different model formats
const models = [
  'grok-2',
  'grok-2-latest',
  'grok-2-20241212',
  'grok-2-1212',
  'grok-2-text',
  'grok-2-text-20241212',
  'grok-2-vision',
  'grok-2-vision-1212',
  'grok-2-vision-20241212',
  'grok-2-mini',
  'grok-2-mini-20241212',
  'grok-2-mini-latest',
  'grok-3',
  'grok-3-mini',
  'grok-3-latest',
  'grok-3-mini-latest',
  'grok-3-text',
  'grok-3-text-latest',
  'grok-3-vision',
  'grok-3-vision-latest',
  'grok-4',
  'grok-4-latest',
  'grok-4-mini',
  'grok-4-mini-latest',
  'grok-4-text',
  'grok-4-text-latest',
  'grok-4-vision',
  'grok-4-vision-latest',
  'grok-5',
  'grok-5-latest',
  'grok-5-mini',
  'grok-5-mini-latest',
  'grok-5-text',
  'grok-5-text-latest',
  'grok-5-vision',
  'grok-5-vision-latest',
  'grok-6',
  'grok-6-latest',
  'grok-6-mini',
  'grok-6-mini-latest',
  'grok-6-text',
  'grok-6-text-latest',
  'grok-6-vision',
  'grok-6-vision-latest',
  'grok-7',
  'grok-7-latest',
  'grok-7-mini',
  'grok-7-mini-latest',
  'grok-7-text',
  'grok-7-text-latest',
  'grok-7-vision',
  'grok-7-vision-latest',
  'grok-8',
  'grok-8-latest',
  'grok-8-mini',
  'grok-8-mini-latest',
  'grok-8-text',
  'grok-8-text-latest',
  'grok-8-vision',
  'grok-8-vision-latest',
  'grok-9',
  'grok-9-latest',
  'grok-9-mini',
  'grok-9-mini-latest',
  'grok-9-text',
  'grok-9-text-latest',
  'grok-9-vision',
  'grok-9-vision-latest',
  'grok-10',
  'grok-10-latest',
  'grok-10-mini',
  'grok-10-mini-latest',
  'grok-10-text',
  'grok-10-text-latest',
  'grok-10-vision',
  'grok-10-vision-latest',
];

for (const model of models) {
  try {
    const response = await fetch('https://api.x.ai/v1/chat/completions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${key}` },
      body: JSON.stringify({ model, messages: [{ role: 'user', content: 'Say ok' }], max_tokens: 5 })
    });
    const data = await response.text();
    if (response.ok) {
      console.log(`✅ ${model} => ${data.slice(0, 200)}`);
      break;
    } else {
      const json = JSON.parse(data);
      if (json.error && json.error.includes('Model not found')) continue;
      console.log(`❗ ${response.status} | ${model} => ${data.slice(0, 200)}`);
    }
  } catch (e) {
    console.log(`ERR | ${model} => ${e.message}`);
  }
}

console.log('\nDone searching.');
