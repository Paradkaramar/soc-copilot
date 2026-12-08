// Test xAI models with full error details
const key = 'lpH8Tv40PjFp1P60YORP98UOIi3uhVfak0Jeam1V53OlXg642dn1Yv7nTmPwWOPChj9nPwyOeVYEEiBU';

const models = [
  'grok-2-latest',
  'grok-2',
  'grok-2-1212',
  'grok-beta',
  'grok-1',
  'grok-2-mini',
  'grok-2-vision',
  'grok-2-vision-1212',
  'grok-2-image',
  'grok-2-text',
  'grok-2-text-1212',
];

for (const model of models) {
  try {
    const response = await fetch('https://api.x.ai/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${key}`
      },
      body: JSON.stringify({
        model: model,
        messages: [{ role: 'user', content: 'Say "ok"' }],
        max_tokens: 10,
      })
    });
    let body = '';
    try { 
      const json = await response.json();
      body = JSON.stringify(json);
    } catch { 
      body = await response.text(); 
    }
    console.log(`${response.status} | ${model} => ${body.slice(0, 300)}`);
  } catch (e) {
    console.log(`ERR | ${model} => ${e.message}`);
  }
}
