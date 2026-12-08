// Test Fireworks AI - key was accepted (404 not 401)
const key = 'lpH8Tv40PjFp1P60YORP98UOIi3uhVfak0Jeam1V53OlXg642dn1Yv7nTmPwWOPChj9nPwyOeVYEEiBU';

const models = [
  'accounts/fireworks/models/llama-v3p3-70b-instruct',
  'accounts/fireworks/models/llama-v3p1-70b-instruct',
  'accounts/fireworks/models/mixtral-8x22b-instruct',
  'accounts/fireworks/models/llama-v3-70b-instruct',
  'accounts/fireworks/models/grok-1',
];

for (const model of models) {
  try {
    const response = await fetch('https://api.fireworks.ai/inference/v1/chat/completions', {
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
    try { body = JSON.stringify(await response.json()); } catch { body = await response.text(); }
    console.log(`${response.status} | ${model} => ${body.slice(0, 300)}`);
  } catch (e) {
    console.log(`ERR | ${model} => ${e.message}`);
  }
}
