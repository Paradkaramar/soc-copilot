// Test xAI Grok with correct model names
const key = 'lpH8Tv40PjFp1P60YORP98UOIi3uhVfak0Jeam1V53OlXg642dn1Yv7nTmPwWOPChj9nPwyOeVYEEiBU';

const models = ['grok-2', 'grok-2-1212', 'grok-beta', 'grok-1', 'grok-2-latest', 'grok-2-mini', 'grok-2-vision'];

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
        messages: [{ role: 'user', content: 'Say "ok"', }],
        max_tokens: 10,
      })
    });
    const data = await response.json();
    if (response.ok) {
      console.log(`✅ Model "${model}" WORKS!`);
      console.log('Response:', JSON.stringify(data, null, 2));
      break;
    } else {
      console.log(`❌ Model "${model}": ${data.error?.code || data.error?.message || response.status}`);
    }
  } catch (e) {
    console.log(`❌ Model "${model}": ${e.message}`);
  }
}
