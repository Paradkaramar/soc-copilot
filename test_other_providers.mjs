// Identify which provider this API key belongs to
const key = 'lpH8Tv40PjFp1P60YORP98UOIi3uhVfak0Jeam1V53OlXg642dn1Yv7nTmPwWOPChj9nPwyOeVYEEiBU';

const providers = [
  { name: 'xAI (api.x.ai) - grok-3', url: 'https://api.x.ai/v1/chat/completions', model: 'grok-3' },
  { name: 'xAI (api.x.ai) - grok-3-mini', url: 'https://api.x.ai/v1/chat/completions', model: 'grok-3-mini' },
  { name: 'xAI (api.x.ai) - grok-4', url: 'https://api.x.ai/v1/chat/completions', model: 'grok-4' },
  { name: 'OpenRouter', url: 'https://openrouter.ai/api/v1/chat/completions', model: 'grok-2' },
  { name: 'OpenRouter (grok-3)', url: 'https://openrouter.ai/api/v1/chat/completions', model: 'x-ai/grok-3' },
  { name: 'Together', url: 'https://api.together.xyz/v1/chat/completions', model: 'meta-llama/Llama-3.3-70B-Instruct-Turbo' },
  { name: 'Fireworks', url: 'https://api.fireworks.ai/inference/v1/chat/completions', model: 'accounts/fireworks/models/llama-v3p3-70b-instruct' },
  { name: 'DeepSeek', url: 'https://api.deepseek.com/chat/completions', model: 'deepseek-chat' },
  { name: 'Mistral', url: 'https://api.mistral.ai/v1/chat/completions', model: 'mistral-small-latest' },
];

for (const p of providers) {
  try {
    const response = await fetch(p.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${key}`
      },
      body: JSON.stringify({
        model: p.model,
        messages: [{ role: 'user', content: 'Say "ok"' }],
        max_tokens: 10,
      })
    });
    let body = '';
    try { body = JSON.stringify(await response.json()); } catch { body = await response.text(); }
    console.log(`${response.status} | ${p.name} => ${body.slice(0, 200)}`);
  } catch (e) {
    console.log(`ERR | ${p.name} => ${e.message}`);
  }
}
