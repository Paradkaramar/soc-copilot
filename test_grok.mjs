// Test that the Grok API key actually works end-to-end
const key = 'lpH8Tv40PjFp1P60YORP98UOIi3uhVfak0Jeam1V53OlXg642dn1Yv7nTmPwWOPChj9nPwyOeVYEEiBU';

const response = await fetch('https://api.groq.com/openai/v1/chat/completions', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'Authorization': `Bearer ${key}`
  },
  body: JSON.stringify({
    model: 'llama-3.3-70b-versatile',
    messages: [{ role: 'user', content: 'Say "GROK_API_IS_WORKING" in JSON format like {"status":"GROK_API_IS_WORKING"}' }],
    temperature: 0.1,
    response_format: { type: 'json_object' }
  })
});

const data = await response.json();
console.log('Status:', response.status);
console.log('Response:', JSON.stringify(data, null, 2));
