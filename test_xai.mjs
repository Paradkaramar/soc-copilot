// Test xAI (Grok) API endpoint
const key = 'lpH8Tv40PjFp1P60YORP98UOIi3uhVfak0Jeam1V53OlXg642dn1Yv7nTmPwWOPChj9nPwyOeVYEEiBU';

// Test 1: Groq endpoint
console.log('=== Test 1: Groq API (api.groq.com) ===');
let response = await fetch('https://api.groq.com/openai/v1/chat/completions', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'Authorization': `Bearer ${key}`
  },
  body: JSON.stringify({
    model: 'llama-3.3-70b-versatile',
    messages: [{ role: 'user', content: 'Say "working"', }],
    temperature: 0.1,
  })
});
let data = await response.json();
console.log('Status:', response.status);
console.log('Error:', data.error?.message || 'None');

// Test 2: xAI endpoint
console.log('\n=== Test 2: xAI Grok API (api.x.ai) ===');
try {
  response = await fetch('https://api.x.ai/v1/chat/completions', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${key}`
    },
    body: JSON.stringify({
      model: 'grok-2-latest',
      messages: [{ role: 'user', content: 'Say "GROK_API_IS_WORKING"', }],
      temperature: 0.1,
    })
  });
  data = await response.json();
  console.log('Status:', response.status);
  console.log('Response:', JSON.stringify(data, null, 2));
} catch (e) {
  console.log('Error:', e.message);
}
