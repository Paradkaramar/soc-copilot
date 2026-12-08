// Test xAI key with xai- prefix
const key = process.env.XAI_API_KEY || '';

// Test xAI chat completion
const response = await fetch('https://api.x.ai/v1/chat/completions', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'Authorization': `Bearer ${key}`
  },
  body: JSON.stringify({
    model: 'grok-2-latest',
    messages: [{ role: 'user', content: 'Say "XAI_GROK_WORKS" in JSON format like {"status":"XAI_GROK_WORKS"}' }],
    temperature: 0.1,
    response_format: { type: 'json_object' }
  })
});

const data = await response.json();
console.log('Status:', response.status);
if (response.ok) {
  console.log('✅ xAI Grok API works!');
  console.log('Response:', data.choices?.[0]?.message?.content || JSON.stringify(data, null, 2));
} else {
  console.log('Error:', JSON.stringify(data, null, 2));
}
