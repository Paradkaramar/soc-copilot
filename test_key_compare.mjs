// Compare old vs new key format
const oldKey = process.env.GROQ_API_KEY || '';
const newKey = process.env.XAI_API_KEY || '';

console.log('Old key prefix:', oldKey.slice(0, 4));
console.log('Old key length:', oldKey.length);
console.log('New key prefix:', newKey.slice(0, 4));
console.log('New key length:', newKey.length);

// Test old key against Groq
console.log('\n=== Old key on Groq ===');
let r = await fetch('https://api.groq.com/openai/v1/chat/completions', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${oldKey}` },
  body: JSON.stringify({ model: 'llama-3.3-70b-versatile', messages: [{ role: 'user', content: 'hi' }], max_tokens: 5 })
});
let body = await r.text();
console.log(r.status, body.slice(0, 200));

// Test new key on Groq  
console.log('\n=== New key on Groq ===');
r = await fetch('https://api.groq.com/openai/v1/chat/completions', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${newKey}` },
  body: JSON.stringify({ model: 'llama-3.3-70b-versatile', messages: [{ role: 'user', content: 'hi' }], max_tokens: 5 })
});
body = await r.text();
console.log(r.status, body.slice(0, 200));
