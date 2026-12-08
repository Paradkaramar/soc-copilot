// Test xAI - check available models and full error details
const key = 'lpH8Tv40PjFp1P60YORP98UOIi3uhVfak0Jeam1V53OlXg642dn1Yv7nTmPwWOPChj9nPwyOeVYEEiBU';

// List models
console.log('=== Listing xAI models ===');
const listResp = await fetch('https://api.x.ai/v1/models', {
  headers: { 'Authorization': `Bearer ${key}` }
});
const listData = await listResp.json();
console.log('Status:', listResp.status);
console.log(JSON.stringify(listData, null, 2));
