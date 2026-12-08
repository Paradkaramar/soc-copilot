const r = await fetch('http://localhost:3000/api/health');
const data = await r.json();
console.log(JSON.stringify(data, null, 2));
