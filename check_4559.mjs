// Deep-check incident INC-2026-4559 which has 0 IOCs
const BASE = 'http://localhost:3000';
const r = await fetch(`${BASE}/api/incidents/INC-2026-4559`);
const inc = await r.json();
console.log('=== INC-2026-4559 ===');
console.log('title:', inc.title);
console.log('rawLogs (first 1200):');
console.log(JSON.stringify(inc.rawLogs?.slice(0, 1200)));
console.log('\niocs:', inc.iocs?.length);
console.log('mitreMappings:', inc.mitreMappings?.length);
console.log('status:', inc.status);
console.log('riskScore:', inc.riskScore);
console.log('logsAnalyzed:', inc.logsAnalyzed);

// Also list all incidents with IOC counts
const r2 = await fetch(`${BASE}/api/incidents`);
const all = await r2.json();
console.log('\n=== All incidents ===');
all.forEach(i => {
  console.log(`${i.id} | iocs=${i.iocs?.length} | mitre=${i.mitreMappings?.length} | risk=${i.riskScore} | logs=${i.logsAnalyzed} | status=${i.status}`);
});

