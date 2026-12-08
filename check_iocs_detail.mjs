// Inspect the IOC structure for incidents
const BASE = 'http://localhost:3000';
const r = await fetch(`${BASE}/api/incidents`);
const data = await r.json();
console.log(`Found ${data.length} incidents`);
for (const inc of data) {
  console.log('---');
  console.log(`id=${inc.id} iocs=${inc.iocs?.length}`);
  if (inc.iocs && inc.iocs.length > 0) {
    console.log(JSON.stringify(inc.iocs[0], null, 2));
  }
}

