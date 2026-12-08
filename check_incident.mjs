// Query the incidents to check pipeline results
const BASE = 'http://localhost:3000';
const r = await fetch(`${BASE}/api/incidents`);
const data = await r.json();
console.log(`Found ${data.length} incidents`);
for (const inc of data) {
  console.log('---');
  console.log(`id=${inc.id} status=${inc.status} riskScore=${inc.riskScore}`);
  console.log(`attackStory=${Array.isArray(inc.attackStory) ? inc.attackStory.length : typeof inc.attackStory}`);
  console.log(`predictions=${Array.isArray(inc.predictions) ? inc.predictions.length : typeof inc.predictions}`);
  console.log(`detectionRules=${Array.isArray(inc.detectionRules) ? inc.detectionRules.length : typeof inc.detectionRules}`);
  console.log(`mitreMappings=${Array.isArray(inc.mitreMappings) ? inc.mitreMappings.length : typeof inc.mitreMappings}`);
  console.log(`iocs=${inc.iocs?.length} triage=${inc.triageDetails?.severity}`);
  console.log(`hypotheses=${Array.isArray(inc.hypotheses) ? inc.hypotheses.length : typeof inc.hypotheses}`);
  console.log(`timeline=${Array.isArray(inc.timeline) ? inc.timeline.length : typeof inc.timeline}`);
}

