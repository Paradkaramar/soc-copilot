// Fetch the HTML report and check Section 2 (IOCs)
const BASE = 'http://localhost:3000';

for (const id of ['INC-2026-8841', 'INC-2026-2124', 'INC-2026-4559']) {
  const r = await fetch(`${BASE}/api/reports/${id}/download`);
  const html = await r.text();
  console.log(`=== ${id} (status ${r.status}) ===`);
  // Extract section 2
  const sectionMatch = html.match(/2\. Threat Intelligence Indicators[\s\S]*?<div class="section-title">3\./);
  if (sectionMatch) {
    const sec = sectionMatch[0];
    // Count table rows
    const rows = (sec.match(/<tr>/g) || []).length;
    const hasNoIocs = sec.includes('No IOCs') || (rows <= 1);
    console.log(`Section 2 table rows: ${rows}, Empty: ${hasNoIocs}`);
    console.log(sec.slice(0, 400));
  } else {
    console.log('Section 2 not found. First 300 chars:');
    console.log(html.slice(0, 300));
  }
  console.log('');
}

