import { spawn } from 'child_process';

// Start the server in background, redirect output to a log file
const child = spawn('npx', ['tsx', 'server.ts'], {
  cwd: process.cwd(),
  shell: true,
  detached: true,
  stdio: 'ignore',
});

child.unref();
console.log('Server starting (PID ' + child.pid + ')...');

// Wait and check health
setTimeout(async () => {
  try {
    const r = await fetch('http://localhost:3000/api/health');
    const data = await r.json();
    console.log('Server is UP:', JSON.stringify(data));
  } catch (e) {
    console.log('Server not responding yet:', e.message);
  }
}, 10000);

