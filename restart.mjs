import { execSync, spawn } from 'child_process';

// Kill any process on port 3000
try {
  const out = execSync('netstat -ano | findstr :3000', { encoding: 'utf8' });
  const lines = out.split('\n').filter(l => l.includes('LISTENING'));
  for (const line of lines) {
    const parts = line.trim().split(/\s+/);
    const pid = parts[parts.length - 1];
    try {
      execSync(`taskkill /PID ${pid} /F`);
      console.log(`Killed PID ${pid} on port 3000`);
    } catch (e) {
      console.log(`Could not kill ${pid}: ${e.message}`);
    }
  }
} catch (e) {
  console.log('No process on port 3000');
}

// Start the server fresh
const server = spawn('npx', ['tsx', 'server.ts'], {
  cwd: process.cwd(),
  shell: true,
  detached: true,
  stdio: 'ignore',
});
server.unref();
console.log('Server restarted (PID ' + server.pid + ')');

