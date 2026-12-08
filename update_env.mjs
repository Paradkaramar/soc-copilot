import { readFileSync, writeFileSync } from 'fs';
const envPath = '.env';
let content = readFileSync(envPath, 'utf8');
content = content.replace(/^GROK_API_KEY=.*$/m, 'GROK_API_KEY="71b89980-0cc5-4aa9-b7c9-d3bd59985ea1"');
writeFileSync(envPath, content, 'utf8');
console.log('GROK_API_KEY updated successfully');
