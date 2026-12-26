import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../..');
const webRoot = path.join(repoRoot, 'internal/master/web');
const jsRoot = path.join(webRoot, 'js');
const cssAppDir = path.join(webRoot, 'css/app');

const errors = [];

function walkFiles(dir, ext) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...walkFiles(full, ext));
    else if (ent.name.endsWith(ext)) out.push(full);
  }
  return out.sort();
}

// 1. Disallow manual ?v= cache-busting stamps in ESM imports (handled automatically by server importmap)
const manualVerRe = /(?:from\s+['"][^'"]+\.js\?v=|import\s*\(\s*['"][^'"]+\.js\?v=)/g;
for (const file of walkFiles(jsRoot, '.js')) {
  const rel = path.relative(repoRoot, file);
  const content = fs.readFileSync(file, 'utf8');
  const lines = content.split('\n');
  lines.forEach((line, idx) => {
    if (manualVerRe.test(line)) {
      errors.push(`${rel}:${idx + 1}: manual ?v= import query forbidden (use server importmap): ${line.trim()}`);
    }
    manualVerRe.lastIndex = 0;
  });

  // 2. High-risk DOM XSS guards inside innerHTML template literals
  const dangerousSinkRe = /\.innerHTML\s*[+]?=\s*`[^`]*\$\{[^}]*(?:location\.(?:href|search|hash|pathname)|document\.(?:URL|referrer)|(?:err|error|e)\.message\s*\})/g;
  let m;
  while ((m = dangerousSinkRe.exec(content)) !== null) {
    const lineNo = content.slice(0, m.index).split('\n').length;
    errors.push(`${rel}:${lineNo}: unescaped high-risk expression in innerHTML template (wrap with esc())`);
  }

  // 3. Disallow inline event handler attributes with unescaped dynamic values or javascript: URLs
  const jsProtoRe = /href\s*=\s*["']\s*javascript:/i;
  if (jsProtoRe.test(content)) {
    errors.push(`${rel}: forbidden javascript: href detected`);
  }
}

// 4. Verify modular CSS files exist and have balanced braces
const cssFiles = walkFiles(cssAppDir, '.css');
if (cssFiles.length === 0) {
  errors.push('internal/master/web/css/app/ contains no modular CSS files');
}
for (const file of cssFiles) {
  const rel = path.relative(repoRoot, file);
  const content = fs.readFileSync(file, 'utf8');
  const stripped = content.replace(/\/\*[\s\S]*?\*\//g, '').replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g, '');
  let depth = 0;
  for (const ch of stripped) {
    if (ch === '{') depth++;
    else if (ch === '}') depth--;
    if (depth < 0) break;
  }
  if (depth !== 0) {
    errors.push(`${rel}: unbalanced CSS braces (depth=${depth})`);
  }
}

if (errors.length > 0) {
  console.error('Frontend lint/security check failed:\n' + errors.map((e) => '  - ' + e).join('\n'));
  process.exit(1);
}

console.log(`Frontend lint/security check passed (${walkFiles(jsRoot, '.js').length} JS files, ${cssFiles.length} CSS modules).`);
