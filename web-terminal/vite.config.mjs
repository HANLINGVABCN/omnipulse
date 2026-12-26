import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCOPE = '.op-ssh-wb';

function splitSelectors(raw) {
  const out = [];
  let cur = '';
  let depth = 0;
  let quote = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote) {
      cur += ch;
      if (ch === quote && raw[i - 1] !== '\\') quote = '';
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '(' || ch === '[') depth++;
    else if (ch === ')' || ch === ']') depth = Math.max(0, depth - 1);
    if (ch === ',' && depth === 0) {
      if (cur.trim()) out.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

function scopeOneSelector(sel) {
  const s = sel.trim();
  if (!s) return s;
  if (s.startsWith(SCOPE)) return s;
  if (s === ':root' || s === 'html' || s === 'body' || s === '#root') return SCOPE;
  if (s.startsWith('[data-resolved-mode=')) {
    const m = s.match(/^(\[data-resolved-mode=[^\]]+\])\s*(.*)$/);
    if (m) {
      const rest = (m[2] || '').trim();
      if (!rest) return `${m[1]} ${SCOPE}`;
      if (rest.startsWith(SCOPE)) return s;
      return `${m[1]} ${SCOPE} ${rest}`;
    }
  }
  if (s.startsWith('html.') || s.startsWith('html[') || s.startsWith('body.') || s.startsWith('body[')) {
    return s.replace(/^(?:html|body)/, SCOPE);
  }
  if (s.startsWith('::')) return `${SCOPE} ${s}`;
  return `${SCOPE} ${s}`;
}

function scopeWorkbenchCSS() {
  return {
    postcssPlugin: 'omnipulse-scope-ssh-workbench',
    Rule(rule) {
      if (!rule.selector) return;
      const parent = rule.parent;
      if (parent && parent.type === 'atrule' && /keyframes$/i.test(parent.name)) return;
      const parts = splitSelectors(rule.selector);
      rule.selector = parts.map(scopeOneSelector).join(', ');
    },
  };
}
scopeWorkbenchCSS.postcss = true;

export default defineConfig({
  plugins: [react()],
  define: {
    'process.env.NODE_ENV': JSON.stringify('production'),
  },
  css: {
    postcss: {
      plugins: [scopeWorkbenchCSS()],
    },
  },
  build: {
    outDir: path.resolve(__dirname, '../internal/master/web/terminal'),
    emptyOutDir: true,
    cssCodeSplit: false,
    lib: {
      entry: path.resolve(__dirname, 'src/mount.jsx'),
      formats: ['es'],
      fileName: () => 'workbench.js',
    },
    rollupOptions: {
      output: {
        assetFileNames: (assetInfo) => {
          if (assetInfo.name && assetInfo.name.endsWith('.css')) return 'workbench.css';
          return 'assets/[name][extname]';
        },
      },
    },
  },
});
