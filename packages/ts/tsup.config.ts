import { copyFileSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'tsup';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '../..');
const distDir = resolve(__dirname, 'dist');
const rulesPath = resolve(repoRoot, 'spec/rules.v1.json');
const rulesJson = JSON.parse(readFileSync(rulesPath, 'utf8'));
const injectionRulesPath = resolve(repoRoot, 'spec/injection-rules.v1.json');
const injectionRulesJson = JSON.parse(readFileSync(injectionRulesPath, 'utf8'));
const pkgJson = JSON.parse(
  readFileSync(resolve(__dirname, 'package.json'), 'utf8')
) as { version: string };

rmSync(distDir, { recursive: true, force: true });

export default defineConfig([
  {
    entry: { index: 'src/index.ts' },
    format: ['esm', 'cjs'],
    dts: true,
    sourcemap: true,
    shims: true,
    clean: false,
    target: 'node20',
    platform: 'node',
    splitting: false,
    define: {
      __BUNDLED_RULES_V1__: JSON.stringify(rulesJson),
      __BUNDLED_INJECTION_RULES_V1__: JSON.stringify(injectionRulesJson),
    },
    onSuccess: async () => {
      mkdirSync(distDir, { recursive: true });
      copyFileSync(rulesPath, resolve(distDir, 'rules.v1.json'));
      copyFileSync(injectionRulesPath, resolve(distDir, 'injection-rules.v1.json'));
      copyFileSync(resolve(repoRoot, 'README.md'), resolve(__dirname, 'README.md'));
      copyFileSync(resolve(repoRoot, 'LICENSE'), resolve(__dirname, 'LICENSE'));
    },
  },
  {
    entry: { cli: 'src/cli.ts' },
    format: ['esm'],
    dts: false,
    sourcemap: true,
    clean: false,
    target: 'node20',
    platform: 'node',
    splitting: false,
    banner: {
      js: '#!/usr/bin/env node',
    },
    define: {
      __BUNDLED_RULES_V1__: JSON.stringify(rulesJson),
      __BUNDLED_INJECTION_RULES_V1__: JSON.stringify(injectionRulesJson),
      __MCP_CORDON_VERSION__: JSON.stringify(pkgJson.version),
    },
  },
]);
