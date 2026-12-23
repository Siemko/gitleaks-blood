// Writes the original's tests as Blood tests: every text they read, and what comes out.
// bun compare/envspec/tests.ts ORIGINAL > envspec/upstream_tests.blood
import { execFileSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';

const original = process.argv[2]!;
const copy = mkdtempSync(`${tmpdir()}/envspec-`);
cpSync(original, copy, { recursive: true, verbatimSymlinks: true });
const log = `${copy}/log`;
writeFileSync(log, '');
const index = readFileSync(`${copy}/src/index.ts`, 'utf8');
writeFileSync(`${copy}/src/index.ts`, `import { appendFileSync } from 'node:fs';\nimport { expect as state } from 'vitest';\n${index.replace(
  'export function parseEnvSpecDotEnvFile(source: string): ParsedEnvSpecFile {',
  `$&\n  appendFileSync('${log}', JSON.stringify([state.getState().testPath, state.getState().currentTestName, source]) + '\\n');`,
)}`);
execFileSync('bunx', ['vitest', '--run', '--no-file-parallelism'], { cwd: copy, stdio: ['ignore', 'ignore', 'inherit'] });

const { parseEnvSpecDotEnvFile, ParsedEnvSpecStaticValue } = await import(`${original}/src/index.ts`);
const { simpleResolver } = await import(`${original}/src/simple-resolver.ts`);
const show = (v: any): string => {
  if (v === undefined) return 'undefined';
  if (Array.isArray(v)) return `[${v.map(show).join(', ')}]`;
  if (typeof v === 'object') return `{${Object.entries(v).map(([k, x]) => `${k}: ${show(x)}`).join(', ')}}`;
  return typeof v === 'string' ? JSON.stringify(v) : String(v);
};
const simple = (v: any) => {
  if (!v) return '-';
  try {
    if (v instanceof ParsedEnvSpecStaticValue) return show(v.value);
    if ('simplifiedValue' in v) return show(v.simplifiedValue);
    return 'simplifiedArgs' in v ? `${v.name}${show(v.simplifiedArgs)}` : `()${show(v.simplifiedValues)}`;
  } catch { return 'mixed'; }
};
function summary(text: string) {
  let f: any;
  try { f = parseEnvSpecDotEnvFile(text); } catch (e: any) { return `${e.location.start.offset} ${e.location.end.offset} ${e.message}`; }
  const decorators = (list: any[]) => list.map((d) => `\n  ${d.toString()} ${d.hasInvalidName} ${simple(d.value)} ${show(d.strayText)}`).join('');
  let resolved: any = {};
  try { resolved = simpleResolver(f, { env: {} }); } catch { /* not for this one */ }
  return `${f.contents.length} ${f.headerBlocks.length} ${f.orphanCommentBlocks.length}${decorators(f.decoratorsArray)}${f.configItems.map((i: any) => {
    const at = i.data.value?.data._location;
    return `\n${i.key} ${simple(i.value)} ${show(resolved[i.key])} ${show(i.description)} ${at ? `${at.start.offset} ${at.end.offset}` : '-'}${decorators(i.decoratorsArray)}`;
  }).join('')}${f.toString() === text ? '\nsame' : ''}`;
}
const quote = (s: string) => `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\$/g, '$$$$').replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\t/g, '\\t')}"`;

const tests = new Map<string, string[]>();
for (const line of readFileSync(log, 'utf8').trim().split('\n')) {
  const [path, name, source] = JSON.parse(line);
  // These are in tests.blood, with what they change.
  if (name.startsWith('update helpers')) continue;
  const title = `${path.replace(/.*\/|\.test\.ts/g, '')}: ${name}`.replaceAll(' > ', ', ').replace(/\x1b\[\d+m/g, '').replace(/[\n\r\t]/g, ' ');
  tests.set(title, [...(tests.get(title) ?? []), source]);
}
console.log('/// The tests of the original, made by `compare/envspec/tests.ts`. Don\'t change this by hand.\nnamespace envspec\n');
for (const [name, sources] of tests) {
  console.log(`test ${quote(name).replaceAll('$$', '$')} {`);
  console.log('    provide { std.sys.Host } {');
  for (const s of new Set(sources)) console.log(`        reads(${quote(s)}, ${quote(summary(s))})`);
  console.log('    }\n}\n');
}
console.error(`${tests.size} tests, ${[...tests.values()].flat().length} texts`);
