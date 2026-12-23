// Makes random files, reads them with the original and with ours, and reports every difference.
// bun compare/envspec/compare.ts ORIGINAL PROGRAM [COUNT] [SEED]
// ORIGINAL is a copy of varlock's packages/env-spec-parser with a built grammar.
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';

const [original, program, count = '20000', seed = '1'] = process.argv.slice(2);
const { parseEnvSpecDotEnvFile, envSpecUpdater, ParsedEnvSpecStaticValue } = await import(`${original}/src/index.ts`);
const { simpleResolver } = await import(`${original}/src/simple-resolver.ts`);

let state = Number(seed) * 7919 + 1;
const random = () => {
  state = (state + 0x6d2b79f5) | 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const below = (n: number) => Math.floor(random() * n);
const pick = <T>(list: T[]): T => list[below(list.length)];
const maybe = (chance: number, make: () => string) => (random() < chance ? make() : '');
const many = (most: number, make: () => string, between = '') => Array.from({ length: below(most + 1) }, make).join(between);

// every text in the original's tests that can be a file or a piece of one
const samples: string[] = [];
for (const name of readdirSync(`${original}/test`)) {
  const source = readFileSync(`${original}/test/${name}`, 'utf8');
  for (const m of source.matchAll(/'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"/g)) {
    try { samples.push(JSON.parse(`"${(m[1] ?? m[2]).replace(/\\'/g, "'").replace(/(?<!\\)"/g, '\\"')}"`)); } catch { /* not a plain text */ }
  }
  for (const m of source.matchAll(/outdent`([^`]*)`/g)) samples.push(m[1].replace(/^\s*\n/, '').replace(/^ +/gm, '').replaceAll('\\$', '$'));
}

const words = ['a', 'foo', 'BAR', 'x1', 'true', 'false', 'undefined', '1', '-2.5', '0.1', '1.10', '007', '1e3', '.5', '-0', '9007199254740991', '9007199254740992', '0.000001', '0.0000001',
  '0.1234567890123456', '123456789.12345678901', '3.141592653589793', '3.1415926535897931', '$FOO', '${FOO}', '${A.b:-x y}', '${A-}', '${BAR-1}', '$(cmd a)', '$(a $(b "c)") $FOO)', '\\$FOO', '#tag', '!#t', '/^a.*$/',
  'żółć', '😀', '\u00a0', '\ufeff', 'https://a.b/c?d=e', 'a@b.c', 'it\'s', 'q"q', '`', '\\', '\\n', '\\"', '*', '---', '===', '\r', '\u0301', '\u200d', '\x01', '\x7f', '\x85', '$', '$$A', '${', '$('];
const names = ['A', 'B', 'FOO', 'BAR', 'EMPTY', 'a.b-c', '_x', 'export', 'Z9'];
const blank = () => pick(['', '', '', ' ', ' ', '  ', '\t', ' \t ']);
const word = () => pick(words);
const quoted = (lines = false) => {
  const q = pick(['"', '\'', '`', ...(lines ? ['"""', '```'] : [])]);
  return q + many(4, () => pick([word(), ' ', word(), `\\${q}`, ...(lines ? ['\n', '\n# '] : [])])) + (random() < 0.95 ? q : '');
};
const gap = (inComment: boolean) => many(2, () => pick([' ', ' ', '\t', inComment ? '\n# ' : '\n', inComment ? '\n#   ' : '\n  ', inComment ? ' # note\n# ' : ' # note\n', inComment ? '\n# # X,\n# ' : '\n## X,\n']));
const value = (inComment: boolean, depth = 0): string => {
  const kind = below(depth > 3 ? 5 : 9);
  if (kind < 3) return word();
  if (kind < 5) return quoted();
  return pick([
    () => `${pick(['concat', 'ref', 'fallback', 'remap', 'fn', 'if1', 'concat'])}${list('(', inComment, depth + 1)}`,
    () => list('[', inComment, depth + 1), () => list('{', inComment, depth + 1),
  ])();
};
const list = (open: string, inComment: boolean, depth = 0): string => {
  const one = () => (open === '{' || random() < 0.2 ? `${pick(['k', 'key', 'pick', 'k_1'])}${maybe(0.1, blank)}=${maybe(0.1, blank)}` : '') + value(inComment, depth);
  return open + gap(inComment) + many(3, () => one() + gap(inComment), `,${gap(inComment)}`) + maybe(0.2, () => ',') + maybe(0.97, () => ({ '(': ')', '[': ']', '{': '}' }[open]!));
};
const decorator = () => `@${pick(['dec', 'required', 'type', 'import', 'sensitive', 'todo:', 'bad-name', 'b'])}${pick([() => '', () => '', () => `=${value(true)}`, () => `=${value(true)}`, () => list('(', true), () => ' stray text'])()}`;
const comment = () => `#${blank()}${pick([
  () => many(4, word, ' '), () => many(3, decorator, ' ') + maybe(0.2, () => ` # ${word()}`), () => `${pick(names)}${blank()}=${blank()}${value(false)}`, () => `export ${pick(names)}=${quoted(true)}`,
  () => pick(['---', '-- -', '=====', '#### hi', '***']) + many(2, word, ' '), decorator])()}`;
const item = () => `${maybe(0.1, () => `${blank()}export `)}${blank()}${pick(names)}${maybe(0.2, blank)}=${maybe(0.2, blank)}${pick([() => value(false), () => value(false), () => quoted(true), () => many(4, word, ' '), () => ''])()}${maybe(0.2, () => blank() + comment())}`;
const file = () => many(6, () => pick([item, item, comment, comment, blank, () => pick(samples)])(), '\n') + maybe(0.5, () => '\n');
const mangle = (text: string) => {
  for (let i = below(3); i > 0; i--) {
    const at = below(text.length + 1);
    text = text.slice(0, at) + pick(['', word(), pick(['"', '\'', '`', '(', ')', '[', ']', '{', '}', ',', '=', '#', '@', ' ', '\n', '\\', '$'])]) + text.slice(at + below(3));
  }
  return text;
};

// FILES is a file with paths, to read real files instead. Those are never printed.
const real = process.env.FILES ? readFileSync(process.env.FILES, 'utf8').trim().split('\n') : undefined;
const inputs: string[] = real ? real.map((path) => readFileSync(path, 'utf8').replace(/[\x1e\x1f]/g, '')) : [...samples];
while (!real && inputs.length < Number(count)) {
  let text = pick([file, file, () => pick(samples), () => mangle(file()), () => mangle(pick(samples)), () => `VAL=${pick(samples)}`, () => `${pick(samples)}\nVAL=`])();
  if (random() < 0.15) text = text.replaceAll('\n', () => (random() < 0.8 ? '\r\n' : '\n'));
  inputs.push(text.replace(/[\x1e\x1f]/g, '').toWellFormed());
}

const FIELD = '\x1f';
const place = (p: any) => `${p.offset}:${p.line}:${p.column}`;
const show = (v: any): string => {
  if (v === undefined) return 'U';
  if (v instanceof RegExp) return `R${v.source}/${v.flags}`;
  if (Array.isArray(v)) return `[${v.map(show).join(',')}]`;
  if (typeof v === 'object') return `{${Object.entries(v).map(([k, x]) => `${k}=${show(x)}`).join(',')}}`;
  return `${{ boolean: 'B', number: 'N', string: 'T' }[typeof v as 'string']}${v}`;
};
const bits = (v: any) => (typeof v === 'number' ? `N${new BigUint64Array(new Float64Array([v]).buffer)[0]}` : show(v));
const simple = (v: any) => {
  if (!v) return '-';
  try {
    if (v instanceof ParsedEnvSpecStaticValue) return show(v.value);
    if ('simplifiedValue' in v) return show(v.simplifiedValue);
    return show('simplifiedArgs' in v ? v.simplifiedArgs : v.simplifiedValues);
  } catch { return 'E'; }
};
function change(f: any) {
  const u = envSpecUpdater;
  u.setRootDecorator(f, 'new', '"x y"', { comment: 'why' });
  u.setRootDecorator(f, 'dec', 'fn(a, k=1)');
  u.setRootDecorator(f, 'import', './a, pick=[B]', { bareFnArgs: true });
  u.setItemDecorator(f, 'A', 'dec', 'true');
  u.setItemDecorator(f, 'A', 'other', 'true', { explicitTrue: true });
  u.setItemDecorator(f, 'FOO', 'required', 'false');
  u.injectFromStr(f, '# hi\nX=1\n', { location: 'after_header' });
  u.injectFromStr(f, 'Y=1', { location: 'items' });
  u.injectFromStr(f, '# hi', { location: 'start' });
  u.injectFromStr(f, 'Z=1', { location: 'end' });
  u.deleteItem(f, 'BAR');
}
function describe(text: string) {
  let f: any;
  try { f = parseEnvSpecDotEnvFile(text); } catch (e: any) {
    if (!e.location) return `${e.message}${FIELD}0:1:1${FIELD}0:1:1${FIELD}-`;
    return [e.message, place(e.location.start), place(e.location.end), e.found ?? '-'].join(FIELD);
  }
  const json = JSON.stringify(f);
  const out = [json, f.toString()];
  for (const d of f.decoratorsArray) out.push(`${d.toString()} ${d.hasInvalidName} ${d.value instanceof ParsedEnvSpecStaticValue ? bits(d.simplifiedValue) : '-'}`);
  out.push(`${f.headerBlocks.length} ${f.orphanCommentBlocks.length}`);
  for (const i of f.configItems) {
    out.push(i.description, String(i.decoratorsArray.length), simple(i.value));
    for (const d of i.decoratorsArray) out.push(simple(d.value));
  }
  for (const [k, v] of Object.entries(f.toSimpleObj())) out.push(`${k} ${bits(v)}`);
  if (!json.includes('exec')) {
    try { for (const [k, v] of Object.entries(simpleResolver(f, { env: { FOO: 'from env', EMPTY: '' } }))) out.push(`${k} ${show(v)}`); } catch { out.push('E'); }
  }
  try { change(f); out.push(f.toString()); } catch { out.push('E'); }
  return out.join(FIELD);
}

const path = `${tmpdir()}/envspec-cases-${process.pid}`;
writeFileSync(path, inputs.join('\x1e'));
const ours = execFileSync(program, [path], { maxBuffer: 2 ** 31 }).toString().split('\x1e');
let bad = 0; let errors = 0;
inputs.forEach((text, i) => {
  const want = describe(text);
  if (want.startsWith('Expected ')) errors += 1;
  if (want === ours[i]) return;
  bad += 1;
  if (real || bad > Number(process.env.SHOW ?? 5)) return;
  const [a, b] = [want.split(FIELD), (ours[i] ?? 'nothing').split(FIELD)];
  const at = a.findIndex((x, j) => x !== b[j]);
  const [x, y] = [a[at] ?? '', b[at] ?? 'nothing'];
  let from = 0;
  while (from < x.length && x[from] === y[from]) from += 1;
  from = Math.max(0, from - 60);
  console.log(`#${i} field ${at}: ${JSON.stringify(text)}\n  want ${JSON.stringify(x.slice(from, from + 200))}\n  got  ${JSON.stringify(y.slice(from, from + 200))}`);
});
console.log(`${inputs.length} files, ${errors} with mistakes, ${bad} differ`);
