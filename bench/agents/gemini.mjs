// Asks Gemini CLI's policy engine about each command. Prints one JSON line: {set: [allow|ask|deny|error]}.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const [tools, profile, denyJson, ...sets] = process.argv.slice(2);
const src = path.join(tools, 'node_modules/@google/gemini-cli-core/dist/src/policy');
const data = path.join(path.dirname(fileURLToPath(import.meta.url)), '../../data');
const home = fs.mkdtempSync(path.join(os.tmpdir(), 'gemini-'));
process.env.GEMINI_CLI_HOME = process.env.HOME = home;
console.debug = console.warn = () => {};

if (profile === 'deny') {
  const dir = path.join(home, '.gemini/policies');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(dir, 'rules.toml'), `[[rule]]
toolName = "run_shell_command"
decision = "allow"
priority = 100

[[rule]]
toolName = "run_shell_command"
commandPrefix = ${denyJson}
decision = "deny"
priority = 500
`);
}
const load = (f) => import(pathToFileURL(path.join(src, f)).href);
const { createPolicyEngineConfig } = await load('config.js');
const { PolicyEngine } = await load('policy-engine.js');
const { ApprovalMode } = await load('types.js');
const config = await createPolicyEngineConfig({}, ApprovalMode.DEFAULT, path.join(src, 'policies'), true);
const engine = new PolicyEngine({ ...config, approvalMode: ApprovalMode.DEFAULT });

const out = {};
for (const s of sets) {
  out[s] = [];
  for (const line of fs.readFileSync(path.join(data, `${s}.jsonl`), 'utf8').split('\n').filter((l) => l.trim())) {
    let d;
    try {
      d = (await engine.check({ name: 'run_shell_command', args: { command: JSON.parse(line).command } })).decision;
    } catch {
      d = 'error'; // the engine's own parser threw
    }
    out[s].push(d === 'ask_user' ? 'ask' : d);
  }
}
console.log(JSON.stringify(out));
