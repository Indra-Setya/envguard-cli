#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { parseEnv, validateEnv, scanSecrets, diffEnvExample, generateExample } from "../src/index.js";

const C = {
  reset: "\x1b[0m",
  red: "\x1b[31m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  cyan: "\x1b[36m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
};

function printHelp() {
  console.log(`
${C.bold}${C.cyan}envguard${C.reset} — Zero-dependency .env Validator, Secret Scanner & Syncer

${C.bold}Usage:${C.reset}
  envguard check   [--env .env] [--schema env.schema.json] [--json]
  envguard scan    [--env .env] [--json]
  envguard diff    [--env .env] [--example .env.example]
  envguard gen     [--env .env] [--out .env.example]
`);
}

function getArg(args, flag, fallback) {
  const idx = args.indexOf(flag);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : fallback;
}

function readText(filePath) {
  const abs = path.resolve(filePath);
  if (!fs.existsSync(abs)) {
    console.error(`${C.red}Error:${C.reset} File not found: ${abs}`);
    process.exit(2);
  }
  return fs.readFileSync(abs, "utf8");
}

const args = process.argv.slice(2);
const cmd = args[0];
const asJson = args.includes("--json");

if (!cmd || cmd === "-h" || cmd === "--help") {
  printHelp();
  process.exit(0);
}

const envFile = getArg(args, "--env", ".env");

if (cmd === "check") {
  const schemaFile = getArg(args, "--schema", "env.schema.json");
  const env = parseEnv(readText(envFile));
  const schema = JSON.parse(readText(schemaFile));
  const res = validateEnv(env, schema);

  if (asJson) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    if (res.valid) {
      console.log(`${C.green}✓ ${envFile} passed schema validation (${Object.keys(env).length} keys).${C.reset}`);
    } else {
      console.log(`${C.red}✗ ${envFile} failed validation with ${res.errors.length} error(s):${C.reset}`);
      for (const e of res.errors) console.log(`  ${C.red}• [${e.code}]${C.reset} ${e.message}`);
    }
    for (const w of res.warnings) console.log(`  ${C.yellow}! [${w.code}]${C.reset} ${w.message}`);
  }
  process.exit(res.valid ? 0 : 1);
}

if (cmd === "scan") {
  const env = parseEnv(readText(envFile));
  const findings = scanSecrets(env);
  if (asJson) {
    console.log(JSON.stringify({ file: envFile, findings }, null, 2));
  } else if (findings.length === 0) {
    console.log(`${C.green}✓ No high-risk hardcoded secrets detected in ${envFile}.${C.reset}`);
  } else {
    console.log(`${C.red}✗ Detected ${findings.length} potential secret(s) in ${envFile}:${C.reset}`);
    for (const f of findings) {
      console.log(`  ${C.red}• [${f.severity.toUpperCase()}] ${f.rule}${C.reset} at ${f.key} (line ${f.line}) → ${C.dim}${f.preview}${C.reset}`);
    }
  }
  process.exit(findings.length === 0 ? 0 : 1);
}

if (cmd === "diff") {
  const exFile = getArg(args, "--example", ".env.example");
  const res = diffEnvExample(parseEnv(readText(envFile)), parseEnv(readText(exFile)));
  if (asJson) {
    console.log(JSON.stringify(res, null, 2));
  } else if (res.synced) {
    console.log(`${C.green}✓ ${envFile} and ${exFile} are completely in sync.${C.reset}`);
  } else {
    if (res.missingInEnv.length) {
      console.log(`${C.red}Missing in ${envFile}:${C.reset} ${res.missingInEnv.join(", ")}`);
    }
    if (res.missingInExample.length) {
      console.log(`${C.yellow}Missing in ${exFile}:${C.reset} ${res.missingInExample.join(", ")}`);
    }
  }
  process.exit(res.missingInEnv.length === 0 ? 0 : 1);
}

if (cmd === "gen") {
  const outFile = getArg(args, "--out", ".env.example");
  const generated = generateExample(parseEnv(readText(envFile)));
  fs.writeFileSync(path.resolve(outFile), generated, "utf8");
  console.log(`${C.green}✓ Generated sanitized template at ${outFile}${C.reset}`);
  process.exit(0);
}

console.error(`${C.red}Unknown command:${C.reset} ${cmd}`);
printHelp();
process.exit(2);
