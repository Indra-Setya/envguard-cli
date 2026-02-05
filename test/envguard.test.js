import test from "node:test";
import assert from "node:assert/strict";
import { parseEnv, validateEnv, scanSecrets, diffEnvExample, generateExample } from "../src/index.js";

test("parseEnv handles quotes, comments, and export prefix", () => {
  const raw = `
# Database config
export APP_PORT=8080 # inline comment
APP_NAME="My App"
DB_URL='postgres://user:pass@localhost:5432/mydb'
`;
  const parsed = parseEnv(raw);
  assert.equal(parsed.APP_PORT.value, "8080");
  assert.equal(parsed.APP_NAME.value, "My App");
  assert.equal(parsed.DB_URL.value, "postgres://user:pass@localhost:5432/mydb");
});

test("validateEnv checks required, port, url, enum, and warns unknown keys", () => {
  const env = parseEnv("APP_ENV=production\nPORT=3000\nAPI_URL=https://api.example.com\nEXTRA=1\n");
  const schema = {
    APP_ENV: { required: true, enum: ["development", "staging", "production"] },
    PORT: { required: true, type: "port" },
    API_URL: { required: true, type: "url" },
    JWT_SECRET: { required: true, minLength: 16 },
  };
  const res = validateEnv(env, schema);
  assert.equal(res.valid, false);
  assert.equal(res.errors.length, 1);
  assert.equal(res.errors[0].code, "MISSING_REQUIRED");
  assert.equal(res.warnings.length, 1);
  assert.equal(res.warnings[0].key, "EXTRA");
});

test("scanSecrets detects AWS keys and DB URLs with credentials", () => {
  const env = parseEnv("AWS_KEY=AKIAIOSFODNN7EXAMPLE\nDB_URL=postgres://admin:supersecret@db.internal:5432/app\nSAFE=changeme\n");
  const findings = scanSecrets(env);
  assert.equal(findings.length, 2);
  assert.equal(findings[0].rule, "AWS_ACCESS_KEY");
  assert.equal(findings[1].rule, "DB_URL_WITH_PASSWORD");
});

test("diffEnvExample and generateExample sanitize sensitive keys", () => {
  const env = parseEnv("APP_NAME=Demo\nAPI_SECRET_KEY=s3cr3tvalue\nPORT=4000\n");
  const ex = parseEnv("APP_NAME=Demo\nREDIS_URL=\n");
  const diff = diffEnvExample(env, ex);
  assert.deepEqual(diff.missingInEnv, ["REDIS_URL"]);
  assert.deepEqual(diff.missingInExample, ["API_SECRET_KEY", "PORT"]);

  const tpl = generateExample(env);
  assert.match(tpl, /^APP_NAME=Demo$/m);
  assert.match(tpl, /^API_SECRET_KEY=$/m);
});
