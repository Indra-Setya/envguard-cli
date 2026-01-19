/**
 * Parses a .env file string into key-value entries with line numbers.
 * Supports double/single quotes, inline comments, multiline escapes, and export prefixes.
 */
export function parseEnv(content) {
  const entries = {};
  const lines = content.replace(/\r\n/g, "\n").split("\n");

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].trim();
    if (!raw || raw.startsWith("#")) continue;

    const cleaned = raw.startsWith("export ") ? raw.slice(7).trim() : raw;
    const eqIdx = cleaned.indexOf("=");
    if (eqIdx === -1) continue;

    const key = cleaned.slice(0, eqIdx).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;

    let val = cleaned.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      const quote = val[0];
      val = val.slice(1, -1);
      if (quote === '"') {
        val = val.replace(/\\n/g, "\n").replace(/\\r/g, "\r").replace(/\\t/g, "\t").replace(/\\"/g, '"');
      }
    } else {
      const commentIdx = val.indexOf(" #");
      if (commentIdx !== -1) val = val.slice(0, commentIdx).trim();
    }

    entries[key] = { value: val, line: i + 1 };
  }
  return entries;
}

const TYPE_VALIDATORS = {
  string: () => true,
  number: (v) => v !== "" && !Number.isNaN(Number(v)),
  integer: (v) => /^-?\d+$/.test(v),
  port: (v) => /^\d+$/.test(v) && Number(v) >= 1 && Number(v) <= 65535,
  boolean: (v) => ["true", "false", "1", "0", "yes", "no"].includes(v.toLowerCase()),
  url: (v) => {
    try {
      const u = new URL(v);
      return Boolean(u.protocol && u.host);
    } catch {
      return false;
    }
  },
  email: (v) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v),
  json: (v) => {
    try {
      JSON.parse(v);
      return true;
    } catch {
      return false;
    }
  },
};

/**
 * Validates parsed env entries against a JSON schema definition.
 */
export function validateEnv(envEntries, schema) {
  const errors = [];
  const warnings = [];

  for (const [key, rule] of Object.entries(schema)) {
    const entry = envEntries[key];
    const hasVal = entry !== undefined && entry.value !== "";

    if (rule.required && !hasVal) {
      errors.push({ key, code: "MISSING_REQUIRED", message: `Missing required variable "${key}"` });
      continue;
    }
    if (!hasVal) continue;

    const val = entry.value;
    if (rule.type && TYPE_VALIDATORS[rule.type] && !TYPE_VALIDATORS[rule.type](val)) {
      errors.push({
        key,
        line: entry.line,
        code: "INVALID_TYPE",
        message: `"${key}" (line ${entry.line}) expected type "${rule.type}", got "${val}"`,
      });
    }
    if (Array.isArray(rule.enum) && !rule.enum.includes(val)) {
      errors.push({
        key,
        line: entry.line,
        code: "INVALID_ENUM",
        message: `"${key}" must be one of [${rule.enum.join(", ")}], got "${val}"`,
      });
    }
    if (typeof rule.minLength === "number" && val.length < rule.minLength) {
      errors.push({
        key,
        line: entry.line,
        code: "TOO_SHORT",
        message: `"${key}" must be at least ${rule.minLength} characters`,
      });
    }
    if (rule.pattern && !new RegExp(rule.pattern).test(val)) {
      errors.push({
        key,
        line: entry.line,
        code: "PATTERN_MISMATCH",
        message: `"${key}" does not match pattern /${rule.pattern}/`,
      });
    }
  }

  for (const key of Object.keys(envEntries)) {
    if (!(key in schema)) {
      warnings.push({ key, line: envEntries[key].line, code: "UNKNOWN_KEY", message: `Undeclared variable "${key}"` });
    }
  }

  return { valid: errors.length === 0, errors, warnings };
}

const SECRET_RULES = [
  { id: "AWS_ACCESS_KEY", regex: /\bAKIA[0-9A-Z]{16}\b/, severity: "high" },
  { id: "GITHUB_TOKEN", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/, severity: "high" },
  { id: "STRIPE_LIVE_KEY", regex: /\bsk_live_[0-9a-zA-Z]{24,}\b/, severity: "high" },
  { id: "OPENAI_KEY", regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/, severity: "high" },
  { id: "PRIVATE_KEY_HEADER", regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, severity: "critical" },
  { id: "JWT_TOKEN", regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, severity: "medium" },
  { id: "DB_URL_WITH_PASSWORD", regex: /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s]+:[^@\s]{4,}@/i, severity: "medium" },
];

/**
 * Scans env entries (or raw text) for leaked credentials & high-risk secrets.
 */
export function scanSecrets(envEntries) {
  const findings = [];
  for (const [key, { value, line }] of Object.entries(envEntries)) {
    if (!value || /^(changeme|example|your_|placeholder|xxx|<.*>)$/i.test(value.trim())) continue;
    for (const rule of SECRET_RULES) {
      if (rule.regex.test(value)) {
        findings.push({
          key,
          line,
          rule: rule.id,
          severity: rule.severity,
          preview: value.length > 12 ? `${value.slice(0, 6)}...${value.slice(-4)}` : "***",
        });
      }
    }
  }
  return findings;
}

/**
 * Compares .env against .env.example and reports missing/extra keys.
 */
export function diffEnvExample(envEntries, exampleEntries) {
  const envKeys = new Set(Object.keys(envEntries));
  const exKeys = new Set(Object.keys(exampleEntries));
  return {
    missingInEnv: [...exKeys].filter((k) => !envKeys.has(k)),
    missingInExample: [...envKeys].filter((k) => !exKeys.has(k)),
    synced: [...exKeys].every((k) => envKeys.has(k)) && [...envKeys].every((k) => exKeys.has(k)),
  };
}

/**
 * Generates a sanitized .env.example template from an existing .env map.
 */
export function generateExample(envEntries) {
  const lines = ["# Generated by envguard-cli — fill in environment-specific values", ""];
  for (const [key, { value }] of Object.entries(envEntries)) {
    const isSensitive = /(secret|key|token|pass|pwd|auth|private|dsn)/i.test(key);
    const placeholder = isSensitive ? "" : value;
    lines.push(`${key}=${placeholder}`);
  }
  return lines.join("\n") + "\n";
}
