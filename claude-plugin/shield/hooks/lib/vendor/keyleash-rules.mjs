// Key Leash rule text, ported from keys/scan.js @ aa373bd (MIT).
export const RULES = [
  ['anthropic', 'Anthropic-style key', /(?<![\w-])sk-ant-[\w-]{20,}/g],
  ['openrouter', 'OpenRouter-style key', /(?<![\w-])sk-or-v1-[a-f0-9]{64}\b/g],
  ['openai', 'OpenAI-style key', /(?<![\w-])sk-(?!ant-|or-)[\w-]{20,}/g],
  ['google', 'Google API-style key', /(?<![\w-])AIza[\w-]{35}(?![\w-])/g],
  ['xai', 'xAI-style key', /(?<![\w-])xai-[\w-]{20,}/g],
  ['github', 'GitHub-style token', /(?<![\w-])(?:gh[pousr]_|github_pat_)[\w]{25,}/g],
  ['private_key', 'Private key marker', /-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----/g],
  ['possible', 'Possible credential setting', /\b[\w.-]{0,120}(?:api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|password)["']?[ \t]*[:=][ \t]*["']?(?!(?:process\.env|import\.meta\.env|os\.environ)\b)([A-Za-z0-9][A-Za-z0-9+_/.@!%=-]{11,})/gi],
]
