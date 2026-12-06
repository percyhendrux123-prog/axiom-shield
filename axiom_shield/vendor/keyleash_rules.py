"""Key Leash rule text, ported from keys/scan.js @ aa373bd (MIT)."""
RULES = (
    ('anthropic', 'Anthropic-style key', r'(?<![\w-])sk-ant-[\w-]{20,}', False),
    ('openrouter', 'OpenRouter-style key', r'(?<![\w-])sk-or-v1-[a-f0-9]{64}\b', False),
    ('openai', 'OpenAI-style key', r'(?<![\w-])sk-(?!ant-|or-)[\w-]{20,}', False),
    ('google', 'Google API-style key', r'(?<![\w-])AIza[\w-]{35}(?![\w-])', False),
    ('xai', 'xAI-style key', r'(?<![\w-])xai-[\w-]{20,}', False),
    ('github', 'GitHub-style token', r'(?<![\w-])(?:gh[pousr]_|github_pat_)[\w]{25,}', False),
    ('private_key', 'Private key marker', r'-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----', False),
    ('possible', 'Possible credential setting', r'''\b[\w.-]{0,120}(?:api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|password)["']?[ \t]*[:=][ \t]*["']?(?!(?:process\.env|import\.meta\.env|os\.environ)\b)([A-Za-z0-9][A-Za-z0-9+_/.@!%=-]{11,})''', True),
)
