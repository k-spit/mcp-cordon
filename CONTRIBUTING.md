# Contributing to `mcp-cordon`

Thanks for helping make Model Context Protocol servers safer by default!

Because `mcp-cordon` uses a **language-agnostic specification** (`spec/rules.v1.json` and `spec/corpus/`), adding a secret detector once protects every runtime (`packages/ts`, and upcoming Python/Go packages).

---

## 5-Minute Guide: Adding a New Secret Detector Rule

### Step 1: Add the rule to `spec/rules.v1.json`

Open `spec/rules.v1.json` and append a rule object to the `"rules"` array:

```json
{
  "id": "acme_api_key",
  "category": "saas",
  "description": "ACME platform API key",
  "pattern": "\\bacme_live_[A-Za-z0-9]{32}\\b",
  "flags": "g",
  "confidence": "high",
  "maskHint": "acme_api_key"
}
```

**Rule authoring checklist:**
- **ReDoS-safe only:** Never use nested quantifiers (such as `(a+)+`, `([a-z0-9]+)*`, or unbounded overlapping alternations). Always bound lengths (e.g. `{20,128}`).
- **Use `captureGroup: 1` for contextual rules** (such as key-value assignments or headers) so redaction preserves the surrounding key/header name and replaces only the secret value.
- **Add `minEntropy`** (e.g. `3.4`) on contextual rules that lack a unique provider prefix.
- **Use a descriptive `id`** in `snake_case` — this appears in `[REDACTED:<ruleId>]` and `ViolationEvent.ruleId`.

### Step 2: Add synthetic fixtures to `spec/corpus/`

Add **at least 2 fixtures** — one true positive and one false positive:

1. **`spec/corpus/true-positives.json`**: Add a **100% synthetic fake token** (use obvious markers like `TESTONLY` / `FAKE` / `Synth` conforming to your rule's length and charset — **never commit a real credential**!):

```json
{
  "id": "tp_acme_api_key",
  "description": "Synthetic ACME live API key",
  "expectedRules": ["acme_api_key"],
  "text": "ACME_KEY=acme_live_TESTONLYFakeAcmeKey0123456789abc"
}
```

2. **`spec/corpus/false-positives.json`**: Add a realistic non-secret snippet (placeholder, env var reference, public key variant, or similar prefix) that **must not match**:

```json
{
  "id": "fp_acme_env_var_and_placeholder",
  "description": "ACME env var lookup and repeated-x documentation placeholder",
  "text": "const key = process.env.ACME_API_KEY; // example: acme_live_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
}
```

### Step 3: Verify locally

Run typecheck, build, and the full test suite (which enforces **100% recall** on `true-positives.json`, **0% false positives** on `false-positives.json`, and checks that every rule in `spec/rules.v1.json` has corpus coverage):

```bash
npm install
npm run typecheck
npm run build
npm test
```

You can also check performance impact with:

```bash
npm run bench
```

### Step 4: Open a Pull Request

Keep commits focused with imperative messages (e.g., `Add ACME API key detector rule and fixtures`). All CI checks across Node 20, 22, and 24 must pass.
