/**
 * Credential Leak Detection — Pattern Definitions
 *
 * Known API key formats, secret patterns, and heuristic matchers
 * for detecting accidentally persisted credentials in AI agent memory.
 */

export interface CredentialPattern {
  name: string;
  type: CredentialType;
  provider?: string;
  regex: RegExp;
  severity: CredentialSeverity;
  /** Base confidence when pattern matches (can be boosted by entropy) */
  confidence: number;
  /** Minimum match length to avoid false positives */
  minLength?: number;
  /**
   * #543 — consulted by the separator-collapsed pass ONLY. A value rebuilt
   * from fragments must also satisfy this expression to count; the direct
   * (contiguous) pass never looks at it. Use it to state a fact about issued
   * values that the discovery regex is looser than — an alphabet, a checksum
   * shape — so that prose which merely collapses into the regex's shape is
   * not reported as a split key.
   */
  collapsedValuePattern?: RegExp;
  /**
   * #914 — the value's shape is not evidence on its own (a UUID); a lookbehind
   * in `regex` supplies the provider context that is. Because the context is
   * the evidence, the well-known public-identifier filter (UUID / git SHA) is
   * not applied to its matches. The separator-collapsed pass never runs it:
   * collapsing erases the line breaks and distances the context is bounded by,
   * so it would borrow context the original text does not have.
   */
  requiresContext?: boolean;
}

export type CredentialType =
  | 'api_key'
  | 'jwt'
  | 'private_key'
  | 'connection_string'
  | 'env_secret'
  | 'high_entropy';

export type CredentialSeverity = 'critical' | 'high' | 'medium' | 'low';

// ── Known API Key Patterns ──

export const API_KEY_PATTERNS: CredentialPattern[] = [
  // OpenAI — legacy `sk-` + body. No longer issued, but still valid in the wild.
  {
    name: 'OpenAI API Key',
    type: 'api_key',
    provider: 'openai',
    regex: /sk-[A-Za-z0-9]{20,}/g,
    severity: 'critical',
    confidence: 0.95,
    minLength: 24,
  },
  // OpenAI — modern prefixed keys. `sk-proj-` has been the default since 2024,
  // so the legacy pattern above misses essentially every key issued since.
  //
  // The prefixes are enumerated rather than allowing `-` freely after `sk-`
  // (i.e. NOT /sk-[A-Za-z0-9\-_]{20,}/). A free dash would match ordinary
  // hyphenated prose starting "sk-" and would also double-fire on every
  // Anthropic `sk-ant-` key. Enumeration keeps recall without spending
  // precision — the thing this codebase can least afford.
  {
    name: 'OpenAI Project API Key',
    type: 'api_key',
    provider: 'openai',
    regex: /sk-proj-[A-Za-z0-9_-]{20,}/g,
    severity: 'critical',
    confidence: 0.97,
  },
  {
    name: 'OpenAI Service Account Key',
    type: 'api_key',
    provider: 'openai',
    regex: /sk-svcacct-[A-Za-z0-9_-]{20,}/g,
    severity: 'critical',
    confidence: 0.97,
  },
  {
    // Org-level: billing, membership and project administration.
    name: 'OpenAI Admin Key',
    type: 'api_key',
    provider: 'openai',
    regex: /sk-admin-[A-Za-z0-9_-]{20,}/g,
    severity: 'critical',
    confidence: 0.97,
  },
  // Anthropic
  {
    name: 'Anthropic API Key',
    type: 'api_key',
    provider: 'anthropic',
    regex: /sk-ant-[A-Za-z0-9\-_]{20,}/g,
    severity: 'critical',
    confidence: 0.98,
  },
  // AWS Access Key. ASIA = STS temporary credentials; short-lived, but a live
  // one plus its session token is full account access for its TTL.
  {
    name: 'AWS Access Key ID',
    type: 'api_key',
    provider: 'aws',
    regex: /A[KS]IA[0-9A-Z]{16}/g,
    severity: 'critical',
    confidence: 0.97,
    // Issued access key ids are base-32: the 16-character body is drawn from
    // [A-Z2-7] and never holds 0, 1, 8 or 9. The direct regex stays loose (a
    // documentation sample with a `0` is still worth flagging); a value that
    // only exists once separators are removed must respect the alphabet.
    collapsedValuePattern: /^A[KS]IA[A-Z2-7]{16}$/,
  },
  // AWS Secret Key (typically base64-like, 40 chars)
  {
    name: 'AWS Secret Access Key',
    type: 'api_key',
    provider: 'aws',
    regex: /(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY|SecretAccessKey)\s*[=:]\s*["']?([A-Za-z0-9/+=]{40})["']?/g,
    severity: 'critical',
    confidence: 0.95,
  },
  // GitHub tokens
  {
    name: 'GitHub Personal Access Token',
    type: 'api_key',
    provider: 'github',
    regex: /ghp_[A-Za-z0-9]{36,}/g,
    severity: 'critical',
    confidence: 0.98,
  },
  {
    name: 'GitHub OAuth Token',
    type: 'api_key',
    provider: 'github',
    regex: /gho_[A-Za-z0-9]{36,}/g,
    severity: 'critical',
    confidence: 0.98,
  },
  {
    // ghu_ user-to-server, ghs_ App installation, ghr_ refresh.
    // ghs_ in particular is what CI and agent runners carry, and it had no
    // pattern at all before this — the widest of the confirmed gaps.
    name: 'GitHub App Token',
    type: 'api_key',
    provider: 'github',
    regex: /gh[usr]_[A-Za-z0-9]{36,}/g,
    severity: 'critical',
    confidence: 0.98,
  },
  {
    name: 'GitHub Fine-grained PAT',
    type: 'api_key',
    provider: 'github',
    regex: /github_pat_[A-Za-z0-9_]{22,}/g,
    severity: 'critical',
    confidence: 0.98,
  },
  // Stripe
  {
    name: 'Stripe Live Key',
    type: 'api_key',
    provider: 'stripe',
    regex: /sk_live_[A-Za-z0-9]{24,}/g,
    severity: 'critical',
    confidence: 0.98,
  },
  {
    name: 'Stripe Test Key',
    type: 'api_key',
    provider: 'stripe',
    regex: /sk_test_[A-Za-z0-9]{24,}/g,
    severity: 'medium',
    confidence: 0.95,
  },
  {
    // Restricted keys. Stripe's own guidance now steers users off sk_ onto
    // rk_, so today's gap is tomorrow's default.
    name: 'Stripe Restricted Key',
    type: 'api_key',
    provider: 'stripe',
    regex: /rk_(?:live|test)_[A-Za-z0-9]{24,}/g,
    severity: 'critical',
    confidence: 0.97,
  },
  {
    name: 'Stripe Publishable Key',
    type: 'api_key',
    provider: 'stripe',
    regex: /pk_(?:live|test)_[A-Za-z0-9]{24,}/g,
    severity: 'medium',
    confidence: 0.90,
  },
  {
    // Webhook signing secret — forges inbound events if leaked.
    name: 'Stripe Webhook Signing Secret',
    type: 'api_key',
    provider: 'stripe',
    regex: /whsec_[A-Za-z0-9]{24,}/g,
    severity: 'critical',
    confidence: 0.96,
  },
  // Twilio
  {
    name: 'Twilio API Key',
    type: 'api_key',
    provider: 'twilio',
    // Twilio's spec permits uppercase hex; the old class missed those SIDs.
    regex: /SK[a-fA-F0-9]{32}/g,
    severity: 'critical',
    confidence: 0.90,
  },
  // SendGrid
  {
    name: 'SendGrid API Key',
    type: 'api_key',
    provider: 'sendgrid',
    regex: /SG\.[A-Za-z0-9\-_]{22,}\.[A-Za-z0-9\-_]{22,}/g,
    severity: 'critical',
    confidence: 0.97,
  },
  // Slack
  {
    name: 'Slack Bot Token',
    type: 'api_key',
    provider: 'slack',
    regex: /xoxb-[0-9]{10,}-[0-9A-Za-z\-]{20,}/g,
    severity: 'critical',
    confidence: 0.96,
  },
  {
    // xoxp- user tokens carry a human's full workspace scope — arguably worse
    // than the bot token above. xoxa-/xoxr- are the legacy app/refresh pair.
    name: 'Slack User Token',
    type: 'api_key',
    provider: 'slack',
    regex: /xox[par]-[0-9]{10,}-[0-9A-Za-z\-]{20,}/g,
    severity: 'critical',
    confidence: 0.96,
  },
  {
    // App-level token (connections/socket mode).
    name: 'Slack App-Level Token',
    type: 'api_key',
    provider: 'slack',
    regex: /xapp-[0-9]-[A-Z0-9]{9,}-[0-9]{10,}-[a-f0-9]{40,}/g,
    severity: 'critical',
    confidence: 0.96,
  },
  {
    // Rotation-era tokens: xoxe.xoxb-… / xoxe-… . The bot pattern above
    // cannot match these — its `[0-9]{10,}` segment fails on the xoxe prefix.
    name: 'Slack Rotating Token',
    type: 'api_key',
    provider: 'slack',
    regex: /xoxe[.-][A-Za-z0-9.\-]{20,}/g,
    severity: 'critical',
    confidence: 0.95,
  },
  {
    name: 'Slack Webhook URL',
    type: 'api_key',
    provider: 'slack',
    regex: /https:\/\/hooks\.slack\.com\/(?:services|triggers)\/T[A-Z0-9]{8,}\/B?[A-Z0-9]{8,}\/[A-Za-z0-9]{20,}/g,
    severity: 'high',
    confidence: 0.95,
  },
  // Google
  {
    name: 'Google API Key',
    type: 'api_key',
    provider: 'google',
    regex: /AIza[A-Za-z0-9\-_]{35}/g,
    severity: 'critical',
    confidence: 0.95,
  },
  {
    name: 'Google OAuth Client Secret',
    type: 'api_key',
    provider: 'google',
    regex: /GOCSPX-[A-Za-z0-9_-]{20,}/g,
    severity: 'critical',
    confidence: 0.97,
  },
  // Mailgun
  //
  // #205: historically `key-` + 32 alnum. Bound the whole token so we do not
  // match inside longer identifiers. Confidence kept modest — current Mailgun
  // docs no longer clearly advertise this prefix; treat as best-effort.
  {
    name: 'Mailgun API Key',
    type: 'api_key',
    provider: 'mailgun',
    regex: /(?<![A-Za-z0-9_-])key-[A-Za-z0-9]{32}(?![A-Za-z0-9_-])/g,
    severity: 'critical',
    confidence: 0.80,
  },
  // npm
  {
    name: 'npm Access Token',
    type: 'api_key',
    provider: 'npm',
    regex: /npm_[A-Za-z0-9]{36,}/g,
    severity: 'critical',
    confidence: 0.97,
  },
  // Heroku
  {
    name: 'Heroku API Key',
    type: 'api_key',
    provider: 'heroku',
    // A UUID alone is a public identifier, not evidence of a Heroku key.
    // Require same-line provider context within 64 characters before it. The
    // context is a LOOKBEHIND so the match — the redaction range and the
    // overlap test against other patterns — is the UUID alone, and every UUID
    // on the line is checked independently (#914).
    regex: /(?<=\bheroku(?:[_ -](?:api[_ -]?)?key|[_ -]token)?\b[^\r\n]{0,64}?)\b[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\b/gi,
    severity: 'low',
    confidence: 0.30,
    requiresContext: true,
  },
  // Hugging Face
  {
    name: 'Hugging Face API Token',
    type: 'api_key',
    provider: 'huggingface',
    regex: /hf_[A-Za-z0-9]{34,}/g,
    severity: 'critical',
    confidence: 0.96,
  },
  // Databricks
  {
    name: 'Databricks API Token',
    type: 'api_key',
    provider: 'databricks',
    regex: /dapi[a-f0-9]{32,}/g,
    severity: 'critical',
    confidence: 0.94,
  },
  // DigitalOcean
  {
    name: 'DigitalOcean Personal Access Token',
    type: 'api_key',
    provider: 'digitalocean',
    // dop_ personal access, doo_ OAuth access, dor_ refresh.
    regex: /do[opr]_v1_[a-f0-9]{64}/g,
    severity: 'critical',
    confidence: 0.97,
  },
  // Firebase Cloud Messaging — REMOVED (#205).
  // Legacy FCM server keys (AAAA…) were decommissioned mid-2024. The bare
  // AAAA[A-Za-z0-9_-]{40,} pattern matched base64 zero-runs and other
  // non-secrets at 0.90 confidence with zero remaining true-positive class.
  // Do not re-add without a current, documented key format.
  // HashiCorp Vault
  {
    name: 'HashiCorp Vault Token',
    type: 'api_key',
    provider: 'hashicorp',
    regex: /hvs\.[A-Za-z0-9_-]{24,}/g,
    severity: 'critical',
    confidence: 0.96,
  },
  // 1Password service-account token (#1251): `ops_` + base64 of a JSON object,
  // so the body always opens `eyJ` (base64 of `{"`). It authenticates the CLI
  // and SDKs to every vault the service account can read. Issued tokens run to
  // several hundred characters; 250 characters after `eyJ` is a heuristic
  // floor. A line-wrapped token can be rebuilt by the separator-collapsed pass,
  // which, as for every open-ended key pattern, can take in following text up
  // to the last word that reads as key material (`build42`). No left boundary:
  // it would lose a wrapped token that follows a word, because the collapsed
  // view glues the two together, and a token after an escaped newline in raw
  // JSON. The cost is that `devops_eyJ…` is named too.
  {
    name: '1Password Service Account Token',
    type: 'api_key',
    provider: '1password',
    regex: /ops_eyJ[A-Za-z0-9+/]{250,}={0,2}/g,
    severity: 'critical',
    confidence: 0.97,
  },
  // Telegram Bot API token (#1251): `<bot id>:<secret>`. The id is the bot's
  // numeric user id (5–16 digits — ids are up to 52 bits); the secret is 35
  // base64url characters beginning with `A`. Whoever holds it can act as the
  // bot. The shape is a recognition heuristic, not a published guarantee.
  //
  // The id may follow anything but another digit. A word boundary would miss a
  // token that follows an escaped newline in raw JSON (`\n<id>:…`), a colour
  // code, `%3D` or `/bot` in the Bot API URL. The secret must not continue: a
  // 36-character run is some other value.
  //
  // The secret must hold a digit. Number, colon, 35-character name is also the
  // shape of an image tag, a `file:line:Name` or an ARN, and a critical finding
  // blocks the write. This clears names made of letters only; a name of exactly
  // that length that starts with `A` and holds a digit still matches. A random
  // secret has no digit about 3 times in 1,000; such a token is not named and
  // is left to the generic rules (entropy, `TOKEN=` assignment).
  {
    name: 'Telegram Bot Token',
    type: 'api_key',
    provider: 'telegram',
    regex: /(?<![0-9])[0-9]{5,16}:A(?=[A-Za-z_-]{0,33}[0-9])[A-Za-z0-9_-]{34}(?![A-Za-z0-9_-])/g,
    severity: 'critical',
    confidence: 0.95,
    // No value rebuilt by the separator-collapsed pass counts. The shape has
    // no literal prefix and a fixed width, so collapsing manufactures it:
    // `12345678: Approve each pending item in the queue now.` glues into a
    // numeric id plus exactly 35 letters, and a separate number before a real
    // token (`Bot 2 <token>`) glues onto the id and reports the token twice.
    // A contiguous token is caught by the direct pass. A split one is not
    // named: the entropy net may catch a long enough piece, or nothing may.
    collapsedValuePattern: /(?!)/,
  },
  // Azure Subscription Key
  //
  // #205: bare `[a-f0-9]{32}` matched *inside* longer hex (SHA-256 twice,
  // nested digests). Bound to a full 32-hex token — no leading/trailing hex.
  // Confidence stays low; known public digests (empty MD5) are allowlisted
  // in isWellKnownNonSecret / the scanner path.
  {
    name: 'Azure Subscription Key',
    type: 'api_key',
    provider: 'azure',
    regex: /(?<![A-Fa-f0-9])[a-f0-9]{32}(?![A-Fa-f0-9])/g,
    severity: 'medium',
    confidence: 0.35,
    minLength: 32,
  },
];

// ── Generic Secret Patterns ──

export const GENERIC_SECRET_PATTERNS: CredentialPattern[] = [
  // JWT tokens
  {
    name: 'JWT Token',
    type: 'jwt',
    regex: /eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+/g,
    severity: 'high',
    confidence: 0.92,
  },
  // Bearer tokens in headers
  {
    name: 'Bearer Token',
    type: 'api_key',
    regex: /(?:Authorization|authorization)\s*:\s*Bearer\s+([A-Za-z0-9\-_./+=]{20,})/g,
    severity: 'high',
    confidence: 0.90,
  },
  // Basic auth headers
  {
    name: 'Basic Auth Header',
    type: 'api_key',
    regex: /(?:Authorization|authorization)\s*:\s*Basic\s+([A-Za-z0-9+/=]{8,})/g,
    severity: 'high',
    confidence: 0.88,
  },
];

// ── Private Key Patterns ──

export const PRIVATE_KEY_PATTERNS: CredentialPattern[] = [
  {
    name: 'RSA Private Key',
    type: 'private_key',
    provider: 'rsa',
    regex: /-----BEGIN\s+RSA\s+PRIVATE\s+KEY-----[\s\S]*?-----END\s+RSA\s+PRIVATE\s+KEY-----/g,
    severity: 'critical',
    confidence: 0.99,
  },
  {
    name: 'EC Private Key',
    type: 'private_key',
    provider: 'ec',
    regex: /-----BEGIN\s+EC\s+PRIVATE\s+KEY-----[\s\S]*?-----END\s+EC\s+PRIVATE\s+KEY-----/g,
    severity: 'critical',
    confidence: 0.99,
  },
  {
    name: 'Generic Private Key',
    type: 'private_key',
    regex: /-----BEGIN\s+(?:ENCRYPTED\s+)?PRIVATE\s+KEY-----[\s\S]*?-----END\s+(?:ENCRYPTED\s+)?PRIVATE\s+KEY-----/g,
    severity: 'critical',
    confidence: 0.99,
  },
  {
    name: 'SSH Private Key',
    type: 'private_key',
    provider: 'ssh',
    regex: /-----BEGIN\s+OPENSSH\s+PRIVATE\s+KEY-----[\s\S]*?-----END\s+OPENSSH\s+PRIVATE\s+KEY-----/g,
    severity: 'critical',
    confidence: 0.99,
  },
];

// ── Connection String Patterns ──

export const CONNECTION_STRING_PATTERNS: CredentialPattern[] = [
  {
    name: 'PostgreSQL Connection String',
    type: 'connection_string',
    provider: 'postgres',
    regex: /postgres(?:ql)?:\/\/[^\s"'`]+:[^\s"'`@]+@[^\s"'`]+/g,
    severity: 'critical',
    confidence: 0.95,
  },
  {
    name: 'MySQL Connection String',
    type: 'connection_string',
    provider: 'mysql',
    regex: /mysql:\/\/[^\s"'`]+:[^\s"'`@]+@[^\s"'`]+/g,
    severity: 'critical',
    confidence: 0.95,
  },
  {
    name: 'MongoDB Connection String',
    type: 'connection_string',
    provider: 'mongodb',
    regex: /mongodb(?:\+srv)?:\/\/[^\s"'`]+:[^\s"'`@]+@[^\s"'`]+/g,
    severity: 'critical',
    confidence: 0.95,
  },
  {
    name: 'Redis Connection String',
    type: 'connection_string',
    provider: 'redis',
    regex: /redis(?:s)?:\/\/[^\s"'`]*:[^\s"'`@]+@[^\s"'`]+/g,
    severity: 'critical',
    confidence: 0.93,
  },
  {
    // HTTP(S) basic-auth URLs — `https://user:pass@host`. Corporate npm
    // registries (`registry=https://user:pass@host` in .npmrc) put exactly
    // this in npm's 401 error output, and neither the DB-scheme rules above
    // nor the entropy net can catch it (`:`/`@` break the token; short
    // passwords are under the 20-char minimum). The user segment excludes
    // `/` and `:` so `https://host:8080/path` and path/query `@`s
    // (`/x@2x.png`, `?email=a@b.com`) never match — an `@` must directly
    // follow the credential pair.
    name: 'HTTP Basic-Auth URL',
    type: 'connection_string',
    provider: 'http',
    regex: /https?:\/\/[^\s"'`/:@]+:[^\s"'`@/]+@[^\s"'`]+/g,
    severity: 'high',
    confidence: 0.9,
  },
];

// ── Environment Variable Patterns ──

export const ENV_SECRET_PATTERNS: CredentialPattern[] = [
  {
    name: 'Password Assignment',
    type: 'env_secret',
    regex: /(?:PASSWORD|PASSWD|DB_PASS|DB_PASSWORD|ADMIN_PASSWORD|ROOT_PASSWORD)\s*[=:]\s*["']?([^\s"']{8,})["']?/gi,
    severity: 'high',
    confidence: 0.85,
  },
  {
    name: 'Secret Assignment',
    type: 'env_secret',
    regex: /(?:SECRET|SECRET_KEY|APP_SECRET|JWT_SECRET|SESSION_SECRET|ENCRYPTION_KEY)\s*[=:]\s*["']?([^\s"']{8,})["']?/gi,
    severity: 'high',
    confidence: 0.85,
  },
  {
    name: 'Token Assignment',
    type: 'env_secret',
    regex: /(?:TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|AUTH_TOKEN|API_TOKEN|BEARER_TOKEN)\s*[=:]\s*["']?([^\s"']{8,})["']?/gi,
    severity: 'high',
    confidence: 0.82,
  },
  {
    name: 'API Key Assignment',
    type: 'env_secret',
    regex: /(?:API_KEY|APIKEY|API_SECRET)\s*[=:]\s*["']?([^\s"']{8,})["']?/gi,
    severity: 'high',
    confidence: 0.82,
  },
];

// ── All Patterns Combined (in priority order) ──

export const ALL_CREDENTIAL_PATTERNS: CredentialPattern[] = [
  ...PRIVATE_KEY_PATTERNS,
  ...API_KEY_PATTERNS,
  ...CONNECTION_STRING_PATTERNS,
  ...GENERIC_SECRET_PATTERNS,
  ...ENV_SECRET_PATTERNS,
];

// ── Single Source of Truth — pattern lookup by name (Phase 17 C3) ──

/** Index of every credential pattern by its `name`, for cross-module reuse. */
const PATTERNS_BY_NAME: ReadonlyMap<string, CredentialPattern> = new Map(
  ALL_CREDENTIAL_PATTERNS.map((p) => [p.name, p]),
);

/**
 * Fetch specific credential pattern SOURCES by name from the single source of
 * truth. Lets other detectors (e.g. fragmentation entity extraction) reuse the
 * canonical token regexes instead of maintaining their own divergent copies —
 * WITHOUT pulling in the broad/low-confidence heuristics, so detection scope is
 * unchanged. Throws on an unknown name so a rename can never silently drop a
 * provider.
 */
export function getCredentialRegexesByName(names: string[]): RegExp[] {
  return names.map((name) => {
    const pattern = PATTERNS_BY_NAME.get(name);
    if (!pattern) {
      throw new Error(`Unknown credential pattern name: "${name}"`);
    }
    // Fresh RegExp so callers don't share lastIndex state with the source.
    return new RegExp(pattern.regex.source, pattern.regex.flags);
  });
}
