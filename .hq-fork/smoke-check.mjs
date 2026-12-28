import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

const SEMVER_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/
const REPO_SLUG_RE = /^[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+$/
const TARGET_SEGMENT_RE = /^[A-Za-z0-9._-]+$/
const INTERNAL_LEAK_RE =
  /(?:^|[^a-z0-9-])(?:home|lan|local|internal)\.[a-z0-9.-]+|\.(?:home|lan|local|internal)(?:$|[^a-z0-9-])|https?:\/\/|\/(?:etc|var|home|root|srv|opt)\//i
const PRIVATE_IP_RE =
  /(?:^|[^0-9.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?:[^0-9.]|$)/

const REQUIRED_SANDBOX_FLAGS = [
  "--network=none",
  "--read-only",
  "--cap-drop=ALL",
]
const REQUIRED_GIT_FLAGS = ["-c", "core.hooksPath=/dev/null"]
const ALLOWED_TARGET_GLOB = ".hq-fork/**"
const ALLOWED_POLICY_KEYS = new Set([
  "upstream",
  "cooldown_days",
  "osv_check",
  "ghsa_check",
  "quarantine_extractor_required",
  "sandbox_flags",
  "git_flags",
  "health_path",
  "allowed_http_statuses",
])
const FORBIDDEN_POLICY_KEYS = new Set([
  "target_host",
  "compose_project",
  "health_url",
])

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function hasWhitespaceOrControlChar(value) {
  if (/\s/.test(value)) {
    return true
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i)
    if (code <= 0x1f || code === 0x7f) {
      return true
    }
  }
  return false
}

function arraysEqual(actual, expected) {
  return (
    Array.isArray(actual) &&
    actual.length === expected.length &&
    actual.every((item, index) => item === expected[index])
  )
}

function readJsonFile(filePath, label) {
  let raw
  try {
    raw = fs.readFileSync(filePath, "utf8")
  } catch (error) {
    throw new Error(`${label} cannot be read: ${error.code ?? error.message}`)
  }

  let parsed
  try {
    parsed = JSON.parse(raw)
  } catch (error) {
    throw new Error(`${label} contains invalid JSON: ${error.message}`)
  }

  if (!isPlainObject(parsed)) {
    throw new Error(`${label} must be a JSON object`)
  }
  return parsed
}

function isValidHttpUrl(value) {
  if (typeof value !== "string" || value.length === 0) {
    return false
  }
  try {
    const parsed = new URL(value)
    return parsed.protocol === "http:" || parsed.protocol === "https:"
  } catch {
    return false
  }
}

function isValidUpstream(value) {
  if (typeof value !== "string" || !REPO_SLUG_RE.test(value)) {
    return false
  }
  if (value.includes("..")) {
    return false
  }
  const [owner, repo] = value.split("/")
  return owner !== "." && repo !== "."
}

function isValidHealthPath(value) {
  if (typeof value !== "string" || value.length === 0) {
    return false
  }
  if (!value.startsWith("/") || value.startsWith("//")) {
    return false
  }
  if (
    value.includes("..") ||
    value.includes("\\") ||
    value.includes("://") ||
    hasWhitespaceOrControlChar(value)
  ) {
    return false
  }
  return true
}

function isAllowedHttpStatus(code) {
  return (
    Number.isInteger(code) &&
    ((code >= 200 && code <= 299) || code === 302 || code === 307)
  )
}

function collectStrings(value, out = []) {
  if (typeof value === "string") {
    out.push(value)
  } else if (Array.isArray(value)) {
    for (const item of value) {
      collectStrings(item, out)
    }
  } else if (isPlainObject(value)) {
    for (const nested of Object.values(value)) {
      collectStrings(nested, out)
    }
  }
  return out
}

function hasInternalInfrastructureLeak(value) {
  return INTERNAL_LEAK_RE.test(value) || PRIVATE_IP_RE.test(value)
}

function checkPolicy(root) {
  const errors = []
  const filePath = path.join(root, ".hq-fork", "policy.json")
  let policy = null

  try {
    policy = readJsonFile(filePath, ".hq-fork/policy.json")
  } catch (error) {
    return {
      ok: false,
      detail: error.message,
      errors: [error.message],
      policy: null,
    }
  }

  for (const key of Object.keys(policy)) {
    if (FORBIDDEN_POLICY_KEYS.has(key)) {
      errors.push(
        `policy.json must not contain internal infrastructure field: ${key}`,
      )
    } else if (!ALLOWED_POLICY_KEYS.has(key)) {
      errors.push(`policy.json contains unexpected key: ${key}`)
    }
  }

  for (const [key, value] of Object.entries(policy)) {
    for (const text of collectStrings(value)) {
      if (hasInternalInfrastructureLeak(text)) {
        errors.push(
          `policy.${key} must not contain internal infrastructure metadata`,
        )
        break
      }
    }
  }

  if (!isValidUpstream(policy.upstream)) {
    errors.push("policy.upstream must match owner/repo without path traversal")
  }
  if (!Number.isInteger(policy.cooldown_days) || policy.cooldown_days < 5) {
    errors.push("policy.cooldown_days must be an integer >= 5")
  }
  if (policy.osv_check !== true) {
    errors.push("policy.osv_check must be true")
  }
  if (policy.ghsa_check !== true) {
    errors.push("policy.ghsa_check must be true")
  }
  if (policy.quarantine_extractor_required !== true) {
    errors.push("policy.quarantine_extractor_required must be true")
  }

  if (!arraysEqual(policy.sandbox_flags, REQUIRED_SANDBOX_FLAGS)) {
    errors.push(
      `policy.sandbox_flags must equal ${JSON.stringify(REQUIRED_SANDBOX_FLAGS)}`,
    )
  }

  if (!arraysEqual(policy.git_flags, REQUIRED_GIT_FLAGS)) {
    errors.push(
      `policy.git_flags must equal ${JSON.stringify(REQUIRED_GIT_FLAGS)}`,
    )
  }

  if (!isValidHealthPath(policy.health_path)) {
    errors.push(
      "policy.health_path must be a relative path starting with / without .. or whitespace",
    )
  }

  if (
    !Array.isArray(policy.allowed_http_statuses) ||
    policy.allowed_http_statuses.length === 0 ||
    !policy.allowed_http_statuses.every(isAllowedHttpStatus) ||
    new Set(policy.allowed_http_statuses).size !==
      policy.allowed_http_statuses.length
  ) {
    errors.push(
      "policy.allowed_http_statuses must be a non-empty unique array of 2xx, 302, or 307 status codes",
    )
  }

  return {
    ok: errors.length === 0,
    detail:
      errors.length === 0
        ? `upstream=${policy.upstream} cooldown_days=${policy.cooldown_days}`
        : errors.join("; "),
    errors,
    policy,
  }
}

function validateLiteralTarget(rootReal, entry) {
  if (entry.startsWith("/") || entry.includes("\\")) {
    return `target must be a POSIX relative path: ${entry}`
  }

  const segments = entry.split("/")
  if (segments[0] === ".git") {
    return `target must not reference .git: ${entry}`
  }

  for (const segment of segments) {
    if (
      segment.length === 0 ||
      segment === "." ||
      segment === ".." ||
      !TARGET_SEGMENT_RE.test(segment)
    ) {
      return `target must be a literal relative file path without wildcards or traversal: ${entry}`
    }
  }

  const resolved = path.resolve(rootReal, entry)
  if (!resolved.startsWith(`${rootReal}${path.sep}`)) {
    return `target resolves outside repository root: ${entry}`
  }

  let lstat
  try {
    lstat = fs.lstatSync(resolved)
  } catch {
    return `target file does not exist in repository: ${entry}`
  }

  if (!lstat.isFile()) {
    return `target must be a regular file in repository: ${entry}`
  }

  let realTarget
  try {
    realTarget = fs.realpathSync(resolved)
  } catch {
    return `target file cannot be resolved: ${entry}`
  }

  if (!realTarget.startsWith(`${rootReal}${path.sep}`)) {
    return `target real path escapes repository root: ${entry}`
  }

  return null
}

function checkTargets(root) {
  const errors = []
  const filePath = path.join(root, ".hq-fork", "targets.json")
  let data = null

  try {
    data = readJsonFile(filePath, ".hq-fork/targets.json")
  } catch (error) {
    return {
      ok: false,
      detail: error.message,
      errors: [error.message],
    }
  }

  for (const key of Object.keys(data)) {
    if (key !== "targets") {
      errors.push(`targets.json contains unexpected key: ${key}`)
    }
  }

  let rootReal
  try {
    rootReal = fs.realpathSync(root)
  } catch (error) {
    const message = `repository root cannot be resolved: ${error.code ?? error.message}`
    return { ok: false, detail: message, errors: [message] }
  }

  if (!Array.isArray(data.targets) || data.targets.length === 0) {
    errors.push("targets.json must define a non-empty targets array")
  } else {
    const seen = new Set()
    for (const entry of data.targets) {
      if (
        typeof entry !== "string" ||
        entry.length === 0 ||
        entry !== entry.trim() ||
        hasWhitespaceOrControlChar(entry)
      ) {
        errors.push(`invalid target entry: ${JSON.stringify(entry)}`)
        continue
      }
      if (seen.has(entry)) {
        errors.push(`duplicate target entry: ${entry}`)
        continue
      }
      seen.add(entry)

      if (entry === ALLOWED_TARGET_GLOB) {
        continue
      }

      const literalError = validateLiteralTarget(rootReal, entry)
      if (literalError) {
        errors.push(literalError)
      }
    }
  }

  return {
    ok: errors.length === 0,
    detail:
      errors.length === 0 ? `count=${data.targets.length}` : errors.join("; "),
    errors,
  }
}

function checkPackageSemver(root) {
  const errors = []
  const filePath = path.join(root, "package.json")
  let pkg = null

  try {
    pkg = readJsonFile(filePath, "package.json")
  } catch (error) {
    return {
      ok: false,
      detail: error.message,
      errors: [error.message],
      version: null,
    }
  }

  if (typeof pkg.name !== "string" || pkg.name.trim().length === 0) {
    errors.push("package.json name must be a non-empty string")
  }
  if (typeof pkg.version !== "string" || !SEMVER_RE.test(pkg.version)) {
    errors.push(
      `package.json version is not valid semver: ${JSON.stringify(pkg.version)}`,
    )
  }

  return {
    ok: errors.length === 0,
    detail:
      errors.length === 0 ? `${pkg.name}@${pkg.version}` : errors.join("; "),
    errors,
    version: typeof pkg.version === "string" ? pkg.version : null,
  }
}

function checkDockerfile(root) {
  const filePath = path.join(root, "Dockerfile")
  let stat
  try {
    stat = fs.lstatSync(filePath)
  } catch (error) {
    const message = `Dockerfile cannot be read: ${error.code ?? error.message}`
    return { ok: false, detail: message, errors: [message] }
  }

  if (!stat.isFile() || stat.size === 0) {
    const message = "Dockerfile must be a non-empty regular file"
    return { ok: false, detail: message, errors: [message] }
  }

  const content = fs.readFileSync(filePath, "utf8")
  if (!/^\s*FROM\s+\S+/im.test(content)) {
    const message = "Dockerfile must contain at least one FROM instruction"
    return { ok: false, detail: message, errors: [message] }
  }

  return {
    ok: true,
    detail: `bytes=${stat.size}`,
    errors: [],
  }
}

async function checkHealthUrl(healthUrl, allowedStatuses, timeoutMs) {
  if (!isValidHttpUrl(healthUrl)) {
    const message = `invalid --health-url value: ${healthUrl}`
    return { ok: false, detail: message, errors: [message] }
  }

  try {
    const response = await fetch(healthUrl, {
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    })
    await response.body?.cancel()

    const allowed = allowedStatuses.includes(response.status)
    if (!allowed) {
      const message = `health URL returned HTTP ${response.status} (allowed: ${allowedStatuses.join(", ")})`
      return { ok: false, detail: message, errors: [message] }
    }

    return {
      ok: true,
      detail: `status=${response.status}`,
      errors: [],
    }
  } catch (error) {
    const message = `health URL request failed: ${error.message}`
    return { ok: false, detail: message, errors: [message] }
  }
}

export function parseArgs(argv) {
  const options = {
    root: path.resolve(path.dirname(fileURLToPath(import.meta.url)), ".."),
    healthUrl: null,
    timeoutMs: 5000,
  }

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === "--health-url") {
      const next = argv[i + 1]
      if (!next || next.startsWith("--")) {
        throw new Error("--health-url requires a URL argument")
      }
      options.healthUrl = next
      i += 1
    } else if (arg.startsWith("--health-url=")) {
      const value = arg.slice("--health-url=".length)
      if (!value) {
        throw new Error("--health-url requires a URL argument")
      }
      options.healthUrl = value
    } else if (arg === "--root") {
      const next = argv[i + 1]
      if (!next || next.startsWith("--")) {
        throw new Error("--root requires a directory argument")
      }
      options.root = path.resolve(next)
      i += 1
    } else if (arg.startsWith("--root=")) {
      const value = arg.slice("--root=".length)
      if (!value) {
        throw new Error("--root requires a directory argument")
      }
      options.root = path.resolve(value)
    } else if (arg === "--timeout-ms") {
      const next = argv[i + 1]
      const parsed = Number(next)
      if (!Number.isInteger(parsed) || parsed < 100) {
        throw new Error("--timeout-ms must be an integer >= 100")
      }
      options.timeoutMs = parsed
      i += 1
    } else if (arg.startsWith("--timeout-ms=")) {
      const parsed = Number(arg.slice("--timeout-ms=".length))
      if (!Number.isInteger(parsed) || parsed < 100) {
        throw new Error("--timeout-ms must be an integer >= 100")
      }
      options.timeoutMs = parsed
    } else {
      throw new Error(`unknown argument: ${arg}`)
    }
  }

  return options
}

export async function runSmokeCheck(options) {
  const policyResult = checkPolicy(options.root)
  const targetsResult = checkTargets(options.root)
  const packageResult = checkPackageSemver(options.root)
  const dockerfileResult = checkDockerfile(options.root)

  const checks = [
    { name: "policy", ok: policyResult.ok, detail: policyResult.detail },
    { name: "targets", ok: targetsResult.ok, detail: targetsResult.detail },
    {
      name: "package_semver",
      ok: packageResult.ok,
      detail: packageResult.detail,
    },
    {
      name: "dockerfile",
      ok: dockerfileResult.ok,
      detail: dockerfileResult.detail,
    },
  ]
  const errors = [
    ...policyResult.errors,
    ...targetsResult.errors,
    ...packageResult.errors,
    ...dockerfileResult.errors,
  ]

  let healthCheck = "skipped"
  if (options.healthUrl !== null) {
    const policyStatuses = policyResult.policy?.allowed_http_statuses
    const allowedStatuses =
      Array.isArray(policyStatuses) &&
      policyStatuses.length > 0 &&
      policyStatuses.every(isAllowedHttpStatus)
        ? policyStatuses
        : [200]
    const healthResult = await checkHealthUrl(
      options.healthUrl,
      allowedStatuses,
      options.timeoutMs,
    )
    healthCheck = healthResult.ok ? "passed" : "failed"
    checks.push({
      name: "health_url",
      ok: healthResult.ok,
      detail: healthResult.detail,
    })
    errors.push(...healthResult.errors)
  }

  return {
    ok: errors.length === 0,
    version: packageResult.version,
    healthCheck,
    checks,
    errors,
  }
}

async function main() {
  let options
  try {
    options = parseArgs(process.argv.slice(2))
  } catch (error) {
    console.error(error.message)
    process.exitCode = 2
    return
  }

  const report = await runSmokeCheck(options)
  console.log(JSON.stringify(report, null, 2))
  if (!report.ok) {
    process.exitCode = 1
  }
}

function isMainModule() {
  if (!process.argv[1]) {
    return false
  }
  try {
    return (
      fs.realpathSync(path.resolve(process.argv[1])) ===
      fs.realpathSync(fileURLToPath(import.meta.url))
    )
  } catch {
    return path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
  }
}

if (isMainModule()) {
  await main()
}
