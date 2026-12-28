import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import fs from "node:fs"
import http from "node:http"
import os from "node:os"
import path from "node:path"
import test from "node:test"
import { fileURLToPath } from "node:url"
import { runSmokeCheck } from "./smoke-check.mjs"

const REPO_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
)

function runCli(args = []) {
  try {
    const stdout = execFileSync("node", [".hq-fork/smoke-check.mjs", ...args], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    })
    return { status: 0, stdout, stderr: "" }
  } catch (error) {
    return {
      status: error.status,
      stdout: error.stdout ?? "",
      stderr: error.stderr ?? "",
    }
  }
}

function createValidPolicy(overrides = {}) {
  return {
    upstream: "maciekzygmunt/excaliself",
    cooldown_days: 5,
    osv_check: true,
    ghsa_check: true,
    quarantine_extractor_required: true,
    sandbox_flags: ["--network=none", "--read-only", "--cap-drop=ALL"],
    git_flags: ["-c", "core.hooksPath=/dev/null"],
    health_path: "/api/health",
    allowed_http_statuses: [200],
    ...overrides,
  }
}

function createFixture(t, overrides = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hq-fork-smoke-"))
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true })
  })

  fs.mkdirSync(path.join(dir, ".hq-fork"), { recursive: true })

  const policy =
    overrides.policy !== undefined ? overrides.policy : createValidPolicy()
  fs.writeFileSync(
    path.join(dir, ".hq-fork", "policy.json"),
    overrides.policyRaw !== undefined
      ? overrides.policyRaw
      : JSON.stringify(policy, null, 2),
  )

  const targets =
    overrides.targets !== undefined
      ? overrides.targets
      : {
          targets: [
            ".hq-fork/**",
            "Dockerfile",
            "package.json",
            "pnpm-lock.yaml",
            "docker-compose.yaml",
          ],
        }
  fs.writeFileSync(
    path.join(dir, ".hq-fork", "targets.json"),
    overrides.targetsRaw !== undefined
      ? overrides.targetsRaw
      : JSON.stringify(targets, null, 2),
  )

  const pkg =
    overrides.pkg !== undefined
      ? overrides.pkg
      : { name: "excaliself", version: "0.24.0" }
  fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify(pkg, null, 2))

  const dockerfile =
    overrides.dockerfile !== undefined
      ? overrides.dockerfile
      : "FROM node:22-alpine\nWORKDIR /app\n"
  fs.writeFileSync(path.join(dir, "Dockerfile"), dockerfile)

  fs.writeFileSync(path.join(dir, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n")
  fs.writeFileSync(path.join(dir, "docker-compose.yaml"), "services: {}\n")

  return dir
}

async function startHealthServer(t, statusCode) {
  const server = http.createServer((_req, res) => {
    res.writeHead(statusCode, { "content-type": "application/json" })
    res.end(JSON.stringify({ status: statusCode }))
  })

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve))
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve))
  })

  const address = server.address()
  return `http://127.0.0.1:${address.port}/api/health`
}

test("passes on valid fixture and marks healthCheck skipped when --health-url is omitted", async (t) => {
  const root = createFixture(t)
  const report = await runSmokeCheck({ root, healthUrl: null, timeoutMs: 2000 })

  assert.equal(report.ok, true)
  assert.equal(report.healthCheck, "skipped")
  assert.deepEqual(report.errors, [])
  assert.equal(report.version, "0.24.0")
})

test("passes on the real repository root", async () => {
  const report = await runSmokeCheck({
    root: REPO_ROOT,
    healthUrl: null,
    timeoutMs: 2000,
  })

  assert.equal(report.ok, true)
  assert.equal(report.healthCheck, "skipped")
  assert.deepEqual(report.errors, [])
})

test("rejects extra or modified sandbox_flags", async (t) => {
  const cases = [
    ["--network=none", "--read-only", "--cap-drop=ALL", "--privileged"],
    ["--network=none", "--read-only", "--cap-drop=ALL", "--network=host"],
    ["--network=none", "--read-only", "--cap-drop=ALL", "--cap-add=ALL"],
    ["--network=none", "--read-only", "--cap-drop=ALL", "-v", "/:/host"],
    ["--read-only", "--network=none", "--cap-drop=ALL"],
    ["--network=none", "--read-only"],
  ]

  for (const sandbox_flags of cases) {
    const root = createFixture(t, {
      policy: createValidPolicy({ sandbox_flags }),
    })
    const report = await runSmokeCheck({
      root,
      healthUrl: null,
      timeoutMs: 2000,
    })

    assert.equal(report.ok, false)
    assert.ok(
      report.errors.some((e) => e.includes("sandbox_flags")),
      `expected sandbox_flags error for ${JSON.stringify(sandbox_flags)}, got ${JSON.stringify(report.errors)}`,
    )
  }
})

test("rejects extra or duplicate git_flags such as second core.hooksPath", async (t) => {
  const cases = [
    ["-c", "core.hooksPath=/dev/null", "-c", "core.hooksPath=.git/hooks"],
    ["-c", "core.hooksPath=/dev/null", "-c", "fsck.skipList=/dev/null"],
    ["core.hooksPath=/dev/null", "-c"],
    ["-c", "core.hooksPath=.git/hooks"],
  ]

  for (const git_flags of cases) {
    const root = createFixture(t, {
      policy: createValidPolicy({ git_flags }),
    })
    const report = await runSmokeCheck({
      root,
      healthUrl: null,
      timeoutMs: 2000,
    })

    assert.equal(report.ok, false)
    assert.ok(
      report.errors.some((e) => e.includes("git_flags")),
      `expected git_flags error for ${JSON.stringify(git_flags)}, got ${JSON.stringify(report.errors)}`,
    )
  }
})

test("rejects disallowed globs and .git paths in targets.json", async (t) => {
  const badTargets = [
    "***",
    "*/**",
    "{*}",
    ".git/hooks/**",
    ".git/config",
    "../outside.txt",
    "src/**",
    "Dockerfile?",
    "package.[j]son",
  ]

  for (const entry of badTargets) {
    const root = createFixture(t, {
      targets: { targets: [".hq-fork/**", "Dockerfile", entry] },
    })
    const report = await runSmokeCheck({
      root,
      healthUrl: null,
      timeoutMs: 2000,
    })

    const targetsCheck = report.checks.find((c) => c.name === "targets")
    assert.equal(report.ok, false)
    assert.equal(targetsCheck?.ok, false)
    assert.ok(
      report.errors.some((e) => e.includes(entry)),
      `expected target error for ${entry}, got ${JSON.stringify(report.errors)}`,
    )
  }
})

test("rejects non-existent or non-file paths in targets.json", async (t) => {
  const root = createFixture(t, {
    targets: { targets: [".hq-fork/**", "nonexistent.yml"] },
  })
  const report = await runSmokeCheck({ root, healthUrl: null, timeoutMs: 2000 })

  assert.equal(report.ok, false)
  assert.ok(report.errors.some((e) => e.includes("nonexistent.yml")))

  fs.mkdirSync(path.join(root, "subdir"))
  fs.writeFileSync(
    path.join(root, ".hq-fork", "targets.json"),
    JSON.stringify({ targets: [".hq-fork/**", "subdir"] }),
  )
  const dirReport = await runSmokeCheck({
    root,
    healthUrl: null,
    timeoutMs: 2000,
  })
  assert.equal(dirReport.ok, false)
  assert.ok(dirReport.errors.some((e) => e.includes("subdir")))

  fs.symlinkSync(
    path.join(root, "Dockerfile"),
    path.join(root, "linked-dockerfile"),
  )
  fs.writeFileSync(
    path.join(root, ".hq-fork", "targets.json"),
    JSON.stringify({ targets: [".hq-fork/**", "linked-dockerfile"] }),
  )
  const symlinkReport = await runSmokeCheck({
    root,
    healthUrl: null,
    timeoutMs: 2000,
  })
  assert.equal(symlinkReport.ok, false)
  assert.ok(symlinkReport.errors.some((e) => e.includes("linked-dockerfile")))
})

test("rejects cooldown_days below 5 or non-integer", async (t) => {
  for (const cooldown_days of [1, 4, 0, -5, 5.5, "5"]) {
    const root = createFixture(t, {
      policy: createValidPolicy({ cooldown_days }),
    })
    const report = await runSmokeCheck({
      root,
      healthUrl: null,
      timeoutMs: 2000,
    })

    assert.equal(report.ok, false)
    assert.ok(report.errors.some((e) => e.includes("cooldown_days")))
  }
})

test("rejects invalid upstream slugs including traversal", async (t) => {
  for (const upstream of [
    "../..",
    "owner/..",
    "../repo",
    "./repo",
    "owner/.",
    "owner/repo/extra",
    "owner",
    "https://github.com/owner/repo",
  ]) {
    const root = createFixture(t, {
      policy: createValidPolicy({ upstream }),
    })
    const report = await runSmokeCheck({
      root,
      healthUrl: null,
      timeoutMs: 2000,
    })

    assert.equal(report.ok, false)
    assert.ok(
      report.errors.some((e) => e.includes("upstream")),
      `expected upstream error for ${upstream}, got ${JSON.stringify(report.errors)}`,
    )
  }
})

test("rejects 4xx, 5xx, empty, or invalid allowed_http_statuses", async (t) => {
  for (const allowed_http_statuses of [
    [500, 404],
    [400],
    [503],
    [200, 500],
    [100],
    [301],
    [],
    ["200"],
  ]) {
    const root = createFixture(t, {
      policy: createValidPolicy({ allowed_http_statuses }),
    })
    const report = await runSmokeCheck({
      root,
      healthUrl: null,
      timeoutMs: 2000,
    })

    assert.equal(report.ok, false)
    assert.ok(report.errors.some((e) => e.includes("allowed_http_statuses")))
  }
})

test("enforces exact allowed_http_statuses of [200] and rejects 302 or extra codes", async (t) => {
  const validRoot = createFixture(t, {
    policy: createValidPolicy({ allowed_http_statuses: [200] }),
  })
  const validReport = await runSmokeCheck({
    root: validRoot,
    healthUrl: null,
    timeoutMs: 2000,
  })
  assert.equal(validReport.ok, true)

  for (const allowed_http_statuses of [
    [302],
    [204],
    [200, 204],
    [200, 302],
    [200, 302, 307],
    [200, 200],
  ]) {
    const root = createFixture(t, {
      policy: createValidPolicy({ allowed_http_statuses }),
    })
    const report = await runSmokeCheck({
      root,
      healthUrl: null,
      timeoutMs: 2000,
    })

    assert.equal(report.ok, false)
    assert.ok(
      report.errors.some((e) => e.includes("allowed_http_statuses")),
      `expected allowed_http_statuses error for ${JSON.stringify(allowed_http_statuses)}, got ${JSON.stringify(report.errors)}`,
    )
  }
})

test("enforces exact upstream and health_path values", async (t) => {
  const wrongUpstreamRoot = createFixture(t, {
    policy: createValidPolicy({ upstream: "other-owner/excaliself" }),
  })
  const wrongUpstreamReport = await runSmokeCheck({
    root: wrongUpstreamRoot,
    healthUrl: null,
    timeoutMs: 2000,
  })
  assert.equal(wrongUpstreamReport.ok, false)
  assert.ok(wrongUpstreamReport.errors.some((e) => e.includes("upstream")))

  const wrongHealthPathRoot = createFixture(t, {
    policy: createValidPolicy({ health_path: "/health" }),
  })
  const wrongHealthPathReport = await runSmokeCheck({
    root: wrongHealthPathRoot,
    healthUrl: null,
    timeoutMs: 2000,
  })
  assert.equal(wrongHealthPathReport.ok, false)
  assert.ok(wrongHealthPathReport.errors.some((e) => e.includes("health_path")))
})

test("enforces exact target set and rejects extra existing files or missing required targets", async (t) => {
  const reorderedRoot = createFixture(t, {
    targets: {
      targets: [
        "docker-compose.yaml",
        "pnpm-lock.yaml",
        "package.json",
        "Dockerfile",
        ".hq-fork/**",
      ],
    },
  })
  const reorderedReport = await runSmokeCheck({
    root: reorderedRoot,
    healthUrl: null,
    timeoutMs: 2000,
  })
  assert.equal(reorderedReport.ok, true)

  for (const extraPath of ["src/auth.ts", ".github/workflows/ci.yml"]) {
    const root = createFixture(t, {
      targets: {
        targets: [
          ".hq-fork/**",
          "Dockerfile",
          "package.json",
          "pnpm-lock.yaml",
          "docker-compose.yaml",
          extraPath,
        ],
      },
    })
    const fullPath = path.join(root, extraPath)
    fs.mkdirSync(path.dirname(fullPath), { recursive: true })
    fs.writeFileSync(fullPath, "// extra file\n")

    const report = await runSmokeCheck({
      root,
      healthUrl: null,
      timeoutMs: 2000,
    })
    assert.equal(report.ok, false)
    assert.ok(
      report.errors.some((e) => e.includes(extraPath)),
      `expected error mentioning ${extraPath}, got ${JSON.stringify(report.errors)}`,
    )
  }

  const missingRoot = createFixture(t, {
    targets: {
      targets: [".hq-fork/**", "Dockerfile", "package.json", "pnpm-lock.yaml"],
    },
  })
  const missingReport = await runSmokeCheck({
    root: missingRoot,
    healthUrl: null,
    timeoutMs: 2000,
  })
  assert.equal(missingReport.ok, false)
  assert.ok(missingReport.errors.some((e) => e.includes("docker-compose.yaml")))
})

test("rejects raw-text leaks and duplicate JSON keys in policy.json and targets.json", async (t) => {
  const leakSnippets = [
    "app.home.example.invalid",
    "srv-1",
    "/etc/stacks/app",
    "\\/etc\\/stacks\\/app",
    "192.168.",
    "192.168.1.10",
    "100.",
    "100.64.0.1",
  ]

  for (const snippet of leakSnippets) {
    const policyRaw = `{
  "upstream": "${snippet}",
  "upstream": "maciekzygmunt/excaliself",
  "cooldown_days": 5,
  "osv_check": true,
  "ghsa_check": true,
  "quarantine_extractor_required": true,
  "sandbox_flags": ["--network=none", "--read-only", "--cap-drop=ALL"],
  "git_flags": ["-c", "core.hooksPath=/dev/null"],
  "health_path": "/api/health",
  "allowed_http_statuses": [200]
}`
    const policyRoot = createFixture(t, { policyRaw })
    const policyReport = await runSmokeCheck({
      root: policyRoot,
      healthUrl: null,
      timeoutMs: 2000,
    })
    assert.equal(policyReport.ok, false)
    assert.ok(
      policyReport.errors.some((e) =>
        e.includes("internal infrastructure metadata"),
      ),
      `expected raw leak error in policy.json for ${snippet}, got ${JSON.stringify(policyReport.errors)}`,
    )

    const targetsRaw = `{
  "targets": ["${snippet}"],
  "targets": [
    ".hq-fork/**",
    "Dockerfile",
    "package.json",
    "pnpm-lock.yaml",
    "docker-compose.yaml"
  ]
}`
    const targetsRoot = createFixture(t, { targetsRaw })
    const targetsReport = await runSmokeCheck({
      root: targetsRoot,
      healthUrl: null,
      timeoutMs: 2000,
    })
    assert.equal(targetsReport.ok, false)
    assert.ok(
      targetsReport.errors.some((e) =>
        e.includes("internal infrastructure metadata"),
      ),
      `expected raw leak error in targets.json for ${snippet}, got ${JSON.stringify(targetsReport.errors)}`,
    )
  }

  const dupTargetsRaw = `{
  "targets": ["src/auth.ts"],
  "targets": [
    ".hq-fork/**",
    "Dockerfile",
    "package.json",
    "pnpm-lock.yaml",
    "docker-compose.yaml"
  ]
}`
  const dupRoot = createFixture(t, { targetsRaw: dupTargetsRaw })
  const dupReport = await runSmokeCheck({
    root: dupRoot,
    healthUrl: null,
    timeoutMs: 2000,
  })
  assert.equal(dupReport.ok, false)
  assert.ok(dupReport.errors.some((e) => e.includes("duplicate JSON key")))
})

test("validates health_path format and rejects traversal or whitespace", async (t) => {
  for (const health_path of [
    "api/health",
    "//evil.example/health",
    "/api/../secret",
    "/api/health check",
    "/api/health\n",
    "/api/health\x00",
    "https://example.com/api/health",
    "",
  ]) {
    const root = createFixture(t, {
      policy: createValidPolicy({ health_path }),
    })
    const report = await runSmokeCheck({
      root,
      healthUrl: null,
      timeoutMs: 2000,
    })

    assert.equal(report.ok, false)
    assert.ok(
      report.errors.some((e) => e.includes("health_path")),
      `expected health_path error for ${JSON.stringify(health_path)}, got ${JSON.stringify(report.errors)}`,
    )
  }
})

test("rejects internal infrastructure leaks in policy.json", async (t) => {
  const leakyCases = [
    {
      policy: createValidPolicy({ target_host: "internal-node-1" }),
      expected: "target_host",
    },
    {
      policy: createValidPolicy({ compose_project: "/etc/stacks/app" }),
      expected: "compose_project",
    },
    {
      policy: createValidPolicy({
        health_url: "https://app.home.example.invalid/",
      }),
      expected: "health_url",
    },
    {
      policy: createValidPolicy({
        health_path: "/api/app.home.example.invalid",
      }),
      expected: "internal infrastructure metadata",
    },
    {
      policy: createValidPolicy({ unknown_key: "value" }),
      expected: "unexpected key: unknown_key",
    },
  ]

  for (const { policy, expected } of leakyCases) {
    const root = createFixture(t, { policy })
    const report = await runSmokeCheck({
      root,
      healthUrl: null,
      timeoutMs: 2000,
    })

    assert.equal(report.ok, false)
    assert.ok(
      report.errors.some((e) => e.includes(expected)),
      `expected error containing ${JSON.stringify(expected)}, got ${JSON.stringify(report.errors)}`,
    )
  }
})

test("enforces SemVer 2.0 rules including rejecting numeric prerelease leading zeros", async (t) => {
  for (const version of ["1.0.0-01", "1.0.0-alpha.01", "01.0.0", "1.0.0-"]) {
    const root = createFixture(t, {
      pkg: { name: "excaliself", version },
    })
    const report = await runSmokeCheck({
      root,
      healthUrl: null,
      timeoutMs: 2000,
    })

    assert.equal(report.ok, false)
    assert.ok(
      report.errors.some((e) => e.includes("semver")),
      `expected semver error for ${version}, got ${JSON.stringify(report.errors)}`,
    )
  }

  for (const version of ["1.0.0-0", "1.0.0-0a", "1.0.0-alpha.1+001"]) {
    const root = createFixture(t, {
      pkg: { name: "excaliself", version },
    })
    const report = await runSmokeCheck({
      root,
      healthUrl: null,
      timeoutMs: 2000,
    })

    assert.equal(report.ok, true, `expected ${version} to pass`)
  }
})

test("accepts lowercase FROM instruction in Dockerfile", async (t) => {
  const root = createFixture(t, {
    dockerfile: "from node:22-alpine as runner\nWORKDIR /app\n",
  })
  const report = await runSmokeCheck({ root, healthUrl: null, timeoutMs: 2000 })

  assert.equal(report.ok, true)
})

test("checks --health-url against a local HTTP server (200 ok, 500 fail)", async (t) => {
  const root = createFixture(t)
  const okUrl = await startHealthServer(t, 200)
  const okReport = await runSmokeCheck({
    root,
    healthUrl: okUrl,
    timeoutMs: 2000,
  })

  assert.equal(okReport.ok, true)
  assert.equal(okReport.healthCheck, "passed")

  const failUrl = await startHealthServer(t, 500)
  const failReport = await runSmokeCheck({
    root,
    healthUrl: failUrl,
    timeoutMs: 2000,
  })

  assert.equal(failReport.ok, false)
  assert.equal(failReport.healthCheck, "failed")
  assert.ok(failReport.errors.some((e) => e.includes("HTTP 500")))
})

test("CLI exits 0 on valid repository and valid fixture", (t) => {
  const repoResult = runCli()
  assert.equal(repoResult.status, 0)
  const repoJson = JSON.parse(repoResult.stdout)
  assert.equal(repoJson.ok, true)
  assert.equal(repoJson.healthCheck, "skipped")

  const root = createFixture(t)
  const fixtureResult = runCli(["--root", root])
  assert.equal(fixtureResult.status, 0)
  const fixtureJson = JSON.parse(fixtureResult.stdout)
  assert.equal(fixtureJson.ok, true)
})

test("CLI exits 1 on extra target, raw-text leak, wrong health_path, wrong upstream, or allowed_http_statuses [302]", (t) => {
  const extraTargetRoot = createFixture(t, {
    targets: {
      targets: [
        ".hq-fork/**",
        "Dockerfile",
        "package.json",
        "pnpm-lock.yaml",
        "docker-compose.yaml",
        "src/auth.ts",
      ],
    },
  })
  fs.mkdirSync(path.join(extraTargetRoot, "src"), { recursive: true })
  fs.writeFileSync(
    path.join(extraTargetRoot, "src", "auth.ts"),
    "export const auth = true\n",
  )

  const extraTargetResult = runCli(["--root", extraTargetRoot])
  assert.equal(extraTargetResult.status, 1)
  const extraTargetJson = JSON.parse(extraTargetResult.stdout)
  assert.equal(extraTargetJson.ok, false)
  assert.ok(extraTargetJson.errors.some((e) => e.includes("src/auth.ts")))

  const rawLeakRoot = createFixture(t, {
    policyRaw: `{
  "upstream": "100.64.0.1",
  "upstream": "maciekzygmunt/excaliself",
  "cooldown_days": 5,
  "osv_check": true,
  "ghsa_check": true,
  "quarantine_extractor_required": true,
  "sandbox_flags": ["--network=none", "--read-only", "--cap-drop=ALL"],
  "git_flags": ["-c", "core.hooksPath=/dev/null"],
  "health_path": "/api/health",
  "allowed_http_statuses": [200]
}`,
  })
  const rawLeakResult = runCli(["--root", rawLeakRoot])
  assert.equal(rawLeakResult.status, 1)
  const rawLeakJson = JSON.parse(rawLeakResult.stdout)
  assert.equal(rawLeakJson.ok, false)
  assert.ok(
    rawLeakJson.errors.some((e) =>
      e.includes("internal infrastructure metadata"),
    ),
  )

  const wrongHealthRoot = createFixture(t, {
    policy: createValidPolicy({ health_path: "/healthz" }),
  })
  const wrongHealthResult = runCli(["--root", wrongHealthRoot])
  assert.equal(wrongHealthResult.status, 1)
  const wrongHealthJson = JSON.parse(wrongHealthResult.stdout)
  assert.equal(wrongHealthJson.ok, false)
  assert.ok(wrongHealthJson.errors.some((e) => e.includes("health_path")))

  const wrongUpstreamRoot = createFixture(t, {
    policy: createValidPolicy({ upstream: "other/excaliself" }),
  })
  const wrongUpstreamResult = runCli(["--root", wrongUpstreamRoot])
  assert.equal(wrongUpstreamResult.status, 1)
  const wrongUpstreamJson = JSON.parse(wrongUpstreamResult.stdout)
  assert.equal(wrongUpstreamJson.ok, false)
  assert.ok(wrongUpstreamJson.errors.some((e) => e.includes("upstream")))

  const redirectStatusRoot = createFixture(t, {
    policy: createValidPolicy({ allowed_http_statuses: [302] }),
  })
  const redirectStatusResult = runCli(["--root", redirectStatusRoot])
  assert.equal(redirectStatusResult.status, 1)
  const redirectStatusJson = JSON.parse(redirectStatusResult.stdout)
  assert.equal(redirectStatusJson.ok, false)
  assert.ok(
    redirectStatusJson.errors.some((e) => e.includes("allowed_http_statuses")),
  )
})

test("CLI exits 2 on invalid flags", () => {
  const unknownFlagResult = runCli(["--invalid-flag"])
  assert.equal(unknownFlagResult.status, 2)
  assert.match(unknownFlagResult.stderr, /unknown argument: --invalid-flag/)

  const badTimeoutResult = runCli(["--timeout-ms=50"])
  assert.equal(badTimeoutResult.status, 2)
  assert.match(badTimeoutResult.stderr, /--timeout-ms/)
})

test("rejects osv_check set to false", async (t) => {
  const root = createFixture(t, {
    policy: createValidPolicy({ osv_check: false }),
  })
  const report = await runSmokeCheck({ root, healthUrl: null, timeoutMs: 2000 })

  assert.equal(report.ok, false)
  assert.ok(report.errors.some((e) => e.includes("osv_check")))
})

test("rejects ghsa_check set to false", async (t) => {
  const root = createFixture(t, {
    policy: createValidPolicy({ ghsa_check: false }),
  })
  const report = await runSmokeCheck({ root, healthUrl: null, timeoutMs: 2000 })

  assert.equal(report.ok, false)
  assert.ok(report.errors.some((e) => e.includes("ghsa_check")))
})

test("rejects quarantine_extractor_required set to false", async (t) => {
  const root = createFixture(t, {
    policy: createValidPolicy({ quarantine_extractor_required: false }),
  })
  const report = await runSmokeCheck({ root, healthUrl: null, timeoutMs: 2000 })

  assert.equal(report.ok, false)
  assert.ok(
    report.errors.some((e) => e.includes("quarantine_extractor_required")),
  )
})

test("rejects unicode-escaped internal infrastructure leaks in raw JSON", async (t) => {
  const policyRaw = `{
  "upstream": "\\u002fetc\\u002fstacks\\u002fapp",
  "upstream": "maciekzygmunt/excaliself",
  "cooldown_days": 5,
  "osv_check": true,
  "ghsa_check": true,
  "quarantine_extractor_required": true,
  "sandbox_flags": ["--network=none", "--read-only", "--cap-drop=ALL"],
  "git_flags": ["-c", "core.hooksPath=/dev/null"],
  "health_path": "/api/health",
  "allowed_http_statuses": [200]
}`
  const policyRoot = createFixture(t, { policyRaw })
  const policyReport = await runSmokeCheck({
    root: policyRoot,
    healthUrl: null,
    timeoutMs: 2000,
  })

  assert.equal(policyReport.ok, false)
  assert.ok(
    policyReport.errors.some((e) =>
      e.includes("internal infrastructure metadata"),
    ),
  )

  const targetsRaw = `{
  "targets": ["192\\u002e168\\u002e1\\u002e10"],
  "targets": [
    ".hq-fork/**",
    "Dockerfile",
    "package.json",
    "pnpm-lock.yaml",
    "docker-compose.yaml"
  ]
}`
  const targetsRoot = createFixture(t, { targetsRaw })
  const targetsReport = await runSmokeCheck({
    root: targetsRoot,
    healthUrl: null,
    timeoutMs: 2000,
  })

  assert.equal(targetsReport.ok, false)
  assert.ok(
    targetsReport.errors.some((e) =>
      e.includes("internal infrastructure metadata"),
    ),
  )
})

test("rejects duplicate JSON key in policy.json even without leak content", async (t) => {
  const policyRaw = `{
  "upstream": "maciekzygmunt/excaliself",
  "cooldown_days": 5,
  "cooldown_days": 5,
  "osv_check": true,
  "ghsa_check": true,
  "quarantine_extractor_required": true,
  "sandbox_flags": ["--network=none", "--read-only", "--cap-drop=ALL"],
  "git_flags": ["-c", "core.hooksPath=/dev/null"],
  "health_path": "/api/health",
  "allowed_http_statuses": [200]
}`
  const root = createFixture(t, { policyRaw })
  const report = await runSmokeCheck({ root, healthUrl: null, timeoutMs: 2000 })

  assert.equal(report.ok, false)
  assert.ok(
    report.errors.some((e) =>
      e.includes("policy.json contains duplicate JSON key: cooldown_days"),
    ),
  )
  assert.equal(
    report.errors.some((e) => e.includes("internal infrastructure metadata")),
    false,
  )
})

test("rejects unexpected key in targets.json", async (t) => {
  const root = createFixture(t, {
    targets: {
      targets: [
        ".hq-fork/**",
        "Dockerfile",
        "package.json",
        "pnpm-lock.yaml",
        "docker-compose.yaml",
      ],
      extra_key: true,
    },
  })
  const report = await runSmokeCheck({ root, healthUrl: null, timeoutMs: 2000 })

  assert.equal(report.ok, false)
  assert.ok(
    report.errors.some((e) =>
      e.includes("targets.json contains unexpected key: extra_key"),
    ),
  )
})

test("rejects duplicate entry in targets array", async (t) => {
  const root = createFixture(t, {
    targets: {
      targets: [
        ".hq-fork/**",
        "Dockerfile",
        "Dockerfile",
        "package.json",
        "pnpm-lock.yaml",
        "docker-compose.yaml",
      ],
    },
  })
  const report = await runSmokeCheck({ root, healthUrl: null, timeoutMs: 2000 })

  assert.equal(report.ok, false)
  assert.ok(
    report.errors.some((e) => e.includes("duplicate target entry: Dockerfile")),
  )
})

test("does not follow HTTP 302 redirects during --health-url check", async (t) => {
  let redirectTargetHits = 0
  const server = http.createServer((req, res) => {
    if (req.url === "/api/health") {
      res.writeHead(302, { location: "/ok" })
      res.end()
      return
    }
    if (req.url === "/ok") {
      redirectTargetHits += 1
      res.writeHead(200, { "content-type": "application/json" })
      res.end(JSON.stringify({ status: 200 }))
      return
    }
    res.writeHead(404)
    res.end()
  })

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve))
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve))
  })

  const address = server.address()
  const redirectUrl = `http://127.0.0.1:${address.port}/api/health`
  const root = createFixture(t)
  const report = await runSmokeCheck({
    root,
    healthUrl: redirectUrl,
    timeoutMs: 2000,
  })

  assert.equal(report.ok, false)
  assert.equal(report.healthCheck, "failed")
  assert.ok(report.errors.some((e) => e.includes("HTTP 302")))
  assert.equal(redirectTargetHits, 0)
})

test("rejects Dockerfile without FROM instruction", async (t) => {
  const root = createFixture(t, {
    dockerfile: "WORKDIR /app\nRUN echo ok\n",
  })
  const report = await runSmokeCheck({ root, healthUrl: null, timeoutMs: 2000 })
  const dockerfileCheck = report.checks.find((c) => c.name === "dockerfile")

  assert.equal(report.ok, false)
  assert.equal(dockerfileCheck?.ok, false)
  assert.ok(report.errors.some((e) => e.includes("FROM")))
})
