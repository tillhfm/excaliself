import assert from "node:assert/strict"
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
    JSON.stringify(policy, null, 2),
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
    JSON.stringify(targets, null, 2),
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

test("accepts valid 2xx and explicit 302/307 allowed_http_statuses", async (t) => {
  for (const allowed_http_statuses of [[200], [200, 204], [200, 302, 307]]) {
    const root = createFixture(t, {
      policy: createValidPolicy({ allowed_http_statuses }),
    })
    const report = await runSmokeCheck({
      root,
      healthUrl: null,
      timeoutMs: 2000,
    })

    assert.equal(report.ok, true)
  }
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
