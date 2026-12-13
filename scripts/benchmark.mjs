#!/usr/bin/env node
/**
 * DataGuard Control Plane Performance & Memory Benchmark Harness (Phase 9 / T-0903)
 *
 * Measures real Control Plane API latency percentiles (p50 / p95 / p99), throughput,
 * error rate, and heap/RSS footprint across:
 *   - GET /health
 *   - POST /api/v1/queries/evaluate
 *   - GET /api/v1/targets
 *   - GET /api/v1/audit/events
 *   - GET /metrics
 *
 * Usage:
 *   node scripts/benchmark.mjs [--url http://127.0.0.1:3000] [--concurrency 10] [--total 500]
 */

import os from 'node:os';
import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';

function parseArgs(argv) {
  const args = {
    url: process.env.BENCHMARK_BASE_URL || 'http://127.0.0.1:3000',
    concurrency: 10,
    total: 500,
    warmup: 20,
    json: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--url' && argv[i + 1]) args.url = argv[++i];
    else if (arg === '--concurrency' && argv[i + 1]) args.concurrency = Math.max(1, Number(argv[++i]));
    else if (arg === '--total' && argv[i + 1]) args.total = Math.max(20, Number(argv[++i]));
    else if (arg === '--warmup' && argv[i + 1]) args.warmup = Math.max(0, Number(argv[++i]));
    else if (arg === '--json') args.json = true;
  }
  args.url = args.url.replace(/\/+$/, '');
  return args;
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round(sorted[idx] * 100) / 100;
}

function summarizeLatencies(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  return {
    count: sorted.length,
    min_ms: sorted.length ? Math.round(sorted[0] * 100) / 100 : 0,
    p50_ms: percentile(sorted, 50),
    p95_ms: percentile(sorted, 95),
    p99_ms: percentile(sorted, 99),
    max_ms: sorted.length ? Math.round(sorted[sorted.length - 1] * 100) / 100 : 0,
    mean_ms: sorted.length ? Math.round((sum / sorted.length) * 100) / 100 : 0,
  };
}

async function fetchServerHeapBytes(baseUrl) {
  try {
    const res = await fetch(`${baseUrl}/metrics`);
    if (!res.ok) return null;
    const txt = await res.text();
    const match = txt.match(/^dataguard_process_heap_used_bytes\s+([0-9.eE+-]+)/m);
    return match ? Number(match[1]) : null;
  } catch {
    return null;
  }
}

async function authenticateBenchmarkActor(baseUrl) {
  // Register an isolated benchmark tenant so this works in both dev and fail-closed production modes
  const suffix = crypto.randomBytes(6).toString('hex');
  const email = `bench-${suffix}@dataguard.local`;
  const password = `BenchPass!${suffix}`;
  const res = await fetch(`${baseUrl}/api/v1/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email,
      full_name: 'Benchmark Runner',
      org_name: `Benchmark Org ${suffix}`,
      password,
    }),
  });
  if (!res.ok) {
    throw new Error(`Failed to register benchmark actor (${res.status}): ${await res.text()}`);
  }
  const data = await res.json();
  return { token: data.token, org_id: data.session.org_id, email };
}

async function main() {
  const cfg = parseArgs(process.argv.slice(2));

  // Verify target server reachability
  const healthRes = await fetch(`${cfg.url}/health`);
  if (!healthRes.ok) {
    throw new Error(`Control Plane health check failed at ${cfg.url}/health (${healthRes.status})`);
  }
  const healthInfo = await healthRes.json();
  const actor = await authenticateBenchmarkActor(cfg.url);

  const authHeaders = {
    Authorization: `Bearer ${actor.token}`,
    'Content-Type': 'application/json',
  };

  // Build deterministic 500-request workload respecting the 60 req/min per-user evaluate rate limit
  // Mix: 10% /api/v1/queries/evaluate (capped at 50 reqs), 20% /health, 25% /api/v1/targets, 25% /api/v1/audit/events, 20% /metrics
  const evalCount = Math.min(50, Math.floor(cfg.total * 0.1));
  const healthCount = Math.floor(cfg.total * 0.2);
  const targetsCount = Math.floor(cfg.total * 0.25);
  const auditCount = Math.floor(cfg.total * 0.25);
  const metricsCount = Math.max(0, cfg.total - evalCount - healthCount - targetsCount - auditCount);

  const evalPayloads = [
    { sql: 'SELECT id, customer_name, status FROM invoices WHERE id = 1001 LIMIT 20', dialect: 'postgres' },
    { sql: "UPDATE invoices SET status = 'settled' WHERE id = 1005", dialect: 'postgres' },
    { sql: 'DELETE FROM payments', dialect: 'postgres' },
  ];

  const jobs = [];
  for (let i = 0; i < evalCount; i++) {
    jobs.push({
      name: 'POST /api/v1/queries/evaluate',
      run: () =>
        fetch(`${cfg.url}/api/v1/queries/evaluate`, {
          method: 'POST',
          headers: authHeaders,
          body: JSON.stringify(evalPayloads[i % evalPayloads.length]),
        }),
    });
  }
  for (let i = 0; i < healthCount; i++) {
    jobs.push({
      name: 'GET /health',
      run: () => fetch(`${cfg.url}/health`),
    });
  }
  for (let i = 0; i < targetsCount; i++) {
    jobs.push({
      name: 'GET /api/v1/targets',
      run: () => fetch(`${cfg.url}/api/v1/targets`, { headers: authHeaders }),
    });
  }
  for (let i = 0; i < auditCount; i++) {
    jobs.push({
      name: 'GET /api/v1/audit/events',
      run: () => fetch(`${cfg.url}/api/v1/audit/events`, { headers: authHeaders }),
    });
  }
  for (let i = 0; i < metricsCount; i++) {
    jobs.push({
      name: 'GET /metrics',
      run: () => fetch(`${cfg.url}/metrics`),
    });
  }

  // Deterministic interleave so all endpoints run concurrently across the window
  for (let i = jobs.length - 1; i > 0; i--) {
    const j = (i * 31 + 17) % (i + 1);
    [jobs[i], jobs[j]] = [jobs[j], jobs[i]];
  }

  // Warm-up phase (not counted in measured percentiles)
  for (let i = 0; i < cfg.warmup; i++) {
    const r = await fetch(`${cfg.url}/api/v1/targets`, { headers: authHeaders });
    await r.arrayBuffer();
  }

  const serverHeapBefore = await fetchServerHeapBytes(cfg.url);
  const runnerMemBefore = process.memoryUsage();

  const allLatencies = [];
  const byEndpoint = new Map();
  let errors = 0;
  let statusBreakdown = {};
  let cursor = 0;

  const wallStart = performance.now();

  async function worker() {
    while (true) {
      const idx = cursor++;
      if (idx >= jobs.length) break;
      const job = jobs[idx];
      const t0 = performance.now();
      try {
        const res = await job.run();
        await res.arrayBuffer();
        const elapsed = performance.now() - t0;
        allLatencies.push(elapsed);
        if (!byEndpoint.has(job.name)) byEndpoint.set(job.name, []);
        byEndpoint.get(job.name).push(elapsed);
        const key = String(res.status);
        statusBreakdown[key] = (statusBreakdown[key] || 0) + 1;
        if (res.status >= 400) {
          errors += 1;
        }
      } catch {
        const elapsed = performance.now() - t0;
        allLatencies.push(elapsed);
        errors += 1;
        statusBreakdown.NETWORK_ERROR = (statusBreakdown.NETWORK_ERROR || 0) + 1;
      }
    }
  }

  await Promise.all(Array.from({ length: cfg.concurrency }, () => worker()));
  const totalDurationMs = Math.round((performance.now() - wallStart) * 100) / 100;

  const serverHeapAfter = await fetchServerHeapBytes(cfg.url);
  const runnerMemAfter = process.memoryUsage();

  // Revoke benchmark session cleanly on exit
  await fetch(`${cfg.url}/api/v1/auth/logout`, { method: 'POST', headers: authHeaders }).catch(() => {});

  const overall = summarizeLatencies(allLatencies);
  const endpointsSummary = {};
  for (const [name, samples] of byEndpoint.entries()) {
    endpointsSummary[name] = summarizeLatencies(samples);
  }

  const report = {
    timestamp: new Date().toISOString(),
    target_url: cfg.url,
    server_storage_mode: healthInfo.storage ?? 'unknown',
    server_live_agents: healthInfo.live_agents ?? 0,
    host: {
      platform: os.platform(),
      release: os.release(),
      arch: os.arch(),
      cpu_model: os.cpus()[0]?.model ?? 'unknown',
      cpu_cores: os.cpus().length,
      total_ram_mb: Math.round(os.totalmem() / (1024 * 1024)),
      node_version: process.version,
    },
    workload: {
      total_requests: jobs.length,
      concurrency: cfg.concurrency,
      warmup_requests: cfg.warmup,
      total_duration_ms: totalDurationMs,
      throughput_rps: Math.round((jobs.length / (totalDurationMs / 1000)) * 100) / 100,
      error_count: errors,
      status_breakdown: statusBreakdown,
    },
    overall_latency: overall,
    per_endpoint_latency: endpointsSummary,
    memory: {
      control_plane_heap_before_mb:
        serverHeapBefore !== null ? Math.round((serverHeapBefore / (1024 * 1024)) * 100) / 100 : null,
      control_plane_heap_after_mb:
        serverHeapAfter !== null ? Math.round((serverHeapAfter / (1024 * 1024)) * 100) / 100 : null,
      control_plane_heap_delta_mb:
        serverHeapBefore !== null && serverHeapAfter !== null
          ? Math.round(((serverHeapAfter - serverHeapBefore) / (1024 * 1024)) * 100) / 100
          : null,
      runner_rss_before_mb: Math.round((runnerMemBefore.rss / (1024 * 1024)) * 100) / 100,
      runner_rss_after_mb: Math.round((runnerMemAfter.rss / (1024 * 1024)) * 100) / 100,
    },
    verdict: {
      perf_01_target_p95_ms: 150,
      perf_01_observed_p95_ms: overall.p95_ms,
      perf_01_passed: overall.p95_ms <= 150 && errors === 0,
    },
  };

  if (cfg.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log('=== DataGuard Control Plane Benchmark Report (PERF-01) ===');
    console.log(`Target: ${report.target_url} (storage=${report.server_storage_mode}, live_agents=${report.server_live_agents})`);
    console.log(`Host: ${report.host.platform} ${report.host.release} (${report.host.arch}), ${report.host.cpu_cores} cores, ${report.host.total_ram_mb} MB RAM, Node ${report.host.node_version}`);
    console.log(`Workload: ${report.workload.total_requests} requests (warmup=${report.workload.warmup_requests}, concurrency=${report.workload.concurrency}) in ${report.workload.total_duration_ms} ms (${report.workload.throughput_rps} req/s), errors=${report.workload.error_count}`);
    console.log(`Overall Latency: min=${overall.min_ms}ms | p50=${overall.p50_ms}ms | p95=${overall.p95_ms}ms | p99=${overall.p99_ms}ms | max=${overall.max_ms}ms`);
    console.log('Per-Endpoint Latency:');
    for (const [ep, stats] of Object.entries(endpointsSummary)) {
      console.log(`  - ${ep} (n=${stats.count}): p50=${stats.p50_ms}ms, p95=${stats.p95_ms}ms, p99=${stats.p99_ms}ms, max=${stats.max_ms}ms`);
    }
    console.log(`Control Plane V8 Heap: before=${report.memory.control_plane_heap_before_mb} MB -> after=${report.memory.control_plane_heap_after_mb} MB (delta=${report.memory.control_plane_heap_delta_mb} MB)`);
    console.log(`PERF-01 Verdict (p95 <= 150ms & 0 errors): ${report.verdict.perf_01_passed ? 'PASS' : 'FAIL'}`);
  }

  if (!report.verdict.perf_01_passed) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error('Benchmark failed:', err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
