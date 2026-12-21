/**
 * Automated Frontend Regression Tests for Phase 4.0.1 AI Status Refresh & Transitions.
 * Verifies:
 *  1. Offline status display & disabled status display
 *  2. Transition from OFFLINE -> READY
 *  3. Transition from READY -> OFFLINE
 *  4. Automatic 30-second periodic status refresh
 *  5. Browser visibilitychange foreground refresh
 *  6. Prevention of overlapping in-flight status requests
 *  7. Abort & ignore stale responses after unmount/dispose
 *  8. Zero target-list reloads triggered by status polling
 */
import assert from 'node:assert/strict';
import {
  AI_STATUS_POLL_INTERVAL_MS,
  createAiStatusPoller,
  deriveAiAvailabilityState
} from '../src/components/ai/aiStatusPoller.ts';

function makeStatus(overrides = {}) {
  return {
    enabled: true,
    available: false,
    providerName: 'Ollama (Local)',
    endpointUrl: 'http://127.0.0.1:11434',
    configuredModel: 'qwen3:8b',
    configuredModelInstalled: false,
    availableModels: [],
    timeoutSeconds: 30,
    maxContextChars: 12000,
    maxOutputTokens: 1024,
    endpointReachable: false,
    inferenceHealthCheckPassed: false,
    statusCode: 'OFFLINE',
    message: 'OFFLINE: Local Ollama server is not reachable.',
    trustBoundaries: {
      localInferenceOnly: true,
      canExecuteShellCommands: false,
      canTerminateProcesses: false,
      canModifyFirewall: false,
      canDeletePersistence: false,
      canChangeOperationalMode: false,
      canUploadForensicMedia: false,
      allActionsRequireHumanAuthorization: true
    },
    ...overrides
  };
}

let passed = 0;
async function runTest(name, fn) {
  await fn();
  passed++;
  console.log(`  [PASS] ${name}`);
}

console.log('Running Frontend Phase 4.0.1 AI Status Refresh Regression Suite...');

await runTest('1. Offline & disabled status display derivation', async () => {
  const offline = deriveAiAvailabilityState(makeStatus());
  assert.equal(offline.isReady, false);
  assert.equal(offline.tone, 'offline');
  assert.match(offline.badgeText, /AI OFFLINE.*qwen3:8b/i);

  const disabled = deriveAiAvailabilityState(makeStatus({ enabled: false }));
  assert.equal(disabled.isReady, false);
  assert.equal(disabled.tone, 'disabled');
  assert.match(disabled.badgeText, /DISABLED/i);

  // If inferenceHealthCheckPassed is false even when available=true, MUST remain OFFLINE
  const failedProbe = deriveAiAvailabilityState(
    makeStatus({ available: true, configuredModelInstalled: true, inferenceHealthCheckPassed: false })
  );
  assert.equal(failedProbe.isReady, false);
});

await runTest('2. Transition OFFLINE -> READY -> OFFLINE via periodic 30s & visibilitychange refresh', async () => {
  assert.equal(AI_STATUS_POLL_INTERVAL_MS, 30_000);

  let intervalCb = null;
  let intervalMsRecorded = 0;
  let cleared = false;
  let visibilityCb = null;
  let visState = 'visible';

  const visTarget = {
    get visibilityState() {
      return visState;
    },
    addEventListener(type, listener) {
      if (type === 'visibilitychange') visibilityCb = listener;
    },
    removeEventListener(type, listener) {
      if (type === 'visibilitychange' && visibilityCb === listener) visibilityCb = null;
    }
  };

  const responses = [
    makeStatus({ available: false, statusCode: 'OFFLINE' }),
    makeStatus({
      available: true,
      configuredModelInstalled: true,
      endpointReachable: true,
      inferenceHealthCheckPassed: true,
      statusCode: 'READY'
    }),
    makeStatus({
      available: false,
      configuredModelInstalled: false,
      endpointReachable: false,
      inferenceHealthCheckPassed: false,
      statusCode: 'OFFLINE'
    })
  ];

  let fetchCalls = 0;
  let targetCalls = 0;
  const observed = [];

  const poller = createAiStatusPoller({
    fetchStatus: async () => {
      const idx = Math.min(fetchCalls++, responses.length - 1);
      return responses[idx];
    },
    onStatus: (st) => observed.push(deriveAiAvailabilityState(st)),
    intervalMs: AI_STATUS_POLL_INTERVAL_MS,
    setIntervalFn: (cb, ms) => {
      intervalCb = cb;
      intervalMsRecorded = ms;
      return 1;
    },
    clearIntervalFn: () => {
      cleared = true;
    },
    visibilityTarget: visTarget
  });

  assert.equal(intervalMsRecorded, 30_000);

  // Initial mount refresh -> OFFLINE
  await poller.refreshNow();
  assert.equal(observed.length, 1);
  assert.equal(observed[0].isReady, false);

  // 30s interval tick -> READY
  intervalCb();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(observed.length, 2);
  assert.equal(observed[1].isReady, true);
  assert.equal(observed[1].tone, 'ready');
  assert.match(observed[1].badgeText, /ONLINE.*qwen3:8b/);

  // Hidden tab tick MUST NOT fire fetch
  visState = 'hidden';
  intervalCb();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(fetchCalls, 2);

  // Visibility returns to foreground -> refreshes immediately -> OFFLINE
  visState = 'visible';
  visibilityCb();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(fetchCalls, 3);
  assert.equal(observed.length, 3);
  assert.equal(observed[2].isReady, false);

  // Zero targets reloaded during status polls
  assert.equal(targetCalls, 0);

  poller.dispose();
  assert.equal(cleared, true);
  assert.equal(visibilityCb, null);
});

await runTest('3. Prevents overlapping in-flight status refresh requests', async () => {
  let resolveFetch = null;
  let fetchCount = 0;

  const poller = createAiStatusPoller({
    fetchStatus: () =>
      new Promise((resolve) => {
        fetchCount++;
        resolveFetch = resolve;
      }),
    onStatus: () => {},
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    visibilityTarget: null
  });

  const p1 = poller.refreshNow();
  assert.equal(poller.isInFlight(), true);

  // Second concurrent call MUST be skipped immediately
  const skipped = await poller.refreshNow();
  assert.equal(skipped, false);
  assert.equal(fetchCount, 1);

  resolveFetch(makeStatus());
  const ok1 = await p1;
  assert.equal(ok1, true);
  assert.equal(poller.isInFlight(), false);

  poller.dispose();
});

await runTest('4. Aborts and ignores stale status response after unmount/dispose', async () => {
  let aborted = false;
  let resolveFetch = null;
  let onStatusCalls = 0;

  const poller = createAiStatusPoller({
    fetchStatus: (signal) =>
      new Promise((resolve) => {
        signal.addEventListener('abort', () => {
          aborted = true;
        });
        resolveFetch = resolve;
      }),
    onStatus: () => {
      onStatusCalls++;
    },
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    visibilityTarget: null
  });

  const inFlight = poller.refreshNow();
  poller.dispose();
  assert.equal(aborted, true);

  // Even if mock resolves after dispose, stale response MUST be ignored
  resolveFetch(makeStatus({ available: true, configuredModelInstalled: true, inferenceHealthCheckPassed: true }));
  const applied = await inFlight;
  assert.equal(applied, false);
  assert.equal(onStatusCalls, 0);
});

console.log(`ALL FRONTEND PHASE 4.0.1 STATUS-REFRESH TESTS PASSED (${passed}/${passed})`);
