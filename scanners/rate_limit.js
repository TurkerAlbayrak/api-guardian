'use strict';

const { fetchSequential, fetchBurst } = require('../core/fetcher');

const SAFE_REQUEST_COUNT = 8;
const BURST_COUNT = 5;

/**
 * Detect rate limiting behavior via controlled low-volume probing.
 */
async function scanRateLimit(targetUrl) {
  const observations = [];
  let rateLimited = false;
  let limitType = 'missing';
  let thresholdEstimate = null;
  let risk = 'HIGH';
  let status = 'NOT DETECTED';

  try {
    const sequential = await fetchSequential(targetUrl, SAFE_REQUEST_COUNT);
    const statuses = sequential.map((r) => r.status);
    const has429 = statuses.some((s) => s === 429);
    const retryAfterHeaders = sequential
      .filter((r) => r.headers['retry-after'])
      .map((r) => r.headers['retry-after']);

    if (has429) {
      rateLimited = true;
      const first429 = sequential.find((r) => r.status === 429);
      thresholdEstimate = first429 ? first429.requestIndex : null;
      limitType = detectLimitType(first429?.headers);
      risk = thresholdEstimate <= 3 ? 'LOW' : 'MEDIUM';
      status = thresholdEstimate <= 3 ? 'PROPER' : 'WEAK';
      observations.push(
        `HTTP 429 received after ~${thresholdEstimate} requests`
      );
    }

    if (retryAfterHeaders.length > 0) {
      rateLimited = true;
      observations.push(`Retry-After header: ${retryAfterHeaders[0]}`);
      if (risk === 'HIGH') {
        risk = 'MEDIUM';
        status = 'WEAK';
      }
    }

  const rateLimitHeaders = ['x-ratelimit-limit', 'x-rate-limit-limit', 'ratelimit-limit'];
  for (const resp of sequential) {
    for (const h of rateLimitHeaders) {
      if (resp.headers[h]) {
        rateLimited = true;
        limitType = 'token-based';
        observations.push(`${h}: ${resp.headers[h]}`);
        if (status === 'NOT DETECTED') {
          status = 'DETECTED';
          risk = 'LOW';
        }
      }
    }
  }

    if (!rateLimited) {
      const burst = await fetchBurst(targetUrl, BURST_COUNT);
      const burst429 = burst.some((r) => r.status === 429);
      if (burst429) {
        rateLimited = true;
        const idx = burst.findIndex((r) => r.status === 429);
        thresholdEstimate = idx + 1;
        limitType = detectLimitType(burst[idx]?.headers);
        status = 'WEAK';
        risk = 'MEDIUM';
        observations.push(`Burst triggered 429 at request ${thresholdEstimate}`);
      } else {
        observations.push('No rate limiting detected across ' + (SAFE_REQUEST_COUNT + BURST_COUNT) + ' requests');
      }
    }
  } catch (err) {
    observations.push(`Probe error: ${err.message}`);
    risk = 'UNKNOWN';
    status = 'PROBE_FAILED';
  }

  return {
    module: 'rate_limit',
    status,
    risk,
    rateLimited,
    limitType,
    thresholdEstimate,
    observations,
    requestCount: SAFE_REQUEST_COUNT + BURST_COUNT,
  };
}

function detectLimitType(headers) {
  if (!headers) return 'unknown';
  if (headers['x-ratelimit-limit'] || headers['x-rate-limit-limit']) {
    return 'token-based';
  }
  if (headers['retry-after']) {
    return 'IP-based';
  }
  return 'unknown';
}

module.exports = { scanRateLimit };
