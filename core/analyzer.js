'use strict';

const { normalizeUrl, fetchUrl } = require('./fetcher');
const { scanRateLimit } = require('../scanners/rate_limit');
const { scanCors } = require('../scanners/cors');
const { scanHeaders } = require('../scanners/headers');
const { scanLeaks } = require('../scanners/leaks');
const { detectOpenApi } = require('../bonus/openapi');
const { detectGraphql } = require('../bonus/graphql');
const { detectApiVersions } = require('../bonus/version');
const { calculateScore } = require('./scorer');

/**
 * Run full passive security analysis on a target API.
 */
async function analyze(targetUrl, options = {}) {
  const url = normalizeUrl(targetUrl);
  const startTime = Date.now();
  const onProgress = options.onProgress || (() => {});

  onProgress('Fetching baseline response...');
  const baseline = await fetchUrl(url);

  onProgress('Scanning rate limiting...');
  const rateLimit = await scanRateLimit(url);

  onProgress('Analyzing CORS policy...');
  const cors = await scanCors(url);

  onProgress('Validating security headers...');
  const headers = scanHeaders(baseline);

  onProgress('Detecting sensitive data leaks...');
  const leaks = await scanLeaks(url, baseline);

  let bonus = {};
  if (options.bonus !== false) {
    onProgress('Detecting OpenAPI/Swagger...');
    const openapi = await detectOpenApi(url);

    onProgress('Detecting GraphQL endpoints...');
    const graphql = await detectGraphql(url);

    onProgress('Tracking API versions...');
    const versions = detectApiVersions(url, [baseline]);

    bonus = { openapi, graphql, versions };
  }

  const results = {
    target: url,
    timestamp: new Date().toISOString(),
    durationMs: Date.now() - startTime,
    baseline: {
      status: baseline.status,
      contentType: baseline.contentType,
    },
    rateLimit,
    cors,
    headers,
    leaks,
    bonus,
  };

  results.score = calculateScore(results);

  return results;
}

module.exports = { analyze };
