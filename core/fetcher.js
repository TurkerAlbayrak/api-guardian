'use strict';

const DEFAULT_TIMEOUT = 10000;
const DEFAULT_HEADERS = {
  'User-Agent': 'api-guardian/1.0.0 (security-audit; passive)',
  Accept: 'application/json, text/plain, */*',
};

/**
 * Normalize and validate a target URL.
 */
function normalizeUrl(input) {
  let url = input.trim();
  if (!/^https?:\/\//i.test(url)) {
    url = `https://${url}`;
  }
  try {
    const parsed = new URL(url);
    if (!['http:', 'https:'].includes(parsed.protocol)) {
      throw new Error('Only HTTP and HTTPS URLs are supported');
    }
    return parsed.href.replace(/\/$/, '');
  } catch {
    throw new Error(`Invalid URL: ${input}`);
  }
}

/**
 * Perform a single HTTP request with timeout and error handling.
 */
async function fetchUrl(url, options = {}) {
  const {
    method = 'GET',
    headers = {},
    timeout = DEFAULT_TIMEOUT,
    body = undefined,
  } = options;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);

  try {
    const response = await fetch(url, {
      method,
      headers: { ...DEFAULT_HEADERS, ...headers },
      body,
      signal: controller.signal,
      redirect: 'follow',
    });

    const contentType = response.headers.get('content-type') || '';
    let bodyText = '';

    try {
      bodyText = await response.text();
    } catch {
      bodyText = '';
    }

    const normalizedHeaders = {};
    response.headers.forEach((value, key) => {
      normalizedHeaders[key.toLowerCase()] = value;
    });

    return {
      url,
      status: response.status,
      statusText: response.statusText,
      headers: normalizedHeaders,
      body: bodyText,
      contentType,
      ok: response.ok,
    };
  } catch (err) {
    if (err.name === 'AbortError') {
      throw new Error(`Request timed out after ${timeout}ms: ${url}`);
    }
    throw new Error(`Request failed for ${url}: ${err.message}`);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Send multiple requests sequentially (safe, low-volume probing).
 */
async function fetchSequential(url, count, options = {}) {
  const results = [];
  for (let i = 0; i < count; i++) {
    const result = await fetchUrl(url, options);
    results.push({ ...result, requestIndex: i + 1 });
  }
  return results;
}

/**
 * Send multiple requests in parallel (controlled burst).
 */
async function fetchBurst(url, count, options = {}) {
  const promises = Array.from({ length: count }, (_, i) =>
    fetchUrl(url, options).then((result) => ({ ...result, requestIndex: i + 1 }))
  );
  return Promise.all(promises);
}

module.exports = {
  normalizeUrl,
  fetchUrl,
  fetchSequential,
  fetchBurst,
  DEFAULT_TIMEOUT,
};
