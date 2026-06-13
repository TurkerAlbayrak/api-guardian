'use strict';

/**
 * Detect API version paths from URL and common versioned endpoints.
 */
function detectApiVersions(targetUrl, responses = []) {
  const versions = new Set();
  const findings = [];

  const versionPatterns = [
    /\/v(\d+(?:\.\d+)?)\//gi,
    /\/api\/v(\d+(?:\.\d+)?)/gi,
    /\/v(\d+(?:\.\d+)?)$/gi,
  ];

  for (const pattern of versionPatterns) {
    let match;
    while ((match = pattern.exec(targetUrl)) !== null) {
      versions.add(`v${match[1]}`);
    }
  }

  for (const resp of responses) {
  const body = resp.body || '';
    for (const pattern of versionPatterns) {
      let match;
      while ((match = pattern.exec(body)) !== null) {
        versions.add(`v${match[1]}`);
      }
    }
  }

  const commonVersions = ['v1', 'v2', 'v3'];
  for (const v of commonVersions) {
    if (targetUrl.includes(`/${v}/`) || targetUrl.includes(`/${v}`)) {
      versions.add(v);
    }
  }

  const sorted = [...versions].sort();
  for (const v of sorted) {
    findings.push({ version: v, source: 'url_or_response' });
  }

  return {
    detected: sorted.length > 0,
    versions: sorted,
    findings,
    latest: sorted.length > 0 ? sorted[sorted.length - 1] : null,
  };
}

module.exports = { detectApiVersions };
