'use strict';

const { scanText } = require('../detectors/sensitive_data');
const { fetchUrl } = require('../core/fetcher');

const ERROR_PATHS = ['/error', '/debug', '/api/error', '/api/v1/error'];

/**
 * Analyze API responses for sensitive data leaks and verbose errors.
 */
async function scanLeaks(targetUrl, baselineResponse) {
  const observations = [];
  const allFindings = [];
  let risk = 'LOW';
  let status = 'CLEAN';

  const baselineScan = scanText(baselineResponse?.body || '');
  allFindings.push(...baselineScan.findings.map((f) => ({ ...f, source: 'baseline' })));

  for (const path of ERROR_PATHS) {
    try {
      const base = new URL(targetUrl);
      const errorUrl = new URL(path, base.origin).href;
      const resp = await fetchUrl(errorUrl);
      const scan = scanText(resp.body);
      allFindings.push(...scan.findings.map((f) => ({ ...f, source: path })));
    } catch {
      // Non-existent paths are expected
    }
  }

  const uniqueFindings = dedupeFindings(allFindings);
  const critical = uniqueFindings.filter((f) => f.severity === 'critical');
  const high = uniqueFindings.filter((f) => f.severity === 'high');

  if (critical.length > 0) {
    status = 'CRITICAL LEAK';
    risk = 'CRITICAL';
    observations.push(`${critical.length} critical leak(s) detected`);
  } else if (high.length > 0) {
    status = 'DATA EXPOSURE';
    risk = 'HIGH';
    observations.push(`${high.length} high-severity exposure(s) found`);
  } else if (uniqueFindings.length > 0) {
    status = 'MINOR EXPOSURE';
    risk = 'MEDIUM';
    observations.push(`${uniqueFindings.length} potential sensitive pattern(s) found`);
  } else {
    observations.push('No sensitive data patterns detected in responses');
  }

  const categories = categorizeFindings(uniqueFindings);

  return {
    module: 'leaks',
    status,
    risk,
    findings: uniqueFindings,
    categories,
    observations,
    emailExposure: categories.email || false,
    internalIpExposure: categories.internalIp || false,
    debugInfoFound: categories.debugInfo || false,
    jwtExposure: categories.jwt || false,
    passwordExposure: categories.password || false,
  };
}

function dedupeFindings(findings) {
  const seen = new Set();
  return findings.filter((f) => {
    const key = `${f.type}:${f.sample}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function categorizeFindings(findings) {
  const cats = {};
  for (const f of findings) {
    cats[f.type] = true;
  }
  return cats;
}

module.exports = { scanLeaks };
