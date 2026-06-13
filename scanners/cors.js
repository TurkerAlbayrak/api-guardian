'use strict';

const { fetchUrl } = require('../core/fetcher');

const TEST_ORIGINS = [
  'https://evil-attacker.com',
  'https://malicious.example.org',
  'null',
];

/**
 * Analyze CORS policy via header inspection and origin reflection tests.
 */
async function scanCors(targetUrl) {
  const observations = [];
  let status = 'SECURE';
  let risk = 'LOW';
  let allowOrigin = null;
  let allowCredentials = false;
  let allowMethods = null;

  try {
    const baseline = await fetchUrl(targetUrl);
    allowOrigin = baseline.headers['access-control-allow-origin'] || null;
    allowCredentials =
      (baseline.headers['access-control-allow-credentials'] || '').toLowerCase() === 'true';
    allowMethods = baseline.headers['access-control-allow-methods'] || null;

    if (!allowOrigin) {
      for (const origin of TEST_ORIGINS) {
        const resp = await fetchUrl(targetUrl, {
          headers: { Origin: origin },
        });
        const reflected = resp.headers['access-control-allow-origin'];
        if (reflected) {
          allowOrigin = reflected;
          allowCredentials =
            (resp.headers['access-control-allow-credentials'] || '').toLowerCase() === 'true';
          allowMethods = resp.headers['access-control-allow-methods'] || allowMethods;
          break;
        }
      }
    }

    if (!allowOrigin) {
      status = 'SECURE';
      risk = 'LOW';
      observations.push('No CORS headers exposed (default deny)');
    } else if (allowOrigin === '*' && allowCredentials) {
      status = 'CRITICAL MISCONFIGURATION';
      risk = 'CRITICAL';
      observations.push('Wildcard origin with credentials allowed — critical exposure');
    } else if (allowOrigin === '*') {
      status = 'MISCONFIGURED';
      risk = 'MEDIUM';
      observations.push('Wildcard Access-Control-Allow-Origin without credential restriction');
    } else {
      const reflectionResults = await testOriginReflection(targetUrl);
      const reflects = reflectionResults.some((r) => r.reflected);

      if (reflects) {
        status = 'CRITICAL MISCONFIGURATION';
        risk = 'CRITICAL';
        observations.push('Origin reflection detected without validation');
        observations.push(
          `Reflected origin: ${reflectionResults.find((r) => r.reflected)?.origin}`
        );
      } else if (allowCredentials) {
        status = 'MISCONFIGURED';
        risk = 'MEDIUM';
        observations.push('Credentials allowed — verify origin whitelist is strict');
      } else {
        status = 'SECURE';
        risk = 'LOW';
        observations.push(`Specific origin policy: ${allowOrigin}`);
      }
    }

    if (allowMethods && /DELETE|PUT|PATCH/i.test(allowMethods)) {
      observations.push(`Potentially dangerous methods allowed: ${allowMethods}`);
      if (risk === 'LOW') {
        risk = 'MEDIUM';
        status = 'MISCONFIGURED';
      }
    }
  } catch (err) {
    observations.push(`CORS probe error: ${err.message}`);
    status = 'PROBE_FAILED';
    risk = 'UNKNOWN';
  }

  return {
    module: 'cors',
    status,
    risk,
    allowOrigin,
    allowCredentials,
    allowMethods,
    observations,
  };
}

async function testOriginReflection(targetUrl) {
  const results = [];
  for (const origin of TEST_ORIGINS) {
    try {
      const resp = await fetchUrl(targetUrl, { headers: { Origin: origin } });
      const acao = resp.headers['access-control-allow-origin'];
      results.push({
        origin,
        reflected: acao === origin || acao === '*',
        acao,
      });
    } catch {
      results.push({ origin, reflected: false, acao: null });
    }
  }
  return results;
}

module.exports = { scanCors };
