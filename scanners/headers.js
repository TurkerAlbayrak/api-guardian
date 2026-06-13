'use strict';

const { analyzeHeaderExposure } = require('../detectors/exposure');

const SECURITY_HEADERS = [
  {
    key: 'content-security-policy',
    name: 'CSP',
    impact: 'high',
    description: 'Prevents XSS and data injection attacks',
  },
  {
    key: 'strict-transport-security',
    name: 'HSTS',
    impact: 'high',
    description: 'Enforces HTTPS connections',
  },
  {
    key: 'x-content-type-options',
    name: 'X-Content-Type-Options',
    impact: 'medium',
    description: 'Prevents MIME-type sniffing',
  },
  {
    key: 'referrer-policy',
    name: 'Referrer-Policy',
    impact: 'medium',
    description: 'Controls referrer information leakage',
  },
  {
    key: 'permissions-policy',
    name: 'Permissions-Policy',
    impact: 'medium',
    description: 'Restricts browser feature access',
  },
  {
    key: 'x-frame-options',
    name: 'X-Frame-Options',
    impact: 'medium',
    description: 'Prevents clickjacking attacks',
  },
];

/**
 * Validate security headers and analyze exposed/version headers.
 */
function scanHeaders(response) {
  const headers = response?.headers || {};
  const exposure = analyzeHeaderExposure(headers);

  const securityResults = SECURITY_HEADERS.map((def) => {
    const value = headers[def.key];
    return {
      key: def.key,
      name: def.name,
      present: !!value,
      value: value || null,
      impact: def.impact,
      description: def.description,
    };
  });

  const missing = securityResults.filter((h) => !h.present);
  const missingHigh = missing.filter((h) => h.impact === 'high');
  const missingMedium = missing.filter((h) => h.impact === 'medium');

  let risk = 'LOW';
  if (missingHigh.length >= 2) risk = 'HIGH';
  else if (missingHigh.length >= 1 || missingMedium.length >= 3) risk = 'MEDIUM';

  if (exposure.hasVersionLeak) {
    risk = risk === 'LOW' ? 'MEDIUM' : risk;
  }

  return {
    module: 'headers',
    status: missing.length === 0 ? 'COMPLETE' : 'INCOMPLETE',
    risk,
    securityHeaders: securityResults,
    missingCount: missing.length,
    missingHeaders: missing.map((h) => h.name),
    exposure,
    observations: buildObservations(securityResults, exposure),
  };
}

function buildObservations(securityResults, exposure) {
  const obs = [];
  const missing = securityResults.filter((h) => !h.present);
  if (missing.length > 0) {
    obs.push(`Missing security headers: ${missing.map((h) => h.name).join(', ')}`);
  }
  if (exposure.server) {
    obs.push(`Server header: ${exposure.server}`);
  }
  if (exposure.poweredBy) {
    obs.push(`X-Powered-By: ${exposure.poweredBy}`);
  }
  if (exposure.hasFrameworkLeak) {
    obs.push('Framework leakage detected in response headers');
  }
  if (exposure.hasDebugHeaders) {
    obs.push('Debug or internal service headers found');
  }
  return obs;
}

module.exports = { scanHeaders, SECURITY_HEADERS };
