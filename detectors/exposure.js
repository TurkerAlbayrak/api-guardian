'use strict';

const SERVER_PATTERNS = [
  { regex: /nginx\/[\d.]+/i, label: 'nginx' },
  { regex: /Apache\/[\d.]+/i, label: 'Apache' },
  { regex: /Microsoft-IIS\/[\d.]+/i, label: 'IIS' },
  { regex: /cloudflare/i, label: 'Cloudflare' },
  { regex: /Express/i, label: 'Express' },
  { regex: /Django/i, label: 'Django' },
  { regex: /Spring/i, label: 'Spring Boot' },
  { regex: /Laravel/i, label: 'Laravel' },
  { regex: /PHP\/[\d.]+/i, label: 'PHP' },
  { regex: /gunicorn/i, label: 'Gunicorn' },
  { regex: /Caddy/i, label: 'Caddy' },
];

const DEBUG_HEADERS = [
  'x-debug',
  'x-debug-info',
  'x-debug-token',
  'x-runtime',
  'x-request-id',
  'x-correlation-id',
  'x-backend-server',
  'x-upstream',
  'x-served-by',
];

const FRAMEWORK_HEADERS = {
  'x-powered-by': 'Framework runtime',
  'x-aspnet-version': 'ASP.NET version',
  'x-aspnetmvc-version': 'ASP.NET MVC version',
  'x-drupal-cache': 'Drupal',
  'x-generator': 'CMS generator',
  'x-laravel-version': 'Laravel version',
  'x-symfony-cache': 'Symfony',
};

/**
 * Analyze response headers for version disclosure and framework leaks.
 */
function analyzeHeaderExposure(headers) {
  const exposures = [];
  const normalized = headers || {};

  const server = normalized['server'];
  if (server) {
    let versionDetected = false;
    for (const pattern of SERVER_PATTERNS) {
      if (pattern.regex.test(server)) {
        versionDetected = true;
        exposures.push({
          header: 'server',
          value: server,
          type: 'version_disclosure',
          label: `${pattern.label} version exposed`,
          severity: 'medium',
        });
        break;
      }
    }
    if (!versionDetected) {
      exposures.push({
        header: 'server',
        value: server,
        type: 'server_disclosure',
        label: 'Server header present',
        severity: 'low',
      });
    }
  }

  const poweredBy = normalized['x-powered-by'];
  if (poweredBy) {
    exposures.push({
      header: 'x-powered-by',
      value: poweredBy,
      type: 'framework_leak',
      label: `X-Powered-By: ${poweredBy}`,
      severity: 'medium',
    });
  }

  for (const [header, label] of Object.entries(FRAMEWORK_HEADERS)) {
    const value = normalized[header];
    if (value) {
      exposures.push({
        header,
        value,
        type: 'framework_leak',
        label: `${label}: ${value}`,
        severity: 'medium',
      });
    }
  }

  for (const header of DEBUG_HEADERS) {
    const value = normalized[header];
    if (value) {
      exposures.push({
        header,
        value,
        type: 'debug_header',
        label: `Debug/internal header: ${header}`,
        severity: header.startsWith('x-debug') ? 'high' : 'low',
      });
    }
  }

  const hasVersionLeak = exposures.some(
    (e) => e.type === 'version_disclosure' || e.type === 'framework_leak'
  );

  return {
    exposures,
    hasVersionLeak,
    hasFrameworkLeak: exposures.some((e) => e.type === 'framework_leak'),
    hasDebugHeaders: exposures.some((e) => e.type === 'debug_header'),
    server: server || null,
    poweredBy: poweredBy || null,
  };
}

module.exports = { analyzeHeaderExposure, SERVER_PATTERNS, DEBUG_HEADERS };
