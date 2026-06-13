'use strict';

const PATTERNS = {
  email: {
    regex: /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g,
    label: 'Email address',
    severity: 'medium',
  },
  phone: {
    regex: /(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}/g,
    label: 'Phone number',
    severity: 'low',
  },
  apiKey: {
    regex: /(?:api[_\-]?key|apikey|api_secret|secret_key)\s*[:=]\s*['"]?([a-zA-Z0-9_\-]{16,})['"]?/gi,
    label: 'API key',
    severity: 'critical',
  },
  jwt: {
    regex: /eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+/g,
    label: 'JWT token',
    severity: 'critical',
  },
  awsKey: {
    regex: /AKIA[0-9A-Z]{16}/g,
    label: 'AWS access key',
    severity: 'critical',
  },
  privateKey: {
    regex: /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/g,
    label: 'Private key',
    severity: 'critical',
  },
  internalIp: {
    regex: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g,
    label: 'Internal IP address',
    severity: 'high',
  },
  password: {
    regex: /"?password"?|"?passwd"?|"?pwd"?\s*[:=]\s*['"]?([^'"\s,}{]+)['"]?|(?:password|passwd|pwd)\s*[:=]\s*['"]?([^'"\s,}{]+)['"]?/gi,
    label: 'Password field',
    severity: 'critical',
  },
  dbError: {
    regex: /(?:SQL syntax|ORA-\d+|mysql_fetch|pg_query|sqlite3?\.|MongoError|SequelizeDatabaseError|SQLSTATE)/gi,
    label: 'Database error message',
    severity: 'high',
  },
  stackTrace: {
    regex: /(?:Traceback \(most recent call last\)|Exception in thread|at [a-zA-Z0-9_.]+\([^)]+\)|\.js:\d+:\d+)/g,
    label: 'Stack trace',
    severity: 'high',
  },
  debugInfo: {
    regex: /(?:debug\s*[:=]\s*true|__debug__|X-Debug|debug_mode|development mode)/gi,
    label: 'Debug information',
    severity: 'medium',
  },
  dbHost: {
    regex: /(?:db_host|database_host|db_url|DATABASE_URL)\s*[:=]\s*['"]?([^'"\s,}{]+)['"]?/gi,
    label: 'Database host reference',
    severity: 'high',
  },
};

/**
 * Scan text for sensitive data patterns.
 */
function scanText(text) {
  if (!text || typeof text !== 'string') {
    return { findings: [], hasLeaks: false };
  }

  const findings = [];
  const seen = new Set();

  for (const [type, config] of Object.entries(PATTERNS)) {
    const matches = text.match(config.regex);
    if (matches) {
      const unique = [...new Set(matches)].slice(0, 5);
      for (const match of unique) {
        const key = `${type}:${match}`;
        if (!seen.has(key)) {
          seen.add(key);
          findings.push({
            type,
            label: config.label,
            severity: config.severity,
            sample: truncate(match, 80),
          });
        }
      }
    }
  }

  return {
    findings,
    hasLeaks: findings.length > 0,
    criticalCount: findings.filter((f) => f.severity === 'critical').length,
    highCount: findings.filter((f) => f.severity === 'high').length,
  };
}

function truncate(str, max) {
  if (str.length <= max) return str;
  return str.slice(0, max - 3) + '...';
}

module.exports = { scanText, PATTERNS };
