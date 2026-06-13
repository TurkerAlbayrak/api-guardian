'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { normalizeUrl } = require('../core/fetcher');
const { scanText } = require('../detectors/sensitive_data');
const { analyzeHeaderExposure } = require('../detectors/exposure');
const { calculateScore, shouldFailOnHighRisk } = require('../core/scorer');
const { scanHeaders } = require('../scanners/headers');
const { detectApiVersions } = require('../bonus/version');
const { exportPostmanCollection } = require('../bonus/postman');

describe('fetcher', () => {
  it('normalizes URLs without protocol', () => {
    assert.equal(normalizeUrl('api.example.com'), 'https://api.example.com');
  });

  it('preserves https URLs', () => {
    assert.equal(normalizeUrl('https://api.example.com/v1'), 'https://api.example.com/v1');
  });

  it('removes trailing slash', () => {
    assert.equal(normalizeUrl('https://api.example.com/'), 'https://api.example.com');
  });

  it('rejects invalid URLs', () => {
    assert.throws(() => normalizeUrl('not a url'), /Invalid URL/);
  });
});

describe('sensitive_data detector', () => {
  it('detects email addresses', () => {
    const result = scanText('Contact: admin@example.com');
    assert.ok(result.hasLeaks);
    assert.ok(result.findings.some((f) => f.type === 'email'));
  });

  it('detects internal IPs', () => {
    const result = scanText('db_host: 10.0.0.5');
    assert.ok(result.findings.some((f) => f.type === 'internalIp'));
  });

  it('detects JWT tokens', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
    const result = scanText(jwt);
    assert.ok(result.findings.some((f) => f.type === 'jwt'));
  });

  it('detects password fields', () => {
    const result = scanText('"password": "123456"');
    assert.ok(result.findings.some((f) => f.type === 'password'));
  });

  it('returns clean for safe text', () => {
    const result = scanText('Hello world');
    assert.equal(result.hasLeaks, false);
  });
});

describe('exposure detector', () => {
  it('detects nginx version in Server header', () => {
    const result = analyzeHeaderExposure({ server: 'nginx/1.18.0' });
    assert.ok(result.hasVersionLeak);
    assert.equal(result.server, 'nginx/1.18.0');
  });

  it('detects X-Powered-By framework leak', () => {
    const result = analyzeHeaderExposure({ 'x-powered-by': 'Express' });
    assert.ok(result.hasFrameworkLeak);
  });
});

describe('headers scanner', () => {
  it('flags missing security headers', () => {
    const result = scanHeaders({ headers: { server: 'nginx/1.18.0' } });
    assert.ok(result.missingCount > 0);
    assert.equal(result.status, 'INCOMPLETE');
  });

  it('reports complete when all headers present', () => {
    const headers = {
      'content-security-policy': "default-src 'self'",
      'strict-transport-security': 'max-age=31536000',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin',
      'permissions-policy': 'geolocation=()',
      'x-frame-options': 'DENY',
    };
    const result = scanHeaders({ headers });
    assert.equal(result.status, 'COMPLETE');
    assert.equal(result.missingCount, 0);
  });
});

describe('scorer', () => {
  it('starts at 100 for secure API', () => {
    const results = {
      rateLimit: { rateLimited: true, risk: 'LOW' },
      cors: { risk: 'LOW' },
      leaks: { risk: 'LOW' },
      headers: {
        exposure: { hasVersionLeak: false, hasFrameworkLeak: false, hasDebugHeaders: false },
        securityHeaders: [
          { present: true, impact: 'high' },
          { present: true, impact: 'high' },
        ],
        missingCount: 0,
      },
    };
    const score = calculateScore(results);
    assert.equal(score.score, 100);
    assert.equal(score.level, 'SAFE');
  });

  it('deducts for no rate limiting', () => {
    const results = {
      rateLimit: { rateLimited: false, risk: 'HIGH' },
      cors: { risk: 'LOW' },
      leaks: { risk: 'LOW' },
      headers: {
        exposure: { hasVersionLeak: false, hasFrameworkLeak: false, hasDebugHeaders: false },
        securityHeaders: [],
        missingCount: 0,
      },
    };
    const score = calculateScore(results);
    assert.equal(score.score, 70);
  });

  it('deducts for critical CORS misconfiguration', () => {
    const results = {
      rateLimit: { rateLimited: true, risk: 'LOW' },
      cors: { risk: 'CRITICAL' },
      leaks: { risk: 'LOW' },
      headers: {
        exposure: { hasVersionLeak: false, hasFrameworkLeak: false, hasDebugHeaders: false },
        securityHeaders: [],
        missingCount: 0,
      },
    };
    const score = calculateScore(results);
    assert.equal(score.score, 75);
  });

  it('shouldFailOnHighRisk returns true for critical', () => {
    const scoreResult = { levelKey: 'CRITICAL', level: 'CRITICAL RISK', score: 20 };
    assert.ok(shouldFailOnHighRisk(scoreResult, 'HIGH'));
  });

  it('shouldFailOnHighRisk returns false for safe', () => {
    const scoreResult = { levelKey: 'SAFE', level: 'SAFE', score: 95 };
    assert.ok(!shouldFailOnHighRisk(scoreResult, 'HIGH'));
  });
});

describe('version detection', () => {
  it('detects version from URL', () => {
    const result = detectApiVersions('https://api.example.com/v2/users');
    assert.ok(result.detected);
    assert.ok(result.versions.includes('v2'));
  });
});

describe('postman export', () => {
  it('generates valid collection structure', () => {
    const collection = exportPostmanCollection('https://api.example.com/v1', {
      bonus: { openapi: { findings: [] }, graphql: { findings: [] }, versions: { versions: ['v1'] } },
    });
    assert.equal(collection.info.schema.includes('postman'), true);
    assert.ok(collection.item.length > 0);
  });
});
