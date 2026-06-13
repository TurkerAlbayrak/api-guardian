'use strict';

const RISK_LEVELS = {
  CRITICAL: { min: 0, max: 29, label: 'CRITICAL RISK' },
  HIGH: { min: 30, max: 49, label: 'HIGH RISK' },
  MEDIUM: { min: 50, max: 69, label: 'MEDIUM RISK' },
  LOW: { min: 70, max: 84, label: 'LOW RISK' },
  SAFE: { min: 85, max: 100, label: 'SAFE' },
};

const PENALTIES = {
  noRateLimit: 30,
  weakRateLimit: 15,
  corsCritical: 25,
  corsMisconfigured: 12,
  sensitiveLeakCritical: 30,
  sensitiveLeakHigh: 20,
  sensitiveLeakMedium: 10,
  serverVersionExposed: 10,
  frameworkLeak: 8,
  missingSecurityHeaders: 10,
  missingHighSecurityHeaders: 5,
  debugHeaders: 8,
  openapiExposed: 5,
  graphqlExposed: 3,
};

/**
 * Calculate final risk score from scan results.
 */
function calculateScore(results) {
  let score = 100;
  const deductions = [];
  const recommendations = [];

  const rateLimit = results.rateLimit;
  if (rateLimit) {
    if (!rateLimit.rateLimited && rateLimit.risk === 'HIGH') {
      score -= PENALTIES.noRateLimit;
      deductions.push({ reason: 'No rate limiting detected', points: PENALTIES.noRateLimit });
      recommendations.push('Implement rate limiting (IP + token based)');
    } else if (rateLimit.risk === 'MEDIUM') {
      score -= PENALTIES.weakRateLimit;
      deductions.push({ reason: 'Weak rate limiting', points: PENALTIES.weakRateLimit });
      recommendations.push('Strengthen rate limiting thresholds and add Retry-After headers');
    }
  }

  const cors = results.cors;
  if (cors) {
    if (cors.risk === 'CRITICAL') {
      score -= PENALTIES.corsCritical;
      deductions.push({ reason: 'Critical CORS misconfiguration', points: PENALTIES.corsCritical });
      recommendations.push('Fix CORS policy (avoid wildcard with credentials, validate origins)');
    } else if (cors.risk === 'MEDIUM') {
      score -= PENALTIES.corsMisconfigured;
      deductions.push({ reason: 'CORS misconfiguration', points: PENALTIES.corsMisconfigured });
      recommendations.push('Review CORS origin whitelist and method restrictions');
    }
  }

  const leaks = results.leaks;
  if (leaks) {
    if (leaks.risk === 'CRITICAL') {
      score -= PENALTIES.sensitiveLeakCritical;
      deductions.push({ reason: 'Critical sensitive data leak', points: PENALTIES.sensitiveLeakCritical });
      recommendations.push('Sanitize API responses and disable debug mode in production');
    } else if (leaks.risk === 'HIGH') {
      score -= PENALTIES.sensitiveLeakHigh;
      deductions.push({ reason: 'Sensitive data exposure', points: PENALTIES.sensitiveLeakHigh });
      recommendations.push('Remove sensitive data from API responses');
    } else if (leaks.risk === 'MEDIUM') {
      score -= PENALTIES.sensitiveLeakMedium;
      deductions.push({ reason: 'Minor data exposure', points: PENALTIES.sensitiveLeakMedium });
    }
  }

  const headers = results.headers;
  if (headers?.exposure) {
    if (headers.exposure.hasVersionLeak) {
      score -= PENALTIES.serverVersionExposed;
      deductions.push({ reason: 'Server version exposed', points: PENALTIES.serverVersionExposed });
      recommendations.push('Remove server version headers (Server, X-Powered-By)');
    }
    if (headers.exposure.hasFrameworkLeak) {
      score -= PENALTIES.frameworkLeak;
      deductions.push({ reason: 'Framework leakage', points: PENALTIES.frameworkLeak });
    }
    if (headers.exposure.hasDebugHeaders) {
      score -= PENALTIES.debugHeaders;
      deductions.push({ reason: 'Debug headers exposed', points: PENALTIES.debugHeaders });
      recommendations.push('Remove debug and internal service headers');
    }
  }

  if (headers) {
    const missingHigh = headers.securityHeaders?.filter((h) => !h.present && h.impact === 'high') || [];
    if (missingHigh.length >= 2) {
      score -= PENALTIES.missingSecurityHeaders;
      deductions.push({ reason: 'Missing critical security headers', points: PENALTIES.missingSecurityHeaders });
      recommendations.push('Add missing security headers (CSP, HSTS, X-Content-Type-Options)');
    } else if (headers.missingCount >= 3) {
      score -= PENALTIES.missingHighSecurityHeaders;
      deductions.push({ reason: 'Multiple security headers missing', points: PENALTIES.missingHighSecurityHeaders });
      recommendations.push('Add missing security headers');
    }
  }

  const bonus = results.bonus;
  if (bonus?.openapi?.detected) {
    score -= PENALTIES.openapiExposed;
    deductions.push({ reason: 'OpenAPI/Swagger schema exposed', points: PENALTIES.openapiExposed });
    recommendations.push('Restrict OpenAPI schema access in production');
  }
  if (bonus?.graphql?.detected) {
    score -= PENALTIES.graphqlExposed;
    deductions.push({ reason: 'GraphQL endpoint detected', points: PENALTIES.graphqlExposed });
  }

  score = Math.max(0, Math.min(100, score));
  const level = getRiskLevel(score);

  return {
    score,
    level: level.label,
    levelKey: Object.keys(RISK_LEVELS).find((k) => RISK_LEVELS[k].label === level.label),
    deductions,
    recommendations: [...new Set(recommendations)],
  };
}

function getRiskLevel(score) {
  for (const level of Object.values(RISK_LEVELS)) {
    if (score >= level.min && score <= level.max) {
      return level;
    }
  }
  return RISK_LEVELS.CRITICAL;
}

function shouldFailOnHighRisk(scoreResult, threshold = 'HIGH') {
  const thresholdLevels = {
    CRITICAL: ['CRITICAL'],
    HIGH: ['CRITICAL', 'HIGH'],
    MEDIUM: ['CRITICAL', 'HIGH', 'MEDIUM'],
  };
  const failLevels = thresholdLevels[threshold] || thresholdLevels.HIGH;
  return failLevels.includes(scoreResult.levelKey);
}

module.exports = {
  calculateScore,
  getRiskLevel,
  shouldFailOnHighRisk,
  RISK_LEVELS,
  PENALTIES,
};
