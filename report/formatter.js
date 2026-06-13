'use strict';

const SEPARATOR = '━━━━━━━━━━━━━━━━━━━━━━━';

const RISK_ICONS = {
  CRITICAL: '🔴',
  HIGH: '❌',
  MEDIUM: '⚠️',
  LOW: '✅',
  SAFE: '✅',
  UNKNOWN: '❓',
};

function riskIcon(risk) {
  return RISK_ICONS[risk] || '•';
}

/**
 * Format scan results as human-readable CLI report.
 */
function formatReport(results) {
  const lines = [];

  lines.push('');
  lines.push('⚙️  API-GUARDIAN REPORT');
  lines.push('');
  lines.push(`Target: ${results.target}`);
  lines.push(SEPARATOR);

  lines.push('🚦 RATE LIMITING');
  const rl = results.rateLimit;
  lines.push(`- Status: ${rl.status} ${riskIcon(rl.risk)}`);
  lines.push(`- Risk: ${rl.risk}`);
  lines.push(`- Limit type: ${rl.limitType}`);
  if (rl.thresholdEstimate) {
    lines.push(`- Threshold estimate: ~${rl.thresholdEstimate} requests`);
  }
  for (const obs of rl.observations) {
    lines.push(`- Observation: ${obs}`);
  }
  lines.push(SEPARATOR);

  lines.push('🌐 CORS POLICY');
  const cors = results.cors;
  lines.push(`- Access-Control-Allow-Origin: ${cors.allowOrigin || 'Not set'}`);
  lines.push(`- Credentials: ${cors.allowCredentials ? 'TRUE ⚠️' : 'FALSE'}`);
  if (cors.allowMethods) {
    lines.push(`- Methods: ${cors.allowMethods}`);
  }
  lines.push(`- Status: ${cors.status}`);
  lines.push(`- Risk: ${cors.risk}`);
  for (const obs of cors.observations) {
    lines.push(`- ${obs}`);
  }
  lines.push(SEPARATOR);

  lines.push('📡 EXPOSED HEADERS');
  const exp = results.headers.exposure;
  if (exp.server) lines.push(`- Server: ${exp.server}`);
  if (exp.poweredBy) lines.push(`- X-Powered-By: ${exp.poweredBy}`);
  if (exp.exposures.length > 0) {
    for (const e of exp.exposures.slice(0, 5)) {
      lines.push(`- ${e.label}`);
    }
  } else {
    lines.push('- No significant header exposure detected');
  }
  lines.push(SEPARATOR);

  lines.push('🔓 DATA LEAK ANALYSIS');
  const leaks = results.leaks;
  lines.push(`- Status: ${leaks.status}`);
  lines.push(`- Email exposure: ${leaks.emailExposure ? 'YES' : 'NO'}`);
  lines.push(`- Internal IP: ${leaks.internalIpExposure ? 'YES' : 'NO'}`);
  lines.push(`- JWT exposure: ${leaks.jwtExposure ? 'YES' : 'NO'}`);
  lines.push(`- Password exposure: ${leaks.passwordExposure ? 'YES' : 'NO'}`);
  lines.push(`- Debug info: ${leaks.debugInfoFound ? 'FOUND' : 'NOT FOUND'}`);
  if (leaks.findings.length > 0) {
    for (const f of leaks.findings.slice(0, 5)) {
      lines.push(`- ${f.label}: ${f.sample} (${f.severity})`);
    }
    if (leaks.findings.length > 5) {
      lines.push(`- ... and ${leaks.findings.length - 5} more finding(s)`);
    }
  }
  lines.push(SEPARATOR);

  lines.push('🔐 SECURITY HEADERS');
  for (const h of results.headers.securityHeaders) {
    const status = h.present ? 'Present' : 'Missing';
    const marker = h.present ? '✅' : '❌';
    lines.push(`- ${h.name}: ${status} ${marker}`);
  }
  lines.push(SEPARATOR);

  if (results.bonus && Object.keys(results.bonus).length > 0) {
    lines.push('🔍 BONUS DETECTIONS');

    if (results.bonus.openapi?.detected) {
      lines.push(`- OpenAPI/Swagger: DETECTED (${results.bonus.openapi.count} endpoint(s))`);
      for (const f of results.bonus.openapi.findings) {
        lines.push(`  → ${f.path}`);
      }
    } else {
      lines.push('- OpenAPI/Swagger: Not detected');
    }

    if (results.bonus.graphql?.detected) {
      lines.push(`- GraphQL: DETECTED (${results.bonus.graphql.count} endpoint(s))`);
      for (const f of results.bonus.graphql.findings) {
        lines.push(`  → ${f.path}`);
      }
    } else {
      lines.push('- GraphQL: Not detected');
    }

    if (results.bonus.versions?.detected) {
      lines.push(`- API versions: ${results.bonus.versions.versions.join(', ')}`);
    } else {
      lines.push('- API versions: Not detected in URL');
    }
    lines.push(SEPARATOR);
  }

  const score = results.score;
  lines.push(`📊 FINAL RISK SCORE: ${score.score}/100 (${score.level})`);
  lines.push('');
  lines.push('💡 RECOMMENDATIONS:');
  if (score.recommendations.length > 0) {
    for (const rec of score.recommendations) {
      lines.push(`- ${rec}`);
    }
  } else {
    lines.push('- No critical recommendations. API security posture looks good.');
  }
  lines.push('');

  return lines.join('\n');
}

/**
 * Format scan results as JSON.
 */
function formatJson(results) {
  return JSON.stringify(results, null, 2);
}

module.exports = { formatReport, formatJson, SEPARATOR };
