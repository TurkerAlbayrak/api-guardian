'use strict';

const { fetchUrl } = require('../core/fetcher');

const OPENAPI_PATHS = [
  '/openapi.json',
  '/swagger.json',
  '/api-docs',
  '/api/swagger.json',
  '/v1/openapi.json',
  '/v2/openapi.json',
  '/docs/openapi.json',
  '/swagger/v1/swagger.json',
  '/api/openapi.json',
];

/**
 * Detect exposed OpenAPI/Swagger schema endpoints.
 */
async function detectOpenApi(targetUrl) {
  const findings = [];
  let detected = false;

  const base = new URL(targetUrl);

  for (const path of OPENAPI_PATHS) {
    try {
      const url = new URL(path, base.origin).href;
      const resp = await fetchUrl(url);
      if (resp.ok && isOpenApiContent(resp)) {
        detected = true;
        findings.push({
          path,
          url,
          status: resp.status,
          contentType: resp.contentType,
        });
      }
    } catch {
      // Path not available
    }
  }

  return {
    detected,
    findings,
    count: findings.length,
  };
}

function isOpenApiContent(resp) {
  const body = resp.body || '';
  const ct = resp.contentType || '';

  if (ct.includes('json') || ct.includes('yaml')) {
    if (body.includes('openapi') || body.includes('swagger')) {
      return true;
    }
    try {
      const json = JSON.parse(body);
      return json.openapi || json.swagger;
    } catch {
      return false;
    }
  }
  return false;
}

module.exports = { detectOpenApi, OPENAPI_PATHS };
