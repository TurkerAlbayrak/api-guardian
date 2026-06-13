'use strict';

const { fetchUrl } = require('../core/fetcher');

const GRAPHQL_PATHS = [
  '/graphql',
  '/api/graphql',
  '/v1/graphql',
  '/query',
  '/gql',
];

/**
 * Detect GraphQL endpoint exposure.
 */
async function detectGraphql(targetUrl) {
  const findings = [];
  let detected = false;

  const base = new URL(targetUrl);

  for (const path of GRAPHQL_PATHS) {
    try {
      const url = new URL(path, base.origin).href;
      const resp = await fetchUrl(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: '{ __typename }' }),
      });

      const isGraphql =
        resp.body.includes('__typename') ||
        resp.body.includes('GraphQL') ||
        resp.headers['content-type']?.includes('json') &&
          (resp.body.includes('data') || resp.body.includes('errors'));

      if (isGraphql && resp.status < 500) {
        detected = true;
        findings.push({
          path,
          url,
          status: resp.status,
          introspectionPossible: resp.body.includes('__schema') || resp.status === 200,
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

module.exports = { detectGraphql, GRAPHQL_PATHS };
