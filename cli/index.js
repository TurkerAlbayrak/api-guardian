#!/usr/bin/env node
'use strict';

const { Command } = require('commander');
const { analyze } = require('../core/analyzer');
const { formatReport, formatJson } = require('../report/formatter');
const { shouldFailOnHighRisk } = require('../core/scorer');
const { exportPostmanCollection } = require('../bonus/postman');
const fs = require('fs');
const path = require('path');

const program = new Command();

program
  .name('api-guardian')
  .description('Lightweight API security gateway analyzer')
  .version('1.0.0')
  .argument('<url>', 'Target API URL to analyze')
  .option('--json', 'Output results as JSON')
  .option('--fail-on-high-risk', 'Exit with code 1 if risk is HIGH or CRITICAL (CI/CD gate)')
  .option('--fail-threshold <level>', 'Risk level threshold for CI failure (CRITICAL, HIGH, MEDIUM)', 'HIGH')
  .option('--postman <file>', 'Export Postman collection to file')
  .option('--no-bonus', 'Skip bonus detection modules')
  .option('--quiet', 'Suppress progress messages')
  .action(async (url, options) => {
    try {
      if (!options.quiet && !options.json) {
        console.log(`\n⚙️  Starting passive security analysis...\n`);
      }

      const results = await analyze(url, {
        bonus: options.bonus,
        onProgress: (msg) => {
          if (!options.quiet && !options.json) {
            process.stdout.write(`  → ${msg}\n`);
          }
        },
      });

      if (options.json) {
        console.log(formatJson(results));
      } else {
        console.log(formatReport(results));
      }

      if (options.postman) {
        const collection = exportPostmanCollection(results.target, results);
        const outPath = path.resolve(options.postman);
        fs.writeFileSync(outPath, JSON.stringify(collection, null, 2));
        if (!options.json) {
          console.log(`📦 Postman collection exported to: ${outPath}`);
        }
      }

      if (options.failOnHighRisk) {
        const shouldFail = shouldFailOnHighRisk(results.score, options.failThreshold);
        if (shouldFail) {
          console.error(`\n❌ CI gate failed: Risk level ${results.score.level} exceeds threshold ${options.failThreshold}`);
          process.exit(1);
        }
      }
    } catch (err) {
      console.error(`\n❌ Error: ${err.message}`);
      process.exit(1);
    }
  });

program.parse();
