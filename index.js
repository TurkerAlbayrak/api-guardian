'use strict';

const { analyze } = require('./core/analyzer');
const { calculateScore } = require('./core/scorer');
const { normalizeUrl, fetchUrl } = require('./core/fetcher');
const { formatReport, formatJson } = require('./report/formatter');

module.exports = {
  analyze,
  calculateScore,
  normalizeUrl,
  fetchUrl,
  formatReport,
  formatJson,
};
