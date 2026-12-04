'use strict';

const { definePlugin } = require('@hydrahost/plugin-sdk');
const { version } = require('../package.json');
const { PLUGIN_ID, configSchema } = require('./policy.cjs');

module.exports = definePlugin({
  id: PLUGIN_ID,
  version,
  configSchema,
  allowedGates: ['provision.authorize'],
  backendModule: async () => require('./backend.cjs'),
});
