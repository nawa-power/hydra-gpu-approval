'use strict';

const { Module } = require('@nestjs/common');
const { LifecycleGateRejection, PLUGIN_GATE_BUS, getPluginConfigToken } = require('@hydrahost/plugin-sdk');
const { ApprovalRefusal, checkGpuLease } = require('./check.cjs');
const { PLUGIN_ID, loadSettings } = require('./policy.cjs');

class GpuApprovalGate {
  constructor(bus, config) {
    this.bus = bus;
    this.config = config;
  }

  async onModuleInit() {
    const settings = await loadSettings(this.config);
    // Check the protected device before ordinary handlers that may park a provisioning job.
    this.unregister = this.bus.register('provision.authorize', async ({ organizationId, deviceId, jobId }) => {
      if (typeof deviceId !== 'string' || !deviceId.trim()) {
        throw new LifecycleGateRejection('The provisioning request must identify the server');
      }
      if (!settings.devices.has(deviceId)) return;
      try {
        await checkGpuLease(settings, { organizationId, deviceId, jobId, purpose: 'provision' });
      } catch (error) {
        if (error instanceof ApprovalRefusal) throw new LifecycleGateRejection(error.message, error.kind);
        throw error;
      }
    }, { priority: -1000 });
  }

  onModuleDestroy() {
    this.unregister?.();
  }
}

class GpuApprovalModule {}
Module({
  providers: [{
    provide: GpuApprovalGate,
    inject: [PLUGIN_GATE_BUS, getPluginConfigToken(PLUGIN_ID)],
    useFactory: (bus, settings) => new GpuApprovalGate(bus, settings),
  }],
})(GpuApprovalModule);

module.exports = GpuApprovalModule;
