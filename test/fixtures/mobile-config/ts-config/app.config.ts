// Fixture: vsg must read this file as text and never run it. If it ever executes, it writes EXECUTED.marker.
require('fs').writeFileSync('EXECUTED.marker', 'executed');

export default {
  name: 'TsApp',
  scheme: ['tsapp'],
  android: { usesCleartextTraffic: true, permissions: ['READ_SMS'] },
  ios: { infoPlist: { NSAppTransportSecurity: { NSAllowsArbitraryLoads: true } } },
};
