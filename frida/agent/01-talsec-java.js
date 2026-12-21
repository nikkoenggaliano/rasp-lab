/*
 * 01-talsec-java.js - defeat APP 01 (freeRASP Community).
 *
 * freeRASP's detectors are native and good. Its DELIVERY is a LocalBroadcast
 * into a Java interface. We do not touch the detectors at all; we cut the
 * wire between them and the app.
 *
 * Three independent cuts, any one of which is enough:
 *   A. make ThreatListener.onReceive a no-op         (nothing is ever dispatched)
 *   B. replace every ThreatDetected callback         (dispatch happens, app ignores it)
 *   C. neuter Talsec.start                           (the SDK never runs)
 *
 * A is the one to prefer: the SDK keeps running, so anything that checks
 * "is freeRASP alive" still sees a healthy SDK.
 *
 *   frida -U -f id.nikko.rasplab.talsecfree -l lib/rasplab.js -l 01-talsec-java.js
 */
import Java from 'frida-java-bridge';
import L from './lib/rasplab.js';
L.whenClass([
  'com.aheaditec.talsec_security.security.api.ThreatListener',
  'id.nikko.rasplab.talsecfree.MainActivity',
], function () {
  const PKG = 'com.aheaditec.talsec_security.security.api.';

  // ---- cut A: the broadcast never reaches the listener --------------------
  try {
    const TL = Java.use(PKG + 'ThreatListener');
    TL.onReceive.implementation = function (ctx, intent) {
      L.ok('swallowed a freeRASP broadcast: ' + (intent ? intent.getAction() : 'null'));
      // deliberately do not call this.onReceive(...)
    };
    L.ok('cut A: ThreatListener.onReceive is a sink');
  } catch (e) {
    L.bad('cut A failed: ' + e);
  }

  // ---- cut B: belt and braces on the app's own callbacks ------------------
  const CALLBACKS = [
    'onRootDetected', 'onDebuggerDetected', 'onEmulatorDetected', 'onTamperDetected',
    'onUntrustedInstallationSourceDetected', 'onHookDetected', 'onDeviceBindingDetected',
    'onObfuscationIssuesDetected', 'onScreenshotDetected', 'onScreenRecordingDetected',
    'onMultiInstanceDetected', 'onMalwareDetected',
    'onUnlockedDeviceDetected', 'onHardwareBackedKeystoreNotAvailableDetected',
    'onDeveloperModeDetected', 'onADBEnabledDetected', 'onSystemVPNDetected',
  ];
  try {
    const Act = Java.use('id.nikko.rasplab.talsecfree.MainActivity');
    let n = 0;
    CALLBACKS.forEach(function (name) {
      if (!Act[name]) return;
      Act[name].overloads.forEach(function (ov) {
        ov.implementation = function () {
          L.ok('suppressed ' + name);
          return;
        };
      });
      n++;
    });
    L.ok('cut B: ' + n + ' app callbacks neutered');
  } catch (e) {
    L.warn('cut B skipped (' + e + ')');
  }

  // ---- cut C: shown, not used - it changes observable SDK state -----------
  // Java.use(PKG + 'Talsec').start.implementation = function () {
  //   L.ok('Talsec.start suppressed entirely');
  // };

  L.log('freeRASP is still running. It just has nowhere to report.');
});
