/*
 * app16 VersionGate - the whole point is that there is nothing to defeat here.
 * No RASP, no native layer, no obfuscation. One Java method decides whether
 * the app opens, so we replace what that method returns.
 */
Java.perform(function () {
    var VersionChecker = Java.use('id.nikko.versiongate.VersionChecker');

    VersionChecker.getInstalledVersion.implementation = function () {
        var real = this.getInstalledVersion();   // the untouched method
        console.log('[*] getInstalledVersion() = ' + real + ' -> lying with 1337');
        return 1337;
    };

    console.log('[+] hook installed, the gate now compares 1337 < 1337');
});
