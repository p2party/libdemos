// Pre-js for no_random_source_test: hide every secure random source that
// libsodium's JavaScript generator could find, so the test can check that
// the library stops instead of producing bytes. globalThis.crypto is
// removed, and require('crypto') fails.
Object.defineProperty(globalThis, 'crypto', {
  value: undefined,
  configurable: true,
  writable: true,
});
var require = (function (original) {
  return function (name) {
    if (name === 'crypto' || name === 'node:crypto') {
      throw new Error('crypto is unavailable in this test');
    }
    return original(name);
  };
})(require);
