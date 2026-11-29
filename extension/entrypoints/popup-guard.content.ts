import { runGuard } from '../lib/popguard';

// Registered at runtime (see `GuardScript`) while connected, not in the manifest.
export default defineContentScript({
  registration: 'runtime',
  matches: ['<all_urls>'], // as friendly-frames: WXT copies these into host_permissions; the registration narrows to http(s)
  allFrames: true,
  runAt: 'document_start',
  main() {
    runGuard();
  },
});
