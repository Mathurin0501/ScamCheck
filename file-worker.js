'use strict';

importScripts('./files.js', './pdf-content.js', './zip-content.js', './file-scan.js');
self.addEventListener('message', async event => {
  try {
    self.postMessage(await FileScan.inspect(new Uint8Array(event.data.bytes), event.data.name));
  } catch {
    self.postMessage(null);
  }
});
