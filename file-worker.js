'use strict';

importScripts('./files.js');
self.addEventListener('message', event => {
  try {
    self.postMessage(FileCheck.inspect(new Uint8Array(event.data.bytes), event.data.name));
  } catch {
    self.postMessage(null);
  }
});
