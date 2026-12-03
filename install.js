'use strict';

{
  const button = document.querySelector('#install-app');
  const help = document.querySelector('#install-help');
  const status = document.querySelector('#install-status');
  const localHint = document.querySelector('#install-local');
  let promptEvent;
  let installed = false;

  function showInstalled() {
    installed = true;
    promptEvent = undefined;
    button.hidden = true;
    help.open = false;
    help.hidden = true;
    status.textContent = 'ScamCheck est installé.';
  }

  window.addEventListener('beforeinstallprompt', event => {
    if (installed) return;
    event.preventDefault();
    promptEvent = event;
  });
  window.addEventListener('appinstalled', showInstalled);

  if (window.matchMedia?.('(display-mode: standalone)').matches || window.navigator?.standalone) {
    showInstalled();
  }

  function showHelp() {
    help.open = true;
    help.querySelector('summary')?.focus();
  }

  button.addEventListener('click', async () => {
    if (installed) return;
    if (!promptEvent) {
      showHelp();
      return;
    }
    const prompt = promptEvent;
    promptEvent = undefined;
    button.disabled = true;
    try {
      await prompt.prompt();
      const choice = await prompt.userChoice;
      if (!installed && choice?.outcome === 'accepted') status.textContent = 'Installation acceptée.';
    } catch {
      showHelp();
    } finally {
      button.disabled = false;
    }
  });

  if (location.protocol === 'file:') localHint.hidden = false;
  if (window.isSecureContext && window.navigator?.serviceWorker) {
    window.navigator.serviceWorker.register('./sw.js').catch(() => {
      // The browser's installation menu can still be available.
    });
  }
}
