import React from 'react';
import { createRoot } from 'react-dom/client';
import App from './App.jsx';
import './styles.css';
import './mobile.css';
import './edge-handles.css';
import './theme-bridge.css';

const mountedRoots = new WeakMap();

export function mountSSHWorkbench(container, opts = {}) {
  if (!container) return null;
  const existing = mountedRoots.get(container);
  if (existing) {
    if (opts.view) existing.controller.setView(opts.view);
    if (opts.openHostId || opts.openHostName) {
      existing.controller.openTerminal(opts.openHostId || '', opts.openHostName || '');
    }
    return existing.controller;
  }

  let apiBridge = null;
  const pendingCalls = [];

  const controller = {
    _register(bridge) {
      apiBridge = bridge;
      while (pendingCalls.length) {
        const fn = pendingCalls.shift();
        try { fn(bridge); } catch {}
      }
    },
    setView(v) {
      if (apiBridge) apiBridge.setView(v);
      else pendingCalls.push((b) => b.setView(v));
    },
    openTerminal(hostId, hostName) {
      if (apiBridge) apiBridge.openTerminal(hostId, hostName);
      else pendingCalls.push((b) => b.openTerminal(hostId, hostName));
    },
    openFiles(hostId, dirPath) {
      if (apiBridge) apiBridge.openFiles(hostId, dirPath);
      else pendingCalls.push((b) => b.openFiles(hostId, dirPath));
    },
    refresh() {
      if (apiBridge && typeof apiBridge.refresh === 'function') return apiBridge.refresh();
      return Promise.resolve();
    },
    unmount() {
      unmountSSHWorkbench(container);
    },
  };

  container.innerHTML = '';
  const host = document.createElement('div');
  host.className = 'op-ssh-wb';
  container.appendChild(host);

  const root = createRoot(host);
  root.render(
    <App
      controller={controller}
      initialView={opts.view || ''}
      onViewChange={opts.onViewChange || null}
    />
  );

  mountedRoots.set(container, { root, host, controller });
  return controller;
}

export function unmountSSHWorkbench(container) {
  const entry = mountedRoots.get(container);
  if (!entry) return;
  try { entry.root.unmount(); } catch {}
  try { entry.host.remove(); } catch {}
  mountedRoots.delete(container);
}
