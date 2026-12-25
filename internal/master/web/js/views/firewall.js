import { syncHashRoute, toast } from '../api.js?v=81';
import { fwState, stopCountdown } from './firewall/state.js?v=108';
import { renderBanPolicyPage, renderFirewallOverviewPage } from './firewall/overview.js?v=108';
import { renderGlobalWhitelistPage } from './firewall/whitelist.js?v=108';
import { renderBlacklistPage } from './firewall/blacklist.js?v=108';
import { renderFirewallNodePage } from './firewall/node_detail.js?v=108';

export function openFirewallSubView(mode = 'overview') {
  stopCountdown();
  fwState.viewMode = ['overview', 'whitelist', 'blacklist', 'policy'].includes(mode) ? mode : 'overview';
  if (fwState.viewMode !== 'node') fwState.nodeID = '';
}

export function openFirewallNodeDetail(nodeID, tab = 'ports') {
  stopCountdown();
  fwState.viewMode = 'node';
  fwState.nodeID = nodeID || '';
  fwState.nodeTab = ['ports', 'whitelist', 'rules'].includes(tab) ? tab : 'ports';
}

export async function renderFirewallView(container) {
  stopCountdown();
  const reload = () => renderFirewallView(container);
  if (fwState.viewMode === 'whitelist') {
    syncHashRoute('firewall/whitelist');
    await renderGlobalWhitelistPage(container, reload);
    return;
  }
  if (fwState.viewMode === 'blacklist') {
    syncHashRoute('firewall/blacklist');
    await renderBlacklistPage(container);
    return;
  }
  if (fwState.viewMode === 'policy') {
    syncHashRoute('firewall/policy');
    await renderBanPolicyPage(container);
    return;
  }
  if (fwState.viewMode === 'node' && fwState.nodeID) {
    syncHashRoute(`firewall/${encodeURIComponent(fwState.nodeID)}/${fwState.nodeTab}`);
    try {
      await renderFirewallNodePage(container, fwState.nodeID, reload);
      return;
    } catch (err) {
      if (err && err.status === 404) {
        fwState.viewMode = 'overview';
        fwState.nodeID = '';
        toast('该节点已不存在，已返回防火墙总览', 'info');
      } else {
        throw err;
      }
    }
  }
  fwState.viewMode = 'overview';
  syncHashRoute('firewall');
  await renderFirewallOverviewPage(container, reload);
}
