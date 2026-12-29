import { bindSecretReveal, getToken, markUnauthenticated, setToken, toast } from '../api.js';
import { getWorkModeState, onWorkModeChange } from '../workmode.js';

const IPCARE_TEMPLATE = `<header class="topbar">
    <div class="topbar-inner">
      <div class="ipcare-page-head">
        <div class="ipcare-page-title">
          <span>IP 养护</span>
          <span id="masterVerBadge" class="ver-chip">v1.0</span>
        </div>
        <div class="ipcare-page-sub">
          <span class="pulse-dot"></span>
          <span id="lastSyncText">实时在线</span>
        </div>
      </div>

      <div class="nav-actions">
        <button id="btnAddNode" class="btn primary">
          <svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
          <span class="label-full">添加节点</span><span class="label-short">添加</span>
        </button>
        <button id="btnEnrollMachine" class="btn hidden" title="将已接入 OmniPulse 的现有机器一键纳入 IP 养护">
          <svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/><line x1="20" y1="8" x2="20" y2="14"/><line x1="23" y1="11" x2="17" y2="11"/></svg>
          <span class="label-full">纳入机器</span><span class="label-short">纳入</span>
          <span class="tab-cnt" id="enrollAvailCount">0</span>
        </button>
        <button id="btnDailyReports" class="btn">
          <svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="18" rx="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/></svg>
          <span class="label-full">历史战报</span><span class="label-short">战报</span>
        </button>
        <button id="btnBatchProbe" class="btn hide-xs">
          <svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
          <span>全局体检</span>
        </button>
        <button id="btnIPCareSettings" class="btn">
          <svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.604.852.997 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
          <span class="label-full">养护设置</span><span class="label-short">设置</span>
        </button>

        <div class="dropdown" id="topMoreDropdown">
          <button id="btnTopMore" class="btn icon-btn" aria-haspopup="true" aria-expanded="false" title="更多操作">
            <svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="5" r="1.5"/><circle cx="12" cy="12" r="1.5"/><circle cx="12" cy="19" r="1.5"/></svg>
          </button>
          <div class="dropdown-menu right hidden" id="topMoreMenu">
            <button type="button" class="dd-item show-xs-flex" id="btnBatchProbeMobile">🔍 全局一键体检</button>
            <button type="button" class="dd-item" id="btnSettings">⚙️ IP 养护设置（Bot 与巡检日报）</button>
            <div class="dd-sep"></div>
            <button type="button" class="dd-item" id="btnExportCSV">📥 导出节点列表 CSV</button>
            <button type="button" class="dd-item" id="btnExportJSON">📥 导出节点列表 JSON</button>
          </div>
        </div>
      </div>
    </div>
  </header>

  <main class="container">
    <!-- 紧凑 KPI 概览条 -->
    <section class="kpis" id="kpiGrid">
      <div class="kpi-card">
        <div class="kpi-head">
          <span class="kpi-label">在线节点</span>
          <span class="kpi-dot ok"></span>
        </div>
        <div class="kpi-val" id="kpiOnline">-</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-head">
          <span class="kpi-label">监控 IP</span>
          <span class="kpi-dot accent"></span>
        </div>
        <div class="kpi-val" id="kpiProfiles">-</div>
      </div>
      <div class="kpi-card" id="kpiCNCard">
        <div class="kpi-head">
          <span class="kpi-label">送中告警</span>
          <span class="kpi-dot danger"></span>
        </div>
        <div class="kpi-val" id="kpiCN">-</div>
      </div>
      <div class="kpi-card" id="kpiRiskCard">
        <div class="kpi-head">
          <span class="kpi-label">高危风控</span>
          <span class="kpi-dot warn"></span>
        </div>
        <div class="kpi-val" id="kpiHighRisk">-</div>
      </div>
      <div class="kpi-card clickable" id="kpiAlertsCard" title="点击跳转到最近告警">
        <div class="kpi-head">
          <span class="kpi-label">累计告警</span>
          <span class="kpi-dot muted"></span>
        </div>
        <div class="kpi-val" id="kpiAlerts">-</div>
      </div>
    </section>

    <!-- 节点监控主体 -->
    <section class="panel fleet-panel">
      <div class="panel-toolbar">
        <div class="toolbar-left">
          <div class="seg-tabs" id="typeTabs">
            <button type="button" class="seg-tab active" data-type="">全部 <span class="tab-cnt" id="cntAll">0</span></button>
            <button type="button" class="seg-tab" data-type="agent"><span class="dot-sm agent"></span>机器 <span class="tab-cnt" id="cntAgent">0</span></button>
            <button type="button" class="seg-tab" data-type="proxy"><span class="dot-sm proxy"></span>代理 <span class="tab-cnt" id="cntProxy">0</span></button>
          </div>
        </div>
        <div class="toolbar-right">
          <div class="search-wrap">
            <svg class="search-ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
            <input id="tagFilter" type="search" placeholder="搜索名称 / IP / 标签..." />
          </div>
          <button type="button" id="btnAutoRefresh" class="btn sm ghost active" title="每 30 秒自动刷新状态">
            <span class="pulse-dot sm"></span>自动
          </button>
          <button type="button" id="btnRefresh" class="btn sm icon-btn" title="立即刷新">
            <svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>
          </button>
        </div>
      </div>

      <div class="table-wrap">
        <div id="ipcareFocusBanner" class="ipcare-focus-banner hidden"></div>
        <table class="fleet-table">
          <thead>
            <tr>
              <th style="width:22%;">节点</th>
              <th style="width:36%;">出口 IP 与实时态势 <span class="th-hint">点击 IP 看报告与战绩</span></th>
              <th style="width:24%;">功能模块</th>
              <th style="width:18%;text-align:right;">操作</th>
            </tr>
          </thead>
          <tbody id="fleetBody">
            <tr><td colspan="4" class="empty-cell">正在加载节点数据...</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- 紧凑告警动态流 -->
    <section class="panel alerts-panel" id="alertsSection">
      <div class="panel-head">
        <div class="panel-title-group">
          <h2>最近差异告警</h2>
          <span class="pill muted" id="alertCountBadge">0</span>
        </div>
        <button type="button" id="btnToggleAlerts" class="btn sm ghost">收起</button>
      </div>
      <ul id="alertList" class="alert-list"></ul>
    </section>
  </main>

  <!-- 添加节点弹窗 -->
  <div id="modalAddNode" class="modal hidden">
    <div class="modal-card compact-modal">
      <div class="modal-head">
        <div class="modal-title-wrap"><h2>添加节点</h2></div>
        <button class="modal-close" data-close="modalAddNode" aria-label="关闭">✕</button>
      </div>

      <div class="form-stack">
        <div class="row-2-uneven">
          <label>节点名称
            <input id="newAlias" type="text" placeholder="如：洛杉矶主机 / 台湾家宽（留空自动生成）" />
          </label>
          <label>标签 (可选)
            <input id="newTags" type="text" placeholder="us,core" />
          </label>
        </div>

        <div class="field-group">
          <span class="field-label">节点类型</span>
          <div class="seg-switch" id="nodeTypePicker">
            <button type="button" class="seg-btn seg-agent active" data-type="agent"><span class="dot-sm agent"></span> 机器节点</button>
            <button type="button" class="seg-btn seg-proxy" data-type="proxy"><span class="dot-sm proxy"></span> 代理节点</button>
          </div>
        </div>

        <div id="addProxyWrap" class="field-group hidden">
          <span class="field-label">代理地址（可留空，稍后再填）</span>
          <div class="inline-input-btn">
            <input id="newProxyUrl" type="text" placeholder="socks5h://user:pass@1.2.3.4:1080 或 http://..." />
            <button type="button" id="btnTestProxy" class="btn">检测</button>
          </div>
          <div id="proxyTestResult" class="test-result muted"></div>
        </div>

        <div class="field-group">
          <span class="field-label">目标区域（国家 / 州 / 城市）</span>
          <div class="region-cascade">
            <select id="regCountry"></select>
            <select id="regState" class="hidden"></select>
            <select id="regCity" class="hidden"></select>
          </div>
          <div id="regGeoHint" class="geo-hint muted"></div>
        </div>

        <div class="field-group">
          <span class="field-label">启用模块（可随时在列表一键开关）</span>
          <div class="feat-chips" id="addFeatureChips">
            <button type="button" class="feat-chip active" data-feat="google_remediation">🛡️ 谷歌纠偏</button>
            <button type="button" class="feat-chip active" data-feat="ip_maintenance">🌱 IP 养护</button>
            <button type="button" class="feat-chip active" data-feat="scheduled_probe">🔍 定时体检</button>
            <button type="button" class="feat-chip active" data-feat="dns_check">🌐 DNS 检测</button>
            <button type="button" class="feat-chip active" data-feat="watch_ip_change">📡 IP 监控</button>
          </div>
        </div>
      </div>

      <div class="modal-footer">
        <span id="addNodeTip" class="muted tip-text"></span>
        <button id="btnSubmitAddNode" class="btn btn-agent">创建机器节点</button>
      </div>
    </div>
  </div>

  <!-- 纳入已有机器弹窗 -->
  <div id="modalEnrollMachine" class="modal hidden">
    <div class="modal-card compact-modal">
      <div class="modal-head">
        <div class="modal-title-wrap">
          <h2>纳入已有机器到 IP 养护</h2>
          <p class="muted sub-caption">仅开启所选机器的 IP 养护能力，不改动梯子、防火墙、组网、网盘与 SSH 配置</p>
        </div>
        <button class="modal-close" data-close="modalEnrollMachine" aria-label="关闭">✕</button>
      </div>
      <div class="form-stack">
        <div class="field-group">
          <span class="field-label">选择尚未开启 IP 养护的机器（支持多选）</span>
          <div id="enrollMachineList" class="enroll-list"></div>
        </div>
        <div class="field-group">
          <span class="field-label">目标区域（国家 / 州 / 城市）</span>
          <div class="region-cascade">
            <select id="enrollRegCountry"></select>
            <select id="enrollRegState" class="hidden"></select>
            <select id="enrollRegCity" class="hidden"></select>
          </div>
          <div id="enrollRegGeoHint" class="geo-hint muted"></div>
        </div>
        <div class="field-group">
          <span class="field-label">初始启用模块（纳入后可随时在列表一键开关）</span>
          <div class="feat-chips" id="enrollFeatureChips">
            <button type="button" class="feat-chip active" data-feat="google_remediation">🛡️ 谷歌纠偏</button>
            <button type="button" class="feat-chip active" data-feat="ip_maintenance">🌱 IP 养护</button>
            <button type="button" class="feat-chip active" data-feat="scheduled_probe">🔍 定时体检</button>
            <button type="button" class="feat-chip active" data-feat="dns_check">🌐 DNS 检测</button>
            <button type="button" class="feat-chip active" data-feat="watch_ip_change">📡 IP 监控</button>
          </div>
        </div>
      </div>
      <div class="modal-footer">
        <span id="enrollTip" class="muted tip-text"></span>
        <button id="btnSubmitEnroll" class="btn btn-agent">纳入 IP 养护</button>
      </div>
    </div>
  </div>

  <!-- 一键安装命令弹窗 -->
  <div id="modalInstallCmd" class="modal hidden">
    <div class="modal-card">
      <div class="modal-head">
        <div class="modal-title-wrap"><h2 id="installCmdTitle">机器节点一键安装命令</h2></div>
        <button class="modal-close" data-close="modalInstallCmd" aria-label="关闭">✕</button>
      </div>
      <p class="muted" style="margin:0 0 10px;">在目标机器终端直接粘贴回车即可上线（免 root、零入站端口、自动接入当前永久域名）：</p>
      <pre id="installCmdBox" class="cmd-box"></pre>
      <div class="modal-footer">
        <span id="installCopyTip" class="muted tip-text"></span>
        <button id="btnCopyInstall" class="btn success">复制命令</button>
      </div>
    </div>
  </div>

  <!-- 节点配置弹窗 -->
  <div id="modalConfig" class="modal hidden">
    <div class="modal-card compact-modal">
      <div class="modal-head">
        <div class="modal-title-wrap"><h2 id="cfgModalTitle">配置节点</h2></div>
        <button class="modal-close" data-close="modalConfig" aria-label="关闭">✕</button>
      </div>

      <div class="form-stack">
        <div class="row-2-uneven">
          <label>节点名称<input id="cfgAlias" type="text" /></label>
          <label>标签 (可选)<input id="cfgTags" type="text" placeholder="us,core" /></label>
        </div>

        <div id="cfgAgentIPWrap" class="field-group hidden">
          <span class="field-label">监控与养护 IP（上线后自动列出，支持多选）</span>
          <div id="cfgIPChips" class="feat-chips"></div>
          <div id="cfgIPHint" class="geo-hint muted"></div>
        </div>

        <div id="cfgProxyWrap" class="field-group hidden">
          <span class="field-label">代理地址</span>
          <div class="inline-input-btn">
            <input id="cfgProxyUrl" type="text" placeholder="socks5h://user:pass@1.2.3.4:1080 或 http://..." />
            <button type="button" id="btnCfgTestProxy" class="btn">检测</button>
          </div>
          <div id="cfgProxyTestResult" class="test-result muted"></div>
        </div>

        <div class="field-group">
          <span class="field-label">目标区域（国家 / 州 / 城市）</span>
          <div class="region-cascade">
            <select id="cfgRegCountry"></select>
            <select id="cfgRegState" class="hidden"></select>
            <select id="cfgRegCity" class="hidden"></select>
          </div>
          <div id="cfgRegGeoHint" class="geo-hint muted"></div>
        </div>

        <div class="field-group">
          <span class="field-label">启用模块</span>
          <div class="feat-chips" id="cfgFeatureChips">
            <button type="button" class="feat-chip" data-feat="google_remediation">🛡️ 谷歌纠偏</button>
            <button type="button" class="feat-chip" data-feat="ip_maintenance">🌱 IP 养护</button>
            <button type="button" class="feat-chip" data-feat="scheduled_probe">🔍 定时体检</button>
            <button type="button" class="feat-chip" data-feat="dns_check">🌐 DNS 检测</button>
            <button type="button" class="feat-chip" data-feat="watch_ip_change">📡 IP 监控</button>
          </div>
        </div>

        <details class="freq-box">
          <summary>⚙️ 高级频率与作息设置（默认已调优，按需展开微调）</summary>
          <div class="freq-grid">
            <label>定时体检间隔 (分钟)
              <input id="cfgProbeMin" type="number" min="5" value="360" />
            </label>
            <label>送中/漂移纠偏间隔 (分钟)
              <input id="cfgDriftedMin" type="number" min="5" value="20" />
            </label>
            <label>健康态保活间隔 (分钟)
              <input id="cfgHealthyMin" type="number" min="15" value="90" />
            </label>
            <label>IP 信用养护间隔 (分钟)
              <input id="cfgIPMaintMin" type="number" min="15" value="90" />
            </label>
            <label>目标地凌晨休眠 (01:00–06:59 跳过)
              <select id="cfgCircadian">
                <option value="true">开启（模拟当地真人作息）</option>
                <option value="false">关闭（24 小时持续执行）</option>
              </select>
            </label>
          </div>
        </details>
      </div>

      <div class="modal-footer">
        <span id="cfgSaveTip" class="muted tip-text"></span>
        <button id="btnSaveConfig" class="btn primary">保存并生效</button>
      </div>
    </div>
  </div>

  <!-- 单节点体检报告与每日战绩弹窗 -->
  <div id="modalReport" class="modal hidden">
    <div class="modal-card wide">
      <div class="modal-head">
        <div class="modal-title-wrap"><h2 id="repModalTitle">体检报告与战绩</h2></div>
        <button class="modal-close" data-close="modalReport" aria-label="关闭">✕</button>
      </div>

      <div class="report-subbar">
        <div id="repIpTabs" class="ip-tab-strip"></div>
        <div class="report-subbar-right">
          <div class="seg-tabs compact" id="repViewSwitch">
            <button type="button" class="seg-tab active" data-rep-view="live">实时体检</button>
            <button type="button" class="seg-tab" data-rep-view="daily">每日战绩</button>
          </div>
          <div class="rep-quick-ops">
            <button id="btnRepTriggerProbe" class="btn sm">体检</button>
            <button id="btnRepTriggerMaint" class="btn sm">纠偏</button>
            <button id="btnRepTriggerIPMaint" class="btn sm">养护</button>
          </div>
        </div>
      </div>

      <div id="repLivePane">
        <div id="repSummaryGrid" class="report-grid"></div>
        <div class="sub-section-head">
          <strong>风险趋势与执行日志</strong>
        </div>
        <div id="repChartBox" class="chart-box muted">暂无数据</div>
        <ul id="repTimelineList" class="timeline"></ul>
      </div>

      <div id="repDailyPane" class="hidden">
        <div id="repNodeDailyList" class="daily-card-list"></div>
      </div>
    </div>
  </div>

  <!-- 全局永久历史战报弹窗 -->
  <div id="modalDailyReports" class="modal hidden">
    <div class="modal-card wide">
      <div class="modal-head">
        <div class="modal-title-wrap">
          <h2>永久历史战报</h2>
          <p class="muted sub-caption">单 IP 每日一卡 · 手动与自动全统计 · 删节点不丢失</p>
        </div>
        <button class="modal-close" data-close="modalDailyReports" aria-label="关闭">✕</button>
      </div>
      <div class="daily-toolbar">
        <select id="drDateSelect"></select>
        <select id="drNodeSelect"></select>
        <select id="drProfileSelect"><option value="">全部 IP</option></select>
        <div class="daily-toolbar-btns">
          <button type="button" id="btnDrShowDeleted" class="btn sm dr-toggle-del" aria-pressed="false" title="默认隐藏已删除节点的战报，点击切换显示">含已删</button>
          <button id="btnDrRefresh" class="btn sm">刷新今日</button>
          <button id="btnDrExportCSV" class="btn sm">CSV</button>
          <button id="btnDrExportJSON" class="btn sm">JSON</button>
        </div>
      </div>
      <div id="drCardList" class="daily-card-list"></div>
    </div>
  </div>

  <!-- IP 养护设置弹窗 -->
  <div id="modalSettings" class="modal hidden">
    <div class="modal-card">
      <div class="modal-head">
        <div class="modal-title-wrap">
          <h2>IP 养护设置</h2>
          <p class="muted sub-caption">Telegram Bot 告警通知与每日定时巡检日报（修改后即时热生效）</p>
        </div>
        <button class="modal-close" data-close="modalSettings" aria-label="关闭">✕</button>
      </div>
      <div class="form-grid">
        <label>Telegram Bot 端开关
          <select id="setTgEnabled">
            <option value="false">已关闭</option>
            <option value="true">已开启 (热启动，无需重启)</option>
          </select>
        </label>
        <label>Telegram Bot Token (留空不改)
          <div class="secret-input-row">
            <input id="setTgToken" type="text" class="masked-secret" autocomplete="off" spellcheck="false" data-lpignore="true" data-1p-ignore="true" placeholder="123456:AAH..." />
            <button id="btnRevealTgToken" type="button" class="btn sm secret-eye-btn hidden" title="查看已保存的 Token" aria-label="查看已保存的 Token">👁</button>
          </div>
          <div id="setTgTokenRevealBox" class="secret-reveal-box hidden"></div>
        </label>
        <label>Admin Chat IDs (逗号分隔)<input id="setTgAdmins" type="text" placeholder="8748544183" /></label>
        <label>每日定时电报简报
          <select id="setDrEnabled">
            <option value="true">已开启（每日自动封存并推送）</option>
            <option value="false">仅静默归档，不发消息</option>
          </select>
        </label>
        <label>每日推送时间（北京时间 0-23 点）
          <input id="setDrHour" type="number" min="0" max="23" value="0" />
        </label>
      </div>
      <div class="modal-footer">
        <span id="setSaveTip" class="muted tip-text"></span>
        <button id="btnSaveSettings" class="btn primary">保存并实时生效</button>
      </div>
    </div>
  </div>`;

let activeInstance = null;

function initIPCareInstance(container) {
  container.innerHTML = `<div class="ipcare-view">${IPCARE_TEMPLATE}</div>`;
  const root = container.querySelector('.ipcare-view');
  const byId = (id) => root.querySelector('#' + id);
  const qOne = (sel) => root.querySelector(sel);
  const qAll = (sel) => root.querySelectorAll(sel);
  const isViewVisible = () => root.isConnected && !container.classList.contains('hidden');

  const tagFilter = byId('tagFilter');

  const FEATURES = [
    { key: 'google_remediation', label: '纠偏', icon: '🛡️', title: '谷歌送中纠偏' },
    { key: 'ip_maintenance',     label: '养护', icon: '🌱', title: 'IP 信用养护' },
    { key: 'scheduled_probe',    label: '体检', icon: '🔍', title: '定时体检' },
    { key: 'dns_check',          label: 'DNS',  icon: '🌐', title: 'DNS 对齐检测' },
    { key: 'watch_ip_change',    label: '监控', icon: '📡', title: 'IP 变动监控' }
  ];

  let allMasterNodes = [];
  let tgRevealCtl = null;
  let cachedNodes = []; // IP-Care-enabled nodes only (proxy nodes + agent nodes with capabilities.ip_care)
  let unenrolledAgentNodes = []; // Existing agent nodes without capabilities.ip_care
  let typeFilter = ''; // '' | 'agent' | 'proxy'

  function isIPCareNode(n) {
    if (!n) return false;
    if (n.node_type === 'proxy') return true;
    return !!(n.capabilities && n.capabilities.ip_care);
  }
  let masterVersion = '';
  let regionCatalog = null;
  let regionById = {};
  let selectedAddType = 'agent';
  let editingNodeId = '';
  let editingNodeType = 'agent';
  let editingBaseProfiles = [];
  let reportNodeId = '';
  let reportProfId = '';
  let reportView = 'live';
  let autoRefreshOn = localStorage.getItem('omnipulse_ipcare_auto_refresh') !== '0';
  let autoRefreshTimer = null;
  let fastPollTimer = null;
  let prevActiveTaskSig = {}; // nodeId -> comma-joined active_tasks to detect completion transitions
  const initWM = getWorkModeState();
  let opFocusMode = initWM.workMode === 'single' && initWM.focusNode ? 'single' : 'multi';
  let opFocusNodeId = opFocusMode === 'single' ? String(initWM.focusNode || '') : '';

  const unsubWorkMode = onWorkModeChange((st) => {
    const prevId = opFocusNodeId;
    opFocusMode = st && st.workMode === 'single' && st.focusNode ? 'single' : 'multi';
    opFocusNodeId = opFocusMode === 'single' ? String(st.focusNode || '') : '';
    renderFleet(cachedNodes);
    const repModal = byId('modalReport');
    if (repModal && !repModal.classList.contains('hidden') && opFocusMode === 'single' && opFocusNodeId && opFocusNodeId !== prevId) {
      const targetNode = (cachedNodes || []).find(n => n.id === opFocusNodeId);
      const firstProf = targetNode && Array.isArray(targetNode.profiles) && targetNode.profiles[0] ? targetNode.profiles[0].id : '';
      if (targetNode && firstProf) {
        openNodeReport(targetNode.id, firstProf);
      }
    }
  });

  function showToast(msg, kind = 'info') {
    toast(msg, kind);
  }

  function fmtTime(ts) {
    if (!ts) return '-';
    const d = new Date(ts);
    if (isNaN(d.getTime())) return String(ts);
    const pad = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function fmtClock(d) {
    const pad = n => String(n).padStart(2, '0');
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function escapeHtml(s) {
    return String(s || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  async function apiFetch(path, opts = {}) {
    const headers = Object.assign({}, opts.headers || {}, {
      'X-Requested-With': 'OmniPulse-UI'
    });
    const tok = getToken();
    if (tok) headers['Authorization'] = 'Bearer ' + tok;
    const res = await fetch(path, Object.assign({ credentials: 'same-origin' }, opts, { headers }));
    if (res.status === 401) {
      if (autoRefreshTimer) { clearInterval(autoRefreshTimer); autoRefreshTimer = null; }
      if (fastPollTimer) { clearInterval(fastPollTimer); fastPollTimer = null; }
      markUnauthenticated();
      throw new Error('401 Unauthorized');
    }
    const renewed = (res.headers.get('X-OmniPulse-Session-Token') || '').trim();
    if (renewed && renewed !== getToken()) {
      setToken(renewed);
    }
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      let msg = txt.trim();
      try {
        const j = JSON.parse(msg);
        if (j && j.error) msg = j.error;
      } catch {}
      if (msg.startsWith('<')) msg = '后端暂未就绪或正在重连，请几秒后重试';
      throw new Error(`HTTP ${res.status} ${msg}`);
    }
    return res.json();
  }

  function statePill(st) {
    if (!st || st === '-') return '';
    if (st === 'HEALTHY') return '<span class="pill ok">HEALTHY</span>';
    if (st === 'MONITOR_ONLY') return '<span class="pill muted">仅监控</span>';
    if (st === 'CN_LOCKED') return '<span class="pill danger">送中 CN</span>';
    return `<span class="pill warn">${escapeHtml(st)}</span>`;
  }

  function statusPill(st, isProxy) {
    if (st === 'online') return '<span class="pill ok">在线</span>';
    if (st === 'unconfigured') return '<span class="pill muted">待配置</span>';
    if (st === 'pending') return isProxy ? '<span class="pill muted">检测中</span>' : '<span class="pill muted">未接入</span>';
    return isProxy ? '<span class="pill muted">连不上</span>' : '<span class="pill muted">已离线</span>';
  }

  // ===== 弹窗与全局下拉菜单控制（fixed 浮层定位 + 自动避边） =====
  function closeAllDropdowns() {
    qAll('.dropdown-menu').forEach(m => m.classList.add('hidden'));
  }

  function toggleFloatingMenu(btn, menu) {
    const willOpen = menu.classList.contains('hidden');
    closeAllDropdowns();
    if (!willOpen) return;
    menu.style.visibility = 'hidden';
    menu.classList.remove('hidden');
    const br = btn.getBoundingClientRect();
    const mr = menu.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    let left = br.right - mr.width;
    if (left < 8) left = 8;
    if (left + mr.width > vw - 8) left = Math.max(8, vw - mr.width - 8);
    let top = br.bottom + 6;
    if (top + mr.height > vh - 10 && br.top - mr.height - 6 > 8) {
      top = br.top - mr.height - 6;
    }
    menu.style.left = `${Math.round(left)}px`;
    menu.style.top = `${Math.round(top)}px`;
    menu.style.visibility = '';
  }

  window.addEventListener('scroll', closeAllDropdowns, true);
  window.addEventListener('resize', closeAllDropdowns);

  function openModal(id) {
    closeAllDropdowns();
    byId(id).classList.remove('hidden');
  }
  function closeModal(id) {
    if (id === 'modalSettings' && tgRevealCtl) tgRevealCtl.hide();
    byId(id).classList.add('hidden');
  }

  qAll('[data-close]').forEach(btn => {
    btn.addEventListener('click', () => closeModal(btn.dataset.close));
  });

  // 点击背景遮罩或按 ESC 关闭弹窗
  qAll('.modal').forEach(m => {
    m.addEventListener('click', e => {
      if (e.target === m) {
        if (m.id === 'modalSettings' && tgRevealCtl) tgRevealCtl.hide();
        m.classList.add('hidden');
      }
    });
  });
  const onDocKeydown = (e) => {
    if (!isViewVisible()) return;
    if (e.key === 'Escape') {
      closeAllDropdowns();
      qAll('.modal:not(.hidden)').forEach(m => {
        if (m.id === 'modalSettings' && tgRevealCtl) tgRevealCtl.hide();
        m.classList.add('hidden');
      });
    }
  };
  const onDocClick = (e) => {
    if (!isViewVisible()) return;
    if (!e.target.closest('.dropdown')) closeAllDropdowns();
  };
  document.addEventListener('keydown', onDocKeydown);
  document.addEventListener('click', onDocClick);

  // 顶栏「更多」菜单
  byId('btnTopMore').addEventListener('click', e => {
    e.stopPropagation();
    toggleFloatingMenu(e.currentTarget, byId('topMoreMenu'));
  });


  // 自动刷新开关
  function syncAutoRefreshUI() {
    const btn = byId('btnAutoRefresh');
    if (btn) btn.classList.toggle('active', autoRefreshOn);
    if (autoRefreshTimer) {
      clearInterval(autoRefreshTimer);
      autoRefreshTimer = null;
    }
    if (autoRefreshOn) {
      autoRefreshTimer = setInterval(async () => {
        if (document.hidden || !isViewVisible()) return;
        refreshAll(true);
      }, 30000);
    }
  }
  byId('btnAutoRefresh').addEventListener('click', () => {
    autoRefreshOn = !autoRefreshOn;
    localStorage.setItem('omnipulse_ipcare_auto_refresh', autoRefreshOn ? '1' : '0');
    syncAutoRefreshUI();
    showToast(autoRefreshOn ? '已开启每 30 秒自动刷新' : '已暂停自动刷新', 'info', 2200);
  });

  // ===== 3 级区域选择器 =====
  function createRegionPicker(countryId, stateId, cityId, hintId) {
    const countrySel = byId(countryId);
    const stateSel = byId(stateId);
    const citySel = byId(cityId);
    const hintEl = byId(hintId);

    function findCountry(cc) {
      if (!regionCatalog) return null;
      for (const cont of (regionCatalog.continents || [])) {
        for (const co of (cont.countries || [])) {
          if (co.id === cc) return co;
        }
      }
      return null;
    }

    function updateHint() {
      const rid = getValue();
      if (!rid) {
        hintEl.textContent = '暂不指定区域，可稍后再选。';
        return;
      }
      const e = regionById[rid];
      hintEl.textContent = e ? `📍 ${e.label} (${e.lat}, ${e.lon} · ${e.timezone})` : '';
    }

    function onState(preferId = '') {
      const co = findCountry(countrySel.value);
      if (!co) return;
      const st = co.states.find(s => s.id === stateSel.value) || co.states[0];
      if (!st || !st.cities || !st.cities.length) {
        citySel.classList.add('hidden');
        return;
      }
      citySel.innerHTML = st.cities.map(c => `<option value="${escapeHtml(c.id)}">${escapeHtml(c.name)}</option>`).join('');
      if (preferId && st.cities.some(c => c.id === preferId)) citySel.value = preferId;
      citySel.classList.remove('hidden');
      updateHint();
    }

    function onCountry(preferId = '') {
      const cc = countrySel.value;
      if (!cc) {
        stateSel.classList.add('hidden');
        citySel.classList.add('hidden');
        stateSel.innerHTML = '';
        citySel.innerHTML = '';
        updateHint();
        return;
      }
      const co = findCountry(cc);
      if (!co || !co.states || !co.states.length) {
        stateSel.classList.add('hidden');
        citySel.classList.add('hidden');
        return;
      }
      const hasRealStates = co.states.length > 1 || (co.states[0].id !== 'Default');
      if (hasRealStates) {
        stateSel.innerHTML = co.states.map(s => `<option value="${escapeHtml(s.id)}">${escapeHtml(s.name)}</option>`).join('');
        stateSel.classList.remove('hidden');
        if (preferId) {
          const ms = co.states.find(s => s.cities.some(c => c.id === preferId));
          if (ms) stateSel.value = ms.id;
        } else if (cc === 'US' && co.states.some(s => s.id === 'CA')) {
          stateSel.value = 'CA';
        }
      } else {
        stateSel.innerHTML = `<option value="${escapeHtml(co.states[0].id)}">${escapeHtml(co.states[0].name)}</option>`;
        stateSel.value = co.states[0].id;
        stateSel.classList.add('hidden');
      }
      onState(preferId);
    }

    function populate() {
      if (!regionCatalog) return;
      const html = ['<option value="">暂不选择（稍后再填）</option>'];
      for (const cont of (regionCatalog.continents || [])) {
        html.push(`<optgroup label="${escapeHtml(cont.name)}">`);
        for (const co of (cont.countries || [])) {
          html.push(`<option value="${escapeHtml(co.id)}">${escapeHtml(co.name)}</option>`);
        }
        html.push('</optgroup>');
      }
      countrySel.innerHTML = html.join('');
    }

    function setValue(regionIdOrCode) {
      if (!regionCatalog) return;
      if (!regionIdOrCode) {
        countrySel.value = '';
        onCountry('');
        return;
      }
      const entry = regionById[regionIdOrCode];
      if (entry) {
        countrySel.value = entry.country_code;
        onCountry(entry.id);
        return;
      }
      countrySel.value = String(regionIdOrCode).toUpperCase().split('-')[0];
      onCountry('');
    }

    function getValue() {
      if (!countrySel.value) return '';
      return citySel.value || countrySel.value;
    }

    countrySel.addEventListener('change', () => onCountry());
    stateSel.addEventListener('change', () => onState());
    citySel.addEventListener('change', updateHint);
    return { populate, setValue, getValue };
  }

  const addRegionPicker = createRegionPicker('regCountry', 'regState', 'regCity', 'regGeoHint');
  const cfgRegionPicker = createRegionPicker('cfgRegCountry', 'cfgRegState', 'cfgRegCity', 'cfgRegGeoHint');
  const enrollRegionPicker = createRegionPicker('enrollRegCountry', 'enrollRegState', 'enrollRegCity', 'enrollRegGeoHint');

  async function ensureRegions() {
    if (regionCatalog) return regionCatalog;
    regionCatalog = await apiFetch('/api/regions');
    regionById = {};
    for (const e of (regionCatalog.entries || [])) regionById[e.id] = e;
    addRegionPicker.populate();
    addRegionPicker.setValue('US-CA-Los_Angeles');
    cfgRegionPicker.populate();
    enrollRegionPicker.populate();
    enrollRegionPicker.setValue('US-CA-Los_Angeles');
    return regionCatalog;
  }

  // ===== 代理连通检测 =====
  async function runProxyTest(inputEl, btnEl, outEl) {
    const url = inputEl.value.trim();
    if (!url) {
      outEl.className = 'test-result err';
      outEl.textContent = '请先输入代理地址（如 socks5h://user:pass@ip:port）';
      return;
    }
    btnEl.disabled = true;
    outEl.className = 'test-result muted';
    outEl.textContent = '⏳ 正在检测代理连通性与出口 IP...';
    try {
      const res = await apiFetch('/api/proxy/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ proxy_url: url })
      });
      if (res.ok) {
        outEl.className = 'test-result ok';
        const loc = [res.country, res.city].filter(Boolean).join(' · ');
        outEl.textContent = `✅ 连通 ${res.latency_ms}ms · IP: ${res.ip} (${loc || 'Unknown'}) ${res.org ? '· ' + res.org : ''}`;
      } else {
        outEl.className = 'test-result err';
        outEl.textContent = '❌ 连接失败: ' + (res.error || '无法连通');
      }
    } catch (e) {
      outEl.className = 'test-result err';
      outEl.textContent = '❌ 检测异常: ' + e.message;
    } finally {
      btnEl.disabled = false;
    }
  }

  function syncFastPolling(nodes) {
    const anyBusy = (nodes || []).some(n => Array.isArray(n.active_tasks) && n.active_tasks.length > 0);
    if (anyBusy && !fastPollTimer) {
      fastPollTimer = setInterval(() => {
        if (!document.hidden && isViewVisible()) {
          refreshAll(true);
        }
      }, 2500);
    } else if (!anyBusy && fastPollTimer) {
      clearInterval(fastPollTimer);
      fastPollTimer = null;
    }
  }

  function syncReportModalButtons() {
    if (!reportNodeId || byId('modalReport').classList.contains('hidden')) return;
    const node = cachedNodes.find(n => n.id === reportNodeId);
    const prof = node && (node.profiles || []).find(p => p.id === reportProfId);
    const tasks = new Set([...((node && node.active_tasks) || []), ...((prof && prof.active_tasks) || [])]);

    const applyBtn = (id, busy, idleLabel, busyLabel) => {
      const el = byId(id);
      if (!el) return;
      el.disabled = busy;
      el.classList.toggle('btn-busy', busy);
      el.innerHTML = busy ? `<span class="spin-dot"></span>${busyLabel}` : idleLabel;
    };
    applyBtn('btnRepTriggerProbe', tasks.has('probe'), '体检', '体检中');
    applyBtn('btnRepTriggerMaint', tasks.has('google_remediate'), '纠偏', '纠偏中');
    applyBtn('btnRepTriggerIPMaint', tasks.has('ip_maintenance'), '养护', '养护中');
  }

  // ===== 主刷新逻辑 =====
  async function refreshAll(silent = false) {
    try {
      await ensureRegions();
      const [ov, nodes, alerts] = await Promise.all([
        apiFetch('/api/overview?scope=ipcare'),
        apiFetch('/api/nodes'),
        apiFetch('/api/alerts?scope=ipcare')
      ]);
      masterVersion = ov.master_version || '';
      allMasterNodes = nodes || [];
      cachedNodes = allMasterNodes.filter(isIPCareNode);
      unenrolledAgentNodes = allMasterNodes.filter(n => n.node_type !== 'proxy' && !isIPCareNode(n));
      syncEnrollButtonUI();

      // Detect any node whose active task just finished (including OTA or manual/auto probe/maint)
      let completedOpenReport = false;
      const nextSig = {};
      for (const n of cachedNodes) {
        const curTasks = Array.isArray(n.active_tasks) ? n.active_tasks : [];
        const sig = curTasks.join(',');
        nextSig[n.id] = sig;
        const prev = prevActiveTaskSig[n.id] || '';
        if (prev && prev !== sig) {
          const prevSet = new Set(prev.split(',').filter(Boolean));
          const curSet = new Set(curTasks);
          if (prevSet.has('updating') && !curSet.has('updating')) {
            showToast(`✅ 子机 ${n.alias} 已完成热更新（v${n.agent_version || masterVersion}）`, 'ok', 4500);
          }
          if (reportNodeId === n.id && !byId('modalReport').classList.contains('hidden')) {
            if ((prevSet.has('probe') && !curSet.has('probe')) ||
                (prevSet.has('google_remediate') && !curSet.has('google_remediate')) ||
                (prevSet.has('ip_maintenance') && !curSet.has('ip_maintenance'))) {
              completedOpenReport = true;
            }
          }
        }
      }
      prevActiveTaskSig = nextSig;

      const verEl = byId('masterVerBadge');
      if (verEl && masterVersion) verEl.textContent = 'v' + masterVersion;
      const syncEl = byId('lastSyncText');
      if (syncEl) syncEl.textContent = '已同步 ' + fmtClock(new Date());

      byId('kpiOnline').textContent = `${ov.nodes_online} / ${ov.nodes_total}`;
      byId('kpiProfiles').textContent = ov.profiles_total;

      const cnEl = byId('kpiCN');
      cnEl.textContent = ov.cn_locked_profiles;
      cnEl.className = 'kpi-val' + (ov.cn_locked_profiles > 0 ? ' danger' : '');
      byId('kpiCNCard').classList.toggle('alert-hot', ov.cn_locked_profiles > 0);

      const riskEl = byId('kpiHighRisk');
      riskEl.textContent = ov.high_risk_profiles;
      riskEl.className = 'kpi-val' + (ov.high_risk_profiles > 0 ? ' warn' : '');
      byId('kpiRiskCard').classList.toggle('warn-hot', ov.high_risk_profiles > 0);

      byId('kpiAlerts').textContent = ov.alerts_total;

      renderFleet(cachedNodes);
      renderAlerts(alerts || []);
      syncReportModalButtons();
      syncFastPolling(cachedNodes);

      if (completedOpenReport) {
        if (reportView === 'daily') await loadNodeDailyArchive(reportNodeId, reportProfId);
        else await loadReportProfile(reportNodeId, reportProfId);
      }
    } catch (e) {
      if (!silent && !String(e.message).includes('401')) {
        byId('fleetBody').innerHTML =
          `<tr><td colspan="4" class="empty-cell">加载失败：${escapeHtml(e.message)}</td></tr>`;
      }
    }
  }

  // ===== 类型筛选 Tab 与搜索 =====
  qAll('#typeTabs .seg-tab').forEach(btn => {
    btn.addEventListener('click', () => {
      typeFilter = btn.dataset.type || '';
      qAll('#typeTabs .seg-tab').forEach(b => b.classList.toggle('active', (b.dataset.type || '') === typeFilter));
      renderFleet(cachedNodes);
    });
  });

  tagFilter.addEventListener('input', () => renderFleet(cachedNodes));

  byId('kpiAlertsCard').addEventListener('click', () => {
    const sec = byId('alertsSection');
    byId('alertList').classList.remove('hidden');
    byId('btnToggleAlerts').textContent = '收起';
    sec.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  });

  byId('btnToggleAlerts').addEventListener('click', e => {
    const ul = byId('alertList');
    const hidden = ul.classList.toggle('hidden');
    e.currentTarget.textContent = hidden ? '展开' : '收起';
  });

  function readProfileFeatures(dp) {
    if (!dp) return { google_remediation: false, ip_maintenance: false, scheduled_probe: false, dns_check: false, watch_ip_change: false };
    const m = dp.maintenance || {};
    const pr = dp.probe || {};
    const baseMaint = !!m.enabled && m.mode !== 'monitor_only';
    return {
      google_remediation: m.google_remediation !== undefined && m.google_remediation !== null ? !!m.google_remediation : baseMaint,
      ip_maintenance: m.ip_maintenance !== undefined && m.ip_maintenance !== null ? !!m.ip_maintenance : baseMaint,
      scheduled_probe: !!pr.enabled,
      dns_check: !!pr.enable_dns_check,
      watch_ip_change: !!pr.watch_ip_change
    };
  }

  function renderFeatureChipsHTML(nodeId, dp) {
    const f = readProfileFeatures(dp);
    return `<div class="feat-row-nowrap">${FEATURES.map(ft => {
      const on = !!f[ft.key];
      return `<button type="button" class="feat-chip xs ${on ? 'active' : ''}" data-toggle-feat="${ft.key}" data-node="${escapeHtml(nodeId)}" data-prof="" data-next="${!on}" title="${ft.title}（点击切换）"><span class="feat-ic">${ft.icon}</span>${ft.label}</button>`;
    }).join('')}</div>`;
  }

  function matchesSearch(n, q) {
    if (!q) return true;
    const low = q.toLowerCase();
    if ((n.alias || '').toLowerCase().includes(low)) return true;
    if ((n.id || '').toLowerCase().includes(low)) return true;
    if ((n.tags || []).some(t => t.toLowerCase().includes(low))) return true;
    if ((n.profiles || []).some(p => (p.current_ip || '').toLowerCase().includes(low) || (p.region_code || '').toLowerCase().includes(low))) return true;
    if ((n.desired_profiles || []).some(p => ((p.egress && p.egress.bind_ip) || '').toLowerCase().includes(low))) return true;
    return false;
  }

  function syncEnrollButtonUI() {
    const btn = byId('btnEnrollMachine');
    const cnt = byId('enrollAvailCount');
    if (!btn) return;
    const n = unenrolledAgentNodes.length;
    btn.classList.toggle('hidden', n === 0);
    if (cnt) cnt.textContent = String(n);
  }

  function renderFocusUnenrolledBanner() {
    const el = byId('ipcareFocusBanner');
    if (!el) return;
    if (opFocusMode === 'single' && opFocusNodeId) {
      const target = unenrolledAgentNodes.find(n => n.id === opFocusNodeId);
      if (target) {
        el.innerHTML = `
          <span>ℹ️ 当前聚焦机器 <strong>${escapeHtml(target.alias || target.id)}</strong> (<code>${escapeHtml(target.id)}</code>) 尚未开启 IP 养护，因此未列在下方列表。</span>
          <button type="button" class="btn sm btn-agent" id="btnEnrollFocusedNode">+ 立即纳入 IP 养护</button>
        `;
        el.classList.remove('hidden');
        const btn = byId('btnEnrollFocusedNode');
        if (btn) btn.addEventListener('click', () => openEnrollModal([target.id]));
        return;
      }
    }
    el.classList.add('hidden');
    el.innerHTML = '';
  }

  // ===== 节点列表渲染（桌面表格 + 手机卡片自适应） =====
  function renderFleet(nodes) {
    renderFocusUnenrolledBanner();
    const tbody = byId('fleetBody');
    const allList = (nodes || []).filter(isIPCareNode);
    const agentCnt = allList.filter(n => n.node_type !== 'proxy').length;
    const proxyCnt = allList.filter(n => n.node_type === 'proxy').length;
    byId('cntAll').textContent = allList.length;
    byId('cntAgent').textContent = agentCnt;
    byId('cntProxy').textContent = proxyCnt;

    const q = tagFilter.value.trim();
    const list = allList.filter(n => {
      const nt = n.node_type === 'proxy' ? 'proxy' : 'agent';
      if (typeFilter && nt !== typeFilter) return false;
      return matchesSearch(n, q);
    });

    if (opFocusMode === 'single' && opFocusNodeId) {
      const idx = list.findIndex(n => n.id === opFocusNodeId);
      if (idx > 0) {
        const [focused] = list.splice(idx, 1);
        list.unshift(focused);
      }
    }

    if (!list.length) {
      const tip = allList.length
        ? '当前筛选条件下没有匹配节点，试试清空搜索词或切换分类。'
        : (unenrolledAgentNodes.length > 0
          ? `当前暂无开启 IP 养护的节点（已有 ${unenrolledAgentNodes.length} 台机器未纳入），点击右上角「纳入机器」可一键启用，或点「+ 添加节点」新建。`
          : '还没有开启 IP 养护的节点，点击右上角「+ 添加节点」即可接入机器节点或代理节点。');
      tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">${tip}</td></tr>`;
      return;
    }

    const rows = list.map(n => {
      const isProxy = n.node_type === 'proxy';
      const isOnline = n.status === 'online';
      const isFocused = opFocusMode === 'single' && !!opFocusNodeId && n.id === opFocusNodeId;
      const dotCls = !isOnline ? 'inactive' : (isProxy ? 'proxy' : 'agent');
      const cellCls = !isOnline ? 'node-cell-inactive' : (isProxy ? 'node-cell-proxy' : 'node-cell-agent');
      const rowCls = [isOnline ? '' : 'row-inactive', isFocused ? 'row-op-focused' : ''].filter(Boolean).join(' ');
      const focusBadge = isFocused ? '<span class="pill op-focus-pill">当前选中</span>' : '';
      const tags = (n.tags || []).map(t => `<span class="pill muted">${escapeHtml(t)}</span>`).join('');

      const activeTasks = new Set(Array.isArray(n.active_tasks) ? n.active_tasks : []);
      const isUpdating = activeTasks.has('updating');
      const isProbing = activeTasks.has('probe');
      const isRemediating = activeTasks.has('google_remediate');
      const isIPMaint = activeTasks.has('ip_maintenance');

      let verBadge = '';
      if (!isProxy && (n.agent_version || isUpdating)) {
        const shortVer = (n.agent_version || '').includes('-') ? n.agent_version.split('-').pop() : (n.agent_version || '');
        const outdated = masterVersion && n.agent_version !== masterVersion;
        if (isUpdating) {
          verBadge = `<button type="button" class="ver-update-btn btn-busy" disabled title="正在拉取并校验新版本，完成后自动刷新"><span class="spin-dot"></span>更新中</button>`;
        } else if (outdated && isOnline) {
          verBadge = `<button type="button" class="ver-update-btn" data-act="self_update" data-node="${escapeHtml(n.id)}" data-prof="" title="当前 v${escapeHtml(n.agent_version)} → 点击热更新到 v${escapeHtml(masterVersion)}">↑ 更新</button>`;
        } else if (outdated) {
          verBadge = `<span class="pill warn" title="当前 v${escapeHtml(n.agent_version)}，上线后可更新">${escapeHtml(shortVer)} ↑</span>`;
        } else {
          verBadge = `<span class="pill muted" title="v${escapeHtml(n.agent_version)}">${escapeHtml(shortVer)}</span>`;
        }
      }

      const desiredList = n.desired_profiles || [];
      const runtimeList = n.profiles || [];
      const runtimeMap = {};
      for (const rp of runtimeList) runtimeMap[rp.id] = rp;

      const ipItems = [];
      if (desiredList.length > 0) {
        for (const dp of desiredList) ipItems.push({ dp, rp: runtimeMap[dp.id] || null });
      } else {
        for (const rp of runtimeList) ipItems.push({ dp: null, rp });
      }

      const nodeCell = `<td class="${cellCls}">
        <div class="node-head-row">
          <div class="node-title-line">
            <span class="dot-sm ${dotCls}"></span>
            <span class="node-name">${escapeHtml(n.alias)}</span>
            ${focusBadge}
            ${statusPill(n.status, isProxy)}
            <span class="pill ${isProxy ? 'type-proxy' : 'type-agent'}">${isProxy ? '代理' : '机器'}</span>
          </div>
          <div class="node-head-right">${verBadge}</div>
        </div>
        <div class="sub-meta"><code>${escapeHtml(n.id)}</code>${tags}</div>
      </td>`;

      let ipCellHTML = '<span class="muted">等待检测</span>';
      if (!isOnline) {
        const msg = n.status === 'unconfigured'
          ? '尚未填写代理地址，请点右侧「配置」'
          : (n.status === 'offline' ? (isProxy ? '代理连接失败，请检查地址' : '机器已离线') : '等待运行安装命令上线');
        ipCellHTML = `<span class="muted">${msg}</span>`;
      } else if (ipItems.length > 0) {
        ipCellHTML = `<div class="ip-lines">${ipItems.map(({ dp, rp }) => {
          const ip = (rp && rp.current_ip) || (dp && dp.egress && dp.egress.bind_ip) || '检测中...';
          const verTag = ip.includes(':') ? 'v6' : (ip.includes('.') ? 'v4' : 'IP');
          if (!rp) {
            return `<div class="ip-line"><span class="ip-tag">${verTag}</span><span class="ip-addr">${escapeHtml(ip)}</span><span class="muted">同步中</span></div>`;
          }
          const gReg = rp.latest_google_region || '';
          const gPill = (gReg && gReg !== 'UNKNOWN')
            ? `<span class="pill ${gReg === 'CN' ? 'danger' : 'ok'}">G:${escapeHtml(gReg)}</span>`
            : '';
          const dnsPill = rp.latest_dns_aligned ? '<span class="pill ok">DNS✓</span>' : '<span class="pill danger">DNS✗</span>';
          const risk = rp.latest_risk_score || 0;
          const riskCls = risk >= 60 ? 'danger' : (risk >= 30 ? 'warn' : 'ok');
          return `<div class="ip-line clickable" data-open-report="${escapeHtml(n.id)}" data-prof="${escapeHtml(rp.id)}" title="点击查看体检报告与每日战绩">
            <span class="ip-tag">${verTag}</span>
            <span class="ip-addr">${escapeHtml(ip)}</span>
            ${gPill}
            ${dnsPill}
            <span class="pill ${riskCls}">风险 ${risk}</span>
            ${statePill(rp.state)}
            <span class="ip-arrow">→</span>
          </div>`;
        }).join('')}</div>`;
      }

      const firstDP = desiredList[0] || null;
      const featCell = `<td>${renderFeatureChipsHTML(n.id, firstDP)}</td>`;

      const firstRPId = (runtimeList[0] && runtimeList[0].id) || (desiredList[0] && desiredList[0].id) || '';
      const primaryOps = [];
      const moreItems = [];

      if (isOnline && firstRPId) {
        primaryOps.push(isProbing
          ? `<button class="btn sm btn-busy" disabled><span class="spin-dot"></span>体检中</button>`
          : `<button class="btn sm" data-act="probe" data-node="${escapeHtml(n.id)}" data-prof="">体检</button>`);
        primaryOps.push(isRemediating
          ? `<button class="btn sm btn-busy" disabled><span class="spin-dot"></span>纠偏中</button>`
          : `<button class="btn sm" data-act="maint" data-node="${escapeHtml(n.id)}" data-prof="">纠偏</button>`);
        primaryOps.push(isIPMaint
          ? `<button class="btn sm btn-busy" disabled><span class="spin-dot"></span>养护中</button>`
          : `<button class="btn sm" data-act="ip_maint" data-node="${escapeHtml(n.id)}" data-prof="">养护</button>`);
        moreItems.push(`<button type="button" class="dd-item" data-act="timeline" data-node="${escapeHtml(n.id)}" data-prof="${escapeHtml(firstRPId)}">📊 体检报告与每日战绩</button>`);
        if (!isProxy && !isUpdating) {
          moreItems.push(`<button type="button" class="dd-item" data-act="self_update" data-node="${escapeHtml(n.id)}" data-prof="">⬆️ 热更新此子机</button>`);
        }
      } else {
        if (!isProxy) {
          primaryOps.push(`<button class="btn sm btn-agent" data-node-act="install" data-node="${escapeHtml(n.id)}">安装命令</button>`);
        }
        primaryOps.push(`<button class="btn sm primary" data-node-act="config" data-node="${escapeHtml(n.id)}">配置</button>`);
      }

      if (isOnline) {
        moreItems.push(`<button type="button" class="dd-item" data-node-act="config" data-node="${escapeHtml(n.id)}">⚙️ 节点配置</button>`);
        if (!isProxy) {
          moreItems.push(`<button type="button" class="dd-item" data-node-act="install" data-node="${escapeHtml(n.id)}">📋 查看安装命令</button>`);
        }
      }
      if (moreItems.length > 0) moreItems.push('<div class="dd-sep"></div>');
      if (isProxy) {
        moreItems.push(`<button type="button" class="dd-item danger" data-node-act="delete" data-node="${escapeHtml(n.id)}">🗑️ 删除代理节点</button>`);
      } else {
        moreItems.push(`<button type="button" class="dd-item warn" data-node-act="remove_ipcare" data-node="${escapeHtml(n.id)}" title="仅关闭该机的 IP 养护能力，不卸载 Agent，也不影响其它模块">🚫 移出 IP 养护</button>`);
      }

      const moreDropdown = `<div class="dropdown">
        <button type="button" class="btn sm icon-btn ghost" data-row-menu-btn title="更多操作">⋯</button>
        <div class="dropdown-menu right hidden">${moreItems.join('')}</div>
      </div>`;

      const opCell = `<td class="op-cell"><div class="op-group">${primaryOps.join('')}${moreDropdown}</div></td>`;

      return `<tr class="${rowCls}">${nodeCell}<td>${ipCellHTML}</td>${featCell}${opCell}</tr>`;
    });

    tbody.innerHTML = rows.join('');

    tbody.querySelectorAll('[data-row-menu-btn]').forEach(btn => {
      btn.addEventListener('click', e => {
        e.stopPropagation();
        toggleFloatingMenu(btn, btn.nextElementSibling);
      });
    });

    tbody.querySelectorAll('[data-act]').forEach(btn => {
      btn.addEventListener('click', () => {
        closeAllDropdowns();
        onProfileAction(btn.dataset.act, btn.dataset.node, btn.dataset.prof, btn.classList.contains('dd-item') ? null : btn);
      });
    });

    tbody.querySelectorAll('[data-open-report]').forEach(el => {
      el.addEventListener('click', () => openNodeReport(el.dataset.openReport, el.dataset.prof));
    });

    tbody.querySelectorAll('[data-node-act]').forEach(btn => {
      btn.addEventListener('click', () => {
        closeAllDropdowns();
        onNodeAction(btn.dataset.nodeAct, btn.dataset.node);
      });
    });

    tbody.querySelectorAll('button[data-toggle-feat]').forEach(btn => {
      btn.addEventListener('click', async () => {
        const nextVal = btn.dataset.next === 'true';
        btn.disabled = true;
        try {
          await apiFetch('/api/nodes/features', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              node_id: btn.dataset.node,
              profile_id: btn.dataset.prof,
              feature: btn.dataset.toggleFeat,
              enabled: nextVal
            })
          });
          await refreshAll(true);
        } catch (e) {
          showToast('❌ 切换失败: ' + e.message, 'err');
          btn.disabled = false;
        }
      });
    });
  }

  // ===== 节点管理操作 =====
  async function onNodeAction(act, nodeId) {
    try {
      if (act === 'install') {
        const res = await apiFetch('/api/nodes/reissue-install', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ node_id: nodeId })
        });
        showInstallCommand(nodeId, res.install_command);
      } else if (act === 'config') {
        await openConfigEditor(nodeId);
      } else if (act === 'remove_ipcare') {
        const nodeObj = cachedNodes.find(n => n.id === nodeId);
        const label = nodeObj ? `${nodeObj.alias} (${nodeId})` : nodeId;
        const tip = `确定将机器 ${label} 移出 IP 养护吗？\n仅关闭该机的 IP 养护能力并停止后台体检/纠偏/养护任务，绝不卸载子机 Agent，也不会影响代理、防火墙、组网、网盘与 SSH（历史每日战报仍永久保留）。`;
        if (!confirm(tip)) return;
        await apiFetch('/api/nodes/' + encodeURIComponent(nodeId) + '/ipcare', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ enabled: false })
        });
        showToast(`✅ 已将 ${label} 移出 IP 养护（机器与其它服务保持运行）`, 'ok', 4200);
        await refreshAll();
      } else if (act === 'delete') {
        const nodeObj = cachedNodes.find(n => n.id === nodeId);
        const label = nodeObj ? `${nodeObj.alias} (${nodeId})` : nodeId;
        const isProxy = !!nodeObj && nodeObj.node_type === 'proxy';
        if (!isProxy) {
          showToast('⚠️ 机器节点请在「机器列表」执行整机删除；IP 养护页仅支持「移出 IP 养护」', 'err', 4500);
          return;
        }
        const tip = `确定删除纯代理节点 ${label} 吗？（仅删除该代理监测配置，历史每日战报仍永久保留）`;
        if (!confirm(tip)) return;
        await apiFetch('/api/nodes?node_id=' + encodeURIComponent(nodeId) + '&uninstall=0', { method: 'DELETE' });
        showToast(`🗑️ 已删除代理节点 ${label}`, 'ok', 3000);
        await refreshAll();
      }
    } catch (e) {
      showToast('❌ 操作失败: ' + e.message, 'err');
    }
  }

  function showInstallCommand(nodeId, cmd) {
    byId('installCmdTitle').textContent = `机器节点 [${nodeId}] 一键安装命令`;
    byId('installCmdBox').textContent = cmd;
    byId('installCopyTip').textContent = '24 小时有效，未上线前支持断网重跑，子机成功上线后自动销毁。';
    openModal('modalInstallCmd');
  }

  byId('btnCopyInstall').addEventListener('click', async () => {
    const cmd = byId('installCmdBox').textContent;
    try {
      await navigator.clipboard.writeText(cmd);
      byId('installCopyTip').textContent = '✅ 已复制到剪贴板，去目标机器粘贴回车即可。';
      showToast('✅ 安装命令已复制', 'ok', 2500);
    } catch {
      byId('installCopyTip').textContent = '请手动选中上方命令复制。';
    }
  });

  // ===== 添加节点弹窗 =====
  function setAddNodeType(t) {
    selectedAddType = t;
    qAll('#nodeTypePicker .seg-btn').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.type === t);
    });
    const proxyWrap = byId('addProxyWrap');
    const submitBtn = byId('btnSubmitAddNode');
    if (t === 'proxy') {
      proxyWrap.classList.remove('hidden');
      submitBtn.className = 'btn btn-proxy';
      submitBtn.textContent = '创建代理节点';
      byId('addNodeTip').textContent = '代理可先留空，稍后随时点「配置」填写。';
    } else {
      proxyWrap.classList.add('hidden');
      submitBtn.className = 'btn btn-agent';
      submitBtn.textContent = '创建机器节点';
      byId('addNodeTip').textContent = '创建后立即生成一次性免 root 安装命令。';
    }
  }

  qAll('#nodeTypePicker .seg-btn').forEach(btn => {
    btn.addEventListener('click', () => setAddNodeType(btn.dataset.type));
  });
  qAll('#addFeatureChips .feat-chip, #cfgFeatureChips .feat-chip, #enrollFeatureChips .feat-chip').forEach(btn => {
    btn.addEventListener('click', () => btn.classList.toggle('active'));
  });

  // ===== 纳入已有机器到 IP 养护弹窗 =====
  async function openEnrollModal(preselectIds = []) {
    await ensureRegions();
    const listEl = byId('enrollMachineList');
    const tipEl = byId('enrollTip');
    const submitBtn = byId('btnSubmitEnroll');
    if (tipEl) tipEl.textContent = '';
    if (!unenrolledAgentNodes.length) {
      if (listEl) listEl.innerHTML = '<div class="muted" style="padding:12px;text-align:center;">所有已接入的机器均已开启 IP 养护。</div>';
      if (submitBtn) submitBtn.disabled = true;
      openModal('modalEnrollMachine');
      return;
    }
    const preSet = new Set(preselectIds || []);
    if (preSet.size === 0 && unenrolledAgentNodes.length === 1) {
      preSet.add(unenrolledAgentNodes[0].id);
    }
    listEl.innerHTML = unenrolledAgentNodes.map(n => {
      const ipText = n.public_ipv4 || n.public_ipv6 || '-';
      const onlineCls = n.status === 'online' ? 'agent' : 'inactive';
      const checked = preSet.has(n.id) ? 'checked' : '';
      return `<label class="enroll-item">
        <span class="enroll-item-left">
          <input type="checkbox" class="enroll-node-cb" value="${escapeHtml(n.id)}" ${checked} />
          <span class="dot-sm ${onlineCls}"></span>
          <strong>${escapeHtml(n.alias || n.id)}</strong>
        </span>
        <span class="enroll-item-meta">${escapeHtml(ipText)} · ${escapeHtml(n.id)}</span>
      </label>`;
    }).join('');
    qAll('#enrollFeatureChips .feat-chip').forEach(b => b.classList.add('active'));
    if (submitBtn) submitBtn.disabled = false;
    openModal('modalEnrollMachine');
  }

  const btnEnrollMachineEl = byId('btnEnrollMachine');
  if (btnEnrollMachineEl) {
    btnEnrollMachineEl.addEventListener('click', () => openEnrollModal([]));
  }

  const btnSubmitEnrollEl = byId('btnSubmitEnroll');
  if (btnSubmitEnrollEl) {
    btnSubmitEnrollEl.addEventListener('click', async () => {
      const selected = Array.from(qAll('#enrollMachineList .enroll-node-cb:checked')).map(el => el.value);
      const tipEl = byId('enrollTip');
      if (!selected.length) {
        if (tipEl) tipEl.textContent = '请至少选择 1 台机器';
        return;
      }
      const region_id = enrollRegionPicker.getValue();
      const features = collectFeatureChips('enrollFeatureChips');
      btnSubmitEnrollEl.disabled = true;
      if (tipEl) tipEl.textContent = `正在纳入 ${selected.length} 台机器...`;
      let okCnt = 0;
      let lastErr = '';
      for (const nid of selected) {
        try {
          await apiFetch('/api/nodes/' + encodeURIComponent(nid) + '/ipcare', {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ enabled: true, region_id, features })
          });
          okCnt++;
        } catch (e) {
          lastErr = e.message || String(e);
        }
      }
      btnSubmitEnrollEl.disabled = false;
      if (okCnt > 0) {
        closeModal('modalEnrollMachine');
        showToast(lastErr ? `✅ 已纳入 ${okCnt} 台（部分失败: ${lastErr}）` : `✅ 已将 ${okCnt} 台机器纳入 IP 养护`, 'ok', 4000);
        await refreshAll();
      } else if (tipEl) {
        tipEl.textContent = '❌ 纳入失败: ' + (lastErr || '未知错误');
      }
    });
  }

  byId('btnTestProxy').addEventListener('click', () => {
    runProxyTest(byId('newProxyUrl'), byId('btnTestProxy'), byId('proxyTestResult'));
  });
  byId('btnCfgTestProxy').addEventListener('click', () => {
    runProxyTest(byId('cfgProxyUrl'), byId('btnCfgTestProxy'), byId('cfgProxyTestResult'));
  });

  byId('btnAddNode').addEventListener('click', async () => {
    await ensureRegions();
    byId('newAlias').value = '';
    byId('newTags').value = '';
    byId('newProxyUrl').value = '';
    byId('proxyTestResult').textContent = '';
    byId('proxyTestResult').className = 'test-result muted';
    qAll('#addFeatureChips .feat-chip').forEach(b => b.classList.add('active'));
    setAddNodeType('agent');
    openModal('modalAddNode');
    byId('newAlias').focus();
  });

  function collectFeatureChips(containerId) {
    const res = {};
    qAll(`#${containerId} .feat-chip`).forEach(btn => {
      res[btn.dataset.feat] = btn.classList.contains('active');
    });
    return res;
  }

  byId('btnSubmitAddNode').addEventListener('click', async () => {
    const alias = byId('newAlias').value.trim();
    const tags = byId('newTags').value.split(',').map(s => s.trim()).filter(Boolean);
    const region_id = addRegionPicker.getValue();
    const proxy_url = selectedAddType === 'proxy' ? byId('newProxyUrl').value.trim() : '';
    const features = collectFeatureChips('addFeatureChips');

    try {
      const payload = { node_type: selectedAddType, alias, tags, region_id, proxy_url, features };
      if (selectedAddType === 'agent') {
        payload.capabilities = { ip_care: true, ssh: true };
      }
      const res = await apiFetch('/api/nodes/provision', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      closeModal('modalAddNode');
      showToast(`✅ 已创建节点 ${res.alias || res.node_id}`, 'ok', 3500);
      if (res.node_type === 'agent' && res.install_command) {
        showInstallCommand(res.node_id, res.install_command);
      }
      await refreshAll();
    } catch (e) {
      byId('addNodeTip').textContent = '❌ 创建失败: ' + e.message;
    }
  });

  // ===== 节点配置弹窗 =====
  function parseDetectedIP(raw) {
    const s = String(raw || '').trim();
    if (!s) return null;
    const at = s.indexOf('@');
    if (at >= 0) {
      return { pub: s.slice(0, at), bind: s.slice(at + 1) };
    }
    return { pub: s, bind: s };
  }

  function renderAgentIPChips(detectedIPs, baseProfiles) {
    const box = byId('cfgIPChips');
    const hint = byId('cfgIPHint');
    const entries = [];
    const seenPub = new Set();

    for (const raw of (detectedIPs || [])) {
      const p = parseDetectedIP(raw);
      if (p && p.pub && !seenPub.has(p.pub)) {
        seenPub.add(p.pub);
        entries.push(p);
      }
    }
    // Merge any previously selected profiles so existing bindings aren't lost
    const selectedPubs = new Set();
    const selectedBinds = new Set();
    for (const bp of (baseProfiles || [])) {
      const b = (bp.egress && bp.egress.bind_ip) || '';
      const nm = (bp.name || '').trim();
      if (b) selectedBinds.add(b);
      if (nm && (nm.includes('.') || nm.includes(':'))) selectedPubs.add(nm);
      if (b && !entries.some(e => e.bind === b || e.pub === nm)) {
        const pub = (nm && (nm.includes('.') || nm.includes(':'))) ? nm : b;
        if (!seenPub.has(pub)) {
          seenPub.add(pub);
          entries.push({ pub, bind: b });
        }
      }
    }

    if (!entries.length) {
      box.innerHTML = '<button type="button" class="ip-chip active" data-pub="" data-bind="">✨ 自动使用主出口 IP</button>';
      hint.textContent = '机器上线后会自动探测本机真实公网 IPv4 / IPv6（自动穿透云厂商 NAT），届时可直接勾选。';
      return;
    }

    const isSelected = e => selectedPubs.has(e.pub) || (e.bind && selectedBinds.has(e.bind));
    const useAuto = !entries.some(isSelected);
    const chips = [`<button type="button" class="ip-chip ${useAuto ? 'active' : ''}" data-pub="" data-bind="">✨ 自动</button>`];
    for (const e of entries) {
      const ver = e.pub.includes(':') ? 'IPv6' : 'IPv4';
      const natTitle = (e.bind && e.bind !== e.pub) ? `云 VPC NAT 映射：内网 ${e.bind} → 公网 ${e.pub}` : `直连出口 ${e.pub}`;
      chips.push(`<button type="button" class="ip-chip ${isSelected(e) ? 'active' : ''}" data-pub="${escapeHtml(e.pub)}" data-bind="${escapeHtml(e.bind)}" title="${escapeHtml(natTitle)}">${ver}: ${escapeHtml(e.pub)}</button>`);
    }
    box.innerHTML = chips.join('');
    hint.textContent = entries.length > 1
      ? '已自动识别全部真实公网出口 IP（支持 IPv4/IPv6 多选，已过滤 Docker 虚拟网卡）。'
      : '已自动识别本机真实公网出口 IP，选「自动」或直接勾选该 IP 均可。';

    box.querySelectorAll('.ip-chip').forEach(btn => {
      btn.addEventListener('click', () => {
        const pub = btn.dataset.pub;
        if (!pub) {
          box.querySelectorAll('.ip-chip').forEach(b => b.classList.toggle('active', !b.dataset.pub));
        } else {
          const autoBtn = box.querySelector('.ip-chip[data-pub=""]');
          if (autoBtn) autoBtn.classList.remove('active');
          btn.classList.toggle('active');
          const anySpecific = Array.from(box.querySelectorAll('.ip-chip')).some(b => b.dataset.pub && b.classList.contains('active'));
          if (!anySpecific && autoBtn) autoBtn.classList.add('active');
        }
      });
    });
  }

  async function openConfigEditor(nodeId) {
    await ensureRegions();
    editingNodeId = nodeId;
    const cfg = await apiFetch('/api/nodes/config?node_id=' + encodeURIComponent(nodeId));
    editingNodeType = cfg.node_type || 'agent';
    editingBaseProfiles = JSON.parse(JSON.stringify(cfg.profiles || []));
    const isProxy = editingNodeType === 'proxy';

    byId('cfgModalTitle').textContent = (isProxy ? '配置代理节点 ' : '配置机器节点 ') + `[${nodeId}]`;
    byId('cfgAlias').value = cfg.alias || nodeId;
    byId('cfgTags').value = (cfg.tags || []).join(',');
    byId('cfgSaveTip').textContent = '';

    const first = editingBaseProfiles[0] || null;
    const regVal = first && first.region ? (first.region.id || first.region.code || '') : '';
    cfgRegionPicker.setValue(regVal);
    byId('cfgProbeMin').value = (first && first.probe && first.probe.interval_minutes) || 360;
    byId('cfgDriftedMin').value = (first && first.maintenance && first.maintenance.drifted_interval_minutes) || 20;
    byId('cfgHealthyMin').value = (first && first.maintenance && first.maintenance.healthy_interval_minutes) || 90;
    byId('cfgIPMaintMin').value = (first && first.maintenance && (first.maintenance.ip_maint_interval_minutes || first.maintenance.healthy_interval_minutes)) || 90;
    byId('cfgCircadian').value = String(first && first.maintenance && first.maintenance.circadian !== undefined ? !!first.maintenance.circadian : true);

    const feats = first ? readProfileFeatures(first) : {
      google_remediation: true, ip_maintenance: true, scheduled_probe: true, dns_check: true, watch_ip_change: true
    };
    qAll('#cfgFeatureChips .feat-chip').forEach(btn => {
      btn.classList.toggle('active', !!feats[btn.dataset.feat]);
    });

    const agentWrap = byId('cfgAgentIPWrap');
    const proxyWrap = byId('cfgProxyWrap');
    const saveBtn = byId('btnSaveConfig');

    if (isProxy) {
      agentWrap.classList.add('hidden');
      proxyWrap.classList.remove('hidden');
      byId('cfgProxyUrl').value = (first && first.egress && first.egress.proxy_url) || '';
      byId('cfgProxyTestResult').textContent = '';
      byId('cfgProxyTestResult').className = 'test-result muted';
      saveBtn.className = 'btn btn-proxy';
      saveBtn.textContent = '保存并立即生效';
    } else {
      proxyWrap.classList.add('hidden');
      agentWrap.classList.remove('hidden');
      const nodeObj = cachedNodes.find(n => n.id === nodeId);
      const detectedIPs = (nodeObj && nodeObj.detected_ips) || [];
      renderAgentIPChips(detectedIPs, editingBaseProfiles);
      saveBtn.className = 'btn btn-agent';
      saveBtn.textContent = '保存并热下发';
    }
    openModal('modalConfig');
  }

  function ipToProfileID(ip, idx) {
    const safe = String(ip).replace(/[^a-zA-Z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 28);
    return safe ? `ip-${safe}` : `ip-${idx + 1}`;
  }

  byId('btnSaveConfig').addEventListener('click', async () => {
    const alias = byId('cfgAlias').value.trim();
    const tags = byId('cfgTags').value.split(',').map(s => s.trim()).filter(Boolean);
    const regionId = cfgRegionPicker.getValue();
    const entry = regionById[regionId];
    const probeMin = Math.max(5, Number(byId('cfgProbeMin').value) || 360);
    const driftedMin = Math.max(5, Number(byId('cfgDriftedMin').value) || 20);
    const healthyMin = Math.max(15, Number(byId('cfgHealthyMin').value) || 90);
    const ipMaintMin = Math.max(15, Number(byId('cfgIPMaintMin').value) || 90);
    const circadianOn = byId('cfgCircadian').value !== 'false';
    const f = collectFeatureChips('cfgFeatureChips');
    const anyMaint = !!(f.google_remediation || f.ip_maintenance);

    const commonRegion = { id: regionId || '', code: (entry && entry.country_code) || 'US', name: (entry && entry.label) || '' };
    const commonProbe = {
      enabled: !!f.scheduled_probe, interval_minutes: probeMin,
      watch_ip_change: !!f.watch_ip_change, ip_watch_interval_minutes: 10,
      enable_dns_check: !!f.dns_check, enable_ai_check: true, enable_media_check: true, enable_captcha_check: true
    };
    const commonMaint = {
      enabled: anyMaint, mode: anyMaint ? 'adaptive' : 'monitor_only',
      google_remediation: !!f.google_remediation, ip_maintenance: !!f.ip_maintenance,
      circadian: circadianOn, device_slots: 3,
      drifted_interval_minutes: driftedMin,
      healthy_interval_minutes: healthyMin,
      ip_maint_interval_minutes: ipMaintMin
    };

    let profiles = [];
    if (editingNodeType === 'proxy') {
      const proxyUrl = byId('cfgProxyUrl').value.trim();
      const base = editingBaseProfiles[0] || {};
      profiles = [Object.assign({}, base, {
        id: base.id || 'proxy-1', name: alias || '代理出口',
        egress: { mode: 'proxy', proxy_url: proxyUrl },
        region: commonRegion,
        probe: Object.assign({}, base.probe || {}, commonProbe),
        maintenance: Object.assign({}, base.maintenance || {}, commonMaint)
      })];
    } else {
      const pickedBtns = Array.from(qAll('#cfgIPChips .ip-chip.active')).filter(b => b.dataset.pub);
      if (pickedBtns.length === 0) {
        const base = editingBaseProfiles[0] || {};
        profiles = [Object.assign({}, base, {
          id: base.id || 'default-v4', name: alias || '默认出口',
          egress: { mode: 'direct', bind_ip: '', ip_version: 0, strict_bind: false },
          region: commonRegion,
          probe: Object.assign({}, base.probe || {}, commonProbe),
          maintenance: Object.assign({}, base.maintenance || {}, commonMaint)
        })];
      } else {
        profiles = pickedBtns.map((btn, idx) => {
          const pub = btn.dataset.pub;
          const bind = btn.dataset.bind || '';
          const prev = editingBaseProfiles.find(p => (p.name === pub) || (bind && p.egress && p.egress.bind_ip === bind)) || {};
          return Object.assign({}, prev, {
            id: prev.id || ipToProfileID(pub, idx), name: pub,
            egress: { mode: 'direct', bind_ip: bind, ip_version: pub.includes(':') ? 6 : 4, strict_bind: bind !== '' },
            region: commonRegion,
            probe: Object.assign({}, prev.probe || {}, commonProbe),
            maintenance: Object.assign({}, prev.maintenance || {}, commonMaint)
          });
        });
      }
    }

    try {
      const res = await apiFetch('/api/nodes/config', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ node_id: editingNodeId, alias, tags, profiles })
      });
      const tip = editingNodeType === 'proxy'
        ? '✅ 已保存并立即生效'
        : (res.pushed_live ? '✅ 已保存并实时热下发至机器' : '✅ 已保存，机器上线后自动同步');
      showToast(tip, 'ok', 3500);
      closeModal('modalConfig');
      await refreshAll();
    } catch (e) {
      byId('cfgSaveTip').textContent = '❌ 保存失败: ' + e.message;
    }
  });

  // ===== IP 养护设置（Telegram Bot 与每日巡检日报） =====
  tgRevealCtl = bindSecretReveal({
    button: byId('btnRevealTgToken'),
    panel: byId('setTgTokenRevealBox'),
    fetchValue: async () => {
      const r = await apiFetch('/api/settings/telegram-token/reveal', { method: 'POST' });
      return r && r.token ? r.token : '';
    },
  });

  async function openIPCareSettings() {
    closeAllDropdowns();
    try {
      const st = await apiFetch('/api/settings');
      tgRevealCtl.hide();
      byId('setTgEnabled').value = String(!!st.telegram_enabled);
      byId('setTgToken').value = '';
      byId('setTgToken').placeholder = st.bot_token_set ? '已配置 (留空保持原 Token)' : '123456:AAH...';
      byId('btnRevealTgToken').classList.toggle('hidden', !st.bot_token_set);
      byId('setTgAdmins').value = (st.admin_chat_ids || []).join(',');
      byId('setDrEnabled').value = String(st.daily_report_enabled !== false);
      byId('setDrHour').value = st.daily_report_hour ?? 9;
      byId('setSaveTip').textContent = '';
      openModal('modalSettings');
    } catch (e) {
      showToast('❌ 加载 IP 养护设置失败: ' + e.message, 'err');
    }
  }
  byId('btnSettings').addEventListener('click', openIPCareSettings);
  const btnTopSet = byId('btnIPCareSettings');
  if (btnTopSet) btnTopSet.addEventListener('click', openIPCareSettings);

  byId('btnSaveSettings').addEventListener('click', async () => {
    const telegram_enabled = byId('setTgEnabled').value === 'true';
    const bot_token = byId('setTgToken').value.trim();
    const admin_chat_ids = byId('setTgAdmins').value
      .split(',').map(s => Number(s.trim())).filter(n => Number.isFinite(n) && n !== 0);
    const daily_report_enabled = byId('setDrEnabled').value === 'true';
    const daily_report_hour = Math.max(0, Math.min(23, Number(byId('setDrHour').value) || 0));
    try {
      await apiFetch('/api/settings', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ telegram_enabled, bot_token, admin_chat_ids, daily_report_enabled, daily_report_hour })
      });
      if (bot_token) {
        tgRevealCtl.hide();
        byId('setTgToken').value = '';
        byId('setTgToken').placeholder = '已配置 (留空保持原 Token)';
        byId('btnRevealTgToken').classList.remove('hidden');
      }
      byId('setSaveTip').textContent = '✅ IP 养护（Bot 与巡检日报）设置已保存并实时热生效';
      showToast('✅ IP 养护设置已更新', 'ok', 3000);
    } catch (e) {
      byId('setSaveTip').textContent = '❌ ' + e.message;
    }
  });

  // ===== 指令下发（完全由后端真实运行态驱动按钮「xx中...」，绝不提前消失） =====
  async function onProfileAction(act, nodeId, profId, btnEl) {
    if (act === 'timeline') {
      await openNodeReport(nodeId, profId);
      return;
    }
    const action = act === 'probe'
      ? 'trigger_probe'
      : (act === 'ip_maint' ? 'trigger_ip_maintenance' : (act === 'self_update' ? 'self_update' : 'trigger_maintenance'));
    const busyText = act === 'probe' ? '体检中' : (act === 'ip_maint' ? '养护中' : (act === 'self_update' ? '更新中' : '纠偏中'));
    const origHTML = btnEl ? btnEl.innerHTML : '';
    if (btnEl) {
      btnEl.disabled = true;
      btnEl.classList.add('btn-busy');
      btnEl.innerHTML = `<span class="spin-dot"></span>${busyText}`;
    }
    try {
      const res = await apiFetch('/api/command', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ node_id: nodeId, profile_id: profId, action })
      });
      if (act === 'self_update') {
        showToast(`⬆️ 已下发子机热更新（目标 v${res.target_version || masterVersion}），更新完成后页面自动刷新`, 'ok', 5000);
      } else if (act === 'probe') {
        showToast('🔍 已下发体检指令，完成后自动刷新结果', 'ok', 3500);
      } else if (act === 'ip_maint') {
        showToast('🌱 已启动 IP 信用养护，完成后自动计入今日战绩', 'ok', 4500);
      } else {
        showToast('🛡️ 已启动 Google 区域纠偏，完成后自动计入今日战绩', 'warn', 5000);
      }
      // Immediately pull live active_tasks from Master & enter 2.5s fast polling until truly finished!
      await refreshAll(true);
    } catch (e) {
      showToast('❌ 指令下发失败: ' + e.message, 'err', 5000);
      if (btnEl) {
        btnEl.disabled = false;
        btnEl.classList.remove('btn-busy');
        btnEl.innerHTML = origHTML;
      }
    }
  }

  // ===== 风险趋势 SVG 图 =====
  function unlockPill(v) {
    if (!v) return '<span class="pill muted">-</span>';
    if (v === 'Unlocked' || v === 'Full') return `<span class="pill ok">${escapeHtml(v)}</span>`;
    if (v === 'OriginalsOnly') return '<span class="pill warn">仅自制剧</span>';
    if (v === 'Blocked') return '<span class="pill danger">Blocked</span>';
    return `<span class="pill muted">${escapeHtml(v)}</span>`;
  }

  function renderSVGChart(probePts) {
    if (!probePts || probePts.length < 1) return '<div class="muted" style="padding:18px;text-align:center;">暂无体检风险分数据点</div>';
    const w = 700, h = 136, padX = 24, padY = 18;
    const coords = probePts.map((pt, i) => {
      const x = probePts.length === 1 ? w / 2 : padX + (i * (w - 2 * padX)) / (probePts.length - 1);
      const v = Math.max(0, Math.min(100, pt.risk_score || 0));
      const y = h - padY - (v / 100) * (h - 2 * padY);
      return { x, y, v, ts: pt.timestamp };
    });
    const poly = coords.map(c => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(' ');
    const area = `${coords[0].x.toFixed(1)},${h - padY} ${poly} ${coords[coords.length - 1].x.toFixed(1)},${h - padY}`;
    const dots = coords.map(c => {
      const col = c.v >= 60 ? '#ef4444' : (c.v >= 30 ? '#f59e0b' : '#22c55e');
      return `<circle cx="${c.x.toFixed(1)}" cy="${c.y.toFixed(1)}" r="4" fill="${col}" stroke="var(--bg)" stroke-width="1.5"><title>风险分: ${c.v} (${fmtTime(c.ts)})</title></circle>`;
    }).join('');
    return `<svg viewBox="0 0 ${w} ${h}" width="100%" height="136">
      <defs>
        <linearGradient id="gpArea" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#3b82f6" stop-opacity="0.32"/>
          <stop offset="100%" stop-color="#3b82f6" stop-opacity="0"/>
        </linearGradient>
      </defs>
      <line x1="${padX}" y1="${h - padY}" x2="${w - padX}" y2="${h - padY}" stroke="currentColor" stroke-opacity="0.14"/>
      <line x1="${padX}" y1="${h / 2}" x2="${w - padX}" y2="${h / 2}" stroke="currentColor" stroke-opacity="0.1" stroke-dasharray="3,4"/>
      <line x1="${padX}" y1="${padY}" x2="${w - padX}" y2="${padY}" stroke="currentColor" stroke-opacity="0.1" stroke-dasharray="3,4"/>
      <polygon points="${area}" fill="url(#gpArea)"/>
      <polyline fill="none" stroke="#3b82f6" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" points="${poly}"/>
      ${dots}
    </svg>`;
  }

  // ===== 每日战绩卡片 =====
  function renderDailyReportCards(reports) {
    if (!reports || !reports.length) {
      return '<div class="muted" style="padding:24px 0;text-align:center;">暂无战报记录（每次手动/自动体检、纠偏与养护都会实时计入当日永久战绩）。</div>';
    }
    return reports.map(r => {
      const isDeleted = !!(r.node_deleted || r.profile_deleted);
      const dotCls = isDeleted ? 'deleted' : (r.node_type === 'proxy' ? 'proxy' : 'agent');
      const cardCls = `dr-card${r.node_type === 'proxy' ? ' is-proxy' : ''}${isDeleted ? ' is-deleted' : ''}`;
      const deletedBadge = r.node_deleted
        ? '<span class="pill deleted-pill">节点已删除</span>'
        : (r.profile_deleted ? '<span class="pill deleted-pill">IP 已移除</span>' : '');
      const ipStr = r.public_ip || r.profile_id || '-';
      const ipVer = ipStr.includes(':') ? 'IPv6' : (ipStr.includes('.') ? 'IPv4' : 'IP');
      const typeLabel = r.ip_type === 'residential' ? '🏠 家宽' : (r.ip_type === 'hosting' ? '🏢 机房' : (r.ip_type || '-'));
      const gWin = Number(r.google_win_rate || 0);
      const ipWin = Number(r.ip_maint_rate || 0);
      const snapStr = r.snapshot_time ? fmtTime(r.snapshot_time) : '-';
      const totalAct = Number(r.total_actions || 0);
      const autoAct = Number(r.auto_actions || 0);
      const manAct = Number(r.manual_actions || 0);
      const logs = Array.isArray(r.action_logs) ? r.action_logs : [];
      const logHtml = logs.length
        ? `<details class="dr-log">
            <summary>📋 展开当日全部 ${logs.length} 条行为明细（自动 ${autoAct} · 手动 ${manAct}）</summary>
            <ul class="dr-log-list">
              ${logs.map(it => {
                const srcPill = it.source === 'manual' ? '<span class="pill warn">手动</span>' : '<span class="pill ok">自动</span>';
                return `<li><code>${escapeHtml(it.time || '')}</code> ${srcPill} <span>${escapeHtml(it.detail || '')}</span></li>`;
              }).join('')}
            </ul>
          </details>`
        : '';

      return `<div class="${cardCls}">
        <div class="dr-head">
          <div class="dr-head-left">
            <span class="pill dr-date-pill">${escapeHtml(r.report_date)}</span>
            <span class="dot-sm ${dotCls}"></span>
            <strong class="${isDeleted ? 'muted' : ''}">${escapeHtml(r.node_alias || r.node_id)}</strong>
            ${deletedBadge}
            <span class="pill ${isDeleted ? 'muted' : 'ok'}">${ipVer}</span>
            <code>${escapeHtml(ipStr)}</code>
            <span class="muted">${escapeHtml(r.org || '')} ${escapeHtml(typeLabel)}</span>
          </div>
          <div class="dr-head-right">
            <span class="pill muted">⚡ 总行为 ${totalAct}（自动 ${autoAct} · 手动 ${manAct}）</span>
            <span class="muted">${escapeHtml(r.target_region || '')}</span>
          </div>
        </div>
        <div class="dr-body">
          <div class="dr-metrics">
            <div class="dr-stat">
              <span class="rep-title">🎯 Google 区域纠偏</span>
              <div><strong>${r.google_runs}</strong> 轮 <span class="muted">(自动 ${r.google_auto_runs || 0} · 手动 ${r.google_manual_runs || 0})</span> · <strong>${gWin.toFixed(1)}%</strong></div>
              <div class="dr-bar"><div class="dr-bar-fill" style="width:${Math.min(100, Math.max(0, gWin))}%"></div></div>
              <div class="muted">成功 ${r.google_ok} ｜ 送中 ${r.google_cn} ｜ 受阻 ${r.google_blocked}</div>
            </div>
            <div class="dr-stat">
              <span class="rep-title">🌱 IP 信用养护</span>
              <div><strong>${r.ip_maint_runs}</strong> 轮 <span class="muted">(自动 ${r.ip_maint_auto_runs || 0} · 手动 ${r.ip_maint_manual_runs || 0})</span> · <strong>${ipWin.toFixed(1)}%</strong></div>
              <div class="dr-bar"><div class="dr-bar-fill accent" style="width:${Math.min(100, Math.max(0, ipWin))}%"></div></div>
              <div class="muted">成功注入 ${r.ip_maint_ok} ｜ 受阻 ${r.ip_maint_blocked}</div>
            </div>
            <div class="dr-stat">
              <span class="rep-title">🔍 体检与监控</span>
              <div><strong>${r.probe_runs}</strong> 次 <span class="muted">(自动 ${r.probe_auto_runs || 0} · 手动 ${r.probe_manual_runs || 0})</span> · 均分 <strong>${r.avg_risk_score}</strong></div>
              <div class="muted">Google <code>${escapeHtml(r.last_google_region || '-')}</code> · DNS异常 ${r.dns_leak_count || 0} · IP变动 ${r.ip_change_count || 0}</div>
              <div class="muted">最近：${snapStr}</div>
            </div>
          </div>
          <div class="dr-conclusion">${escapeHtml(r.last_conclusion || '-')}</div>
          ${logHtml}
        </div>
      </div>`;
    }).join('');
  }

  // ===== 单节点报告弹窗 =====
  function setReportModalView(view) {
    reportView = view;
    qAll('#repViewSwitch .seg-tab').forEach(b => {
      b.classList.toggle('active', b.dataset.repView === view);
    });
    byId('repLivePane').classList.toggle('hidden', view !== 'live');
    byId('repDailyPane').classList.toggle('hidden', view !== 'daily');
    if (view === 'daily' && reportNodeId) {
      loadNodeDailyArchive(reportNodeId, reportProfId);
    } else if (view === 'live' && reportNodeId && reportProfId) {
      loadReportProfile(reportNodeId, reportProfId);
    }
  }

  qAll('#repViewSwitch .seg-tab').forEach(btn => {
    btn.addEventListener('click', () => setReportModalView(btn.dataset.repView));
  });

  async function loadNodeDailyArchive(nodeId, profId) {
    const box = byId('repNodeDailyList');
    box.innerHTML = '<div class="muted" style="padding:18px;text-align:center;">正在加载该 IP 的永久每日战绩...</div>';
    try {
      const qs = new URLSearchParams({ node_id: nodeId, refresh: '1' });
      if (profId) qs.set('profile_id', profId);
      const data = await apiFetch('/api/reports?' + qs.toString());
      box.innerHTML = renderDailyReportCards(data.reports || []);
    } catch (e) {
      box.innerHTML = `<div class="muted" style="padding:18px;text-align:center;">加载失败: ${escapeHtml(e.message)}</div>`;
    }
  }

  async function openNodeReport(nodeId, preferProfId) {
    reportView = 'live';
    qAll('#repViewSwitch .seg-tab').forEach(b => b.classList.toggle('active', b.dataset.repView === 'live'));
    byId('repLivePane').classList.remove('hidden');
    byId('repDailyPane').classList.add('hidden');

    const node = cachedNodes.find(n => n.id === nodeId);
    reportNodeId = nodeId;
    const profs = (node && node.profiles && node.profiles.length) ? node.profiles : [];
    const tabsEl = byId('repIpTabs');
    byId('repModalTitle').textContent = `${node ? node.alias : nodeId} — 体检报告与战绩`;

    if (!profs.length) {
      reportProfId = preferProfId || '';
      tabsEl.innerHTML = '';
      byId('repSummaryGrid').innerHTML = '<div class="muted">该节点尚未上报体检数据，请先点右上角「体检」。</div>';
      byId('repChartBox').innerHTML = '<div class="muted">暂无数据</div>';
      byId('repTimelineList').innerHTML = '';
      openModal('modalReport');
      return;
    }

    reportProfId = (preferProfId && profs.some(p => p.id === preferProfId)) ? preferProfId : profs[0].id;
    tabsEl.innerHTML = profs.map(p => {
      const ip = p.current_ip || p.id;
      const ver = ip.includes(':') ? 'IPv6' : (ip.includes('.') ? 'IPv4' : 'IP');
      return `<button type="button" class="ip-chip ${p.id === reportProfId ? 'active' : ''}" data-rep-prof="${escapeHtml(p.id)}">${ver}: ${escapeHtml(ip)}</button>`;
    }).join('');
    tabsEl.querySelectorAll('[data-rep-prof]').forEach(btn => {
      btn.addEventListener('click', () => {
        reportProfId = btn.dataset.repProf;
        tabsEl.querySelectorAll('[data-rep-prof]').forEach(b => b.classList.toggle('active', b.dataset.repProf === reportProfId));
        if (reportView === 'daily') loadNodeDailyArchive(reportNodeId, reportProfId);
        else loadReportProfile(reportNodeId, reportProfId);
      });
    });

    openModal('modalReport');
    syncReportModalButtons();
    await loadReportProfile(reportNodeId, reportProfId);
  }

  async function loadReportProfile(nodeId, profId) {
    if (!profId) return;
    const [snaps, pts] = await Promise.all([
      apiFetch(`/api/snapshots?node_id=${encodeURIComponent(nodeId)}&profile_id=${encodeURIComponent(profId)}`),
      apiFetch(`/api/timeline?node_id=${encodeURIComponent(nodeId)}&profile_id=${encodeURIComponent(profId)}`)
    ]);

    const grid = byId('repSummaryGrid');
    const latest = (snaps && snaps[0]) || null;
    if (!latest) {
      grid.innerHTML = '<div class="muted">该 IP 暂无体检快照，点右上角「体检」获取完整报告。</div>';
    } else {
      const typeMap = { residential: '家宽 (residential)', hosting: '机房 (hosting)', isp: 'ISP', proxy: '代理', unknown: '未知' };
      const dnsblText = (latest.dnsbl_hits && latest.dnsbl_hits.length)
        ? `<span class="pill danger">${escapeHtml(latest.dnsbl_hits.join(', '))}</span>`
        : '<span class="pill ok">纯净无命中</span>';
      const gCls = latest.google_region === 'CN' ? 'danger' : (latest.google_region === 'UNKNOWN' ? 'muted' : 'ok');
      const riskCls = latest.risk_score >= 60 ? 'danger' : (latest.risk_score >= 30 ? 'warn' : 'ok');
      const ai = latest.ai_services || {};
      const med = latest.media_services || {};

      grid.innerHTML = `
        <div class="rep-box">
          <div class="rep-title">基础与 IP 画像 (${fmtTime(latest.checked_at)})</div>
          <div class="rep-row"><span class="muted">公网 IP</span><code>${escapeHtml(latest.public_ip || '-')}</code></div>
          <div class="rep-row"><span class="muted">归属地</span><strong>${escapeHtml([latest.country, latest.city].filter(Boolean).join(' · ') || '-')}</strong></div>
          <div class="rep-row"><span class="muted">ASN / 组织</span><span>${escapeHtml([latest.asn, latest.org].filter(Boolean).join(' ') || '-')}</span></div>
          <div class="rep-row"><span class="muted">属性 / 风险分</span><span><span class="pill muted">${escapeHtml(typeMap[latest.ip_type] || latest.ip_type)}</span> <span class="pill ${riskCls}">风险 ${latest.risk_score}</span></span></div>
        </div>
        <div class="rep-box">
          <div class="rep-title">Google 送中与验证码</div>
          <div class="rep-row"><span class="muted">Google 归属</span><span class="pill ${gCls}">${escapeHtml(latest.google_region || 'UNKNOWN')}</span></div>
          <div class="rep-row"><span class="muted">YouTube Premium</span><code>${escapeHtml(latest.yt_premium || '-')}</code></div>
          <div class="rep-row"><span class="muted">YouTube Music</span><code>${escapeHtml(latest.yt_music || '-')}</code></div>
          <div class="rep-row"><span class="muted">Google 验证码</span>${latest.google_captcha ? '<span class="pill danger">触发 /sorry/</span>' : '<span class="pill ok">正常免验证</span>'}</div>
        </div>
        <div class="rep-box">
          <div class="rep-title">AI 与流媒体解锁</div>
          <div class="rep-row"><span class="muted">OpenAI / ChatGPT</span>${unlockPill(ai.openai)}</div>
          <div class="rep-row"><span class="muted">Claude / Gemini</span><span>${unlockPill(ai.claude)} ${unlockPill(ai.gemini)}</span></div>
          <div class="rep-row"><span class="muted">Netflix / Disney+</span><span>${unlockPill(med.netflix)} ${unlockPill(med.disney)}</span></div>
          <div class="rep-row"><span class="muted">Cloudflare Trace</span><code>${escapeHtml(med.cf_trace || '-')}</code></div>
        </div>
        <div class="rep-box">
          <div class="rep-title">DNS 出口与黑名单</div>
          <div class="rep-row"><span class="muted">DNS 对齐</span>${latest.dns_aligned ? '<span class="pill ok">已对齐</span>' : '<span class="pill danger">DNS 失配</span>'}</div>
          <div class="rep-row"><span class="muted">DNS 出口</span><code>${escapeHtml(latest.dns_exit_info || '-')}</code></div>
          <div class="rep-row"><span class="muted">DNSBL 黑名单</span>${dnsblText}</div>
          <div class="rep-row"><span class="muted">耗时 / 触发源</span><span class="muted">${latest.duration_ms || 0}ms · ${escapeHtml(latest.trigger || '-')}</span></div>
        </div>
      `;
    }

    const probePts = (pts || []).filter(p => p.kind === 'probe' && p.risk_score !== undefined).reverse();
    byId('repChartBox').innerHTML = renderSVGChart(probePts);
    byId('repTimelineList').innerHTML = (pts || []).map(pt => {
      const label = pt.kind === 'probe' ? '体检' : '维护';
      return `<li><span class="pill ${pt.kind === 'probe' ? 'ok' : 'warn'}">${label}</span> <code>${fmtTime(pt.timestamp)}</code><div style="margin-top:3px;">${escapeHtml(pt.summary)}</div></li>`;
    }).join('') || '<li class="muted">暂无历史记录</li>';
  }

  byId('btnRepTriggerProbe').addEventListener('click', e => { if (reportNodeId) onProfileAction('probe', reportNodeId, reportProfId, e.currentTarget); });
  byId('btnRepTriggerMaint').addEventListener('click', e => { if (reportNodeId) onProfileAction('maint', reportNodeId, reportProfId, e.currentTarget); });
  byId('btnRepTriggerIPMaint').addEventListener('click', e => { if (reportNodeId) onProfileAction('ip_maint', reportNodeId, reportProfId, e.currentTarget); });

  // ===== 全局永久历史战报 =====
  let cachedReportNodes = [];
  let cachedReportProfiles = [];
  let cachedDailyReports = [];
  let drShowDeleted = false;

  function isExplicitDeletedFilterSelected() {
    const nodeSel = byId('drNodeSelect');
    const profSel = byId('drProfileSelect');
    const nOpt = nodeSel.options[nodeSel.selectedIndex];
    const pOpt = profSel.options[profSel.selectedIndex];
    return !!(nOpt && nOpt.dataset.deleted === '1') || !!(pOpt && pOpt.dataset.deleted === '1');
  }

  function renderFilteredDailyReports() {
    const box = byId('drCardList');
    const btnDel = byId('btnDrShowDeleted');
    const all = cachedDailyReports || [];
    const deletedCount = all.filter(r => r.node_deleted || r.profile_deleted).length;
    const explicitDel = isExplicitDeletedFilterSelected();
    const allowDeleted = drShowDeleted || explicitDel;

    if (btnDel) {
      btnDel.classList.toggle('active', drShowDeleted);
      btnDel.setAttribute('aria-pressed', drShowDeleted ? 'true' : 'false');
      const countSuffix = deletedCount > 0 ? ` (${deletedCount})` : '';
      btnDel.textContent = (drShowDeleted ? '✓ 含已删' : '含已删') + countSuffix;
    }

    const visible = allowDeleted ? all : all.filter(r => !(r.node_deleted || r.profile_deleted));
    if (!visible.length && deletedCount > 0 && !allowDeleted) {
      box.innerHTML = `<div class="muted" style="padding:26px 0;text-align:center;">暂无活跃节点战报（已默认隐藏 ${deletedCount} 条已删除节点的历史记录，点上方「含已删」可查看）。</div>`;
      return;
    }
    box.innerHTML = renderDailyReportCards(visible);
  }

  function parseDailyFilterSelection() {
    const dateVal = byId('drDateSelect').value;
    let nodeVal = byId('drNodeSelect').value;
    let profRaw = byId('drProfileSelect').value;
    let profVal = profRaw;
    if (profRaw && profRaw.includes('::')) {
      const idx = profRaw.indexOf('::');
      const pNode = profRaw.slice(0, idx);
      profVal = profRaw.slice(idx + 2);
      if (!nodeVal) nodeVal = pNode;
    }
    return { dateVal, nodeVal, profVal };
  }

  function syncDailySelectMutedState() {
    const nodeSel = byId('drNodeSelect');
    const profSel = byId('drProfileSelect');
    const nOpt = nodeSel.options[nodeSel.selectedIndex];
    const pOpt = profSel.options[profSel.selectedIndex];
    nodeSel.classList.toggle('is-deleted-sel', !!(nOpt && nOpt.dataset.deleted === '1'));
    profSel.classList.toggle('is-deleted-sel', !!(pOpt && pOpt.dataset.deleted === '1'));
  }

  function syncDailyNodeSelect() {
    const nodeSel = byId('drNodeSelect');
    const prevNode = nodeSel.value;
    const list = cachedReportNodes.length
      ? cachedReportNodes
      : (cachedNodes || []).map(n => ({ node_id: n.id, alias: n.alias, node_type: n.node_type, deleted: false }));

    const active = list.filter(n => !n.deleted);
    const deleted = list.filter(n => n.deleted);
    let html = '<option value="">全部节点</option>';
    html += active.map(n =>
      `<option value="${escapeHtml(n.node_id)}">${n.node_type === 'proxy' ? '🟡' : '🟢'} ${escapeHtml(n.alias || n.node_id)}</option>`
    ).join('');
    if (deleted.length) {
      html += '<optgroup class="optgroup-deleted" label="已删除节点（历史归档）">' + deleted.map(n =>
        `<option class="opt-deleted" data-deleted="1" value="${escapeHtml(n.node_id)}">⚪ ${escapeHtml(n.alias || n.node_id)}（已删除）</option>`
      ).join('') + '</optgroup>';
    }
    nodeSel.innerHTML = html;
    if (prevNode && list.some(n => n.node_id === prevNode)) nodeSel.value = prevNode;
    syncDailySelectMutedState();
  }

  function syncDailyProfileSelect() {
    const nodeVal = byId('drNodeSelect').value;
    const profSel = byId('drProfileSelect');
    const prevProf = profSel.value;
    const source = cachedReportProfiles.length
      ? cachedReportProfiles
      : (cachedNodes || []).flatMap(n => (n.profiles || []).map(p => ({
          node_id: n.id, node_alias: n.alias, node_type: n.node_type,
          profile_id: p.id, public_ip: p.current_ip || '', deleted: false
        })));

    const opts = [];
    const seen = new Set();
    for (const p of source) {
      if (nodeVal && p.node_id !== nodeVal) continue;
      const val = `${p.node_id}::${p.profile_id}`;
      if (seen.has(val)) continue;
      seen.add(val);
      const ip = p.public_ip || p.profile_id;
      const ver = ip.includes(':') ? 'IPv6' : (ip.includes('.') ? 'IPv4' : 'IP');
      const base = nodeVal ? `${ver}: ${ip}` : `${p.node_alias || p.node_id} · ${ver}: ${ip}`;
      opts.push({
        val,
        deleted: !!p.deleted,
        label: p.deleted ? `⚪ ${base}（已删除）` : base
      });
    }
    const active = opts.filter(o => !o.deleted);
    const deleted = opts.filter(o => o.deleted);
    let html = '<option value="">全部 IP</option>';
    html += active.map(o => `<option value="${escapeHtml(o.val)}">${escapeHtml(o.label)}</option>`).join('');
    if (deleted.length) {
      html += '<optgroup class="optgroup-deleted" label="已删除 IP（历史归档）">' + deleted.map(o =>
        `<option class="opt-deleted" data-deleted="1" value="${escapeHtml(o.val)}">${escapeHtml(o.label)}</option>`
      ).join('') + '</optgroup>';
    }
    profSel.innerHTML = html;
    if (prevProf && opts.some(o => o.val === prevProf)) profSel.value = prevProf;
    syncDailySelectMutedState();
  }

  async function loadGlobalDailyReports(refresh = false) {
    const { dateVal, nodeVal, profVal } = parseDailyFilterSelection();
    const qs = new URLSearchParams();
    if (dateVal) qs.set('date', dateVal);
    if (nodeVal) qs.set('node_id', nodeVal);
    if (profVal) qs.set('profile_id', profVal);
    if (refresh) qs.set('refresh', '1');

    const box = byId('drCardList');
    box.innerHTML = '<div class="muted" style="padding:20px;text-align:center;">正在加载永久战报档案...</div>';
    try {
      const data = await apiFetch('/api/reports?' + qs.toString());
      if (Array.isArray(data.nodes)) cachedReportNodes = data.nodes;
      if (Array.isArray(data.profiles)) cachedReportProfiles = data.profiles;
      syncDailyNodeSelect();
      syncDailyProfileSelect();
      const dateSel = byId('drDateSelect');
      const prevDate = dateSel.value;
      const dates = data.dates || [];
      dateSel.innerHTML = '<option value="">全部历史日期</option>' + dates.map(d =>
        `<option value="${escapeHtml(d)}">${escapeHtml(d)}${d === data.today ? ' (今日实时)' : ''}</option>`
      ).join('');
      if (prevDate && dates.includes(prevDate)) dateSel.value = prevDate;
      cachedDailyReports = data.reports || [];
      renderFilteredDailyReports();
    } catch (e) {
      box.innerHTML = `<div class="muted" style="padding:20px;text-align:center;">加载失败: ${escapeHtml(e.message)}</div>`;
    }
  }

  byId('btnDailyReports').addEventListener('click', async () => {
    cachedReportNodes = [];
    cachedReportProfiles = [];
    cachedDailyReports = [];
    drShowDeleted = false;
    byId('drNodeSelect').value = '';
    byId('drProfileSelect').value = '';
    syncDailyNodeSelect();
    byId('drDateSelect').innerHTML = '<option value="">全部历史日期</option>';
    syncDailyProfileSelect();
    openModal('modalDailyReports');
    await loadGlobalDailyReports(true);
  });
  byId('btnDrShowDeleted').addEventListener('click', () => {
    drShowDeleted = !drShowDeleted;
    renderFilteredDailyReports();
  });
  byId('drDateSelect').addEventListener('change', () => loadGlobalDailyReports(false));
  byId('drNodeSelect').addEventListener('change', () => { syncDailyProfileSelect(); loadGlobalDailyReports(false); });
  byId('drProfileSelect').addEventListener('change', () => { syncDailySelectMutedState(); loadGlobalDailyReports(false); });
  byId('btnDrRefresh').addEventListener('click', () => loadGlobalDailyReports(true));
  byId('btnDrExportCSV').addEventListener('click', () => {
    const { dateVal, nodeVal, profVal } = parseDailyFilterSelection();
    const incDel = (drShowDeleted || isExplicitDeletedFilterSelected()) ? '1' : '0';
    window.open(`/api/reports/export?format=csv&date=${encodeURIComponent(dateVal)}&node_id=${encodeURIComponent(nodeVal)}&profile_id=${encodeURIComponent(profVal)}&include_deleted=${incDel}&token=${encodeURIComponent(getToken())}`, '_blank');
  });
  byId('btnDrExportJSON').addEventListener('click', () => {
    const { dateVal, nodeVal, profVal } = parseDailyFilterSelection();
    const incDel = (drShowDeleted || isExplicitDeletedFilterSelected()) ? '1' : '0';
    window.open(`/api/reports/export?format=json&date=${encodeURIComponent(dateVal)}&node_id=${encodeURIComponent(nodeVal)}&profile_id=${encodeURIComponent(profVal)}&include_deleted=${incDel}&token=${encodeURIComponent(getToken())}`, '_blank');
  });

  // ===== 告警流 =====
  function renderAlerts(alerts) {
    const ul = byId('alertList');
    const badge = byId('alertCountBadge');
    if (badge) badge.textContent = String((alerts || []).length);
    if (!alerts || !alerts.length) {
      ul.innerHTML = '<li class="alert-empty">✨ 全网运行正常，暂无差异告警</li>';
      return;
    }
    ul.innerHTML = alerts.slice(0, 12).map(a => {
      const cls = a.severity === 'CRITICAL' ? 'danger' : (a.severity === 'WARN' ? 'warn' : 'ok');
      return `<li class="alert-item">
        <div class="alert-item-head">
          <span><span class="pill ${cls}">${escapeHtml(a.severity)}</span> <strong>${escapeHtml(a.title)}</strong></span>
          <span class="muted" style="font-size:11px;">${fmtTime(a.created_at)}</span>
        </div>
        <div class="muted">${escapeHtml(a.message)}</div>
      </li>`;
    }).join('');
  }

  // ===== 顶栏批量动作 =====
  async function runBatchProbe() {
    closeAllDropdowns();
    try {
      await apiFetch('/api/command', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'trigger_probe' })
      });
      showToast('🔍 已向全部已开启 IP 养护的在线节点下发体检指令', 'ok', 4000);
      await refreshAll(true);
    } catch (e) {
      showToast('❌ 全局体检下发失败: ' + e.message, 'err');
    }
  }

  byId('btnRefresh').addEventListener('click', () => refreshAll(false));
  byId('btnBatchProbe').addEventListener('click', runBatchProbe);
  byId('btnBatchProbeMobile').addEventListener('click', runBatchProbe);
  const btnBatchUpdEl = byId('btnBatchUpdate');
  if (btnBatchUpdEl) btnBatchUpdEl.addEventListener('click', async () => {
    closeAllDropdowns();
    try {
      const res = await apiFetch('/api/command', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'self_update' })
      });
      showToast(`⬆️ 批量 OTA 更新已下发：成功 ${res.sent || 0} 台，离线跳过 ${(res.failed || []).length} 台（目标 v${res.target_version || masterVersion}）`, 'ok', 6500);
      await refreshAll(true);
    } catch (err) {
      showToast('❌ 批量更新失败: ' + err.message, 'err', 5000);
    }
  });
  byId('btnExportCSV').addEventListener('click', () => {
    closeAllDropdowns();
    window.open(`/api/export?format=csv&scope=ipcare&token=${encodeURIComponent(getToken())}`, '_blank');
  });
  byId('btnExportJSON').addEventListener('click', () => {
    closeAllDropdowns();
    window.open(`/api/export?format=json&scope=ipcare&token=${encodeURIComponent(getToken())}`, '_blank');
  });

  syncAutoRefreshUI();
  refreshAll();

  return {
    refresh: () => refreshAll(true),
    syncFocus: () => {
      const st = getWorkModeState();
      opFocusMode = st.workMode === 'single' && st.focusNode ? 'single' : 'multi';
      opFocusNodeId = opFocusMode === 'single' ? String(st.focusNode || '') : '';
      renderFleet(cachedNodes);
    },
    destroy: () => {
      if (autoRefreshTimer) { clearInterval(autoRefreshTimer); autoRefreshTimer = null; }
      if (fastPollTimer) { clearInterval(fastPollTimer); fastPollTimer = null; }
      if (unsubWorkMode) unsubWorkMode();
      window.removeEventListener('scroll', closeAllDropdowns, true);
      window.removeEventListener('resize', closeAllDropdowns);
      document.removeEventListener('keydown', onDocKeydown);
      document.removeEventListener('click', onDocClick);
    },
  };

}

export async function mountIPCareView(container) {
  if (!container) return;
  if (!activeInstance || !container.querySelector('.ipcare-view')) {
    unmountIPCareView();
    activeInstance = initIPCareInstance(container);
  } else {
    activeInstance.syncFocus();
    activeInstance.refresh();
  }
}

export async function refreshIPCareView() {
  if (activeInstance) return await activeInstance.refresh();
}

export function syncIPCareFocus() {
  if (activeInstance) activeInstance.syncFocus();
}

export function unmountIPCareView() {
  if (activeInstance) {
    try { activeInstance.destroy(); } catch {}
    activeInstance = null;
  }
}
