import React from 'react';
import { PanelLeftIcon, PanelRightIcon } from '../icons.jsx';

export function MobileHeader({ title, hostCount = 0, serversOpen, onServers, chatOpen, onChat, showChat = true }) {
  return (
    <header className="mobile-header" inert={serversOpen ? '' : undefined}>
      {!serversOpen ? (
        <button
          type="button"
          className="mob-wb-btn mob-wb-servers"
          aria-label="展开 SSH 机器与导航"
          aria-expanded={false}
          aria-controls="sidebar-panel"
          onClick={onServers}
        >
          <PanelLeftIcon size={13} />
          <span>机器</span>
          {hostCount > 0 && <span className="mob-wb-cnt">{hostCount}</span>}
        </button>
      ) : <span />}
      <div className="mobile-heading">
        <strong>{title}</strong>
      </div>
      {showChat ? (
        <button
          type="button"
          className={'mob-wb-btn mob-wb-ai' + (chatOpen ? ' on' : '')}
          aria-label={chatOpen ? '返回工作台' : '打开 AI 助手'}
          aria-expanded={chatOpen}
          aria-controls="ai-panel"
          onClick={onChat}
        >
          {!chatOpen && <PanelRightIcon size={13} />}
          <span>{chatOpen ? '✕ 返回' : 'AI'}</span>
        </button>
      ) : <span />}
    </header>
  );
}
