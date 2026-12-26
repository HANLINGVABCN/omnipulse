import React from 'react';

export function MobileHeader({ title, hostCount = 0, serversOpen, onServers, chatOpen, onChat, showChat = true }) {
  return (
    <header className="mobile-header" inert={serversOpen ? '' : undefined}>
      <button
        type="button"
        className="mob-wb-btn mob-wb-servers"
        aria-label="展开 SSH 机器与导航"
        aria-expanded={serversOpen}
        aria-controls="sidebar-panel"
        onClick={onServers}
      >
        <span className="mob-wb-ic" aria-hidden="true">☰</span>
        <span>机器</span>
        {hostCount > 0 && <span className="mob-wb-cnt">{hostCount}</span>}
      </button>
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
          <span>{chatOpen ? '✕ 返回' : 'AI'}</span>
        </button>
      ) : <span />}
    </header>
  );
}
