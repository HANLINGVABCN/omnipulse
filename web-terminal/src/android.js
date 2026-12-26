import { useEffect, useState } from 'react';

// 仅用于平台能力检测（如 Android 上禁用本地 stdio MCP）
export const isAndroidDevice = (userAgent = navigator.userAgent) => /Android/i.test(userAgent);

// 移动端 SSH 工作台交互模式：覆盖 Android / iOS / 移动设备及与 OmniPulse 壳层一致的 <=820px 窄屏
export const isMobileWorkbench = (userAgent = navigator.userAgent) =>
  /Android|iPhone|iPad|iPod|Mobile/i.test(userAgent) || (typeof window !== 'undefined' && window.innerWidth <= 820);

export function useAndroidViewport() {
  const [android, setAndroid] = useState(isMobileWorkbench);
  const [keyboardOpen, setKeyboardOpen] = useState(false);

  useEffect(() => {
    const syncMode = () => setAndroid(isMobileWorkbench());
    window.addEventListener('resize', syncMode);
    return () => window.removeEventListener('resize', syncMode);
  }, []);

  useEffect(() => {
    if (!android) {
      setKeyboardOpen(false);
      return;
    }
    const html = document.documentElement;
    const viewport = window.visualViewport;
    let fullHeight = window.innerHeight;
    let lastWidth = window.innerWidth;
    let frame;
    const update = () => {
      // 保留用户的双指放大，不把缩放误判成软键盘。
      if (viewport && viewport.scale > 1.05) return;
      const height = viewport?.height || window.innerHeight;
      if (Math.abs(window.innerWidth - lastWidth) > 80) {
        fullHeight = window.innerHeight;
        lastWidth = window.innerWidth;
      }
      fullHeight = Math.max(fullHeight, window.innerHeight, height);
      const keyboard = fullHeight - height > 120;
      html.style.setProperty('--sp-viewport-height', `${height}px`);
      html.style.setProperty('--sp-viewport-top', `${viewport?.offsetTop || 0}px`);
      html.classList.toggle('sp-keyboard-open', keyboard);
      setKeyboardOpen(keyboard);
    };
    const schedule = () => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(update);
    };
    update();
    window.addEventListener('resize', schedule);
    viewport?.addEventListener('resize', schedule);
    viewport?.addEventListener('scroll', schedule);
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener('resize', schedule);
      viewport?.removeEventListener('resize', schedule);
      viewport?.removeEventListener('scroll', schedule);
      html.classList.remove('sp-keyboard-open');
      html.style.removeProperty('--sp-viewport-height');
      html.style.removeProperty('--sp-viewport-top');
    };
  }, [android]);

  return { android, keyboardOpen };
}
