function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const BASE_STYLES = `
  :root {
    --bg: #f5f6f8;
    --card: #ffffff;
    --border: #e5e7eb;
    --text: #1f2937;
    --muted: #6b7280;
    --input-bg: #f9fafb;
    --input-border: #d1d5db;
    --accent: #4b6bfb;
    --accent-hover: #3b5ae8;
    --accent-ring: rgba(75, 107, 251, 0.22);
    --danger-bg: #fef2f2;
    --danger-border: #fecaca;
    --danger-text: #b91c1c;
    --warn-bg: #fffbeb;
    --warn-border: #fde68a;
    --warn-text: #92400e;
    --ok-bg: #ecfdf5;
    --ok-border: #a7f3d0;
    --ok-text: #065f46;
    --shadow: 0 10px 30px rgba(15, 23, 42, 0.06);
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #111317;
      --card: #1a1e24;
      --border: #2a303a;
      --text: #eceff4;
      --muted: #9aa4b2;
      --input-bg: #13161b;
      --input-border: #323946;
      --accent: #6c8cff;
      --accent-hover: #5878f5;
      --accent-ring: rgba(108, 140, 255, 0.28);
      --danger-bg: #2e181b;
      --danger-border: #5c262d;
      --danger-text: #fca5a5;
      --warn-bg: #2b2213;
      --warn-border: #5c451c;
      --warn-text: #fcd34d;
      --ok-bg: #132a22;
      --ok-border: #1e4d3c;
      --ok-text: #6ee7b7;
      --shadow: 0 12px 32px rgba(0, 0, 0, 0.35);
    }
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    min-height: 100%;
    min-height: 100dvh;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Segoe UI", Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  body {
    min-height: 100dvh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px;
    overflow: auto;
  }
  .card {
    width: 100%;
    max-width: 400px;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 28px 26px;
    box-shadow: var(--shadow);
  }
  .icon-wrap {
    width: 44px;
    height: 44px;
    border-radius: 12px;
    background: var(--input-bg);
    border: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: center;
    margin-bottom: 16px;
    color: var(--accent);
  }
  h1 {
    margin: 0 0 6px;
    font-size: 19px;
    font-weight: 600;
    letter-spacing: -0.01em;
  }
  .subtitle {
    margin: 0 0 20px;
    font-size: 14px;
    line-height: 1.55;
    color: var(--muted);
  }
  .hint {
    margin: -8px 0 18px;
    padding: 10px 12px;
    border-radius: 10px;
    background: var(--input-bg);
    border: 1px solid var(--border);
    font-size: 13px;
    color: var(--muted);
    line-height: 1.5;
  }
  .alert {
    margin-bottom: 16px;
    padding: 10px 12px;
    border-radius: 10px;
    font-size: 13.5px;
    line-height: 1.5;
    border: 1px solid transparent;
  }
  .alert-danger {
    background: var(--danger-bg);
    border-color: var(--danger-border);
    color: var(--danger-text);
  }
  .alert-warn {
    background: var(--warn-bg);
    border-color: var(--warn-border);
    color: var(--warn-text);
  }
  .alert-ok {
    background: var(--ok-bg);
    border-color: var(--ok-border);
    color: var(--ok-text);
  }
  label {
    display: block;
    font-size: 13px;
    font-weight: 500;
    margin-bottom: 6px;
    color: var(--text);
  }
  .field {
    position: relative;
    margin-bottom: 16px;
  }
  input[type="password"], input[type="text"] {
    width: 100%;
    height: 44px;
    padding: 0 44px 0 13px;
    border-radius: 10px;
    border: 1px solid var(--input-border);
    background: var(--input-bg);
    color: var(--text);
    font-size: 15px;
    outline: none;
    transition: border-color 0.15s, box-shadow 0.15s;
  }
  input:focus {
    border-color: var(--accent);
    box-shadow: 0 0 0 3px var(--accent-ring);
  }
  .toggle-btn {
    position: absolute;
    right: 8px;
    top: 50%;
    transform: translateY(-50%);
    background: transparent;
    border: 0;
    color: var(--muted);
    cursor: pointer;
    padding: 6px 8px;
    font-size: 12.5px;
    border-radius: 6px;
  }
  .toggle-btn:hover { color: var(--text); }
  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 100%;
    height: 44px;
    border: 0;
    border-radius: 10px;
    background: var(--accent);
    color: #ffffff;
    font-size: 15px;
    font-weight: 500;
    cursor: pointer;
    text-decoration: none;
    transition: background 0.15s, opacity 0.15s;
  }
  .btn:hover { background: var(--accent-hover); }
  .btn:active { opacity: 0.92; }
  .footer {
    margin-top: 18px;
    text-align: center;
    font-size: 12px;
    color: var(--muted);
  }
  .turnstile-wrap {
    display: flex;
    justify-content: center;
    margin: 16px 0 20px;
    min-height: 65px;
  }
  .challenge-box {
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 12px;
    margin-bottom: 14px;
    border-radius: 10px;
    background: var(--input-bg);
    border: 1px solid var(--border);
  }
`;

function layout(title: string, body: string, headExtra = ''): string {
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="robots" content="noindex, nofollow" />
  <title>${escapeHtml(title)}</title>
  <style>${BASE_STYLES}</style>
  ${headExtra}
</head>
<body>
  <main class="card">${body}</main>
</body>
</html>`;
}

export function renderPasswordPage(opts: {
  shortCode: string;
  hint?: string;
  error?: string;
  remainingAttempts?: number;
  actionUrl: string;
}): string {
  const errorBlock = opts.error
    ? `<div class="alert alert-danger" role="alert">${escapeHtml(opts.error)}${
        typeof opts.remainingAttempts === 'number' && opts.remainingAttempts > 0
          ? `（还可尝试 ${opts.remainingAttempts} 次）`
          : ''
      }</div>`
    : '';
  const hintBlock = opts.hint
    ? `<div class="hint">${escapeHtml(opts.hint)}</div>`
    : '';

  const body = `
    <div class="icon-wrap" aria-hidden="true">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <rect x="4" y="11" width="16" height="10" rx="2" />
        <path d="M8 11V7a4 4 0 0 1 8 0v4" />
      </svg>
    </div>
    <h1>请输入访问密码</h1>
    <p class="subtitle">此短链接受密码保护，验证通过后将自动跳转。</p>
    ${hintBlock}
    ${errorBlock}
    <form method="post" action="${escapeHtml(opts.actionUrl)}" autocomplete="off">
      <label for="pwd">访问密码</label>
      <div class="field">
        <input id="pwd" name="pwd" type="password" placeholder="请输入密码" required autofocus autocomplete="off" data-1p-ignore="true" data-lpignore="true" data-bwignore="true" autocorrect="off" autocapitalize="off" spellcheck="false" />
        <button type="button" class="toggle-btn" id="togglePwd" aria-label="显示或隐藏密码">显示</button>
      </div>
      <button type="submit" class="btn">继续访问</button>
    </form>
    <div class="footer">短链标识：${escapeHtml(opts.shortCode)}</div>
    <script>
      (function () {
        var btn = document.getElementById('togglePwd');
        var input = document.getElementById('pwd');
        if (!btn || !input) return;
        btn.addEventListener('click', function () {
          var show = input.type === 'password';
          input.type = show ? 'text' : 'password';
          btn.textContent = show ? '隐藏' : '显示';
          input.focus();
        });
      })();
    </script>
  `;

  return layout('访问验证', body);
}

export function renderRateLimitedPage(opts: {
  shortCode: string;
  retryAfterSeconds: number;
  unlockUrl: string;
  distributed?: boolean;
}): string {
  const mins = Math.max(1, Math.ceil(opts.retryAfterSeconds / 60));
  const body = `
    <div class="icon-wrap" aria-hidden="true">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
        <line x1="12" y1="8" x2="12" y2="12" />
        <line x1="12" y1="16" x2="12.01" y2="16" />
      </svg>
    </div>
    <h1>访问已临时受限</h1>
    <p class="subtitle">${
      opts.distributed
        ? `该短链接在短时间内收到过多错误密码，已开启分布式防爆破保护（约 ${mins} 分钟后自动恢复）。`
        : `密码错误次数过多，为防止暴力破解，当前网络已触发临时保护（约 ${mins} 分钟后自动恢复）。`
    }</p>
    <div class="alert alert-warn" role="status">${
      opts.distributed
        ? '完成人机验证后，仅当前访问者可以继续输入密码，其他未验证的来源仍受保护。'
        : '如果是误触，完成下方人机验证即可立即解除限制。'
    }</div>
    <a class="btn" href="${escapeHtml(opts.unlockUrl)}">前往验证并解除限制</a>
    <div class="footer">短链标识：${escapeHtml(opts.shortCode)}</div>
  `;

  return layout('安全验证', body);
}

export function renderMathChallengeSvg(expression: string): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" width="200" height="48" viewBox="0 0 200 48" role="img" aria-label="算术验证码">
    <rect width="200" height="48" rx="8" fill="none" />
    <line x1="12" y1="14" x2="188" y2="34" stroke="currentColor" stroke-opacity="0.16" stroke-width="1.5" />
    <line x1="18" y1="36" x2="182" y2="12" stroke="currentColor" stroke-opacity="0.14" stroke-width="1.2" />
    <text x="100" y="31" text-anchor="middle" font-size="22" font-weight="600" letter-spacing="3" fill="currentColor" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">${escapeHtml(expression)}</text>
  </svg>`;
}

export function renderUnlockPage(opts: {
  returnTo: string;
  shortCode?: string;
  turnstileSiteKey?: string;
  mathChallenge?: { expression: string; token: string };
  error?: string;
  success?: boolean;
}): string {
  const headExtra = opts.turnstileSiteKey
    ? '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>'
    : '';

  if (opts.success) {
    const body = `
      <div class="icon-wrap" aria-hidden="true">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
          <polyline points="22 4 12 14.01 9 11.01" />
        </svg>
      </div>
      <h1>限制已解除</h1>
      <p class="subtitle">人机验证已通过，当前 IP 的访问限制已清除。</p>
      <div class="alert alert-ok">现在可以重新访问原短链接。</div>
      ${opts.returnTo ? `<a class="btn" href="${escapeHtml(opts.returnTo)}">返回原链接</a>` : ''}
    `;
    return layout('解除限制成功', body);
  }

  const errorBlock = opts.error
    ? `<div class="alert alert-danger" role="alert">${escapeHtml(opts.error)}</div>`
    : '';

  const challengeHtml = opts.turnstileSiteKey
    ? `<div class="turnstile-wrap"><div class="cf-turnstile" data-sitekey="${escapeHtml(opts.turnstileSiteKey)}" data-theme="auto"></div></div>`
    : opts.mathChallenge
      ? `
        <div class="challenge-box">${renderMathChallengeSvg(opts.mathChallenge.expression)}</div>
        <input type="hidden" name="challenge_token" value="${escapeHtml(opts.mathChallenge.token)}" />
        <label for="challenge_answer">请输入上方算式结果</label>
        <div class="field">
          <input id="challenge_answer" name="challenge_answer" type="text" inputmode="numeric" placeholder="输入数字结果" required autofocus style="padding-right: 13px;" />
        </div>
      `
      : '';

  const body = `
    <div class="icon-wrap" aria-hidden="true">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
        <polyline points="9 12 11 14 15 10" />
      </svg>
    </div>
    <h1>安全验证解锁</h1>
    <p class="subtitle">完成验证后即可立即解除当前 IP 的访问频率限制。</p>
    ${errorBlock}
    <form method="post" action="/__gate/unlock">
      <input type="hidden" name="return_to" value="${escapeHtml(opts.returnTo)}" />
      ${opts.shortCode ? `<input type="hidden" name="short_code" value="${escapeHtml(opts.shortCode)}" />` : ''}
      ${challengeHtml}
      <button type="submit" class="btn">验证并解除限制</button>
    </form>
  `;

  return layout('安全验证解锁', body, headExtra);
}
