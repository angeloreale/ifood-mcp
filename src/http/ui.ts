/**
 * Shared HTML building blocks for the server-rendered pages (login + checkout
 * approval). Everything interpolated into HTML must go through escapeHtml().
 */

import { createHash } from "crypto";

import { PASSKEY_SCRIPT } from "../checkout/passkey-script.js";

export const STYLE = `
  :root {
    --bg: #f4f4f4;
    --card: #ffffff;
    --ink: #1a1a1a;
    --ink-soft: #555;
    --ink-muted: #888;
    --line: #e0e0e0;
    --field-bg: #fafafa;
    --primary: #EA1D2C;
    --primary-hover: #c41825;
    --primary-ink: #fff;
    --primary-ring: rgba(234,29,44,0.18);
    --error: #dc2626;
    --error-bg: rgba(220,38,38,0.06);
    --success: #16a34a;
    --success-bg: rgba(22,163,74,0.06);
    --shadow: 0 2px 8px rgba(0,0,0,0.08), 0 16px 48px rgba(0,0,0,0.06);
    --radius: 14px;
    --radius-sm: 8px;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #111;
      --card: #1c1c1c;
      --ink: #f0f0f0;
      --ink-soft: #bbb;
      --ink-muted: #777;
      --line: #2e2e2e;
      --field-bg: #141414;
      --primary: #ff3344;
      --primary-hover: #e02030;
      --shadow: 0 2px 8px rgba(0,0,0,0.5), 0 16px 48px rgba(0,0,0,0.4);
    }
  }
  * { box-sizing: border-box; }
  html, body { height: 100%; margin: 0; }
  body {
    background: var(--bg);
    color: var(--ink);
    font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
    display: grid; place-items: center; padding: 32px 20px;
  }
  .shell { width: 100%; max-width: 440px; display: flex; flex-direction: column; gap: 16px; }
  .card {
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: var(--radius);
    padding: 36px 36px 30px;
    box-shadow: var(--shadow);
  }
  .brand { display: flex; align-items: center; gap: 12px; margin-bottom: 28px; }
  .brand-icon {
    width: 40px; height: 40px; border-radius: 10px;
    background: var(--primary); display: grid; place-items: center;
    flex: 0 0 auto;
  }
  .brand-icon svg { width: 22px; height: 22px; fill: #fff; }
  .brand-text { display: flex; flex-direction: column; gap: 2px; }
  .brand-name { font-weight: 700; font-size: 16px; color: var(--ink); }
  .brand-scope { font-size: 11px; color: var(--ink-muted); font-weight: 500; letter-spacing: 0.02em; }
  h1 { margin: 0 0 8px; font-size: 22px; font-weight: 700; letter-spacing: -0.02em; }
  .sub { margin: 0 0 24px; color: var(--ink-soft); font-size: 14px; line-height: 1.55; }
  .sub strong { color: var(--ink); }
  .sub code, .echo {
    font-family: ui-monospace, "SF Mono", Menlo, monospace;
    font-size: 12px; background: var(--field-bg);
    border: 1px solid var(--line); border-radius: 4px; padding: 1px 5px;
    color: var(--ink-soft);
  }
  .alert {
    display: flex; gap: 10px; align-items: flex-start;
    padding: 10px 13px; font-size: 13px; line-height: 1.45; margin-bottom: 18px;
    border: 1px solid transparent; border-radius: var(--radius-sm);
  }
  .alert.error { color: var(--error); background: var(--error-bg); border-color: color-mix(in srgb, var(--error) 20%, transparent); }
  .alert.success { color: var(--success); background: var(--success-bg); border-color: color-mix(in srgb, var(--success) 20%, transparent); }
  .field { margin-bottom: 16px; }
  .field-label { display: block; font-size: 12px; font-weight: 600; color: var(--ink-soft); margin-bottom: 6px; }
  .field-hint { font-size: 11px; color: var(--ink-muted); margin-top: 5px; }
  .field-input {
    width: 100%; padding: 12px 14px; font-size: 14px; color: var(--ink);
    background: var(--field-bg); border: 1px solid var(--line);
    border-radius: var(--radius-sm);
    font-family: inherit;
    transition: border-color .15s, box-shadow .15s;
  }
  .field-input.code {
    font-family: ui-monospace, "SF Mono", Menlo, monospace;
    font-size: 22px; letter-spacing: 8px; text-align: center;
  }
  .field-input.token {
    font-family: ui-monospace, "SF Mono", Menlo, monospace;
    font-size: 13px; resize: vertical; min-height: 72px; word-break: break-all;
  }
  .field-input:focus {
    outline: none; border-color: var(--primary);
    box-shadow: 0 0 0 3px var(--primary-ring);
  }
  .channels { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 8px; margin-bottom: 16px; }
  .channel-opt input[type=radio] { display: none; }
  .channel-opt label {
    display: flex; align-items: center; justify-content: center; gap: 6px;
    padding: 10px 8px; border: 1px solid var(--line); border-radius: var(--radius-sm);
    background: var(--field-bg); cursor: pointer; font-size: 13px; font-weight: 600;
    color: var(--ink-soft);
    transition: all .12s;
  }
  .channel-opt input[type=radio]:checked + label {
    border-color: var(--primary); color: var(--primary); background: rgba(234,29,44,0.04);
  }
  .btn {
    width: 100%; padding: 13px 16px; margin-top: 4px;
    font-size: 14px; font-weight: 700; color: var(--primary-ink);
    background: var(--primary); border: 1px solid var(--primary);
    border-radius: var(--radius-sm); cursor: pointer;
    transition: background .12s, transform .06s;
    font-family: inherit; letter-spacing: -0.01em;
    display: inline-flex; align-items: center; justify-content: center; gap: 10px;
  }
  .btn:hover { background: var(--primary-hover); border-color: var(--primary-hover); }
  .btn:active { transform: translateY(1px); }
  .btn[disabled] { opacity: 0.7; cursor: progress; }
  .btn .spinner {
    width: 14px; height: 14px; border: 2px solid rgba(255,255,255,0.3); border-top-color: #fff;
    border-radius: 50%; animation: spin .7s linear infinite; display: none;
  }
  .btn[disabled] .spinner { display: inline-block; }
  @keyframes spin { to { transform: rotate(360deg); } }
  .footer-link {
    display: block; text-align: center; font-size: 12px; color: var(--ink-muted);
    margin-top: 18px; text-decoration: none;
  }
  .footer-link:hover { color: var(--primary); }
  .footer-note { font-size: 11px; color: var(--ink-muted); text-align: center; }
  .items { width: 100%; border-collapse: collapse; margin: 4px 0 18px; font-size: 14px; }
  .items th, .items td { text-align: left; padding: 8px 6px; border-bottom: 1px solid var(--line); vertical-align: top; }
  .items th { font-size: 11px; color: var(--ink-muted); font-weight: 600; text-transform: uppercase; letter-spacing: .04em; }
  .items td.num { text-align: right; white-space: nowrap; }
  .items .det { display: block; font-size: 12px; color: var(--ink-muted); margin-top: 2px; }
  .total { display: flex; justify-content: space-between; align-items: baseline; padding: 14px 0 6px; border-top: 2px solid var(--ink); margin-bottom: 18px; }
  .total .label { font-weight: 600; }
  .total .value { font-size: 26px; font-weight: 800; letter-spacing: -0.02em; }
  .kv { margin: 0 0 18px; font-size: 13px; line-height: 1.6; color: var(--ink-soft); }
  .kv b { color: var(--ink); font-weight: 600; }
  details.raw { margin: 0 0 18px; font-size: 12px; }
  details.raw pre { max-height: 320px; overflow: auto; background: var(--field-bg); border: 1px solid var(--line); border-radius: 6px; padding: 10px; white-space: pre-wrap; word-break: break-all; }
  .btn.secondary { background: transparent; color: var(--ink-soft); border-color: var(--line); }
  .btn.secondary:hover { background: var(--field-bg); color: var(--ink); }
  .alert.warn { color: #b45309; background: rgba(180,83,9,0.07); border-color: rgba(180,83,9,0.25); }
  .pk-msg { margin: 10px 0 0; font-size: 13px; color: var(--ink-soft); min-height: 1em; }
  .pk-msg.err { color: var(--error); }
  .pk-msg.ok { color: var(--success); }
  .pk-list { margin: 0 0 18px; padding: 0; list-style: none; font-size: 13px; }
  .pk-list li { padding: 8px 0; border-bottom: 1px solid var(--line); color: var(--ink-soft); }
  .pk-list li b { color: var(--ink); }
  @media (max-width: 520px) { .card { padding: 26px 22px 22px; } }
`;

export const SCRIPT = `
  (function(){
    document.querySelectorAll('form').forEach(function(f){
      f.addEventListener('submit', function(){
        var b = f.querySelector('button[type=submit]');
        if (b) { b.disabled = true; }
      });
    });
    var code = document.getElementById('authCode');
    if (code) { code.focus(); code.addEventListener('input', function(){
      this.value = this.value.replace(/\\D/g, '').slice(0, 6);
    }); }
  })();
`;

const IFOOD_ICON = `<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1 14H9V8h2v8zm4 0h-2V8h2v8z"/></svg>`;

export function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!)
  );
}

export function page(
  body: string,
  opts: { title?: string; scope?: string; footer?: string; passkeyScript?: boolean } = {}
): string {
  const title = opts.title ?? "iFood MCP · Autenticação";
  const scope = opts.scope ?? "MCP · Autenticação";
  const footer = opts.footer ?? "OAuth 2.1 · PKCE S256 · tokens do iFood ficam só na memória do servidor";
  return `<!doctype html><html lang="pt-BR"><head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <meta name="color-scheme" content="light dark"/>
  <title>${escapeHtml(title)}</title>
  <style>${STYLE}</style>
  </head><body><main class="shell"><div class="card">
    <div class="brand">
      <div class="brand-icon">${IFOOD_ICON}</div>
      <div class="brand-text">
        <span class="brand-name">iFood MCP</span>
        <span class="brand-scope">${escapeHtml(scope)}</span>
      </div>
    </div>
    ${body}
  </div>
  <p class="footer-note">${escapeHtml(footer)}</p>
  </main><script>${SCRIPT}</script>${opts.passkeyScript ? `<script>${PASSKEY_SCRIPT}</script>` : ""}</body></html>`;
}

export function alertBox(kind: "error" | "success" | "warn", msg: string): string {
  const icon =
    kind !== "success"
      ? `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`
      : `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 6 9 17l-5-5"/></svg>`;
  return `<div class="alert ${kind}" role="${kind === "error" ? "alert" : "status"}">${icon}<span>${escapeHtml(msg)}</span></div>`;
}

const cspHash = (js: string) => `'sha256-${createHash("sha256").update(js, "utf8").digest("base64")}'`;

/** CSP hashes for the inline <script> blocks we ship (nothing else may run). */
export const SCRIPT_CSP_HASH = `${cspHash(SCRIPT)} ${cspHash(PASSKEY_SCRIPT)}`;
