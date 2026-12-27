/** Pages shown to the buyer after a Stripe payment. */

const REPOSITORY = 'https://github.com/yannabadie/agentrules-mcp-guard';

const STYLE = `
  :root { color-scheme: light dark; --page: #f6f8fa; --panel: #ffffff; --ink: #0f1b2e; --soft: #4a5a70; --line: #d5dde7; --accent: #04795a; --on-accent: #ffffff; }
  @media (prefers-color-scheme: dark) {
    :root { --page: #0b1220; --panel: #111c30; --ink: #e8eef6; --soft: #a7b5c8; --line: #263750; --accent: #34d399; --on-accent: #06231a; }
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--page); color: var(--ink); font: 1rem/1.6 system-ui, -apple-system, "Segoe UI", sans-serif; }
  main { max-width: 42rem; margin: 0 auto; padding: 3.5rem 1.25rem 4rem; }
  .product { margin: 0 0 .5rem; color: var(--accent); font-weight: 600; }
  h1 { margin: 0 0 .5rem; font-size: 1.9rem; line-height: 1.2; letter-spacing: -.01em; text-wrap: balance; }
  h2 { margin: 2.25rem 0 .5rem; font-size: 1.1rem; }
  p { margin: 0 0 1rem; max-width: 38rem; }
  a { color: var(--accent); }
  ol { margin: 0; padding-left: 1.25rem; }
  li { margin: .35rem 0; }
  code { font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace; font-size: .92em; }
  .key { margin: 1.5rem 0 0; padding: 1.1rem 1.25rem 1.25rem; background: var(--panel); border: 1px solid var(--line); border-radius: 10px; }
  .key code { display: block; margin-bottom: 1rem; overflow-wrap: anywhere; user-select: all; }
  button { min-height: 44px; padding: 0 1.25rem; border: 0; border-radius: 8px; background: var(--accent); color: var(--on-accent); font: inherit; font-weight: 600; cursor: pointer; }
  button:focus-visible, a:focus-visible { outline: 3px solid var(--accent); outline-offset: 3px; }
  dl { display: grid; grid-template-columns: max-content 1fr; gap: .3rem 1.5rem; margin: 1.5rem 0 0; }
  dt { color: var(--soft); }
  dd { margin: 0; overflow-wrap: anywhere; }
`;

const COPY_SCRIPT = `
  const button = document.querySelector('button');
  const key = document.getElementById('license-key');
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(key.textContent);
      button.textContent = 'Copied';
    } catch {
      getSelection().selectAllChildren(key);
      button.textContent = 'Selected: press Ctrl+C or Cmd+C';
    }
    setTimeout(() => { button.textContent = 'Copy key'; }, 3000);
  });
`;

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);
}

function page({ status, title, body, script = '', headers = {} }) {
  const nonce = crypto.randomUUID();
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<style nonce="${nonce}">${STYLE}</style>
</head>
<body>
<main>
<p class="product">AgentRules &amp; MCP Guard</p>
<h1>${escapeHtml(title)}</h1>
${body}
</main>${script ? `\n<script nonce="${nonce}">${script}</script>` : ''}
</body>
</html>`;
  return new Response(html, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      // The address of this page gives access to the key: keep it out of caches, search engines and referrers.
      'cache-control': 'no-store',
      'x-robots-tag': 'noindex, nofollow',
      'referrer-policy': 'no-referrer',
      'x-content-type-options': 'nosniff',
      'strict-transport-security': 'max-age=31536000',
      'content-security-policy': `default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
      ...headers,
    },
  });
}

export function licensePage({ tier, seats, licenseId, expiresAt, licenseKey }) {
  const plan = tier === 'team' ? 'Team' : 'Pro';
  const validUntil = new Date(expiresAt).toLocaleDateString('en-GB', { dateStyle: 'long', timeZone: 'UTC' });
  return page({
    status: 200,
    title: `Your ${plan} license key`,
    script: COPY_SCRIPT,
    body: `<p>Payment received, thank you. Copy this key into your editor or your CI.</p>
<div class="key">
<code id="license-key">${escapeHtml(licenseKey)}</code>
<button type="button" aria-live="polite">Copy key</button>
</div>
<dl>
<dt>Seats</dt><dd>${tier === 'team' ? `Up to ${escapeHtml(seats)} people` : '1 person'}</dd>
<dt>Valid until</dt><dd>${escapeHtml(validUntil)}, no automatic renewal</dd>
<dt>License ID</dt><dd><code>${escapeHtml(licenseId)}</code></dd>
</dl>
<h2>In your editor</h2>
<ol>
<li>Install <a href="${REPOSITORY}/releases/latest">version 1.0.1 or later</a>.</li>
<li>Open the Command Palette and run <strong>AgentRules &amp; MCP Guard: Activate Pro / Team License Key</strong>.</li>
<li>Paste the key. It is checked on your machine, without any network call.</li>
</ol>
<h2>In CI</h2>
<p>Store the key as a secret named <code>AGENTRULES_LICENSE_KEY</code>. The <a href="${REPOSITORY}#cli-usage">README</a> has ready-made commands.</p>
<h2>Save this page</h2>
<p>Its address is your way back to the key for the next 13 months. Anyone who has the address can read the key, so keep it private.</p>`,
  });
}

export function waitingPage({ next, seconds }) {
  return page({
    status: 202,
    title: 'Preparing your license key',
    headers: { refresh: `${seconds};url=${next}` },
    body: `<p>Stripe is confirming your payment. This page checks again every ${seconds} seconds and shows your key as soon as it is ready, usually in under a minute.</p>
<p><a href="${escapeHtml(next)}">Check now</a></p>`,
  });
}

export function keyNotFoundPage() {
  return page({
    status: 404,
    title: 'Your key is not here yet',
    body: `<p>If you paid by bank debit, your key is issued when the money arrives, which can take a few days. Save this page's address and come back then.</p>
<p>If you paid by card, something went wrong on our side. Write to the contact address on your Stripe receipt or invoice, or <a href="${REPOSITORY}/issues/new?title=License+key+not+received">open an issue on GitHub</a> with the date and time of the payment. GitHub issues are public: do not post your card details or this page's address.</p>`,
  });
}

export function invalidAddressPage() {
  return page({
    status: 400,
    title: 'This address is incomplete',
    body: `<p>Open the exact page Stripe sent you to after the payment. You can usually find it in your browser history by searching for <code>claim?session_id</code>.</p>
<p>No license yet? <a href="${REPOSITORY}#pro-and-team-licenses">Compare Pro and Team</a>.</p>`,
  });
}
