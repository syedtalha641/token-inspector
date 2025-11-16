// Token Inspector - Popup UI

function formatTimeUntil(exp) {
	if (!exp || typeof exp !== 'number') return 'N/A';
	const now = Math.floor(Date.now() / 1000);
	const diff = exp - now;
	if (diff <= 0) return 'Expired';
	const minutes = Math.floor(diff / 60);
	const seconds = diff % 60;
	if (minutes > 0) return `Expires in ${minutes}m ${seconds}s`;
	return `Expires in ${seconds}s`;
}

function containsSensitive(payload) {
	const sensitiveKeys = ['email', 'password', 'name', 'ssn', 'secret', 'apikey', 'api_key'];
	if (!payload || typeof payload !== 'object') return false;
	for (const key of Object.keys(payload)) {
		if (sensitiveKeys.includes(key.toLowerCase())) return true;
		const value = payload[key];
		if (value && typeof value === 'object') {
			if (containsSensitive(value)) return true;
		}
	}
	return false;
}

function createTokenCard(t) {
	const card = document.createElement('div');
	card.className = 'card';
	if (t.meta?.isExpired) card.classList.add('expired');
	const fields = t.fields || {};
	const where = t.source + (t.url ? ` — ${new URL(t.url).hostname}` : '');
	const expires = typeof fields.exp === 'number' ? formatTimeUntil(fields.exp) : 'N/A';
	const sensitive = containsSensitive(t.payload);
	card.innerHTML = `
		<div class="row space-between">
			<strong>${where}</strong>
			<button class="copy">Copy Payload</button>
		</div>
		<div class="grid">
			<div><span class="label">sub</span><span class="value">${fields.sub ?? ''}</span></div>
			<div><span class="label">iss</span><span class="value">${fields.iss ?? ''}</span></div>
			<div><span class="label">role</span><span class="value">${fields.role ?? ''}</span></div>
			<div><span class="label">iat</span><span class="value">${fields.iat ?? ''}</span></div>
			<div><span class="label">exp</span><span class="value">${fields.exp ?? ''}</span></div>
			<div><span class="label">status</span><span class="value ${t.meta?.isExpired ? 'danger' : ''}">${expires}</span></div>
		</div>
		${t.meta?.encrypted ? '<div class="warning">Unable to extract token (encrypted JWE)</div>' : ''}
		${sensitive ? '<div class="warning">Contains sensitive fields</div>' : ''}
		<details>
			<summary>Header</summary>
			<pre class="code">${escapeHtml(safeStringify(t.header))}</pre>
		</details>
		<details open>
			<summary>Payload</summary>
			<pre class="code">${escapeHtml(safeStringify(t.payload))}</pre>
		</details>
	`;
	card.querySelector('.copy')?.addEventListener('click', async () => {
		try {
			await navigator.clipboard.writeText(JSON.stringify(t.payload, null, 2));
		} catch (_) {}
	});
	return card;
}

function escapeHtml(str) {
	if (str == null) return '';
	const s = String(str);
	return s
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;');
}

function safeStringify(obj) {
	try {
		if (obj === undefined) return '';
		return JSON.stringify(obj, null, 2) || '';
	} catch (_) {
		return String(obj ?? '');
	}
}

function groupByDomain(tokens) {
	const groups = new Map();
	for (const t of tokens) {
		let domain = 'unknown';
		try {
			if (t.url) domain = new URL(t.url).hostname;
			else if (t.source === 'manual') domain = 'manual';
		} catch (_) {}
		if (!groups.has(domain)) groups.set(domain, []);
		groups.get(domain).push(t);
	}
	return groups;
}

const collapsedDomains = new Set();

async function loadTokens() {
	return new Promise((resolve) => {
		chrome.runtime.sendMessage({ type: 'get_tokens' }, (res) => resolve(res?.tokens || []));
	});
}

function render(tokens) {
	const list = document.getElementById('tokenList');
	const summary = document.getElementById('summary');
	list.innerHTML = '';
	const expired = tokens.filter(t => t.meta?.isExpired).length;
	summary.textContent = `${tokens.length} token(s) detected${expired ? ` • ${expired} expired` : ''}`;

	const groups = groupByDomain(tokens);
	for (const [domain, items] of groups) {
		const header = document.createElement('div');
		header.className = 'row space-between';
		const btn = document.createElement('button');
		btn.className = 'secondary';
		const isCollapsed = collapsedDomains.has(domain);
		btn.textContent = isCollapsed ? '▶' : '▼';
		const title = document.createElement('strong');
		const span = document.createElement('span');
		span.className = 'domain';
		span.title = domain;
		span.textContent = `${domain}`;
		title.appendChild(span);
		title.appendChild(document.createTextNode(` (${items.length})`));
		header.appendChild(title);
		header.appendChild(btn);
		list.appendChild(header);

		const container = document.createElement('div');
		container.style.marginTop = '6px';
		if (!isCollapsed) {
			for (const t of items) container.appendChild(createTokenCard(t));
		}
		list.appendChild(container);

		btn.addEventListener('click', () => {
			if (collapsedDomains.has(domain)) collapsedDomains.delete(domain); else collapsedDomains.add(domain);
			render(tokens);
		});
	}
}

async function refresh() {
	const tokens = await loadTokens();
	render(tokens);
}

document.getElementById('decodeBtn')?.addEventListener('click', () => {
	const ta = document.getElementById('manualToken');
	const token = (ta?.value || '').trim();
	if (!token) return;
	chrome.runtime.sendMessage({ type: 'manual_decode', token }, () => {
		refresh();
		ta.value = '';
	});
});

document.getElementById('clearBtn')?.addEventListener('click', () => {
	chrome.runtime.sendMessage({ type: 'clear_tokens' }, () => refresh());
});

chrome.runtime.onMessage.addListener((msg) => {
	if (msg?.type === 'tokens_updated') refresh();
});

refresh();

// Theme handling
(function themeInit() {
    const root = document.documentElement;
    const checkbox = document.getElementById('themeToggle');
    const apply = (mode) => {
        if (mode === 'light') root.setAttribute('data-theme', 'light');
        else root.removeAttribute('data-theme');
        if (checkbox) checkbox.checked = mode === 'light';
    };
    chrome.storage.sync.get(['theme_preference'], (res) => {
        apply(res?.theme_preference || 'dark');
    });
    checkbox?.addEventListener('change', () => {
        const next = checkbox.checked ? 'light' : 'dark';
        chrome.storage.sync.set({ theme_preference: next }, () => apply(next));
    });
})();


