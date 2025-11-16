function escapeHtml(str) {
	if (str == null) return '';
	const s = String(str);
	return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function safeStringify(obj) {
	try {
		if (obj === undefined) return '';
		return JSON.stringify(obj, null, 2) || '';
	} catch (_) {
		return String(obj ?? '');
	}
}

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

function createTokenCard(t) {
	const card = document.createElement('div');
	card.className = 'card';
	if (t.meta?.isExpired) card.classList.add('expired');
	const fields = t.fields || {};
	const where = t.source + (t.url ? ` — ${new URL(t.url).hostname}` : '');
	const expires = typeof fields.exp === 'number' ? formatTimeUntil(fields.exp) : 'N/A';
	card.innerHTML = `
		<div class="row space-between">
			<strong>${where}</strong>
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
		<details>
			<summary>Header</summary>
			<pre class="code">${escapeHtml(safeStringify(t.header))}</pre>
		</details>
		<details open>
			<summary>Payload</summary>
			<pre class="code">${escapeHtml(safeStringify(t.payload))}</pre>
		</details>
	`;
	return card;
}

async function loadTokens() {
	return new Promise((resolve) => {
		chrome.runtime.sendMessage({ type: 'get_tokens' }, (res) => resolve(res?.tokens || []));
	});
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

function render(tokens) {
	const list = document.getElementById('tokenList');
	list.innerHTML = '';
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

chrome.runtime.onMessage.addListener((msg) => {
	if (msg?.type === 'tokens_updated') {
		loadTokens().then(render);
	}
});

loadTokens().then(render);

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


