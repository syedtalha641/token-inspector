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

	// Header row
	const headerRow = document.createElement('div');
	headerRow.className = 'row space-between';
	const strong = document.createElement('strong');
	strong.textContent = where;
	headerRow.appendChild(strong);
	const copyBtn = document.createElement('button');
	copyBtn.className = 'copy';
	copyBtn.textContent = 'Copy Payload';
	copyBtn.setAttribute('aria-label', 'Copy token payload to clipboard');
	copyBtn.setAttribute('type', 'button');
	copyBtn.addEventListener('click', async () => {
		try {
			await navigator.clipboard.writeText(JSON.stringify(t.payload, null, 2));
			copyBtn.textContent = 'Copied!';
			setTimeout(() => {
				copyBtn.textContent = 'Copy Payload';
			}, 2000);
		} catch (err) {
			console.error('Failed to copy to clipboard:', err);
			copyBtn.textContent = 'Copy Failed';
			setTimeout(() => {
				copyBtn.textContent = 'Copy Payload';
			}, 2000);
		}
	});
	headerRow.appendChild(copyBtn);
	card.appendChild(headerRow);

	// Grid
	const grid = document.createElement('div');
	grid.className = 'grid';
	
	const createGridItem = (label, value, isDanger = false) => {
		const item = document.createElement('div');
		const labelSpan = document.createElement('span');
		labelSpan.className = 'label';
		labelSpan.textContent = label;
		const valueSpan = document.createElement('span');
		valueSpan.className = 'value' + (isDanger ? ' danger' : '');
		valueSpan.textContent = value ?? '';
		item.appendChild(labelSpan);
		item.appendChild(valueSpan);
		return item;
	};

	grid.appendChild(createGridItem('sub', fields.sub ?? ''));
	grid.appendChild(createGridItem('iss', fields.iss ?? ''));
	grid.appendChild(createGridItem('role', fields.role ?? ''));
	grid.appendChild(createGridItem('iat', fields.iat ?? ''));
	grid.appendChild(createGridItem('exp', fields.exp ?? ''));
	grid.appendChild(createGridItem('status', expires, t.meta?.isExpired));
	card.appendChild(grid);

	// Warnings
	if (t.meta?.encrypted) {
		const warning = document.createElement('div');
		warning.className = 'warning';
		warning.textContent = 'Unable to extract token (encrypted JWE)';
		card.appendChild(warning);
	}
	if (sensitive) {
		const warning = document.createElement('div');
		warning.className = 'warning';
		warning.textContent = 'Contains sensitive fields';
		card.appendChild(warning);
	}

	// Header details
	const headerDetails = document.createElement('details');
	headerDetails.setAttribute('aria-label', 'Token header information');
	const headerSummary = document.createElement('summary');
	headerSummary.textContent = 'Header';
	headerDetails.appendChild(headerSummary);
	const headerPre = document.createElement('pre');
	headerPre.className = 'code';
	headerPre.setAttribute('role', 'textbox');
	headerPre.setAttribute('aria-readonly', 'true');
	headerPre.textContent = safeStringify(t.header);
	headerDetails.appendChild(headerPre);
	card.appendChild(headerDetails);

	// Payload details
	const payloadDetails = document.createElement('details');
	payloadDetails.open = true;
	payloadDetails.setAttribute('aria-label', 'Token payload information');
	const payloadSummary = document.createElement('summary');
	payloadSummary.textContent = 'Payload';
	payloadDetails.appendChild(payloadSummary);
	const payloadPre = document.createElement('pre');
	payloadPre.className = 'code';
	payloadPre.setAttribute('role', 'textbox');
	payloadPre.setAttribute('aria-readonly', 'true');
	payloadPre.textContent = safeStringify(t.payload);
	payloadDetails.appendChild(payloadPre);
	card.appendChild(payloadDetails);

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
		} catch (err) {
			console.error('Error parsing URL:', err);
		}
		if (!groups.has(domain)) groups.set(domain, []);
		groups.get(domain).push(t);
	}
	return groups;
}

const collapsedDomains = new Set();

async function loadTokens() {
	return new Promise((resolve) => {
		chrome.runtime.sendMessage({ type: 'get_tokens' }, (res) => {
			if (chrome.runtime.lastError) {
				console.error('Error loading tokens:', chrome.runtime.lastError);
				resolve([]);
			} else {
				resolve(res?.tokens || []);
			}
		});
	});
}

function render(tokens) {
	const list = document.getElementById('tokenList');
	const summary = document.getElementById('summary');
	// Clear list safely
	while (list.firstChild) {
		list.removeChild(list.firstChild);
	}
	const expired = tokens.filter(t => t.meta?.isExpired).length;
	summary.textContent = `${tokens.length} token(s) detected${expired ? ` • ${expired} expired` : ''}`;

	const groups = groupByDomain(tokens);
	for (const [domain, items] of groups) {
		const header = document.createElement('div');
		header.className = 'row space-between';
		const btn = document.createElement('button');
		btn.className = 'secondary';
		btn.setAttribute('type', 'button');
		btn.setAttribute('aria-label', `Toggle ${domain} token list`);
		btn.setAttribute('aria-expanded', !collapsedDomains.has(domain));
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
			btn.setAttribute('aria-expanded', !collapsedDomains.has(domain));
			render(tokens);
		});
		btn.addEventListener('keydown', (e) => {
			if (e.key === 'Enter' || e.key === ' ') {
				e.preventDefault();
				btn.click();
			}
		});
	}
}

async function refresh() {
	const tokens = await loadTokens();
	render(tokens);
}

const decodeBtn = document.getElementById('decodeBtn');
const manualToken = document.getElementById('manualToken');

decodeBtn?.addEventListener('click', () => {
	const token = (manualToken?.value || '').trim();
	if (!token) {
		manualToken?.focus();
		return;
	}
	chrome.runtime.sendMessage({ type: 'manual_decode', token }, (response) => {
		if (chrome.runtime.lastError) {
			console.error('Error decoding token:', chrome.runtime.lastError);
		} else if (response && !response.ok) {
			console.error('Decode failed:', response.error);
		}
		refresh();
		if (manualToken) manualToken.value = '';
	});
});

// Allow Enter key to trigger decode
manualToken?.addEventListener('keydown', (e) => {
	if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
		e.preventDefault();
		decodeBtn?.click();
	}
});

document.getElementById('clearBtn')?.addEventListener('click', () => {
	chrome.runtime.sendMessage({ type: 'clear_tokens' }, (response) => {
		if (chrome.runtime.lastError) {
			console.error('Error clearing tokens:', chrome.runtime.lastError);
		}
		refresh();
	});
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
        if (chrome.runtime.lastError) {
            console.error('Error loading theme preference:', chrome.runtime.lastError);
            apply('dark');
        } else {
            apply(res?.theme_preference || 'dark');
        }
    });
    checkbox?.addEventListener('change', () => {
        const next = checkbox.checked ? 'light' : 'dark';
        chrome.storage.sync.set({ theme_preference: next }, () => {
            if (chrome.runtime.lastError) {
                console.error('Error saving theme preference:', chrome.runtime.lastError);
            } else {
                apply(next);
            }
        });
    });
})();


