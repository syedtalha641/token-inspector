// Token Inspector - content script
// Scans localStorage and sessionStorage for JWT-like values and reports them to background

function isLikelyJwt(value) {
	return typeof value === 'string' && /^[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+$/.test(value);
}

function collectFromStorage(storage, sourceName) {
	const records = [];
	try {
		for (let i = 0; i < storage.length; i++) {
			const key = storage.key(i);
			if (!key) continue;
			const value = storage.getItem(key);
			if (typeof value !== 'string') continue;
			// Value may be a raw JWT or embedded in JSON
			const candidates = [];
			if (isLikelyJwt(value)) candidates.push(value);
			try {
				const parsed = JSON.parse(value);
				if (typeof parsed === 'string' && isLikelyJwt(parsed)) candidates.push(parsed);
				if (parsed && typeof parsed === 'object') {
					for (const v of Object.values(parsed)) {
						if (typeof v === 'string' && isLikelyJwt(v)) candidates.push(v);
					}
				}
			} catch (err) {
				// Ignore JSON parse errors for non-JSON values
			}
			for (const token of candidates) {
				records.push({ source: sourceName, token, url: location.href, extra: { key } });
			}
		}
	} catch (err) {
		console.error(`Error collecting tokens from ${sourceName}:`, err);
	}
	return records;
}

function dedupeByToken(records) {
	const seen = new Set();
	const out = [];
	for (const r of records) {
		if (seen.has(r.token)) continue;
		seen.add(r.token);
		out.push(r);
	}
	return out;
}

async function report() {
	try {
		const local = collectFromStorage(window.localStorage, 'localStorage');
		const session = collectFromStorage(window.sessionStorage, 'sessionStorage');
		const all = dedupeByToken([...local, ...session]);
		if (!all.length) return;
		chrome.runtime.sendMessage({
			type: 'report_storage_tokens',
			records: all.map(r => ({
				// background will rebuild token records with decode and meta
				source: r.source,
				token: r.token,
				url: r.url,
				extra: r.extra
			}))
		}).catch((err) => {
			console.error('Error sending storage tokens to background:', err);
		});
	} catch (err) {
		console.error('Error in report function:', err);
	}
}

// Initial scan after DOM is ready
if (document.readyState === 'complete' || document.readyState === 'interactive') {
	report();
} else {
	document.addEventListener('DOMContentLoaded', report, { once: true });
}

// Observe storage changes via overridden setItem/removeItem (best-effort)
(function patchStorage() {
	try {
		const origSet = Storage.prototype.setItem;
		Storage.prototype.setItem = function(key, value) {
			try { origSet.apply(this, arguments); } finally { report(); }
		};
		const origRemove = Storage.prototype.removeItem;
		Storage.prototype.removeItem = function(key) {
			try { origRemove.apply(this, arguments); } finally { report(); }
		};
	} catch (err) {
		console.error('Error patching storage methods:', err);
	}
})();


