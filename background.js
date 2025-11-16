// Token Inspector - background service worker (MV3)
// - Intercepts outgoing requests to capture Authorization headers
// - Watches cookies for JWT-like values
// - Maintains a central token store in chrome.storage.session
// - Broadcasts updates to popup/devtools via chrome.runtime messages

// Lightweight JWT decoder (no signature verification). Avoids bundling deps.
function base64UrlDecode(input) {
	try {
		const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
		const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
		const decoded = atob(padded);
		const bytes = new Uint8Array(decoded.length);
		for (let i = 0; i < decoded.length; i++) bytes[i] = decoded.charCodeAt(i);
		return new TextDecoder('utf-8').decode(bytes);
	} catch (e) {
		return null;
	}
}

function decodeJwt(token) {
	const parts = token.split('.');
	if (parts.length !== 3) return null;
	const [headerB64, payloadB64] = parts;
	const headerJson = base64UrlDecode(headerB64);
	const payloadJson = base64UrlDecode(payloadB64);
	if (!headerJson || !payloadJson) return null;
	try {
		return {
			token,
			header: JSON.parse(headerJson),
			payload: JSON.parse(payloadJson)
		};
	} catch (_) {
		return null;
	}
}

function isLikelyJwt(value) {
	return typeof value === 'string' && /^[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+$/.test(value);
}

function isLikelyJwe(value) {
	// JWE compact serialization has 5 base64url segments
	return typeof value === 'string' && /^[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+$/.test(value);
}

function getNowUnix() {
	return Math.floor(Date.now() / 1000);
}

function buildTokenRecordFromRaw(source, token, url, extra) {
	if (isLikelyJwt(token)) {
		const decoded = decodeJwt(token);
		if (!decoded) return null;
		const { header, payload } = decoded;
		const exp = typeof payload.exp === 'number' ? payload.exp : undefined;
		const iat = typeof payload.iat === 'number' ? payload.iat : undefined;
		const sub = payload.sub;
		const iss = payload.iss;
		const role = payload.role || payload.roles || payload.scope;
		const now = getNowUnix();
		const expiresIn = exp ? exp - now : undefined;
		const isExpired = typeof exp === 'number' ? exp < now : false;
		return {
			id: `${source}:${url || ''}:${token.slice(0, 12)}`,
			source,
			url: url || null,
			token,
			header,
			payload,
			fields: { sub, exp, iat, role, iss },
			meta: { detectedAt: Date.now(), expiresIn, isExpired, encrypted: false, ...extra }
		};
	}

	if (isLikelyJwe(token)) {
		// Encrypted JWT (JWE) - cannot extract header/payload without keys
		return {
			id: `${source}:${url || ''}:${token.slice(0, 12)}`,
			source,
			url: url || null,
			token,
			header: null,
			payload: null,
			fields: { sub: undefined, exp: undefined, iat: undefined, role: undefined, iss: undefined },
			meta: { detectedAt: Date.now(), expiresIn: undefined, isExpired: false, encrypted: true, ...extra }
		};
	}

	return null;
}

async function upsertToken(record) {
	if (!record) return;
	const key = 'tokens';
	const existing = await chrome.storage.session.get([key]);
	const tokens = existing[key] || [];
	const index = tokens.findIndex(t => t.id === record.id);
	if (index >= 0) {
		tokens[index] = record;
	} else {
		tokens.unshift(record);
	}
	await chrome.storage.session.set({ [key]: tokens });
	chrome.runtime.sendMessage({ type: 'tokens_updated' }).catch(() => {});
}

async function addTokens(records) {
	const valid = records.filter(Boolean);
	if (!valid.length) return;
	const key = 'tokens';
	const existing = await chrome.storage.session.get([key]);
	const tokens = existing[key] || [];
	const byId = new Map(tokens.map(t => [t.id, t]));
	for (const r of valid) byId.set(r.id, r);
	const merged = Array.from(byId.values()).sort((a, b) => b.meta.detectedAt - a.meta.detectedAt);
	await chrome.storage.session.set({ [key]: merged });
	chrome.runtime.sendMessage({ type: 'tokens_updated' }).catch(() => {});
}

// Intercept Authorization headers on outgoing requests
chrome.webRequest.onBeforeSendHeaders.addListener(
	(details) => {
		try {
			const { requestHeaders = [] } = details;
			for (const h of requestHeaders) {
				if (h.name.toLowerCase() === 'authorization' && typeof h.value === 'string') {
					const value = h.value;
					const match = value.match(/Bearer\s+([^,\s]+)/i);
					const candidate = match ? match[1] : value;
					if (isLikelyJwt(candidate) || isLikelyJwe(candidate)) {
						const rec = buildTokenRecordFromRaw('request', candidate, details.url, { method: details.method });
						upsertToken(rec);
					}
				}
			}
		} catch (_) {}
	},
	{ urls: ["<all_urls>"] },
	["requestHeaders"]
);

// Scan cookies for JWT-like values on change
chrome.cookies.onChanged.addListener(async (changeInfo) => {
	try {
		const { cookie } = changeInfo;
		if (!cookie || !cookie.value) return;
		if (isLikelyJwt(cookie.value) || isLikelyJwe(cookie.value)) {
			const url = `${cookie.secure ? 'https' : 'http'}://${cookie.domain.replace(/^\./, '')}${cookie.path || '/'}`;
			const rec = buildTokenRecordFromRaw('cookie', cookie.value, url, { name: cookie.name });
			await upsertToken(rec);
		}
	} catch (_) {}
});

// Messages from popup/content/devtools
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
	(async () => {
		if (message?.type === 'report_storage_tokens') {
			const recs = (message.records || []).map(r => buildTokenRecordFromRaw(r.source, r.token, r.url, r.extra)).filter(Boolean);
			await addTokens(recs);
			return sendResponse({ ok: true });
		}
		if (message?.type === 'get_tokens') {
			const { tokens = [] } = await chrome.storage.session.get(['tokens']);
			return sendResponse({ tokens });
		}
		if (message?.type === 'clear_tokens') {
			await chrome.storage.session.remove(['tokens']);
			chrome.runtime.sendMessage({ type: 'tokens_updated' }).catch(() => {});
			return sendResponse({ ok: true });
		}
		if (message?.type === 'manual_decode') {
			const token = message.token;
			if (!(isLikelyJwt(token) || isLikelyJwe(token))) return sendResponse({ ok: false, error: 'Not a JWT/JWE' });
			const rec = buildTokenRecordFromRaw('manual', token, sender?.url || null, {});
			await upsertToken(rec);
			return sendResponse({ ok: true });
		}
	})().catch(() => sendResponse({ ok: false }));
	return true; // async response
});

// Initialize storage on install/update
chrome.runtime.onInstalled.addListener(async () => {
	await chrome.storage.session.set({ tokens: [] });
});


