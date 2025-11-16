// Token Inspector - background service worker (MV3)
// - Intercepts outgoing requests to capture Authorization headers
// - Watches cookies for JWT-like values
// - Maintains a central token store in chrome.storage.session
// - Broadcasts updates to popup/devtools via chrome.runtime messages

// Lightweight JWT decoder (no signature verification). Avoids bundling deps.
function base64UrlDecode(input) {
	try {
		if (!input || typeof input !== 'string') return null;
		const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
		const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
		const decoded = atob(padded);
		const bytes = new Uint8Array(decoded.length);
		for (let i = 0; i < decoded.length; i++) bytes[i] = decoded.charCodeAt(i);
		return new TextDecoder('utf-8').decode(bytes);
	} catch (e) {
		console.error('Error decoding base64:', e);
		return null;
	}
}

function decodeJwt(token) {
	try {
		if (!token || typeof token !== 'string') return null;
		const parts = token.split('.');
		if (parts.length !== 3) return null;
		const [headerB64, payloadB64] = parts;
		const headerJson = base64UrlDecode(headerB64);
		const payloadJson = base64UrlDecode(payloadB64);
		if (!headerJson || !payloadJson) return null;
		return {
			token,
			header: JSON.parse(headerJson),
			payload: JSON.parse(payloadJson)
		};
	} catch (err) {
		console.error('Error decoding JWT:', err);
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

// Debounce token update broadcasts
let updateTimeout = null;
function broadcastTokenUpdate() {
	if (updateTimeout) clearTimeout(updateTimeout);
	updateTimeout = setTimeout(() => {
		chrome.runtime.sendMessage({ type: 'tokens_updated' }).catch((err) => {
			console.error('Failed to broadcast token update:', err);
		});
		updateTimeout = null;
	}, 100); // 100ms debounce
}

async function upsertToken(record) {
	if (!record) return;
	try {
		const key = 'tokens';
		const existing = await chrome.storage.session.get([key]);
		const tokens = existing[key] || [];
		const index = tokens.findIndex(t => t.id === record.id);
		if (index >= 0) {
			tokens[index] = record;
		} else {
			tokens.unshift(record);
		}
		// Limit token count to prevent storage bloat (keep last 100 tokens)
		const limitedTokens = tokens.slice(0, 100);
		await chrome.storage.session.set({ [key]: limitedTokens });
		broadcastTokenUpdate();
	} catch (err) {
		console.error('Error upserting token:', err);
	}
}

async function addTokens(records) {
	const valid = records.filter(Boolean);
	if (!valid.length) return;
	try {
		const key = 'tokens';
		const existing = await chrome.storage.session.get([key]);
		const tokens = existing[key] || [];
		const byId = new Map(tokens.map(t => [t.id, t]));
		for (const r of valid) byId.set(r.id, r);
		const merged = Array.from(byId.values()).sort((a, b) => b.meta.detectedAt - a.meta.detectedAt);
		// Limit token count to prevent storage bloat (keep last 100 tokens)
		const limitedTokens = merged.slice(0, 100);
		await chrome.storage.session.set({ [key]: limitedTokens });
		broadcastTokenUpdate();
	} catch (err) {
		console.error('Error adding tokens:', err);
	}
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
						upsertToken(rec).catch((err) => {
							console.error('Error processing request token:', err);
						});
					}
				}
			}
		} catch (err) {
			console.error('Error in webRequest listener:', err);
		}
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
	} catch (err) {
		console.error('Error processing cookie change:', err);
	}
});

// Validate sender is from extension context
function isValidSender(sender) {
	// Allow messages from extension pages (popup, devtools) or content scripts
	if (!sender) return false;
	// Extension pages have chrome-extension:// URL
	if (sender.url && sender.url.startsWith('chrome-extension://')) {
		return sender.url.startsWith(chrome.runtime.getURL(''));
	}
	// Content scripts have tab ID
	if (sender.tab) return true;
	return false;
}

// Check storage quota before writing
async function checkStorageQuota(dataSize) {
	try {
		const quota = await chrome.storage.session.getBytesInUse();
		const maxBytes = 10 * 1024 * 1024; // 10MB limit for session storage
		if (quota + dataSize > maxBytes * 0.9) { // Use 90% as warning threshold
			console.warn('Storage quota approaching limit');
			return false;
		}
		return true;
	} catch (err) {
		console.error('Failed to check storage quota:', err);
		return true; // Allow operation if check fails
	}
}

// Messages from popup/content/devtools
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
	(async () => {
		// Validate sender for security
		if (!isValidSender(sender)) {
			console.warn('Invalid message sender:', sender);
			return sendResponse({ ok: false, error: 'Invalid sender' });
		}

		if (message?.type === 'report_storage_tokens') {
			try {
				const recs = (message.records || []).map(r => buildTokenRecordFromRaw(r.source, r.token, r.url, r.extra)).filter(Boolean);
				await addTokens(recs);
				return sendResponse({ ok: true });
			} catch (err) {
				console.error('Error processing storage tokens:', err);
				return sendResponse({ ok: false, error: 'Failed to process tokens' });
			}
		}
		if (message?.type === 'get_tokens') {
			try {
				const { tokens = [] } = await chrome.storage.session.get(['tokens']);
				return sendResponse({ tokens });
			} catch (err) {
				console.error('Error retrieving tokens:', err);
				return sendResponse({ ok: false, error: 'Failed to retrieve tokens', tokens: [] });
			}
		}
		if (message?.type === 'clear_tokens') {
			try {
				await chrome.storage.session.remove(['tokens']);
				broadcastTokenUpdate();
				return sendResponse({ ok: true });
			} catch (err) {
				console.error('Error clearing tokens:', err);
				return sendResponse({ ok: false, error: 'Failed to clear tokens' });
			}
		}
		if (message?.type === 'manual_decode') {
			try {
				const token = message.token;
				if (!(isLikelyJwt(token) || isLikelyJwe(token))) {
					return sendResponse({ ok: false, error: 'Not a JWT/JWE' });
				}
				const rec = buildTokenRecordFromRaw('manual', token, sender?.url || null, {});
				if (rec) {
					await upsertToken(rec);
					return sendResponse({ ok: true });
				}
				return sendResponse({ ok: false, error: 'Failed to decode token' });
			} catch (err) {
				console.error('Error decoding manual token:', err);
				return sendResponse({ ok: false, error: 'Failed to decode token' });
			}
		}
		return sendResponse({ ok: false, error: 'Unknown message type' });
	})().catch((err) => {
		console.error('Unhandled error in message listener:', err);
		sendResponse({ ok: false, error: 'Internal error' });
	});
	return true; // async response
});

// Initialize storage on install/update
chrome.runtime.onInstalled.addListener(async () => {
	try {
		await chrome.storage.session.set({ tokens: [] });
	} catch (err) {
		console.error('Error initializing storage:', err);
	}
});



