# Token Inspector - Privacy Policy

**Last Updated:** January 2025

## Overview

Token Inspector is a Chrome extension designed to help developers debug and inspect JWT (JSON Web Token) tokens. This privacy policy explains how we handle data in the extension.

## Data Collection and Storage

### Local Storage Only

Token Inspector operates entirely locally within your browser. **No data is transmitted to external servers or third parties.**

### What Data is Stored

The extension stores the following data locally in your browser:

- **JWT Tokens**: Tokens detected from HTTP requests, browser storage (localStorage/sessionStorage), and cookies
- **Token Metadata**: Decoded token headers, payloads, expiration times, and source information
- **User Preferences**: Theme preference (light/dark mode)

### Where Data is Stored

- **chrome.storage.session**: Used for storing detected tokens (cleared when browser session ends)
- **chrome.storage.sync**: Used for storing user theme preference (synced across devices if Chrome sync is enabled)

## Data Processing

### Token Detection

The extension automatically detects JWT tokens from:
- HTTP request headers (Authorization headers)
- Browser cookies
- localStorage and sessionStorage

### Token Decoding

All token decoding happens **locally in your browser**. Tokens are decoded using built-in browser APIs - no external services are used.

## Permissions Explained

The extension requests the following permissions:

- **webRequest**: Required to intercept HTTP requests and detect Authorization headers containing JWT tokens
- **cookies**: Required to monitor cookies for JWT-like values
- **storage**: Required to store detected tokens and user preferences locally
- **host_permissions** (`<all_urls>`): Required to access tokens from all websites you visit

## Data Sharing

**We do not collect, share, or transmit any data to external servers.** All processing and storage occurs entirely within your browser.

## Data Retention

- **Session Storage**: Tokens stored in `chrome.storage.session` are automatically cleared when you close your browser
- **Synced Storage**: Theme preferences stored in `chrome.storage.sync` persist across browser sessions (if Chrome sync is enabled)

## User Control

You can:
- Clear all detected tokens using the "Clear" button in the extension popup
- Manually remove tokens from the extension interface
- Disable or uninstall the extension at any time

## Security

- All token processing happens locally in your browser
- No network requests are made to external servers
- No external dependencies or libraries are loaded
- The extension uses Chrome's built-in security features

## Changes to This Policy

We may update this privacy policy from time to time. The "Last Updated" date at the top indicates when changes were made.

## Contact

If you have questions about this privacy policy, please contact:
- **Email**: syedtalha641@gmail.com
- **Website**: https://newtechera.com
- **GitHub**: https://github.com/syedtalha641

## Compliance

This extension complies with:
- Chrome Web Store Developer Program Policies
- Chrome Extension Manifest V3 requirements
- General Data Protection Regulation (GDPR) principles (no data collection)

---

**Note**: This extension is designed for developers debugging their own applications. Use responsibly and ensure you have proper authorization before inspecting tokens from applications you don't own.

