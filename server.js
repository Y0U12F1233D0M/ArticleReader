/**
 * Paywall Bypass Static v2 - Standalone Server
 * Single container solution using CycleTLS for TLS fingerprint spoofing
 */

const _origLog = console.log;
console.log = (...args) => {
  const now = new Date();
  const local = new Date(now.getTime() + (-4 * 60 * 60000));
  const ts = `[GMT-4 ${String(local.getUTCHours()).padStart(2,'0')}:${String(local.getUTCMinutes()).padStart(2,'0')}:${String(local.getUTCSeconds()).padStart(2,'0')}]`;
  const mem = process.memoryUsage();
  const rss = Math.round(mem.rss / 1024 / 1024);
  const heap = Math.round(mem.heapUsed / 1024 / 1024);
  _origLog(`${ts} [MEM rss:${rss}MB heap:${heap}MB]`, ...args);
};

process.on('uncaughtException', (err) => console.error('[Process] Uncaught exception:', err.message));
process.on('unhandledRejection', (reason) => console.error('[Process] Unhandled rejection:', reason));

const express = require('express');
const cors = require('cors');
/* [ZeroLabs] 2026-07-11 12:13 PM - added: single-source app version from package.json */
const APP_VERSION = require('./package.json').version;
const path = require('path');
const zlib = require('zlib');
const { spawn } = require('child_process');
const { Readability } = require('@mozilla/readability');
const { JSDOM } = require('jsdom');

// Import BPC modules
const bpcRules = require('./bpc-rules');
const htmlProcessor = require('./html-processor');

// Import update system modules
const dataManager = require('./data-manager');
const updateService = require('./update-service');

// Connect update service to bpc-rules
updateService.setBpcRules(bpcRules);

// CycleTLS for TLS fingerprint spoofing
const initCycleTLS = require('cycletls');
let cycleTLS = null;
let cycleTLSReady = false;
let cycleTLSLock = null; // prevents concurrent start/stop between proxy and update service

/* [ZeroLabs] 2026-11-19 9:15 PM - added: time limits on every CycleTLS step */
// The production queue froze at 1 active + 5 waiting with cycleTLSReady false.
// initCycleTLS() and exit() had no time limit, so a hang in either one held
// cycleTLSLock forever and blocked every later CycleTLS fetch. If a step runs out
// of time, finally still calls exit(), which kills the Go child and ends fn.
const CYCLETLS_START_TIMEOUT_MS = 20000;
const CYCLETLS_FETCH_TIMEOUT_MS = 60000;
const CYCLETLS_EXIT_TIMEOUT_MS = 5000;

function withTimeout(promise, ms, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

async function withCycleTLS(fn) {
  // Wait for any in-progress CycleTLS operation to finish
  while (cycleTLSLock) await cycleTLSLock;

  let resolveLock;
  cycleTLSLock = new Promise(r => { resolveLock = r; });

  try {
    if (!cycleTLS) {
      console.log('[CycleTLS] Starting...');
      const startPromise = initCycleTLS();
      // If the start finishes after its time limit, stop the orphan instance.
      // A flag, not a compare with cycleTLS: this callback runs before the await
      // below assigns cycleTLS, so a compare would kill a healthy instance.
      let startTimedOut = false;
      startPromise.then(lateInstance => {
        if (startTimedOut) lateInstance.exit().catch(() => {});
      }).catch(() => {});
      try {
        cycleTLS = await withTimeout(startPromise, CYCLETLS_START_TIMEOUT_MS, 'CycleTLS start');
      } catch (e) {
        startTimedOut = true;
        throw e;
      }
      cycleTLSReady = true;
      console.log('[CycleTLS] Ready');
    }
    return await withTimeout(fn(cycleTLS), CYCLETLS_FETCH_TIMEOUT_MS, 'CycleTLS fetch');
  } finally {
    if (cycleTLS) {
      try {
        await withTimeout(cycleTLS.exit(), CYCLETLS_EXIT_TIMEOUT_MS, 'CycleTLS exit');
      } catch (e) {
        console.log(`[CycleTLS] ${e.message}`);
      }
    }
    cycleTLS = null;
    cycleTLSReady = false;
    console.log('[CycleTLS] Stopped');
    cycleTLSLock = null;
    resolveLock();
  }
}

// Give update service a fetch function that uses the same lifecycle
updateService.setCycleTLSFetch((url, headers) =>
  withCycleTLS(tls => tls(url, { body: '', headers }, 'get'))
);

// tlsclientwrapper for sites that need proper cookie jar + better TLS (e.g. NC AU)
const { ModuleClient, SessionClient } = require('tlsclientwrapper');
let tlsModuleClient = null;

function startTlsClient() {
  if (tlsModuleClient) return;
  console.log('[TLSClient] Starting...');
  tlsModuleClient = new ModuleClient({ maxThreads: 2 });
  console.log('[TLSClient] Ready');
}

async function stopTlsClient() {
  if (!tlsModuleClient) return;
  try { await tlsModuleClient.terminate(); } catch (e) {}
  tlsModuleClient = null;
  console.log('[TLSClient] Stopped');
}

/**
 * Fetch a News Corp AU article using tlsclientwrapper with %2F-encoded path.
 * Zephr's paywall URL matching doesn't handle encoded slashes, so the full
 * article HTML is served instead of a subscribe-page redirect.
 */
async function fetchNewsCorpAu(url) {
  if (!tlsModuleClient) throw new Error('tlsclientwrapper not available');

  // Encode path separators: keep the leading / after the host, encode all subsequent ones.
  // https://host/a/b/c?q → https://host/a%2Fb%2Fc?q
  const protocolEnd = url.indexOf('://') + 3;
  const hostSlashIdx = url.indexOf('/', protocolEnd);
  let encodedUrl = url;
  if (hostSlashIdx !== -1) {
    const host = url.substring(0, hostSlashIdx);
    const rest = url.substring(hostSlashIdx + 1);
    const qIdx = rest.indexOf('?');
    const pathPart = qIdx === -1 ? rest : rest.substring(0, qIdx);
    const queryPart = qIdx === -1 ? '' : rest.substring(qIdx);
    encodedUrl = host + '/' + pathPart.replace(/\//g, '%2F') + queryPart;
  }

  const session = new SessionClient(tlsModuleClient, {
    clientIdentifier: 'firefox_133',
    followRedirects: true,
    defaultHeaders: {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0',
      'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'Accept-Language': 'en-US,en;q=0.5',
      'Accept-Encoding': 'gzip, deflate, br',
      'Referer': 'https://www.google.com/'
    }
  });

  try {
    const r = await session.get(encodedUrl);
    const html = typeof r.body === 'string' ? r.body : (r.body?.toString('utf8') || '');
    const finalUrl = r.target || url;
    console.log(`[NC-AU] fetched ${html.length} chars, finalUrl: ${finalUrl.substring(0, 80)}`);
    return { html, finalUrl, status: r.status || 200 };
  } finally {
    await session.destroySession();
  }
}

// Domains protected by DataDome bot detection — CycleTLS is fingerprint-blocked, use tlsclientwrapper
const DATADOME_DOMAINS = new Set(['wsj.com', 'bloomberg.com']);

function isDataDomeSite(url) {
  try {
    const hostname = new URL(url).hostname.replace(/^www\./, '');
    return DATADOME_DOMAINS.has(hostname) || [...DATADOME_DOMAINS].some(d => hostname.endsWith('.' + d));
  } catch (e) { return false; }
}

// curl_cffi Python fetcher — bypasses DataDome via HTTP/2 frame fingerprinting (chrome131 impersonation)
/* [ZeroLabs] 2026-08-21 7:27 PM - edited: pass optional cookie through to the fetcher */
function fetchWithCurlCffi(url, cookie) {
  return new Promise((resolve, reject) => {
    const scriptPath = path.join(__dirname, 'wsj_fetch.py');
    const isWin = process.platform === 'win32';
    const pyCmd = isWin ? 'py' : 'python3';
    const base = isWin ? ['-3.14', scriptPath, url] : [scriptPath, url];
    const pyArgs = cookie ? [...base, cookie] : base;
    const proc = spawn(pyCmd, pyArgs, { timeout: 35000, shell: true });
    let stdout = '';
    let stderr = '';
    proc.stdout.on('data', d => { stdout += d; });
    proc.stderr.on('data', d => { stderr += d; });
    proc.on('close', code => {
      try {
        const result = JSON.parse(stdout);
        if (result.error && !result.html) return reject(new Error(result.error));
        resolve({ html: result.html || '', status: result.status || 0, finalUrl: result.finalUrl || url, referer: result.referer, documentKey: result.documentKey || null });
      } catch (e) {
        reject(new Error(`curl_cffi parse failed (code=${code}): ${stderr.slice(0, 200)}`));
      }
    });
    proc.on('error', reject);
  });
}

async function fetchWithTlsClient(url, { referer = 'https://www.google.com/', userAgent, cookie } = {}) {
  if (!tlsModuleClient) throw new Error('tlsclientwrapper not available');
  const ua = userAgent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0';
  const headers = {
    'User-Agent': ua,
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.5',
    'Accept-Encoding': 'gzip, deflate, br',
    'Referer': referer
  };
  if (cookie) headers['Cookie'] = cookie;
  const session = new SessionClient(tlsModuleClient, {
    clientIdentifier: 'firefox_133',
    followRedirects: true,
    defaultHeaders: headers
  });
  try {
    const r = await session.get(url);
    const html = typeof r.body === 'string' ? r.body : (r.body?.toString('utf8') || '');
    const finalUrl = r.target || url;
    console.log(`[TlsClient] fetched ${html.length} chars, status: ${r.status}, finalUrl: ${finalUrl.substring(0, 80)}`);
    return { html, finalUrl, status: r.status || 200 };
  } finally {
    await session.destroySession();
  }
}

const axios = require('axios');
const https = require('https');

const tls = require('tls');

// archive.ph and all mirror domains resolve to this IP
// Cloudflare's 1.1.1.2 DNS blocks them by name — bypass by using IP directly
const ARCHIVE_IP = '185.195.236.97';
const archiveAxios = axios.create({
  httpsAgent: new https.Agent({ rejectUnauthorized: false }),
  timeout: 15000
});

// TLS fingerprints for different sites
const FIREFOX_JA3 = '771,4865-4867-4866-49195-49199-52393-52392-49196-49200-49162-49161-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-34-51-43-13-45-28-21,29-23-24-25-256-257,0';
const CHROME_JA3 = '772,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513-21,29-23-24,0';

/**
 * Fetch URL using raw TLS socket
 * WaPo's Akamai CDN fingerprints HTTP libraries but accepts raw socket requests
 */
async function fetchWithRawTLS(url, siteConfig = null, timeout = 30000) {
  return new Promise((resolve, reject) => {
    const urlObj = new URL(url);
    const hostname = urlObj.hostname;
    const path = urlObj.pathname + urlObj.search;

    const socket = tls.connect({
      host: hostname,
      port: 443,
      servername: hostname,
      timeout: timeout,
      ALPNProtocols: ['http/1.1']
    }, () => {
      console.log(`[RawTLS] Connected to ${hostname}`);

      // Use site-specific user agent or default to Googlebot (works for most paywalls)
      const userAgent = siteConfig?.userAgent || 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
      const referer = siteConfig?.referer || 'https://www.google.com/';

      // Build request headers
      const requestLines = [
        `GET ${path} HTTP/1.1`,
        `Host: ${hostname}`,
        'Connection: close',
        `User-Agent: ${userAgent}`,
        'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Encoding: gzip, deflate',
        'Accept-Language: en-US,en;q=0.5',
        `Referer: ${referer}`
      ];

      // Add Google IP for sites that check it
      if (siteConfig?.googleIP) {
        requestLines.push('X-Forwarded-For: 66.249.66.1');
      }

      requestLines.push('', '');
      const request = requestLines.join('\r\n');

      console.log(`[RawTLS] UA: ${userAgent.substring(0, 50)}...`);
      socket.write(request);
    });

    let chunks = [];
    let headersParsed = false;
    let statusCode = 0;
    let headers = {};
    let contentEncoding = '';

    socket.on('data', (chunk) => {
      chunks.push(chunk);

      // Parse headers on first chunk
      if (!headersParsed) {
        const data = Buffer.concat(chunks).toString();
        const headerEnd = data.indexOf('\r\n\r\n');
        if (headerEnd !== -1) {
          headersParsed = true;
          const headerSection = data.substring(0, headerEnd);
          const lines = headerSection.split('\r\n');

          // Parse status line
          const statusMatch = lines[0].match(/HTTP\/[\d.]+\s+(\d+)/);
          if (statusMatch) {
            statusCode = parseInt(statusMatch[1]);
          }

          // Parse headers
          for (let i = 1; i < lines.length; i++) {
            const colonIdx = lines[i].indexOf(':');
            if (colonIdx !== -1) {
              const key = lines[i].substring(0, colonIdx).toLowerCase().trim();
              const value = lines[i].substring(colonIdx + 1).trim();
              headers[key] = value;
              if (key === 'content-encoding') {
                contentEncoding = value;
              }
            }
          }
          console.log(`[RawTLS] Status: ${statusCode}, Content-Encoding: ${contentEncoding}`);
        }
      }
    });

    socket.on('end', () => {
      const fullResponse = Buffer.concat(chunks);
      const headerEnd = fullResponse.indexOf('\r\n\r\n');

      if (headerEnd === -1) {
        reject(new Error('Invalid HTTP response'));
        return;
      }

      let body = fullResponse.slice(headerEnd + 4);

      // Handle chunked transfer encoding
      if (headers['transfer-encoding']?.includes('chunked')) {
        body = parseChunkedBody(body);
      }

      // Decompress body
      let html;
      try {
        if (contentEncoding.includes('br')) {
          html = zlib.brotliDecompressSync(body).toString('utf-8');
        } else if (contentEncoding.includes('gzip')) {
          html = zlib.gunzipSync(body).toString('utf-8');
        } else if (contentEncoding.includes('deflate')) {
          html = zlib.inflateSync(body).toString('utf-8');
        } else {
          html = body.toString('utf-8');
        }
      } catch (e) {
        console.log(`[RawTLS] Decompress error: ${e.message}, trying raw`);
        html = body.toString('utf-8');
      }

      console.log(`[RawTLS] Success: ${html.length} chars`);
      resolve({ html, status: statusCode, fetchMethod: 'rawtls' });
    });

    socket.on('timeout', () => {
      console.log('[RawTLS] Timeout');
      socket.destroy();
      reject(new Error('Request timeout'));
    });

    socket.on('error', (e) => {
      console.log(`[RawTLS] Error: ${e.message}`);
      reject(e);
    });
  });
}

/**
 * Parse HTTP chunked transfer encoding
 */
function parseChunkedBody(buffer) {
  const chunks = [];
  let offset = 0;

  while (offset < buffer.length) {
    // Find the chunk size line ending
    let lineEnd = buffer.indexOf('\r\n', offset);
    if (lineEnd === -1) break;

    // Parse chunk size (hex)
    const sizeHex = buffer.slice(offset, lineEnd).toString().split(';')[0].trim();
    const chunkSize = parseInt(sizeHex, 16);

    if (isNaN(chunkSize) || chunkSize === 0) break;

    // Extract chunk data
    const chunkStart = lineEnd + 2;
    const chunkEnd = chunkStart + chunkSize;

    if (chunkEnd <= buffer.length) {
      chunks.push(buffer.slice(chunkStart, chunkEnd));
    }

    // Move past chunk data and trailing CRLF
    offset = chunkEnd + 2;
  }

  return Buffer.concat(chunks);
}

/* [ZeroLabs] 2026-08-21 6:18 PM - added: NYT direct fetch via samizdat GraphQL */
// NYT moved behind DataDome, which 403s every browser fingerprint (curl_cffi
// chrome131/136/142, firefox133/135/144, safari180/184/260 all blocked). It does
// allowlist social crawler UAs, but serves them a body-less preview shell.
//
// That shell still ships the web client's GraphQL config, and NYT's own
// samizdat endpoint returns the full article body when called with it. So:
//   1. GET the article as facebookexternalhit  -> passes DataDome, returns shell
//   2. scrape gqlRequestHeaders from the shell -> nyt-app-type/version/token
//   3. POST samizdat with those headers        -> full body
// All three headers are required; dropping any one gives 403. Nothing is
// hardcoded, so a token rotation self-heals on the next fetch.
const NYT_GQL_ENDPOINT = 'https://samizdat-graphql.nytimes.com/graphql/v2';
const NYT_CRAWLER_UA = 'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)';
const NYT_HEADER_TTL_MS = 60 * 60 * 1000;

let nytGqlHeaders = null;
let nytGqlHeadersAt = 0;

function isNytimes(url) {
  try {
    const hostname = new URL(url).hostname.replace(/^www\./, '');
    return hostname === 'nytimes.com' || hostname.endsWith('.nytimes.com');
  } catch (e) { return false; }
}

// Pull the gqlRequestHeaders object out of the shell by brace-matching, so we
// don't depend on the surrounding bundle layout staying the same.
function scrapeNytGqlHeaders(html) {
  const at = html.indexOf('"gqlRequestHeaders"');
  if (at === -1) return null;
  const start = html.indexOf('{', at);
  if (start === -1) return null;
  let depth = 0;
  for (let i = start; i < html.length && i < start + 4000; i++) {
    if (html[i] === '{') depth++;
    else if (html[i] === '}') {
      depth--;
      if (depth === 0) {
        try {
          const parsed = JSON.parse(html.slice(start, i + 1));
          return parsed['nyt-token'] ? parsed : null;
        } catch (e) { return null; }
      }
    }
  }
  return null;
}

async function getNytGqlHeaders(articleUrl, force = false) {
  if (!force && nytGqlHeaders && (Date.now() - nytGqlHeadersAt) < NYT_HEADER_TTL_MS) {
    return nytGqlHeaders;
  }
  const resp = await axios.get(articleUrl, {
    headers: { 'User-Agent': NYT_CRAWLER_UA, 'Accept': 'text/html,*/*' },
    timeout: 25000, maxRedirects: 5, validateStatus: s => s < 500,
  });
  const headers = scrapeNytGqlHeaders(resp.data || '');
  if (!headers) throw new Error('NYT GraphQL credentials not found in page');
  nytGqlHeaders = headers;
  nytGqlHeadersAt = Date.now();
  console.log(`[NYT] Refreshed GraphQL credentials (token ${String(headers['nyt-token']).length} chars)`);
  return headers;
}

/* [ZeroLabs] 2026-09-30 4:06 PM - edited: anonymous query, named ops 403 */
// Keep this query ANONYMOUS. Since ~2026-09 samizdat returns an empty 403 for any
// named operation (query ArticleBody, query Foo, ...), while the identical
// anonymous query still returns the full body with the same headers.
const NYT_QUERY = `query($url: String!) {
  anyWork(id: $url) {
    __typename
    ... on Article {
      headline { default }
      summary
      bylines { renderedRepresentation }
      body { content {
        __typename
        ... on ParagraphBlock { content { ... on TextInline { text } } }
        ... on Heading1Block  { content { ... on TextInline { text } } }
        ... on Heading2Block  { content { ... on TextInline { text } } }
        ... on Heading3Block  { content { ... on TextInline { text } } }
        ... on DetailBlock    { content { ... on TextInline { text } } }
      } }
    }
  }
}`;

async function nytGraphQL(url, headers) {
  return axios.post(NYT_GQL_ENDPOINT,
    { query: NYT_QUERY, variables: { url } },
    {
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
        'Origin': 'https://www.nytimes.com',
        'Referer': url,
        ...headers,
      },
      timeout: 25000, validateStatus: s => s < 500,
    });
}

function nytBlocksToHtml(work, url) {
  const title = (work.headline && work.headline.default) || '';
  const byline = (work.bylines || []).map(b => b.renderedRepresentation).filter(Boolean).join('; ');
  const blocks = (work.body && work.body.content) || [];

  const parts = [];
  let textLength = 0;
  for (const block of blocks) {
    const text = (block.content || []).map(c => c.text || '').join('').trim();
    if (!text) continue;
    textLength += text.length;
    if (/^Heading[123]Block$/.test(block.__typename)) parts.push(`<h2>${text}</h2>`);
    else if (block.__typename === 'DetailBlock') parts.push(`<p><em>${text}</em></p>`);
    else parts.push(`<p>${text}</p>`);
  }
  if (!parts.length) return null;

  const html = `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>${title}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 800px; margin: 0 auto; padding: 20px; line-height: 1.6; }
    h1 { font-size: 2em; margin-bottom: 0.5em; }
    .byline { color: #666; margin-bottom: 1.5em; }
    p { margin-bottom: 1em; }
  </style>
</head>
<body>
  <h1>${title}</h1>
  ${byline ? `<div class="byline">${byline}</div>` : ''}
  ${parts.join('\n  ')}
</body>
</html>`;

  return { html, title, byline, textLength, paragraphCount: parts.length };
}

/**
 * Fetch a NYT article body directly via NYT's own GraphQL API.
 * @returns {object|null} - { html, title, byline, textLength } or null
 */
async function fetchNytArticle(url) {
  /* [ZeroLabs] 2026-08-21 7:46 PM - added: canonicalise host before the GraphQL lookup */
  // anyWork(id:) matches the canonical URL exactly. A bare "nytimes.com/..." (no www)
  // returns HTTP 200 with anyWork:null, which looks like a block but is just a miss.
  let canonicalUrl = url;
  try {
    const u = new URL(url);
    u.protocol = 'https:';
    u.hash = '';
    if (!u.hostname.startsWith('www.')) u.hostname = 'www.' + u.hostname.replace(/^www\./, '');
    canonicalUrl = u.toString();
    if (canonicalUrl !== url) console.log(`[NYT] Canonicalised URL → ${canonicalUrl}`);
  } catch (_) {}

  for (const forceRefresh of [false, true]) {
    let headers;
    try {
      headers = await getNytGqlHeaders(canonicalUrl, forceRefresh);
    } catch (e) {
      console.log(`[NYT] Credential fetch failed: ${e.message}`);
      return null;
    }

    const resp = await nytGraphQL(canonicalUrl, headers);

    // Stale cached token — refresh once and retry.
    if (resp.status === 403 && !forceRefresh) {
      console.log('[NYT] GraphQL 403, refreshing credentials...');
      continue;
    }

    const work = resp.data && resp.data.data && resp.data.data.anyWork;
    if (!work) {
      const err = resp.data && resp.data.errors && resp.data.errors[0];
      console.log(`[NYT] GraphQL ${resp.status} returned no article${err ? `: ${err.message}` : ''}`);
      return null;
    }
    if (work.__typename !== 'Article') {
      console.log(`[NYT] Not an article (${work.__typename}), falling through`);
      return null;
    }

    const built = nytBlocksToHtml(work, url);
    if (built) {
      console.log(`[NYT] Extracted ${built.paragraphCount} blocks, ${built.textLength} chars via GraphQL`);
    }
    return built;
  }
  return null;
}

/* [ZeroLabs] 2026-10-13 9:05 PM - added: shared page builder for API sources */
// Economist and FT come back from their app APIs as structured blocks, not HTML.
// Each fetcher turns its blocks into HTML fragments, then this wraps them in the
// same minimal page nytBlocksToHtml produces.
function escapeHtml(text) {
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function buildApiArticlePage({ title, subtitle, byline, parts }) {
  if (!parts.length) return null;

  const textLength = parts.join('').replace(/<[^>]+>/g, '').length;
  const safeTitle = escapeHtml(title);

  const html = `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>${safeTitle}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 800px; margin: 0 auto; padding: 20px; line-height: 1.6; }
    h1 { font-size: 2em; margin-bottom: 0.5em; }
    .subtitle { font-size: 1.2em; color: #444; margin-bottom: 0.5em; }
    .byline { color: #666; margin-bottom: 1.5em; }
    p { margin-bottom: 1em; }
  </style>
</head>
<body>
  <h1>${safeTitle}</h1>
  ${subtitle ? `<div class="subtitle">${escapeHtml(subtitle)}</div>` : ''}
  ${byline ? `<div class="byline">${escapeHtml(byline)}</div>` : ''}
  ${parts.join('\n  ')}
</body>
</html>`;

  return { html, title, byline, textLength, paragraphCount: parts.length };
}

/* [ZeroLabs] 2026-10-13 9:05 PM - added: Economist via Android app GraphQL (see also: handleProxyRequest) */
// economist.com article pages sit behind DataDome and a Cloudflare challenge, but the
// Android app (com.economist.lamarr) reads from an open GraphQL gateway. Each request
// must be signed: x-teg-signature = base64(HMAC-SHA256(key, "<uuid>:<ms timestamp>")).
// Key and headers come from Freedium's reverse engineering (github.com/Freedium-cfd/web,
// branch feat/home-redesign, services/economist/client.py). The gateway accepts our own
// short query; without the signature it answers 401.
const { createHmac, randomUUID } = require('crypto');

const ECONOMIST_GQL_ENDPOINT = 'https://api.economist.com/teg/content/b2c-mobile/cp2-gateway/graphql';
const ECONOMIST_HMAC_KEY = 'PxT9RqXllrEiW1o01DFegvK63EZy4g2H';
const ECONOMIST_APP_VERSION = '4.96.0';
const ECONOMIST_APP_BUILD = '4727665';

const ECONOMIST_TEXT_FRAGMENTS = `
        ... on ParagraphComponent { text }
        ... on CrossheadComponent { text }
        ... on BlockQuoteComponent { text }
        ... on PullQuoteComponent { text }
        ... on BookInfoComponent { text }
        ... on OrderedListComponent { items { text } }
        ... on UnorderedListComponent { items { text } }`;

const ECONOMIST_QUERY = `query ArticleDeeplinkQuery($ref: String!) {
  findArticleByUrl(url: $ref) {
    __typename
    ... on Article {
      headline
      rubric
      byline
      body {
        __typename
        ${ECONOMIST_TEXT_FRAGMENTS}
        ... on InfoboxComponent {
          components {
            __typename
            ${ECONOMIST_TEXT_FRAGMENTS}
          }
        }
      }
    }
  }
}`;

function isEconomist(url) {
  try {
    const hostname = new URL(url).hostname.replace(/^www\./, '');
    return hostname === 'economist.com' || hostname.endsWith('.economist.com');
  } catch (e) { return false; }
}

function economistSignedHeaders() {
  const timestamp = String(Date.now());
  const correlationId = randomUUID();
  const signature = createHmac('sha256', ECONOMIST_HMAC_KEY)
    .update(`${correlationId}:${timestamp}`)
    .digest('base64');

  return {
    'User-Agent': `Liskov/${ECONOMIST_APP_VERSION}(${ECONOMIST_APP_BUILD}) (android)`,
    'Accept': 'application/json',
    'x-teg-client-name': 'Economist-Android',
    'x-teg-client-version': ECONOMIST_APP_VERSION,
    'x-economist-consumer': `TheEconomist-Liskov-android-${ECONOMIST_APP_VERSION}-${ECONOMIST_APP_BUILD}`,
    'x-consumer-service': 'liskov',
    'x-teg-correlation-id': correlationId,
    'x-teg-timestamp': timestamp,
    'x-teg-signature': signature,
    'x-apollo-operation-name': 'ArticleDeeplinkQuery',
  };
}

function economistComponentToHtml(component) {
  const typename = component.__typename;

  if (typename === 'OrderedListComponent' || typename === 'UnorderedListComponent') {
    const tag = typename === 'OrderedListComponent' ? 'ol' : 'ul';
    const items = (component.items || []).map(item => item.text).filter(Boolean);
    if (!items.length) return null;
    const listItems = items.map(text => `<li>${escapeHtml(text)}</li>`).join('');
    return `<${tag}>${listItems}</${tag}>`;
  }

  if (typename === 'InfoboxComponent') {
    const inner = (component.components || []).map(economistComponentToHtml).filter(Boolean);
    if (!inner.length) return null;
    return `<aside>${inner.join('')}</aside>`;
  }

  // Images, videos and infographics carry no text here and are skipped.
  const text = (component.text || '').trim();
  if (!text) return null;

  if (typename === 'CrossheadComponent') return `<h2>${escapeHtml(text)}</h2>`;
  if (typename === 'BlockQuoteComponent' || typename === 'PullQuoteComponent') {
    return `<blockquote>${escapeHtml(text)}</blockquote>`;
  }
  return `<p>${escapeHtml(text)}</p>`;
}

/**
 * Fetch an Economist article through the Android app's GraphQL gateway.
 * @returns {object|null} - { html, title, byline, textLength } or null
 */
async function fetchEconomistArticle(url) {
  // findArticleByUrl wants the canonical www URL without query or hash.
  let canonicalUrl = url;
  try {
    const u = new URL(url);
    u.protocol = 'https:';
    u.hostname = 'www.economist.com';
    u.search = '';
    u.hash = '';
    canonicalUrl = u.toString();
  } catch (_) {}

  try {
    const resp = await axios.get(ECONOMIST_GQL_ENDPOINT, {
      params: {
        operationName: 'ArticleDeeplinkQuery',
        variables: JSON.stringify({ ref: canonicalUrl }),
        query: ECONOMIST_QUERY,
      },
      headers: economistSignedHeaders(),
      timeout: 25000,
      validateStatus: s => s < 500,
    });

    const article = resp.data && resp.data.data && resp.data.data.findArticleByUrl;
    if (!article || !Array.isArray(article.body)) {
      const err = resp.data && resp.data.errors && resp.data.errors[0];
      console.log(`[Economist] App API ${resp.status} returned no article${err ? `: ${err.message}` : ''}`);
      return null;
    }

    const parts = article.body.map(economistComponentToHtml).filter(Boolean);
    const built = buildApiArticlePage({
      title: article.headline || '',
      subtitle: article.rubric || '',
      byline: article.byline || '',
      parts,
    });
    if (built) {
      console.log(`[Economist] Extracted ${built.paragraphCount} blocks, ${built.textLength} chars via app API`);
    } else {
      // Interactive pages come back as an Article with no text blocks.
      console.log('[Economist] App API article has no text blocks');
    }
    return built;
  } catch (e) {
    console.log(`[Economist] App API failed: ${e.message}`);
    return null;
  }
}

/* [ZeroLabs] 2026-10-13 9:05 PM - added: FT via unauthenticated app API (see also: handleProxyRequest) */
// The FT Android app (com.ft.news) reads full articles from app-api.ft.com with no
// login and no key. Cloudflare in front of it rejects Node's and curl's TLS
// fingerprints with a 403, so the request goes through CycleTLS with the Chrome JA3.
// Found by Freedium (github.com/Freedium-cfd/web, branch feat/home-redesign, services/ft).
const FT_APP_API = 'https://app-api.ft.com/__content/v6/article/';
const FT_UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;

// Returns the article UUID for an ft.com/content/<uuid> URL, or null for anything else.
// Topic pages (ft.com/stream/<uuid>) carry a UUID too but are not articles.
function getFtArticleUuid(url) {
  try {
    const u = new URL(url);
    const hostname = u.hostname.replace(/^www\./, '');
    if (hostname !== 'ft.com') return null;
    if (!u.pathname.startsWith('/content/')) return null;
    const match = u.pathname.match(FT_UUID_RE);
    return match ? match[0] : null;
  } catch (e) { return null; }
}

function ftNodeText(node) {
  if (!node) return '';
  if (node.type === 'text') return node.value || '';
  return (node.children || []).map(ftNodeText).join('');
}

function ftNodeToHtml(node) {
  const type = node.type || '';

  if (type === 'list') {
    const items = (node.children || []).map(ftNodeText).map(t => t.trim()).filter(Boolean);
    if (!items.length) return null;
    const tag = node.ordered ? 'ol' : 'ul';
    const listItems = items.map(text => `<li>${escapeHtml(text)}</li>`).join('');
    return `<${tag}>${listItems}</${tag}>`;
  }

  // Image nodes (main-image, image-set) have no text children and are skipped.
  const text = ftNodeText(node).trim();
  if (!text) return null;

  if (type.startsWith('heading')) return `<h2>${escapeHtml(text)}</h2>`;
  if (type === 'blockquote' || type === 'pullquote') return `<blockquote>${escapeHtml(text)}</blockquote>`;
  return `<p>${escapeHtml(text)}</p>`;
}

/**
 * Fetch an FT article through the app API.
 * @returns {object|null} - { html, title, byline, textLength } or null
 */
async function fetchFtArticle(url) {
  const uuid = getFtArticleUuid(url);
  if (!uuid) return null;

  try {
    const response = await withCycleTLS(tls => tls(`${FT_APP_API}${uuid}?useVanities=false`, {
      body: '',
      ja3: CHROME_JA3,
      userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
      headers: { 'Accept': 'application/json', 'Accept-Encoding': 'gzip' },
    }, 'get'));

    if (response.status !== 200) {
      console.log(`[FT] App API returned ${response.status}`);
      return null;
    }

    let text;
    if (Buffer.isBuffer(response.data)) {
      const contentEncoding = response.headers['Content-Encoding']?.[0] ||
                              response.headers['content-encoding']?.[0] || '';
      if (contentEncoding === 'gzip') {
        text = zlib.gunzipSync(response.data).toString('utf-8');
      } else {
        text = response.data.toString('utf-8');
      }
    } else if (typeof response.data === 'string') {
      text = response.data;
    } else {
      text = JSON.stringify(response.data);
    }

    const content = JSON.parse(text)?.data?.content;
    const tree = content?.body?.structured?.tree;
    if (!tree || !Array.isArray(tree.children)) {
      console.log('[FT] App API response had no article body');
      return null;
    }

    const parts = tree.children.map(ftNodeToHtml).filter(Boolean);
    const built = buildApiArticlePage({
      title: content.title || '',
      subtitle: content.standfirst || '',
      byline: ftNodeText(content.byline?.tree).trim(),
      parts,
    });
    if (built) {
      console.log(`[FT] Extracted ${built.paragraphCount} blocks, ${built.textLength} chars via app API`);
    } else {
      console.log('[FT] App API article has no text blocks');
    }
    return built;
  } catch (e) {
    console.log(`[FT] App API failed: ${e.message}`);
    return null;
  }
}

/* [ZeroLabs] 2026-11-17 8:13 PM - added: The Times teaser via the app GraphQL API (see also: handleProxyRequest) */
// thetimes.com article pages sit behind a "Verifying Device" bot wall (p.toadmash.net),
// and the page that gets past it has no body: the Zephr paywall strips it on the server.
// The old Times app API (api.thetimes.co.uk/graphql) is open, needs no key, and finds an
// article by the short ID at the end of its URL. For a paid article it answers
// isTeased: true and returns only the first 3 to 4 paragraphs. paywalledContent and
// content(maxWordCount) return the same teaser. The full body needs a subscriber session.
const TIMES_GQL_ENDPOINT = 'https://api.thetimes.co.uk/graphql';
const TIMES_SHORT_ID_RE = /-([a-z0-9]{9})$/i;

const TIMES_QUERY = `query($shortId: String!) {
  articles(shortIdentifier: $shortId) {
    list { headline standfirst byline isTeased content }
  }
}`;

// Returns the short ID for a thetimes.com/.../article/<slug>-<id> URL, or null.
function getTimesShortId(url) {
  try {
    const u = new URL(url);
    const hostname = u.hostname.replace(/^www\./, '');
    const isTimesHost = hostname === 'thetimes.com' || hostname === 'thetimes.co.uk';
    if (!isTimesHost) return null;
    if (!u.pathname.includes('/article/')) return null;

    const lastSegment = u.pathname.replace(/\/+$/, '').split('/').pop();
    const match = lastSegment.match(TIMES_SHORT_ID_RE);
    return match ? match[1] : null;
  } catch (e) { return null; }
}

// Content and byline nodes: { name, attributes: { value }, children }.
function timesNodeText(node) {
  if (!node) return '';
  if (node.name === 'text') return (node.attributes && node.attributes.value) || '';
  return (node.children || []).map(timesNodeText).join('');
}

function timesNodeToHtml(node) {
  const name = node.name || '';

  // Image nodes have no text children and are skipped.
  const text = timesNodeText(node).trim();
  if (!text) return null;

  if (name.toLowerCase().includes('heading')) return `<h2>${escapeHtml(text)}</h2>`;
  if (name.toLowerCase().includes('quote')) return `<blockquote>${escapeHtml(text)}</blockquote>`;
  return `<p>${escapeHtml(text)}</p>`;
}

/**
 * Fetch a Times article through the app GraphQL API.
 * Paid articles return only the teaser, with a note at the end.
 * @returns {object|null} - { html, title, byline, textLength, isTeased } or null
 */
async function fetchTimesArticle(url) {
  const shortId = getTimesShortId(url);
  if (!shortId) return null;

  try {
    const resp = await axios.post(TIMES_GQL_ENDPOINT, {
      query: TIMES_QUERY,
      variables: { shortId },
    }, {
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
      timeout: 20000,
      validateStatus: s => s < 500,
    });

    const list = resp.data && resp.data.data && resp.data.data.articles && resp.data.data.articles.list;
    const article = Array.isArray(list) ? list[0] : null;
    if (!article || !Array.isArray(article.content)) {
      const err = resp.data && resp.data.errors && resp.data.errors[0];
      console.log(`[Times] App API ${resp.status} returned no article${err ? `: ${err.message}` : ''}`);
      return null;
    }

    const parts = article.content.map(timesNodeToHtml).filter(Boolean);
    if (!parts.length) {
      console.log('[Times] App API article has no text blocks');
      return null;
    }

    if (article.isTeased) {
      parts.push('<p class="paywall-note"><em>PressReleased is unable to reach the full article past this teaser. The Times sends the rest only to a logged-in subscriber.</em></p>');
    }

    const byline = (article.byline || []).map(timesNodeText).join('').trim();
    const built = buildApiArticlePage({
      title: article.headline || '',
      subtitle: article.standfirst || '',
      byline,
      parts,
    });
    console.log(`[Times] Extracted ${built.paragraphCount} blocks, ${built.textLength} chars via app API${article.isTeased ? ' (teaser only)' : ''}`);
    return { ...built, isTeased: Boolean(article.isTeased) };
  } catch (e) {
    console.log(`[Times] App API failed: ${e.message}`);
    return null;
  }
}

/* [ZeroLabs] 2026-11-23 1:11 PM - added: USA Today full text via Supabase EU edge relay (see also: handleProxyRequest) */
// USA Today paywalls US IPs to a 3-paragraph teaser, but serves the FULL article
// at eu.usatoday.com to EU IPs (a different, un-paywalled EU edition in plain <p>).
// A Supabase Edge Function on the "euro" project, pinned to an EU region with the
// x-region header, fetches eu.usatoday.com and returns the HTML. The relay only
// accepts usatoday URLs and needs the shared key, so it is not an open proxy.
// This is how unwall.app does it (verified from its own /fetch response, 2026-11-23).
//
// GANNETT_RELAY_KEY is the only secret and MUST come from the environment, because
// this repo is public. Without it, isGannett() returns false and the feature is off.
// The anon JWT is a public Supabase client key, safe to ship as a default.
// No secret key: PressReleased is public and self-hostable, so USA Today must work
// turnkey on every instance with no per-host setup. The relay is host-locked to
// usatoday.com, so an open default is not an open proxy. A heavy self-hoster who
// wants their own egress overrides GANNETT_RELAY_URL with their own relay.
const GANNETT_RELAY_URL = process.env.GANNETT_RELAY_URL ||
  'https://hresozhvbpwekjceidyw.supabase.co/functions/v1/gannett';
const GANNETT_RELAY_ANON = process.env.GANNETT_RELAY_ANON ||
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImhyZXNvemh2YnB3ZWtqY2VpZHl3Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTU0NTM1OTIsImV4cCI6MjExMTAyOTU5Mn0.hSz2j_dCub4u7hceo-vVP1M6bfwu6frUOWxSVh3YvM8';
const GANNETT_RELAY_REGION = process.env.GANNETT_RELAY_REGION || 'eu-west-1';

// Only usatoday.com is wired: it has the eu.usatoday.com full edition. Other Gannett
// local papers are not known to have an EU edition, so they are left on the normal path.
function isGannett(url) {
  try {
    const hostname = new URL(url).hostname.replace(/^www\./, '').toLowerCase();
    return hostname === 'usatoday.com' || hostname === 'eu.usatoday.com';
  } catch (e) { return false; }
}

/**
 * Fetch a USA Today article's full text through the Supabase EU relay.
 * @returns {object|null} - { html, status, finalUrl } or null
 */
async function fetchGannettViaRelay(url) {
  try {
    const resp = await axios.get(GANNETT_RELAY_URL, {
      params: { url },
      headers: { apikey: GANNETT_RELAY_ANON, 'x-region': GANNETT_RELAY_REGION },
      timeout: 25000,
      responseType: 'text',
      transformResponse: x => x, // keep the HTML as a raw string
      validateStatus: s => s < 500,
    });
    const html = typeof resp.data === 'string' ? resp.data : String(resp.data || '');
    // A JSON body means the relay refused (bad key, host not allowed, upstream error).
    if (resp.status >= 400 || html.trim().startsWith('{')) {
      console.log(`[Gannett] EU relay refused: ${resp.status} ${html.slice(0, 80)}`);
      return null;
    }
    let finalUrl = url;
    try {
      const u = new URL(url);
      u.hostname = 'eu.usatoday.com';
      finalUrl = u.toString();
    } catch (_) {}
    return { html, status: resp.status, finalUrl };
  } catch (e) {
    console.log(`[Gannett] EU relay error: ${e.message}`);
    return null;
  }
}

/* [ZeroLabs] 2026-10-15 4:20 PM - added: Reuters via Cloudflare WARP tunnel (see also: handleProxyRequest, .dockerignore) */
// Reuters is behind DataDome, which blocks datacenter and most home IPs on every route
// (article page, ?outputType=json, /pf/api/). It lets Cloudflare WARP's IPv4 addresses
// through. IPv6 WARP exits are still blocked, and the TLS fingerprint does not matter:
// plain curl over a WARP IPv4 exit gets the full article. Freedium does the same thing.
//
// The tunnel is wireproxy (userspace WireGuard -> local SOCKS5, no root or VPN
// install) with a free WARP profile from wgcf. It only runs for the length of one
// Reuters fetch. Without the files below, Reuters falls through to the normal path.
//
// SELF-HOSTING: TO ENABLE REUTERS (full guide in quickstart.md)
//   1. Download wgcf (github.com/ViRb3/wgcf/releases) for the machine you are on, then:
//        wgcf register --accept-tos
//        wgcf generate
//      This writes wgcf-profile.conf. The profile works on any OS, so you can make it
//      on your desktop and copy it to a server.
//   2. Download wireproxy (github.com/windtf/wireproxy/releases) for the machine that
//      runs PressReleased (Docker = linux_amd64 or linux_arm64).
//   3. Put three files in data/warp/ ($DATA_DIR/warp in Docker, /data/warp by default):
//        wireproxy (wireproxy.exe on Windows)
//        wgcf-profile.conf
//        wireproxy.conf, containing:
//          WGConfig = ./wgcf-profile.conf
//
//          [Socks5]
//          BindAddress = 127.0.0.1:25344
//   4. No restart needed: the files are checked on every Reuters request. A working
//      fetch logs "[Reuters] Extracted ... via WARP".
// data/ is gitignored and dockerignored because wgcf-profile.conf holds a WireGuard
// private key. Outbound UDP to engage.cloudflareclient.com:2408 must be allowed.
const fs = require('fs');
const net = require('net');
const dns = require('dns');

// Same data folder data-manager.js uses, so Docker installs can mount it via DATA_DIR.
const WARP_DIR = path.join(process.env.DATA_DIR || path.join(__dirname, 'data'), 'warp');
const WARP_SOCKS_HOST = '127.0.0.1';
const WARP_SOCKS_PORT = 25344;
const REUTERS_APP_UA = 'ReutersNews/7.42.0.1783014837 Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230901.001; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/120.0.0.0 Mobile Safari/537.36';

function isReuters(url) {
  try {
    const hostname = new URL(url).hostname.replace(/^www\./, '');
    return hostname === 'reuters.com';
  } catch (e) { return false; }
}

// Resolves once something accepts TCP connections on the port, or rejects at the deadline.
function waitForPort(host, port, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    const attempt = () => {
      const probe = net.connect({ host, port });
      probe.once('connect', () => {
        probe.destroy();
        resolve();
      });
      probe.once('error', () => {
        probe.destroy();
        if (Date.now() > deadline) {
          reject(new Error(`nothing listening on ${host}:${port}`));
          return;
        }
        setTimeout(attempt, 100);
      });
    };
    attempt();
  });
}

// Starts wireproxy, runs fn while the SOCKS port is up, then stops wireproxy.
// Returns null without running fn when the tunnel files are not installed.
async function withWarpTunnel(fn) {
  const binaryName = process.platform === 'win32' ? 'wireproxy.exe' : 'wireproxy';
  const binary = path.join(WARP_DIR, binaryName);
  const config = path.join(WARP_DIR, 'wireproxy.conf');
  if (!fs.existsSync(binary) || !fs.existsSync(config)) {
    console.log('[WARP] Tunnel files not installed in data/warp, skipping');
    return null;
  }

  // An FTP/SFTP upload often drops the execute bit; put it back.
  try {
    fs.chmodSync(binary, 0o755);
  } catch (e) {
    console.log(`[WARP] Could not mark wireproxy executable: ${e.message}`);
  }

  console.log('[WARP] Starting tunnel...');
  // stdio is ignored so wireproxy's debug logging can never fill a pipe and stall it.
  const tunnel = spawn(binary, ['-c', config], { cwd: WARP_DIR, stdio: 'ignore' });

  // A spawn failure (EACCES, wrong architecture) arrives as an 'error' event. Without
  // a listener it would crash the whole server, so turn it into a rejection instead.
  const spawnFailed = new Promise((_, reject) => {
    tunnel.once('error', err => reject(new Error(`wireproxy failed to start: ${err.message}`)));
  });
  spawnFailed.catch(() => {});

  try {
    await Promise.race([waitForPort(WARP_SOCKS_HOST, WARP_SOCKS_PORT, 5000), spawnFailed]);
    return await fn();
  } finally {
    tunnel.kill();
    console.log('[WARP] Tunnel stopped');
  }
}

// Collects exactly `count` bytes from a socket during the SOCKS handshake.
function readSocketBytes(socket, count) {
  return new Promise((resolve, reject) => {
    let buffer = Buffer.alloc(0);
    const onData = (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length >= count) {
        cleanup();
        resolve(buffer);
      }
    };
    const onError = (err) => {
      cleanup();
      reject(err);
    };
    const onClose = () => {
      cleanup();
      reject(new Error('SOCKS connection closed during handshake'));
    };
    const cleanup = () => {
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('close', onClose);
    };
    socket.on('data', onData);
    socket.once('error', onError);
    socket.once('close', onClose);
  });
}

// Opens a TLS connection to hostname:443 through the WARP SOCKS5 proxy, aimed at the
// host's IPv4 address. Passing an IP (not the name) is what forces the IPv4 exit:
// given a name, wireproxy resolves it itself and picks IPv6, which DataDome blocks.
async function openWarpTlsSocket(hostname) {
  const { address } = await dns.promises.lookup(hostname, { family: 4 });

  const socket = net.connect({ host: WARP_SOCKS_HOST, port: WARP_SOCKS_PORT });
  await new Promise((resolve, reject) => {
    socket.once('connect', resolve);
    socket.once('error', reject);
  });

  try {
    // Greeting: SOCKS version 5, one auth method offered, "no authentication".
    socket.write(Buffer.from([0x05, 0x01, 0x00]));
    const greeting = await readSocketBytes(socket, 2);
    if (greeting[0] !== 0x05 || greeting[1] !== 0x00) {
      throw new Error('SOCKS proxy refused the no-auth method');
    }

    // CONNECT request to an IPv4 address (type 0x01) on port 443.
    const ipBytes = address.split('.').map(Number);
    socket.write(Buffer.from([0x05, 0x01, 0x00, 0x01, ...ipBytes, 0x01, 0xbb]));
    // The reply for an IPv4 bound address is exactly 10 bytes.
    const reply = await readSocketBytes(socket, 10);
    if (reply[1] !== 0x00) {
      throw new Error(`SOCKS CONNECT failed with code ${reply[1]}`);
    }
  } catch (e) {
    socket.destroy();
    throw e;
  }

  console.log(`[WARP] SOCKS tunnel open to ${hostname} (${address})`);
  return tls.connect({ socket, servername: hostname, ALPNProtocols: ['http/1.1'] });
}

// One GET over an already-open TLS socket. https.request handles chunked bodies.
function warpHttpsGet(url, tlsSocket, headers) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const request = https.request({
      host: u.hostname,
      path: u.pathname + u.search,
      method: 'GET',
      headers: { ...headers, 'Accept-Encoding': 'gzip', 'Connection': 'close' },
      createConnection: () => tlsSocket,
      timeout: 30000,
    }, (response) => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => {
        let body = Buffer.concat(chunks);
        if (response.headers['content-encoding'] === 'gzip') {
          body = zlib.gunzipSync(body);
        }
        resolve({ status: response.statusCode, text: body.toString('utf-8') });
      });
      response.on('error', reject);
    });
    request.on('timeout', () => request.destroy(new Error('Reuters request timeout')));
    request.on('error', reject);
    request.end();
  });
}

// Reuters paragraphs carry inline <a> tags and HTML entities. Reduce them to plain
// text so escapeHtml can rebuild clean markup without double-escaping.
function reutersPlainText(html) {
  return String(html)
    .replace(/<[^>]+>/g, '')
    .replace(/&nbsp;/g, ' ')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&')
    .replace(/​/g, '')
    .trim();
}

function reutersElementToHtml(element) {
  const type = element.type;

  if (type === 'list') {
    const items = (element.items || []).map(item => reutersPlainText(item.content || '')).filter(Boolean);
    if (!items.length) return null;
    const listItems = items.map(text => `<li>${escapeHtml(text)}</li>`).join('');
    return `<ul>${listItems}</ul>`;
  }

  // Placeholders are ad and widget slots; images and videos carry no text.
  if (type !== 'paragraph' && type !== 'header' && type !== 'pullquote') return null;
  if (typeof element.content !== 'string') return null;

  const text = reutersPlainText(element.content);
  if (!text) return null;

  if (type === 'header') return `<h2>${escapeHtml(text)}</h2>`;
  if (type === 'pullquote') return `<blockquote>${escapeHtml(text)}</blockquote>`;
  return `<p>${escapeHtml(text)}</p>`;
}

/**
 * Fetch a Reuters article as JSON (?outputType=json) through the WARP tunnel.
 * @returns {object|null} - { html, title, byline, textLength } or null
 */
async function fetchReutersArticle(url) {
  let jsonUrl;
  try {
    const u = new URL(url);
    u.protocol = 'https:';
    u.hostname = 'www.reuters.com';
    u.hash = '';
    u.search = '?outputType=json';
    jsonUrl = u.toString();
  } catch (e) {
    return null;
  }

  try {
    return await withWarpTunnel(async () => {
      const tlsSocket = await openWarpTlsSocket('www.reuters.com');
      const response = await warpHttpsGet(jsonUrl, tlsSocket, {
        'User-Agent': REUTERS_APP_UA,
        'Accept': 'application/json',
      });
      if (response.status !== 200) {
        console.log(`[Reuters] JSON route returned ${response.status} through WARP`);
        return null;
      }

      const blocks = JSON.parse(response.text);
      const blockList = Array.isArray(blocks) ? blocks : [blocks];
      const detail = blockList.find(block => block && block.type === 'article_detail');
      const article = detail && detail.data && detail.data.article;
      if (!article || !Array.isArray(article.content_elements)) {
        console.log('[Reuters] JSON response had no article body');
        return null;
      }

      const parts = article.content_elements.map(reutersElementToHtml).filter(Boolean);
      const authors = (article.authors || []).map(author => author.name).filter(Boolean);
      const built = buildApiArticlePage({
        title: reutersPlainText(article.title || ''),
        subtitle: '',
        byline: authors.length ? `By ${authors.join(', ')}` : '',
        parts,
      });
      if (built) {
        console.log(`[Reuters] Extracted ${built.paragraphCount} blocks, ${built.textLength} chars via WARP`);
      } else {
        console.log('[Reuters] Article has no text blocks');
      }
      return built;
    });
  } catch (e) {
    console.log(`[Reuters] WARP fetch failed: ${e.message}`);
    return null;
  }
}

/* [ZeroLabs] 2026-11-25 12:56 PM - added: Reuters via MSN syndication (see also: public/app.js) */
// MSN republishes the Reuters wire and serves the full text from an open JSON API,
// with no DataDome in front of it. Bing News RSS finds the MSN copy from the words
// of the Reuters URL slug (the slug is the original headline). The MSN copy is the
// version MSN took in, so a story Reuters rewrote later can come back older.
// Bing needs setmkt=en-US: without it, a French server IP gets fr-fr results.
const MSN_DETAIL_API = 'https://assets.msn.com/content/view/v2/Detail/en-us/';
const BING_NEWS_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36';
const MSN_TITLE_MATCH_MIN = 0.6;

// "trumps-historic-meeting-with-xi-putin-headlines-asia-trip-2026-11-18" -> its words.
function reutersSlugWords(url) {
  let slug;
  try {
    const segments = new URL(url).pathname.split('/').filter(Boolean);
    slug = segments[segments.length - 1] || '';
  } catch (e) {
    return [];
  }
  slug = slug.replace(/-\d{4}-\d{2}-\d{2}$/, '');
  slug = slug.replace(/-id[A-Z0-9]{6,}$/i, '');
  return slug.split('-').filter(Boolean);
}

function headlineWords(text) {
  const withoutApostrophes = String(text).toLowerCase().replace(/['’]/g, '');
  return withoutApostrophes.split(/[^a-z0-9]+/).filter(Boolean);
}

// Share of the slug's words (3+ letters) that appear in the MSN headline.
function slugTitleMatch(slugWords, title) {
  const significant = slugWords.filter(word => word.length >= 3);
  if (!significant.length) return 0;

  const titleWords = new Set(headlineWords(title));
  const found = significant.filter(word => titleWords.has(word)).length;
  return found / significant.length;
}

/* [ZeroLabs] 2026-11-25 4:06 PM - added: Bing News market from the article's country TLD */
// A US-market search buries local coverage of a non-US story. The article's TLD
// picks the market so the same-country outlets rank. English markets only; others
// default to US, since the rest of the pipeline is English-centric.
const BING_MARKETS = {
  au: { mkt: 'en-AU', cc: 'AU' },
  uk: { mkt: 'en-GB', cc: 'GB' },
  ca: { mkt: 'en-CA', cc: 'CA' },
  nz: { mkt: 'en-NZ', cc: 'NZ' },
  ie: { mkt: 'en-IE', cc: 'IE' },
  in: { mkt: 'en-IN', cc: 'IN' },
  sg: { mkt: 'en-SG', cc: 'SG' },
};
const BING_MARKET_US = { mkt: 'en-US', cc: 'US' };

function bingMarketFor(url) {
  let host;
  try {
    host = new URL(url).hostname.toLowerCase();
  } catch (e) {
    return BING_MARKET_US;
  }
  // "co.uk" and "com.au" end in the country code; a bare ".uk"/".au" too.
  const tld = host.split('.').pop();
  if (tld === 'uk') return BING_MARKETS.uk;
  return BING_MARKETS[tld] || BING_MARKET_US;
}

/* [ZeroLabs] 2026-11-25 1:42 PM - edited: Bing News parsing shared by MSN search and other outlets */
/* [ZeroLabs] 2026-11-25 4:06 PM - edited: optional market (default US) */
// Bing News RSS results as { title, source, url, date }. Every query word must match,
// so long queries return nothing (Bing ignores OR in this feed).
async function searchBingNews(query, market = BING_MARKET_US) {
  const searchUrl = 'https://www.bing.com/news/search?q=' + encodeURIComponent(query) +
    `&format=rss&setmkt=${market.mkt}&setlang=${market.mkt}&cc=${market.cc}`;
  const response = await axios.get(searchUrl, {
    headers: { 'User-Agent': BING_NEWS_UA },
    timeout: 10000,
    responseType: 'text',
  });

  const results = [];
  const items = String(response.data).match(/<item>[\s\S]*?<\/item>/g) || [];
  for (const item of items) {
    const sourceMatch = item.match(/<News:Source>([\s\S]*?)<\/News:Source>/);
    const linkMatch = item.match(/<link>([\s\S]*?)<\/link>/);
    const titleMatch = item.match(/<title>([\s\S]*?)<\/title>/);
    const dateMatch = item.match(/<pubDate>([\s\S]*?)<\/pubDate>/);
    if (!sourceMatch || !linkMatch) continue;

    // The link is a Bing click-through; the publisher URL is its url= parameter.
    const clickUrl = linkMatch[1].replace(/&amp;/g, '&');
    let publisherUrl;
    try {
      publisherUrl = new URL(clickUrl).searchParams.get('url') || '';
    } catch (e) {
      continue;
    }
    if (!/^https?:\/\//.test(publisherUrl)) continue;

    results.push({
      title: titleMatch ? plainFromHtml(titleMatch[1]) : '',
      source: plainFromHtml(sourceMatch[1]),
      url: publisherUrl,
      date: dateMatch ? dateMatch[1].trim() : '',
    });
  }
  return results;
}

// MSN article ids of "<publisher> on MSN" results for a Bing News search.
// sourcePattern limits the publisher (Reuters); without it every MSN result counts.
async function findMsnIds(query, sourcePattern, market = BING_MARKET_US) {
  const results = await searchBingNews(query, market);

  const ids = [];
  for (const result of results) {
    if (!/ on MSN$/.test(result.source)) continue;
    if (sourcePattern && !sourcePattern.test(result.source)) continue;

    const idMatch = result.url.match(/^https?:\/\/(?:www\.)?msn\.com\/.*\/ar-([A-Za-z0-9]+)/);
    if (idMatch && !ids.includes(idMatch[1])) ids.push(idMatch[1]);
  }
  return ids;
}

/**
 * Fetch a Reuters article from MSN's syndicated copy.
 * @returns {object|null} - { html, title, byline, textLength } or null
 */
async function fetchReutersViaMsn(url) {
  const slugWords = reutersSlugWords(url);
  if (slugWords.length < 3) return null;

  try {
    const ids = await findMsnIds(slugWords.join(' '), /reuters/i, bingMarketFor(url));
    if (!ids.length) {
      console.log('[Reuters] No Reuters-on-MSN result on Bing News');
      return null;
    }

    // Check the first few candidates: the right one must be Reuters and match the slug.
    for (const id of ids.slice(0, 3)) {
      const article = await fetchMsnArticle(id);
      if (!article) continue;

      const providerName = (article.provider && article.provider.name) || '';
      if (!/reuters/i.test(providerName)) continue;

      const score = slugTitleMatch(slugWords, article.title || '');
      if (score < MSN_TITLE_MATCH_MIN) {
        console.log(`[Reuters] MSN ${id} skipped: title match ${score.toFixed(2)} "${article.title}"`);
        continue;
      }

      const built = msnArticleToPage(article);
      if (built) {
        console.log(`[Reuters] MSN ${id}: ${built.paragraphCount} paragraphs, ${built.textLength} chars, match ${score.toFixed(2)}`);
        return built;
      }
    }

    console.log('[Reuters] No matching Reuters article among the MSN results');
    return null;
  } catch (e) {
    console.log(`[Reuters] MSN fetch failed: ${e.message}`);
    return null;
  }
}

/* [ZeroLabs] 2026-11-25 1:12 PM - added: general MSN syndication fallback (see also: handleProxyRequest, public/app.js) */
// MSN also republishes paywalled papers in full (WSJ, Barron's, WaPo, Insider, LA Times,
// Fortune, Time, among 47 partners seen). For those, the MSN JSON carries sourceHref,
// the publisher's own URL, so a copy is accepted only on an exact URL match: a wrong
// article can never come back. Measured on 37 WSJ/Barron's articles: the slug search
// found 27, the headline search 28, the two together 29.
function plainFromHtml(html) {
  const numericDecoded = String(html)
    .replace(/&#x([0-9a-f]+);/gi, (match, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (match, dec) => String.fromCodePoint(Number(dec)));
  return reutersPlainText(numericDecoded).replace(/\s+/g, ' ').trim();
}

async function fetchMsnArticle(id) {
  try {
    const response = await axios.get(MSN_DETAIL_API + id, {
      headers: { 'User-Agent': BING_NEWS_UA, 'Accept': 'application/json' },
      timeout: 10000,
    });
    const article = response.data;
    if (!article || typeof article.body !== 'string') return null;
    return article;
  } catch (e) {
    console.log(`[MSN] Article ${id} failed: ${e.message}`);
    return null;
  }
}

// MSN body = <p> paragraphs and <img> placeholders (MSN image ids, no URL).
function msnArticleToPage(article) {
  // Some partners send "jsor@businessinsider.com (Jennifer Sor)": keep the name only.
  const authors = (article.authors || [])
    .map(author => author.name)
    .filter(Boolean)
    .map(name => {
      const emailForm = name.match(/^\S+@\S+\s+\((.+)\)$/);
      return emailForm ? emailForm[1] : name;
    });
  const byline = authors.length ? `By ${authors.join(', ')}` : '';

  const parts = [];
  const paragraphs = article.body.match(/<p[\s>][\s\S]*?<\/p>/g) || [];
  for (const paragraph of paragraphs) {
    const plain = plainFromHtml(paragraph);
    if (!plain) continue;
    // Wire copy repeats the byline as its first paragraph.
    if (byline && plain === byline) continue;
    // MSN partner sign-off, e.g. "be sure to follow Business Insider on MSN."
    if (/\bfollow .{1,60} on MSN\.?$/i.test(plain)) continue;
    parts.push(`<p>${escapeHtml(plain)}</p>`);
  }

  return buildApiArticlePage({ title: article.title || '', subtitle: '', byline, parts });
}

// Host + path, lowercased, no trailing slash: "wsj.com/world/europe/inside-...-4ec51b82".
function msnUrlKey(url) {
  try {
    const parsed = new URL(url);
    const host = parsed.hostname.replace(/^www\./, '');
    const path = parsed.pathname.replace(/\/+$/, '');
    return (host + path).toLowerCase();
  } catch (e) {
    return '';
  }
}

/* [ZeroLabs] 2026-11-25 2:43 PM - edited: pick the slug segment, not just the last one */
// News Corp AU URLs end in an id (/news-story/7091eda5...), so the last segment gave
// a hex id instead of the headline words and both the MSN and outlet searches had
// nothing to search with. The slug is the segment with the most words; on a tie the
// later segment wins. Dow Jones ids, dates and file endings are removed first.
function slugSegmentWords(segment) {
  let slug = segment;
  slug = slug.replace(/\.(html?|php|aspx?)$/i, '');
  slug = slug.replace(/-[0-9a-f]{8}$/i, '');
  slug = slug.replace(/-\d{4}-\d{2}-\d{2}$/, '');
  const words = slug.split(/[-_]+/).filter(Boolean);
  return words.filter(word => !/^\d+$/.test(word));
}

function articleSlugWords(url) {
  let segments;
  try {
    segments = new URL(url).pathname.split('/').filter(Boolean);
  } catch (e) {
    return [];
  }

  let best = [];
  for (const segment of segments) {
    const words = slugSegmentWords(segment);
    if (words.length >= best.length) best = words;
  }
  return best;
}

/* [ZeroLabs] 2026-11-25 2:43 PM - added: shared unwrap of News Corp subscribe redirects (see also: handleProxyRequest) */
// "/subscribe/news/1/?...&dest=<article>" carries the real article in dest=.
function unwrapSubscribeUrl(url) {
  try {
    const parsed = new URL(url);
    const dest = parsed.searchParams.get('dest');
    if (dest && /\/(subscribe|subscription)\//.test(parsed.pathname)) return dest;
  } catch (e) {
    // Not a URL: leave it for the caller to reject.
  }
  return url;
}

// og:title (or <title>) of a fetched page, without a short " - Site" / " | Site" ending.
function pageHeadline(html) {
  if (!html || typeof html !== 'string') return '';

  const ogMatch =
    html.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']+)["']/i) ||
    html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+property=["']og:title["']/i);
  let headline = ogMatch ? ogMatch[1] : extractTitle(html);
  headline = plainFromHtml(headline);

  const suffixMatch = headline.match(/^(.{20,}?)\s+[-|–—]\s+([^-|–—]{1,30})$/);
  if (suffixMatch) headline = suffixMatch[1];
  if (headline === 'Untitled') return '';
  return headline;
}

/**
 * Find the publisher's own article in MSN's syndicated copies.
 * @param {string} url - the requested article
 * @param {string} [html] - the publisher page we already fetched (for its headline)
 * @returns {object|null} - { html, title, byline, textLength } or null
 */
async function fetchViaMsnSyndication(url, html) {
  // Reuters copies have no sourceHref; fetchReutersViaMsn already handled Reuters.
  if (isReuters(url)) return null;

  const target = msnUrlKey(url);
  if (!target) return null;

  const queries = [];
  const slugWords = articleSlugWords(url);
  if (slugWords.length >= 3) queries.push(slugWords.join(' '));
  const headline = pageHeadline(html);
  if (headline.split(/\s+/).length >= 4 && !queries.includes(headline)) queries.push(headline);
  if (!queries.length) return null;

  const market = bingMarketFor(url);
  const checked = new Set();
  for (const query of queries) {
    let ids;
    try {
      ids = await findMsnIds(query, undefined, market);
    } catch (e) {
      console.log(`[MSN] Bing News search failed: ${e.message}`);
      continue;
    }

    for (const id of ids.slice(0, 4)) {
      if (checked.has(id)) continue;
      checked.add(id);

      const article = await fetchMsnArticle(id);
      if (!article) continue;
      if (msnUrlKey(article.sourceHref || '') !== target) continue;

      const built = msnArticleToPage(article);
      if (built) {
        console.log(`[MSN] ${id} matches ${target}: ${built.paragraphCount} paragraphs, ${built.textLength} chars`);
        return built;
      }
    }
  }

  console.log(`[MSN] No syndicated copy of ${target} (${queries.length} searches, ${checked.size} candidates)`);
  return null;
}

function msnFallbackResponse(page, url, mode) {
  const content = mode === 'reader'
    ? extractReaderContent(page.html, url)
    : { html: page.html, title: page.title };
  return {
    ...content,
    title: page.title,
    url,
    source: 'direct',
    fetchMethod: 'msn-syndication'
  };
}

/* [ZeroLabs] 2026-11-25 1:42 PM - added: other outlets with the same story (see also: /api/other-outlets, public/app.js) */
// Offered to the user, never loaded on its own, when no path reaches the article.
// Bing needs every word to match, so the search starts with the slug's strong words
// (weak headline words like "bracing" or "options" removed) and drops the last word
// until at least 3 results share 2+ keywords. Tested 2026-11-25 on five articles,
// including a WSJ piece with no MSN copy: each found coverage of the same story.
const OUTLET_STOP_WORDS = new Set(('a an the and or but of for to in on at by with from into over under ' +
  'after before about as is are was were be been being it its this that these those here there what why ' +
  'how who when where which will would could should can may might has have had do does did not no new ' +
  'says said say amid via vs').split(' '));
const OUTLET_WEAK_WORDS = new Set(('bracing braces options option heres whats latest update updates live ' +
  'analysis opinion exclusive explainer report reports looks look sees see faces face plans plan gets get ' +
  'takes take makes make wants want set sets moves move').split(' '));
const OUTLET_MAX_KEYWORDS = 6;
const OUTLET_MIN_KEYWORDS = 3;
const OUTLET_MIN_RESULTS = 3;
const OUTLET_MAX_RESULTS = 6;
// The top result is flagged "very likely the same story" when its headline holds
// at least this share of the article's keywords (measured at 0.8 across test stories).
const OUTLET_TOP_MATCH_RATIO = 0.8;

function stemWord(word) {
  return word.replace(/s$/, '');
}

function outletKeywords(url) {
  const strong = articleSlugWords(url)
    .map(word => word.toLowerCase())
    .filter(word => word.length >= 3)
    .filter(word => !OUTLET_STOP_WORDS.has(word))
    .filter(word => !OUTLET_WEAK_WORDS.has(word));
  return strong.slice(0, OUTLET_MAX_KEYWORDS);
}

// Results from other sites that share at least 2 keywords, most shared first.
function relevantOutlets(results, keywords, requestedHost) {
  const stems = keywords.map(stemWord);
  const scored = [];
  for (const result of results) {
    let host;
    try {
      host = new URL(result.url).hostname.replace(/^www\./, '');
    } catch (e) {
      continue;
    }
    if (host === requestedHost || host.endsWith('.' + requestedHost)) continue;

    const titleStems = new Set(headlineWords(result.title).map(stemWord));
    const shared = stems.filter(stem => titleStems.has(stem)).length;
    // ratio = share of the article's keywords present in the outlet's headline.
    const ratio = stems.length ? shared / stems.length : 0;
    if (shared >= 2) scored.push({ ...result, shared, ratio });
  }
  scored.sort((a, b) => b.shared - a.shared);
  return scored;
}

async function findOtherOutlets(requestedUrl) {
  /* [ZeroLabs] 2026-11-25 2:43 PM - added: search with the article inside a subscribe redirect */
  const url = unwrapSubscribeUrl(requestedUrl);
  let requestedHost;
  try {
    requestedHost = new URL(url).hostname.replace(/^www\./, '');
  } catch (e) {
    return { query: '', outlets: [] };
  }

  /* [ZeroLabs] 2026-11-25 4:06 PM - added: market from the article's TLD */
  const market = bingMarketFor(url);
  const keywords = outletKeywords(url);
  for (let count = keywords.length; count >= OUTLET_MIN_KEYWORDS; count--) {
    const used = keywords.slice(0, count);
    const query = used.join(' ');

    let results;
    try {
      results = await searchBingNews(query, market);
    } catch (e) {
      console.log(`[Outlets] Bing News search failed: ${e.message}`);
      return { query, outlets: [] };
    }

    const relevant = relevantOutlets(results, used, requestedHost);
    if (relevant.length >= OUTLET_MIN_RESULTS) {
      // One row per outlet: the best-matching report from each.
      const seenSources = new Set();
      const outlets = [];
      for (const item of relevant) {
        if (seenSources.has(item.source)) continue;
        seenSources.add(item.source);
        outlets.push({ title: item.title, source: item.source, url: item.url, date: item.date, ratio: item.ratio });
        if (outlets.length >= OUTLET_MAX_RESULTS) break;
      }

      /* [ZeroLabs] 2026-11-25 4:06 PM - added: flag the top result when it is very likely the same story */
      // The best result leads the list already (sorted by shared keywords). When its
      // headline carries almost all of the article's keywords, it is very likely the
      // same story (often a wire pickup), so the client features it with a badge.
      if (outlets.length && outlets[0].ratio >= OUTLET_TOP_MATCH_RATIO) {
        outlets[0].topMatch = true;
      }

      console.log(`[Outlets] "${query}": ${outlets.length} outlets for ${requestedHost}${outlets[0] && outlets[0].topMatch ? ' (top match flagged)' : ''}`);
      return { query, outlets };
    }
  }

  console.log(`[Outlets] No other outlets found for ${url}`);
  return { query: keywords.join(' '), outlets: [] };
}

/* [ZeroLabs] 2026-11-25 1:42 PM - added: read msn.com articles through MSN's JSON API */
// Many other-outlet results are "<publisher> on MSN" pages; msn.com renders them with
// JavaScript, so the page HTML holds no text. The JSON API has the full body.
function getMsnArticleId(url) {
  try {
    const parsed = new URL(url);
    const host = parsed.hostname.replace(/^www\./, '');
    if (host !== 'msn.com') return null;
    const idMatch = parsed.pathname.match(/\/ar-([A-Za-z0-9]+)/);
    return idMatch ? idMatch[1] : null;
  } catch (e) {
    return null;
  }
}

/* [ZeroLabs] 2026-08-21 7:58 PM - added: WSJ encrypted-body decryption */
// WSJ ships paid article bodies as ciphertext in pageProps.encryptedDataHash and decrypts
// them in the browser. With the documentKey wsj_fetch.py obtains, we can do the same:
//   AES-256-CTR (key=documentKey, counter=iv) -> base64 -> LZW -> JSON body blocks
// The LZW below is a port of WSJ's own bundle module 47338 export L, verified to produce
// byte-identical output to theirs. Stock lz-string cannot decompress this.
const WSJ_B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const WSJ_B64_INDEX = {};
WSJ_B64_ALPHABET.split('').forEach((c, i) => { WSJ_B64_INDEX[c] = i; });

function wsjLzDecompress(input) {
  if (typeof input !== 'string') return null;
  if (input.length === 0) return '';

  let bitsLeft = 0, buf = '', pos = 0, avail = 6;
  const pad = input.match(/=+/);
  const src = pad ? input.slice(0, pad.index) : input;
  if (src.length % 4 !== 0 && !pad) throw new Error('Invalid base64 input.');
  bitsLeft = 6 * src.length; buf = src;

  const pop = (n) => {
    if (bitsLeft <= 0) return null;
    let out = 0, cur = WSJ_B64_INDEX[buf.charAt(pos)];
    if (typeof cur !== 'number') throw new Error('Invalid base64 symbol.');
    n = Math.min(n, bitsLeft);
    bitsLeft -= n;
    while (n > 0) {
      if (n >= avail) {
        n -= avail;
        out |= (cur & ((1 << avail) - 1)) << n;
        if (pos < buf.length - 1) { avail = 6; pos += 1; cur = WSJ_B64_INDEX[buf.charAt(pos)]; }
      } else {
        out |= (cur & ((1 << avail) - 1)) >> (avail - n);
        avail -= n;
        break;
      }
    }
    return out;
  };

  const chr = String.fromCharCode;
  const dict = [];
  let width = 2, next = 2, limit = 3, pending = true;
  let prev = pop(width) === 1 ? chr(pop(7)) : chr(pop(16));
  let out = prev;

  for (;;) {
    if (pending) { dict[++next] = prev; pending = false; }
    if (next >= limit) { width += 1; limit = 2 ** width - 1; }
    const token = pop(width);
    if (token === 0 || token === null) break;

    let entry;
    if (token === 1) { entry = chr(pop(7)); pending = true; }
    else if (token === 2) { entry = chr(pop(16)); pending = true; }
    else { entry = dict[token] ? dict[token] : prev + prev.charAt(0); }

    dict[++next] = prev + entry.charAt(0);
    out += entry;
    prev = entry;
  }
  return out;
}

/**
 * Decrypt WSJ's encryptedDataHash into article body blocks.
 * @returns {object[]|null} body blocks, or null if anything is missing/wrong
 */
function decryptWsjBody(encryptedDataHash, documentKey) {
  if (!documentKey || !encryptedDataHash?.content || !encryptedDataHash?.iv) return null;
  try {
    const crypto = require('crypto');
    const decipher = crypto.createDecipheriv(
      'aes-256-ctr',
      Buffer.from(documentKey, 'base64'),
      Buffer.from(encryptedDataHash.iv, 'base64')
    );
    const plain = Buffer.concat([
      decipher.update(Buffer.from(encryptedDataHash.content, 'base64')),
      decipher.final()
    ]);
    const json = wsjLzDecompress(plain.toString('base64'));
    if (!json) return null;
    const blocks = JSON.parse(json);
    return Array.isArray(blocks) ? blocks : null;
  } catch (e) {
    console.log(`[WSJ] Decryption failed: ${e.message}`);
    return null;
  }
}

// Site-specific bypass configurations
const SITE_CONFIGS = {
  'nytimes.com': {
    userAgent: 'Mozilla/5.0 (compatible; Google-InspectionTool/1.0)',
    referer: 'https://www.google.com/'
  },
  /* [ZeroLabs] 2026-08-21 7:27 PM - edited: drudge referer per BPC rule; cookie now wired */
  'wsj.com': {
    // BPC's rule is referer_custom = drudgereport. WSJ grants a non-subscriber a real
    // documentKey under that referer, which decrypts the full body; a Google referer
    // only ever yields the 2-paragraph teaser. wsj_fetch.py tries drudge then falls
    // back to google, since DataDome 401s drudge-referred requests with no cookie.
    referer: 'https://www.drudgereport.com/',
    // Required for the drudge unlock: DataDome 401s drudge-referred requests without it.
    // Paste as 'datadome=<value>' from DevTools -> Storage -> Cookies on wsj.com.
    cookie: '',
  },
  'bloomberg.com': {
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0',
    referer: 'https://www.google.com/'
  },
  'washingtonpost.com': {
    userAgent: 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
    referer: 'https://www.google.com/',
    useRawTLS: true,  // WaPo's Akamai CDN blocks HTTP libraries but accepts raw TLS sockets
    googleIP: true    // Add X-Forwarded-For with Google IP
  },
};

/* [ZeroLabs] 2026-08-21 6:01 PM - added: response cap raised, was hardcoded 1000000 */
// The original 1MB cap existed to stop 2MB+ Scribd/Substack/Patreon pages from
// reaching html-processor. All three are now refused by BLOCKED_DOMAINS before
// any fetch, so the cap only caught ordinary heavy news pages (wired.com is
// 1.37MB). With the no-DOM JSON-LD path and the JSDOM guards, a 1.37MB page now
// costs a flat +28MB, so the cap can come up. Override per deploy if needed.
const MAX_RESPONSE_CHARS = Number(process.env.MAX_RESPONSE_CHARS) || 3000000;

// Archive service domains (all point to same backend)
const ARCHIVE_DOMAINS = ['archive.ph', 'archive.is', 'archive.fo', 'archive.li', 'archive.vn', 'archive.md']; // archive.today omitted — redirects to archive.ph

// Pre-seeded cookies for JS-only cookie walls (cannot be obtained via HTTP headers)
// Australia News Corp: uses custom CBD (Cookie Bypass Detection) system
// cbd value is a 6-bit string set by JS after checking ads/cookies; server gates content on its presence
const PRESEED_COOKIES = {
  // Australia News Corp: CBD = Cookie Bypass Detection (client-side check)
  // n_regis = registration/fingerprint cookie set by server on first visit
  'heraldsun.com.au':        'cbd=111111; n_regis=123456789',
  'adelaidenow.com.au':      'cbd=111111; n_regis=123456789',
  'cairnspost.com.au':       'cbd=111111; n_regis=123456789',
  'codesports.com.au':       'cbd=111111; n_regis=123456789',
  'couriermail.com.au':      'cbd=111111; n_regis=123456789',
  'dailytelegraph.com.au':   'cbd=111111; n_regis=123456789',
  'geelongadvertiser.com.au':'cbd=111111; n_regis=123456789',
  'goldcoastbulletin.com.au':'cbd=111111; n_regis=123456789',
  'theaustralian.com.au':    'cbd=111111; n_regis=123456789',
  'thechronicle.com.au':     'cbd=111111; n_regis=123456789',
  'themercury.com.au':       'cbd=111111; n_regis=123456789',
  'townsvillebulletin.com.au':'cbd=111111; n_regis=123456789',
  'weeklytimesnow.com.au':   'cbd=111111; n_regis=123456789',
};

function getPreseedCookies(url) {
  try {
    const hostname = new URL(url).hostname.replace('www.', '');
    return PRESEED_COOKIES[hostname] || null;
  } catch (e) {
    return null;
  }
}

// Sites that require archive fallback (paywall can't be bypassed directly)
// These sites have "(fetch from archive.is)" in BPC extension or use ld_json_url
const ARCHIVE_REQUIRED_SITES = [
  'welt.de',           // Die Welt
  'zeit.de',           // Die Zeit
  'next.ink',          // Next.ink - uses ld_json_url (not implemented server-side)
  // Add more sites here as needed
];

/**
 * Check if a URL requires archive fallback
 */
function requiresArchive(url) {
  try {
    const hostname = new URL(url).hostname.replace('www.', '');
    return ARCHIVE_REQUIRED_SITES.some(site =>
      hostname === site || hostname.endsWith('.' + site)
    );
  } catch (e) {
    return false;
  }
}

/**
 * Fetch article from archive.is/archive.ph
 * First checks for existing snapshot, creates one if not found
 * @param {string} url - Original article URL
 * @returns {object|null} - { html, title, source } or null
 */
/* [ZeroLabs] 2026-11-25 1:22 PM - added: skip window after an archive timeout */
// From AlwaysData, archive.ph timed out on all 979 checks of 2026-11-24/25, so every
// failed article waited 15 s for nothing. After a network failure the archive step is
// skipped for 30 minutes; the first request after that tries once more, and any HTTP
// answer from archive.ph ends the window. Instances that reach archive.ph never open it.
const ARCHIVE_SKIP_MS = 30 * 60 * 1000;
let archiveSkipUntil = 0;

async function fetchFromArchive(url) {
  const cleanUrl = url.split(/[#?]/)[0]; // Remove hash and query params

  if (Date.now() < archiveSkipUntil) {
    const minutesLeft = Math.ceil((archiveSkipUntil - Date.now()) / 60000);
    console.log(`[Archive] Skipped: archive.ph unreachable, next try in ${minutesLeft} min`);
    return null;
  }

  // Try each archive domain
  for (const domain of ARCHIVE_DOMAINS) {
    try {
      console.log(`[Archive] Checking ${domain} for: ${cleanUrl}`);

      // First, try direct access (archive.is expects unencoded URL)
      const checkUrl = `https://${domain}/${cleanUrl}`;

      const ipCheckUrl = checkUrl.replace(`https://${domain}/`, `https://${ARCHIVE_IP}/`);
      const response = await archiveAxios.get(ipCheckUrl, {
        maxRedirects: 5,
        headers: {
          'Host': domain,
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
          'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.5'
        },
        validateStatus: (status) => status < 500
      });
      /* [ZeroLabs] 2026-11-25 1:22 PM - added: an HTTP answer closes the skip window */
      archiveSkipUntil = 0;

      // Check if we got an archived page (not the submission form)
      if (response.status === 200 && response.data) {
        const html = response.data;
        console.log(`[Archive] ${domain} returned ${html.length} chars, status ${response.status}`);

        /* [ZeroLabs] 2026-10-13 9:05 PM - added: stop search pages passing as snapshots */
        // archive.ph's "No results" page also has id="CONTENT", so the snapshot marker
        // check below accepted it and served the search page as a ~50-word article.
        // Every ARCHIVE_DOMAINS mirror is the same backend, so the other mirrors would
        // say the same thing: give up here.
        if (/id="CONTENT"[^>]*>\s*No results/.test(html)) {
          console.log(`[Archive] ${domain} has no snapshot of this URL`);
          return null;
        }

        // Check if this is a search results page (multiple snapshots)
        const isSearchPage = html.includes('search results') || (html.includes('Oldest') && html.includes('Newest'));
        if (isSearchPage) {
          console.log(`[Archive] Got search results page, looking for snapshot links...`);
          // Extract first snapshot link
          const snapshotMatch = html.match(/href=["'](https?:\/\/archive\.[a-z]+\/(?:\d{14}\/[^\s"']+|[a-zA-Z0-9]{5}))["']/);
          if (snapshotMatch) {
            const snapshotUrl = snapshotMatch[1].replace(/^https?:\/\/archive\.[a-z]+\//, `https://${domain}/`);
            console.log(`[Archive] Found snapshot: ${snapshotUrl}`);

            const ipSnapshotUrl = snapshotUrl.replace(`https://${domain}/`, `https://${ARCHIVE_IP}/`);
            const snapshotResponse = await archiveAxios.get(ipSnapshotUrl, {
              headers: {
                'Host': domain,
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
              }
            });

            if (snapshotResponse.status === 200) {
              const extracted = extractArchiveContent(snapshotResponse.data, url);
              if (extracted) {
                return { ...extracted, source: `archive-${domain}` };
              }
            }
          }
          /* [ZeroLabs] 2026-10-13 9:05 PM - added: search page never falls through */
          // The search page has id="CONTENT" too, so falling through would serve the
          // list of snapshots as the article.
          console.log(`[Archive] ${domain} search page gave no usable snapshot`);
          continue;
        }

        // Check if this is an archived page (has the article content)
        // Archive pages have specific markers
        if (html.includes('ARCHIVED') || html.includes('id="CONTENT"') || html.includes('id="HEADER"')) {
          console.log(`[Archive] Found existing snapshot on ${domain}`);
          const extracted = extractArchiveContent(html, url);
          if (extracted) {
            return { ...extracted, source: `archive-${domain}` };
          }
        }

        // If it's the submission form, we need to create the archive
        if (html.includes('name="url"') && (html.includes('submiturl') || html.includes('Save the page'))) {
          console.log(`[Archive] No existing snapshot, attempting to create one on ${domain}...`);
          const created = await createArchiveSnapshot(domain, cleanUrl);
          if (created) {
            return { ...created, source: `archive-${domain}-new` };
          }
        }

        // Log what we got if nothing matched
        console.log(`[Archive] ${domain} - page type not recognized`);
      } else {
        console.log(`[Archive] ${domain} returned status ${response.status}`);
      }
    } catch (e) {
      console.log(`[Archive] ${domain} failed: ${e.message}`);
      /* [ZeroLabs] 2026-11-19 9:15 PM - added: stop at the first network failure */
      // Every mirror connects to the same ARCHIVE_IP, so if one cannot be reached,
      // none can. Trying all six cost 6 x 15s = 90s per failed article, and with
      // MAX_CONCURRENT = 1 every queued request waited for it (seen 2026-11-19 on a
      // Reuters fetch). An HTTP error answer (e.g. 429) still moves on to the next mirror.
      const isNetworkFailure = !e.response;
      if (isNetworkFailure) {
        /* [ZeroLabs] 2026-11-25 1:22 PM - edited: also open the 30-minute skip window */
        archiveSkipUntil = Date.now() + ARCHIVE_SKIP_MS;
        console.log('[Archive] Archive IP unreachable, skipping the other mirrors and the archive step for 30 min');
        return null;
      }
      continue; // Try next domain
    }
  }

  return null;
}

/**
 * Create a new archive snapshot by submitting URL to archive.is
 * @param {string} domain - Archive domain to use
 * @param {string} url - URL to archive
 * @returns {object|null} - { html, title } or null
 */
async function createArchiveSnapshot(domain, url) {
  try {
    console.log(`[Archive] Submitting ${url} to ${domain}...`);

    // Submit the URL to archive
    const submitResponse = await archiveAxios.post(`https://${ARCHIVE_IP}/submit/`,
      `url=${encodeURIComponent(url)}&anyway=1`,
      {
        timeout: 60000,
        maxRedirects: 10,
        headers: {
          'Host': domain,
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
          'Content-Type': 'application/x-www-form-urlencoded',
          'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Origin': `https://${domain}`,
          'Referer': `https://${domain}/`
        },
        validateStatus: (status) => status < 500
      }
    );

    // The response should be the archived page or a redirect to it
    if (submitResponse.status === 200 && submitResponse.data) {
      const html = submitResponse.data;

      // Check if we got the archived content
      if (html.includes('ARCHIVED') || html.includes('id="CONTENT"')) {
        console.log(`[Archive] Successfully created snapshot on ${domain}`);
        return extractArchiveContent(html, url);
      }

      // Check for "please wait" page - archive is being created
      if (html.includes('Saving page') || html.includes('please wait')) {
        console.log(`[Archive] Archive creation in progress, waiting...`);
        // Wait and retry
        await new Promise(resolve => setTimeout(resolve, 5000));

        // Try to fetch the completed archive
        const retryResponse = await archiveAxios.get(`https://${ARCHIVE_IP}/newest/${encodeURIComponent(url)}`, {
          headers: {
            'Host': domain,
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
          }
        });

        if (retryResponse.status === 200) {
          return extractArchiveContent(retryResponse.data, url);
        }
      }
    }

    // Check for redirect to archived URL
    if (submitResponse.headers.location) {
      const archiveUrl = submitResponse.headers.location;
      console.log(`[Archive] Redirected to: ${archiveUrl}`);

      const archiveDomain = new URL(archiveUrl).hostname;
      const ipArchiveUrl = archiveUrl.replace(`https://${archiveDomain}/`, `https://${ARCHIVE_IP}/`);
      const archiveResponse = await archiveAxios.get(ipArchiveUrl, {
        headers: {
          'Host': archiveDomain,
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
        }
      });

      if (archiveResponse.status === 200) {
        return extractArchiveContent(archiveResponse.data, url);
      }
    }
  } catch (e) {
    console.error(`[Archive] Failed to create snapshot: ${e.message}`);
  }

  return null;
}

/**
 * Extract article content from archive.is page HTML
 * Archive pages wrap original content in a specific structure
 * @param {string} html - Archive page HTML
 * @param {string} originalUrl - Original article URL
 * @returns {object|null} - { html, title } or null
 */
const ARCHIVE_SIZE_LIMIT = 500000; // 500KB — JSDOM on larger pages risks OOM on shared hosting

function extractArchiveContent(html, originalUrl) {
  if (html.length > ARCHIVE_SIZE_LIMIT) {
    console.log(`[Archive] Skipping JSDOM parse — response too large (${html.length} chars)`);
    return null;
  }
  /* [ZeroLabs] 2026-08-21 5:45 PM - edited: release JSDOM window after use */
  let dom;
  try {
    dom = new JSDOM(html);
    const document = dom.window.document;

    // Remove archive.is UI elements first
    document.querySelectorAll('#HEADER, #FOOTER, #NAVBAR, .archive-notice, script, noscript, [id*="wm-"], .wm-ipp').forEach(el => el.remove());

    // Archive.is wraps content in div#CONTENT or similar
    // Try multiple selectors in order of specificity
    const contentSelectors = [
      '#CONTENT',
      '.CONTENT',
      '[id*="CONTENT"]',
      // Site-specific selectors
      '.post-content',
      '.article-content',
      '.entry-content',
      '.article-body',
      '[itemprop="articleBody"]',
      // Generic article containers
      'article',
      'main',
      // Broader fallbacks
      '.content',
      '#content',
      '[role="main"]',
      '.post',
      '.article'
    ];

    let contentDiv = null;
    let bestContent = null;
    let bestLength = 0;

    // Find the best content container (one with most text)
    for (const selector of contentSelectors) {
      const el = document.querySelector(selector);
      if (el) {
        const textLen = el.textContent?.replace(/\s+/g, ' ').trim().length || 0;
        console.log(`[Archive] Selector "${selector}" found with ${textLen} chars`);
        if (textLen > bestLength) {
          bestLength = textLen;
          bestContent = el;
        }
      }
    }

    contentDiv = bestContent;

    if (!contentDiv || bestLength < 200) {
      // If content is too short, try body minus obvious non-content
      console.log('[Archive] Content too short, trying body fallback');
      const body = document.querySelector('body');
      if (body) {
        // Remove obvious non-content elements
        body.querySelectorAll('header, footer, nav, aside, .sidebar, .comments, .related, .ad, .advertisement').forEach(el => el.remove());
        contentDiv = body;
      }
    }

    if (!contentDiv) {
      console.log('[Archive] Could not find content container');
      return null;
    }

    // Get title
    let title = document.querySelector('title')?.textContent?.trim() || '';
    // Clean up archive title format (often has " - Archive" suffix)
    title = title.replace(/\s*[-|]\s*Archive.*$/i, '').trim();

    // Also try h1 for title if title is empty or generic
    if (!title || title.length < 10) {
      const h1 = document.querySelector('h1');
      if (h1) title = h1.textContent?.trim() || title;
    }

    // Remove styles that might break display
    contentDiv.querySelectorAll('style').forEach(el => el.remove());

    // Remove text nodes that contain only a CSS percentage (e.g. "10%", "20%") —
    // these are keyframe animation selectors from <style> blocks that archive.ph
    // renders as visible text nodes inside the content area.
    contentDiv.querySelectorAll('*').forEach(el => {
      for (const node of Array.from(el.childNodes)) {
        if (node.nodeType === 3 && /^\s*\d+%\s*$/.test(node.textContent)) {
          node.parentNode.removeChild(node);
        }
      }
    });

    // Fix archive.is-style links that would break when loaded from localhost
    // Archive.is rewrites links to formats like:
    // - href="/https://example.com/page"
    // - href="/?url=https://example.com/page"
    // - href="/o/https://example.com/page"
    contentDiv.querySelectorAll('a[href]').forEach(link => {
      const href = link.getAttribute('href');
      if (href) {
        // Match archive-style URL patterns and extract the original URL
        const patterns = [
          /^\/?(?:o\/)?(\bhttps?:\/\/.+)$/i,  // /https://... or /o/https://...
          /^\/?\?url=(.+)$/i,                   // /?url=https://...
        ];

        for (const pattern of patterns) {
          const match = href.match(pattern);
          if (match) {
            let originalUrl = match[1];
            try { originalUrl = decodeURIComponent(originalUrl); } catch (_) {}
            link.setAttribute('href', originalUrl);
            break;
          }
        }

        // Strip archive.ph links — if the link has meaningful text keep it unlinked,
        // otherwise remove the element entirely (scroll-position anchors like "–" or "-")
        if (/^https?:\/\/archive\./i.test(href)) {
          if (link.textContent.trim().length > 2) {
            link.removeAttribute('href');
          } else {
            link.remove();
          }
          return;
        }

        // Remove any remaining relative links that would resolve to localhost
        if (href.startsWith('/') && !href.startsWith('//')) {
          link.removeAttribute('href');
          link.style.cursor = 'default';
          link.style.textDecoration = 'none';
        }
      }
    });

    // Get the cleaned content
    let content = contentDiv.innerHTML;

    // Build clean HTML with base target to prevent links loading in iframe
    const cleanHtml = `
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <base target="_blank">
  <title>${title}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 800px; margin: 0 auto; padding: 20px; line-height: 1.6; }
    img { max-width: 100%; height: auto; }
  </style>
</head>
<body>
  ${content}
</body>
</html>`;

    const textLength = content.replace(/<[^>]+>/g, '').trim().length;
    console.log(`[Archive] Extracted ${textLength} chars of content`);

    // If content is too short, it's probably not the full article
    if (textLength < 300) {
      console.log('[Archive] Extracted content too short, may be incomplete');
      // Still return it but mark as potentially incomplete
      return {
        html: cleanHtml,
        title: title,
        textLength: textLength,
        incomplete: true
      };
    }

    return {
      html: cleanHtml,
      title: title,
      textLength: textLength
    };
  } catch (e) {
    console.error('[Archive] Content extraction failed:', e.message);
    return null;
  } finally {
    if (dom) { try { dom.window.close(); } catch (e) {} }
  }
}

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

/**
 * Get site-specific config for a URL
 */
function getSiteConfig(url) {
  try {
    const hostname = new URL(url).hostname.replace('www.', '');
    for (const [domain, config] of Object.entries(SITE_CONFIGS)) {
      if (hostname === domain || hostname.endsWith('.' + domain)) {
        return config;
      }
    }
  } catch (e) {}
  return null;
}

/**
 * Decompress response body (gzip, brotli, or deflate)
 */
function decompressBody(buffer, contentEncoding) {
  try {
    if (contentEncoding?.includes('br')) {
      return zlib.brotliDecompressSync(Buffer.from(buffer)).toString('utf-8');
    } else if (contentEncoding?.includes('gzip')) {
      return zlib.gunzipSync(Buffer.from(buffer)).toString('utf-8');
    } else if (contentEncoding?.includes('deflate')) {
      return zlib.inflateSync(Buffer.from(buffer)).toString('utf-8');
    }
  } catch (e) {
    // Try all decompression methods
    try {
      return zlib.brotliDecompressSync(Buffer.from(buffer)).toString('utf-8');
    } catch (e1) {
      try {
        return zlib.gunzipSync(Buffer.from(buffer)).toString('utf-8');
      } catch (e2) {
        try {
          return zlib.inflateSync(Buffer.from(buffer)).toString('utf-8');
        } catch (e3) {}
      }
    }
  }
  return Buffer.from(buffer).toString('utf-8');
}

/**
 * Check if an HTML response is a cookie wall (JS-gated cookie challenge page)
 */
function isCookieWall(html) {
  if (!html) return false;
  return (html.includes('No Cookies') && html.includes('nocookies')) ||
         html.includes('cookie-wall') ||
         html.includes('cookiewall') ||
         html.includes('enable cookies') ||
         (/<title[^>]*>No Cookies/i.test(html));
}

/**
 * Parse Set-Cookie headers from a CycleTLS response into a Cookie header string
 */
function parseCookieJar(headers) {
  const raw = headers['Set-Cookie'] || headers['set-cookie'] || [];
  const list = Array.isArray(raw) ? raw : (raw ? [raw] : []);
  return list.map(c => c.split(';')[0]).filter(Boolean).join('; ');
}

/**
 * Perform one CycleTLS or axios request, returning { html, status, fetchMethod, cookieJar }
 */
async function doFetch(url, userAgent, requestHeaders, ja3) {
  if (cycleTLSReady && cycleTLS) {
    try {
      const response = await cycleTLS(url, {
        body: '',
        ja3: ja3,
        userAgent: userAgent,
        headers: requestHeaders
      }, 'get');

      let html;
      if (Buffer.isBuffer(response.data)) {
        const contentEncoding = response.headers['Content-Encoding']?.[0] ||
                                response.headers['content-encoding']?.[0] || '';
        if (contentEncoding === 'br') {
          html = zlib.brotliDecompressSync(response.data).toString('utf-8');
        } else if (contentEncoding === 'gzip') {
          html = zlib.gunzipSync(response.data).toString('utf-8');
        } else if (contentEncoding === 'deflate') {
          html = zlib.inflateSync(response.data).toString('utf-8');
        } else {
          html = response.data.toString('utf-8');
        }
      } else if (response.body) {
        html = response.body;
      } else {
        html = '';
      }

      const isBlocked = (html.length < 1000 && (html.includes('captcha') || html.includes('robot'))) ||
                        (response.status === 401 && html.includes('DataDome')) ||
                        (response.status === 403 && html.includes('unusual activity'));

      if (isBlocked) {
        throw new Error('Bot detection triggered');
      }

      if (html.length > MAX_RESPONSE_CHARS) {
        console.log(`[Fetch] Response too large (${html.length} chars), skipping`);
        return { html: '', status: 413, fetchMethod: 'cycletls', cookieJar: {}, finalUrl: response.finalUrl || url };
      }

      const cookieJar = parseCookieJar(response.headers);
      return { html, status: response.status, fetchMethod: 'cycletls', cookieJar, finalUrl: response.finalUrl || url };
    } catch (cycleError) {
      console.log(`[Fetch] CycleTLS failed: ${cycleError.message}, falling back to axios`);
    }
  } else {
    console.log(`[Fetch] CycleTLS not ready, using axios`);
  }

  // Fallback to axios
  const response = await axios.get(url, {
    headers: { ...requestHeaders, 'User-Agent': userAgent },
    timeout: 30000,
    maxRedirects: 5,
    validateStatus: status => status < 500,
    decompress: true
  });

  const setCookies = response.headers['set-cookie'] || [];
  const cookieJar = (Array.isArray(setCookies) ? setCookies : [setCookies])
    .map(c => c.split(';')[0]).filter(Boolean).join('; ');

  return { html: response.data, status: response.status, fetchMethod: 'axios', cookieJar };
}

/**
 * Fetch a URL using CycleTLS with TLS fingerprint spoofing
 * Falls back to axios if CycleTLS is unavailable
 * Handles cookie walls via pre-seeded cookies and cookie jar retry
 * @param {string} url - URL to fetch
 * @returns {Promise<{html: string, status: number, fetchMethod: string}>}
 */
async function fetchWithBpcRules(url) {
  const rule = bpcRules.getRule(url);
  const bpcHeaders = bpcRules.getHeaders(url);
  const siteConfig = getSiteConfig(url);

  console.log(`[Fetch] URL: ${url}`);
  if (rule) console.log(`[Fetch] BPC rule: ${rule.name || rule.domain}`);
  if (siteConfig) console.log(`[Fetch] Site config applied`);

  // Use raw TLS for sites that fingerprint HTTP libraries (e.g., WaPo/Akamai)
  if (siteConfig?.useRawTLS) {
    console.log(`[Fetch] Using raw TLS socket for this site`);
    try {
      return await fetchWithRawTLS(url, siteConfig);
    } catch (rawError) {
      console.log(`[Fetch] Raw TLS failed: ${rawError.message}, falling back to CycleTLS`);
    }
  }

  // Build headers - site config takes precedence over BPC rules
  const userAgent = siteConfig?.userAgent || bpcHeaders['User-Agent'] ||
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36';
  const referer = siteConfig?.referer || bpcHeaders['Referer'] || 'https://www.google.com/';
  const ja3 = siteConfig?.ja3 === 'chrome' ? CHROME_JA3 : FIREFOX_JA3;

  const requestHeaders = {
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.5',
    'Accept-Encoding': 'gzip, deflate, br',
    'Referer': referer,
    'Upgrade-Insecure-Requests': '1',
  };

  // Add Google IP header for sites that verify crawler IP
  if (siteConfig?.googleIP) {
    requestHeaders['X-Forwarded-For'] = '66.249.66.1';
    console.log(`[Fetch] Adding Google IP header`);
  }

  // Add pre-seeded cookies for JS-only cookie walls
  const preseed = getPreseedCookies(url);
  if (preseed) {
    requestHeaders['Cookie'] = preseed;
    console.log(`[Fetch] Pre-seeding cookies: ${preseed}`);
  }

  console.log(`[Fetch] UA: ${userAgent.substring(0, 60)}...`);

  try {
    const result = await doFetch(url, userAgent, requestHeaders, ja3);
    console.log(`[Fetch] ${result.fetchMethod} success: ${result.status}, ${result.html.length} chars`);

    // Cookie wall detected — retry with cookies collected from the response
    if (isCookieWall(result.html) && result.cookieJar) {
      console.log(`[Fetch] Cookie wall detected, retrying with jar: ${result.cookieJar}`);
      const retryHeaders = { ...requestHeaders, 'Cookie': [preseed, result.cookieJar].filter(Boolean).join('; ') };
      const retry = await doFetch(url, userAgent, retryHeaders, ja3);
      console.log(`[Fetch] Cookie jar retry: ${retry.status}, ${retry.html.length} chars`);
      if (retry.html.length === result.html.length) {
        console.log(`[Fetch] Cookie jar retry unchanged, skipping`);
        return { html: result.html, status: result.status, fetchMethod: result.fetchMethod };
      }
      return { html: retry.html, status: retry.status, fetchMethod: retry.fetchMethod };
    }

    return { html: result.html, status: result.status, fetchMethod: result.fetchMethod, finalUrl: result.finalUrl };
  } catch (error) {
    console.error(`[Fetch] Error: ${error.message}`);
    throw error;
  }
}

// Concurrency limiter
let activeRequests = 0;
const MAX_CONCURRENT = 1;
const requestQueue = [];

/* [ZeroLabs] 2026-08-21 5:52 PM - added: graceful drain before memory restart */
// AlwaysData's free tier caps the account at 256MB and kills a process that
// crosses it, so the RSS guard restarts us first. Exiting on a bare timer used
// to destroy every queued request (clients saw a connection reset). Instead we
// stop dispatching, answer anything still queued with a retryable 503, let the
// in-flight request finish, then exit.
// 230 leaves ~26MB of headroom under AlwaysData's 256MB account cap. Docker and
// other targets have their own ceilings, so allow an override rather than
// baking one number in for every deploy.
const RSS_RESTART_MB = Number(process.env.RSS_RESTART_MB) || 230;
const DRAIN_TIMEOUT_MS = 20000;
let drainingForRestart = false;

function beginDrainAndRestart(rssMb) {
  if (drainingForRestart) return;
  drainingForRestart = true;
  console.log(`[Server] RSS ${rssMb}MB exceeds ${RSS_RESTART_MB}MB, draining before restart...`);

  let shed = 0;
  while (requestQueue.length > 0) {
    const pending = requestQueue.shift();
    if (typeof pending.shed === 'function') { pending.shed(); shed++; }
  }
  if (shed) console.log(`[Server] Shed ${shed} queued request(s) with 503`);

  const startedAt = Date.now();
  const waitForIdle = setInterval(() => {
    const timedOut = Date.now() - startedAt > DRAIN_TIMEOUT_MS;
    if (activeRequests === 0 || timedOut) {
      clearInterval(waitForIdle);
      console.log(timedOut
        ? '[Server] Drain timed out with a request in flight, restarting anyway'
        : '[Server] Drain complete, restarting');
      process.exit(1);
    }
  }, 100);
}

function sendRestarting(res) {
  if (res.headersSent) return;
  res.set('Retry-After', '5');
  res.status(503).json({
    error: 'PressReleased is restarting to free memory. Retry in a few seconds.',
    restarting: true,
    retryAfter: 5
  });
}

/* [ZeroLabs] 2026-11-19 9:15 PM - edited: hard time limit per queued request */
// With MAX_CONCURRENT = 1, one request that never settles froze the whole queue
// (seen in production: 1 active + 5 waiting, unchanged for minutes). After
// REQUEST_HARD_LIMIT_MS the slot is released and the client gets a 504. The hung
// work may still run in the background, but it no longer blocks anyone.
const REQUEST_HARD_LIMIT_MS = 120000;

function processQueue() {
  if (drainingForRestart) return;
  while (activeRequests < MAX_CONCURRENT && requestQueue.length > 0) {
    const next = requestQueue.shift();
    activeRequests++;

    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      clearTimeout(hardLimitTimer);
      activeRequests--;
      processQueue();
    };

    const hardLimitTimer = setTimeout(() => {
      console.log(`[Queue] Request passed ${REQUEST_HARD_LIMIT_MS / 1000}s, releasing its slot`);
      if (typeof next.timedOut === 'function') next.timedOut();
      release();
    }, REQUEST_HARD_LIMIT_MS);

    next().finally(release);
  }
}

/**
 * Main proxy endpoint
 */
/* [ZeroLabs] 2026-11-19 9:15 PM - edited: report the caller's own place in the queue */
// The client showed the total queue length as "requests ahead of you", which also
// counted its own request and every request behind it. With ?id=<queueId> (the
// X-PR-Queue-Id header the client sends with /api/proxy), "ahead" is the real count.
app.get('/api/queue-status', (req, res) => {
  const status = { active: activeRequests, queued: requestQueue.length };

  const queueId = req.query.id;
  if (queueId) {
    const index = requestQueue.findIndex(handler => handler.queueId === queueId);
    // -1 means it is running now, or it has not reached the server yet.
    status.ahead = index;
  }
  res.json(status);
});

/* [ZeroLabs] 2026-07-11 11:54 AM - added: AlwaysData global relay fallback */
const ALWAYSDATA_FALLBACK_URL = 'https://pressreleased.alwaysdata.net';

// Relay a failed fetch to the AlwaysData deployment (clean egress IP).
// Returns the parsed article JSON, or null if the relay also fails.
async function fetchFromAlwaysData(url, mode, autoArchive) {
  try {
    const resp = await axios.post(`${ALWAYSDATA_FALLBACK_URL}/api/proxy`,
      { url, mode, autoArchive },
      {
        headers: { 'Content-Type': 'application/json', 'X-PR-Relay': '1' },
        timeout: 60000,
        validateStatus: () => true,
      });
    if (resp.status === 200 && resp.data && resp.data.html) return resp.data;
    console.log(`[API] AlwaysData fallback returned ${resp.status}`);
  } catch (e) {
    console.log(`[API] AlwaysData fallback error: ${e.message}`);
  }
  return null;
}

// Try the AlwaysData relay and send its result. Returns true if it responded.
// isRelay guards against loops if this same code ever runs on AlwaysData.
/* [ZeroLabs] 2026-08-21 7:46 PM - edited: never relay to ourselves */
// When this code runs ON the fallback host, ALWAYSDATA_FALLBACK_URL points at us. A normal
// user request carries no X-PR-Relay header, so the loop guard misses it and we POST to
// ourselves — that request then queues behind the one already running (MAX_CONCURRENT=1)
// and both sit until the 60s timeout. Compare the Host header and skip.
function isSelfHost(req) {
  try {
    const host = (req.headers.host || '').toLowerCase().split(':')[0];
    return !!host && host === new URL(ALWAYSDATA_FALLBACK_URL).hostname.toLowerCase();
  } catch (e) { return false; }
}

async function tryAlwaysDataFallback(res, url, mode, autoArchive, isRelay) {
  if (isRelay) return false;
  console.log(`[API] Local fetch failed, relaying to AlwaysData fallback...`);
  const relayed = await fetchFromAlwaysData(url, mode, autoArchive);
  if (relayed && relayed.html && !res.headersSent) {
    res.json({ ...relayed, viaFallback: 'alwaysdata' });
    return true;
  }
  return false;
}

/* [ZeroLabs] 2026-11-25 1:54 PM - added: per-IP rate limit, public AlwaysData site only */
// Scripted clients sent about half of all /api/proxy requests on 2026-11-24/25 (one
// IP: 30 per 10 min, ~470 a day) and, with MAX_CONCURRENT = 1, held real users in the
// queue. The busiest of 634 browser users peaked at 10 per 10 min and 31 per day.
// Applies only when the Host is pressreleased.alwaysdata.net (isSelfHost), so a
// self-hosted Docker instance never limits its own users. Relays from self-hosted
// instances (X-PR-Relay: 1) get RATE_RELAY_FACTOR times the limits. Counters are
// saved to the data folder so the daily limit survives the scheduled restarts.
const RATE_SHORT_WINDOW_MS = 10 * 60 * 1000;
const RATE_SHORT_LIMIT = 15;
const RATE_DAY_WINDOW_MS = 24 * 60 * 60 * 1000;
const RATE_DAY_LIMIT = 60;
const RATE_RELAY_FACTOR = 4;
const RATE_SAVE_INTERVAL_MS = 30 * 1000;
const RATE_FILE = path.join(process.env.DATA_DIR || path.join(__dirname, 'data'), 'ratelimit.json');

let rateHits = null; // Map of IP -> request timestamps (ms); loaded on first use
let rateDirty = false;
let rateWarnedNoIp = false;

function loadRateHits() {
  rateHits = new Map();
  try {
    const saved = JSON.parse(fs.readFileSync(RATE_FILE, 'utf8'));
    const cutoff = Date.now() - RATE_DAY_WINDOW_MS;
    for (const [ip, times] of Object.entries(saved)) {
      if (!Array.isArray(times)) continue;
      const recent = times.filter(time => typeof time === 'number' && time > cutoff);
      if (recent.length) rateHits.set(ip, recent);
    }
    console.log(`[RateLimit] Loaded counters for ${rateHits.size} IPs`);
  } catch (e) {
    // No file yet (first run) or an unreadable file: start empty.
  }

  const saveTimer = setInterval(saveRateHits, RATE_SAVE_INTERVAL_MS);
  saveTimer.unref();
}

function saveRateHits() {
  if (!rateHits || !rateDirty) return;
  const cutoff = Date.now() - RATE_DAY_WINDOW_MS;
  const out = {};
  for (const [ip, times] of rateHits) {
    const recent = times.filter(time => time > cutoff);
    if (recent.length) {
      out[ip] = recent;
    } else {
      rateHits.delete(ip);
    }
  }
  try {
    fs.mkdirSync(path.dirname(RATE_FILE), { recursive: true });
    fs.writeFileSync(RATE_FILE, JSON.stringify(out));
    rateDirty = false;
  } catch (e) {
    console.log(`[RateLimit] Could not save counters: ${e.message}`);
  }
}

function isPrivateIp(ip) {
  return /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|::1$|fc|fd|fe80:|::ffff:(10|127|192\.168)\.)/i.test(ip);
}

// The caller's public IP behind AlwaysData's proxy: the rightmost public entry of
// X-Forwarded-For (the proxy appends it, so a client cannot fake it), then X-Real-IP.
// Returns null when only private addresses are seen; the limit then does not apply.
function clientIp(req) {
  const forwarded = String(req.headers['x-forwarded-for'] || '')
    .split(',')
    .map(part => part.trim())
    .filter(Boolean);
  for (let i = forwarded.length - 1; i >= 0; i--) {
    if (!isPrivateIp(forwarded[i])) return forwarded[i];
  }

  const realIp = String(req.headers['x-real-ip'] || '').trim();
  if (realIp && !isPrivateIp(realIp)) return realIp;

  const socketIp = String((req.socket && req.socket.remoteAddress) || '');
  if (socketIp && !isPrivateIp(socketIp)) return socketIp;
  return null;
}

// Returns null when the request may go ahead, or the seconds until it may.
function rateLimitWait(req) {
  if (!isSelfHost(req)) return null;

  const ip = clientIp(req);
  if (!ip) {
    if (!rateWarnedNoIp) {
      rateWarnedNoIp = true;
      console.log('[RateLimit] No public client IP in the request headers; limit not applied');
    }
    return null;
  }

  if (!rateHits) loadRateHits();

  const factor = req.headers['x-pr-relay'] === '1' ? RATE_RELAY_FACTOR : 1;
  const shortLimit = RATE_SHORT_LIMIT * factor;
  const dayLimit = RATE_DAY_LIMIT * factor;

  const now = Date.now();
  const times = (rateHits.get(ip) || []).filter(time => time > now - RATE_DAY_WINDOW_MS);
  const shortTimes = times.filter(time => time > now - RATE_SHORT_WINDOW_MS);

  // When over a limit, the wait ends as soon as the oldest counted request ages out.
  if (shortTimes.length >= shortLimit) {
    const oldest = shortTimes[shortTimes.length - shortLimit];
    return Math.ceil((oldest + RATE_SHORT_WINDOW_MS - now) / 1000);
  }
  if (times.length >= dayLimit) {
    const oldest = times[times.length - dayLimit];
    return Math.ceil((oldest + RATE_DAY_WINDOW_MS - now) / 1000);
  }

  times.push(now);
  rateHits.set(ip, times);
  rateDirty = true;
  return null;
}

function sendRateLimited(res, waitSeconds) {
  const minutes = Math.max(1, Math.ceil(waitSeconds / 60));
  const wait = minutes >= 120
    ? `${Math.ceil(minutes / 60)} hours`
    : `${minutes} minute${minutes === 1 ? '' : 's'}`;
  res.set('Retry-After', String(waitSeconds));
  res.status(429).json({
    error: `Request limit reached. PressReleased allows ${RATE_SHORT_LIMIT} articles per 10 minutes and ${RATE_DAY_LIMIT} per day. Try again in ${wait}.`,
    rateLimited: true,
    retryAfter: waitSeconds
  });
}

/* [ZeroLabs] 2026-08-21 5:52 PM - edited: refuse new work while draining */
/* [ZeroLabs] 2026-11-25 1:54 PM - edited: rate limit before queueing (see also: rateLimitWait) */
app.post('/api/proxy', (req, res) => {
  if (drainingForRestart) return sendRestarting(res);

  const waitSeconds = rateLimitWait(req);
  if (waitSeconds !== null) {
    console.log(`[RateLimit] ${clientIp(req)} limited for ${waitSeconds}s`);
    return sendRateLimited(res, waitSeconds);
  }

  const handler = () => new Promise(resolve => {
    handleProxyRequest(req, res).finally(resolve);
  });
  // Called if the drain sheds this request before it ever started.
  handler.shed = () => sendRestarting(res);

  /* [ZeroLabs] 2026-11-19 9:15 PM - added: queue id and hard-limit reply */
  handler.queueId = String(req.get('X-PR-Queue-Id') || '').slice(0, 64) || null;
  handler.timedOut = () => {
    if (res.headersSent) return;
    res.status(504).json({ error: 'The article fetch took too long and was stopped. Try again.' });
  };

  requestQueue.push(handler);
  processQueue();
});

async function handleProxyRequest(req, res) {
  let { url, mode = 'standard', autoArchive = true } = req.body;
  /* [ZeroLabs] 2026-07-11 11:54 AM - added: relay loop guard */
  /* [ZeroLabs] 2026-08-21 7:46 PM - edited: treat self-host as a relay so we never loop */
  const isRelay = req.headers['x-pr-relay'] === '1' || isSelfHost(req);

  if (!url) {
    return res.status(400).json({ error: 'URL is required' });
  }

  // Block sites with server-side paywalls that cannot be bypassed
  const BLOCKED_DOMAINS = [
    'scribd.com',
    'openai.com',
    'twitter.com',
    'x.com',
    'facebook.com',
    'instagram.com',
    'tiktok.com',
    'youtube.com',
    'reddit.com',
    'linkedin.com',
    'pinterest.com',
    'snapchat.com',
    'threads.net',
    'wikipedia.org',
    'amazon.com',
    'ebay.com',
    'google.com',
    'bing.com',
    'github.com',
    'netflix.com',
    'spotify.com',
    'patreon.com',
    'substack.com',
    'yahoo.com',
    'thefp.com',
    'bowtiedbull.io',
    'news24.com',
    'medium.com',
    'hbr.org',
    'apple.com',
    'microsoft.com',
    'whatsapp.com',
    'telegram.org',
    'discord.com',
    'twitch.tv',
    'tumblr.com',
    'quora.com',
    'stackoverflow.com',
    'imdb.com',
    'yelp.com',
    'tripadvisor.com',
    'airbnb.com',
    'booking.com',
    'onlyfans.com',
    'pornhub.com',
    'xvideos.com',
    'xhamster.com',
    'xnxx.com',
    'redtube.com',
    'youporn.com',
    'brazzers.com',
    'fansly.com'
  ];
  try {
    const hostname = new URL(url).hostname.replace(/^www\./, '');
    if (BLOCKED_DOMAINS.some(d => hostname === d || hostname.endsWith('.' + d))) {
      return res.status(451).json({ error: 'PressReleased was unable to retrieve an article from the link provided. This site doesn\'t contain any articles or has a server-side paywall that cannot be bypassed.' });
    }
  } catch (_) {}

  try {
    // Unwrap NC AU / News Corp subscribe redirect URLs — extract the real article from dest=
    /* [ZeroLabs] 2026-11-25 2:43 PM - edited: uses the shared unwrapSubscribeUrl */
    const resolvedUrl = unwrapSubscribeUrl(url);
    if (resolvedUrl !== url) {
      console.log(`[API] Unwrapped subscribe redirect → ${resolvedUrl}`);
    }
    url = resolvedUrl;

    // Auto-switch to reader mode for blog-style URLs on known sites where standard mode fails.
    // WaPo's old /blogs/ WordPress paths (pre-CMS migration) don't process cleanly in standard mode.
    // Add other domains here if the same issue appears elsewhere.
    if (mode !== 'reader') {
      try {
        const parsedForBlog = new URL(url);
        const hostnameForBlog = parsedForBlog.hostname.replace('www.', '');
        const BLOG_PATH_SITES = ['washingtonpost.com'];
        if (BLOG_PATH_SITES.includes(hostnameForBlog) && /\/blogs?\//.test(parsedForBlog.pathname)) {
          mode = 'reader';
          console.log(`[API] Auto-switched to reader mode for blog URL: ${url}`);
        }
      } catch (_) {}

      /* [ZeroLabs] 2026-11-23 1:11 PM - added: USA Today EU edition only renders cleanly in reader mode */
      // The eu.usatoday.com edition needs Gannett's own CSS/JS (which we do not
      // proxy), so standard mode leaks page chrome. Reader extraction is clean.
      if (isGannett(url)) {
        mode = 'reader';
        console.log('[API] Auto-switched to reader mode for USA Today');
      }
    }

    console.log(`[API] /api/proxy - URL: ${url}, Mode: ${mode}, AutoArchive: ${autoArchive}`);

    let html, status, fetchMethod;
    let source = 'direct';
    /* [ZeroLabs] 2026-08-21 7:58 PM - added: WSJ AES key for this request, if granted */
    let wsjDocumentKey = null;

    // Check if this site requires archive fallback (can't bypass directly)
    if (requiresArchive(url)) {
      console.log(`[API] Site requires archive fallback, fetching from archive...`);
      const archiveResult = await fetchFromArchive(url);
      if (archiveResult) {
        console.log(`[API] Archive success: ${archiveResult.textLength || 'unknown'} chars, source: ${archiveResult.source}${archiveResult.incomplete ? ' (incomplete)' : ''}`);
        // Return archive content directly - it's already clean HTML
        return res.json({
          html: archiveResult.html,
          title: archiveResult.title,
          url: url,
          source: archiveResult.source,
          fetchMethod: 'archive',
          incomplete: archiveResult.incomplete,
          textLength: archiveResult.textLength
        });
      }
      console.log(`[API] Archive fetch failed, trying direct fetch anyway...`);
    }

    /* [ZeroLabs] 2026-11-25 1:42 PM - added: msn.com articles served from MSN's JSON API */
    const msnArticleId = getMsnArticleId(url);
    if (msnArticleId) {
      const article = await fetchMsnArticle(msnArticleId);
      const page = article ? msnArticleToPage(article) : null;
      if (page) {
        return res.json({
          ...(mode === 'reader' ? extractReaderContent(page.html, url) : { html: page.html, title: page.title }),
          title: page.title,
          url,
          source: 'direct',
          fetchMethod: 'msn-api'
        });
      }
      console.log('[API] MSN JSON API failed, falling back to standard fetch...');
    }

    // Fetch with BPC rules (NC AU uses dedicated fetcher with %2F path encoding)
    let finalUrl;
    /* [ZeroLabs] 2026-08-21 6:18 PM - added: NYT served from its own GraphQL API */
    if (isNytimes(url)) {
      const nyt = await fetchNytArticle(url);
      if (nyt) {
        return res.json({
          ...(mode === 'reader' ? extractReaderContent(nyt.html, url) : { html: nyt.html, title: nyt.title }),
          title: nyt.title,
          url,
          source: 'direct',
          fetchMethod: 'nyt-graphql'
        });
      }
      console.log('[API] NYT GraphQL failed, falling back to standard fetch...');
    }
    /* [ZeroLabs] 2026-10-13 9:05 PM - added: Economist and FT served from their app APIs */
    if (isEconomist(url)) {
      const economist = await fetchEconomistArticle(url);
      if (economist) {
        return res.json({
          ...(mode === 'reader' ? extractReaderContent(economist.html, url) : { html: economist.html, title: economist.title }),
          title: economist.title,
          url,
          source: 'direct',
          fetchMethod: 'economist-app-api'
        });
      }
      console.log('[API] Economist app API failed, falling back to standard fetch...');
    }
    if (getFtArticleUuid(url)) {
      const ft = await fetchFtArticle(url);
      if (ft) {
        return res.json({
          ...(mode === 'reader' ? extractReaderContent(ft.html, url) : { html: ft.html, title: ft.title }),
          title: ft.title,
          url,
          source: 'direct',
          fetchMethod: 'ft-app-api'
        });
      }
      console.log('[API] FT app API failed, falling back to standard fetch...');
    }
    /* [ZeroLabs] 2026-11-17 8:13 PM - added: The Times served from its app API (teaser only for paid articles) */
    if (getTimesShortId(url)) {
      const times = await fetchTimesArticle(url);
      if (times) {
        return res.json({
          ...(mode === 'reader' ? extractReaderContent(times.html, url) : { html: times.html, title: times.title }),
          title: times.title,
          url,
          source: 'direct',
          fetchMethod: 'times-app-api',
          incomplete: times.isTeased
        });
      }
      console.log('[API] Times app API failed, falling back to standard fetch...');
    }
    /* [ZeroLabs] 2026-11-25 12:56 PM - added: Reuters via MSN before the WARP tunnel */
    // DataDome now blocks the WARP exit, so WARP only adds delay; MSN goes first.
    if (isReuters(url)) {
      const msn = await fetchReutersViaMsn(url);
      if (msn) {
        return res.json({
          ...(mode === 'reader' ? extractReaderContent(msn.html, url) : { html: msn.html, title: msn.title }),
          title: msn.title,
          url,
          source: 'direct',
          fetchMethod: 'reuters-msn'
        });
      }
      console.log('[API] Reuters MSN fetch failed, trying the WARP tunnel...');
    }
    /* [ZeroLabs] 2026-10-15 4:20 PM - added: Reuters served through the WARP tunnel */
    if (isReuters(url)) {
      const reuters = await fetchReutersArticle(url);
      if (reuters) {
        return res.json({
          ...(mode === 'reader' ? extractReaderContent(reuters.html, url) : { html: reuters.html, title: reuters.title }),
          title: reuters.title,
          url,
          source: 'direct',
          fetchMethod: 'reuters-warp'
        });
      }
      console.log('[API] Reuters WARP fetch failed, falling back to standard fetch...');
    }
    /* [ZeroLabs] 2026-11-23 1:11 PM - added: USA Today fetched through the Supabase EU relay */
    // Runs before the normal dispatch. On success it fills html/finalUrl so the EU
    // edition flows through the standard processing pipeline below; on failure it
    // falls through to the normal fetch (which will usually get the teaser or 402).
    if (isGannett(url)) {
      const relay = await fetchGannettViaRelay(url);
      if (relay && relay.html) {
        html = relay.html;
        status = relay.status;
        fetchMethod = 'gannett-eu-relay';
        finalUrl = relay.finalUrl;
        console.log(`[Gannett] EU relay OK: ${status}, ${html.length} chars`);
      } else {
        console.log('[API] Gannett EU relay failed, falling back to standard fetch...');
      }
    }

    if (finalUrl) {
      // Already fetched above (Gannett EU relay); skip the normal dispatch.
    } else if (getPreseedCookies(url)) {
      // NC AU: use tlsclientwrapper with encoded path to bypass Zephr paywall matching
      startTlsClient();
      try {
        const ncResult = await fetchNewsCorpAu(url);
        html = ncResult.html;
        status = ncResult.status;
        fetchMethod = 'tlsclient';
        finalUrl = ncResult.finalUrl;
      } finally {
        await stopTlsClient();
      }
    } else if (isDataDomeSite(url)) {
      // DataDome-protected: use curl_cffi (HTTP/2 frame fingerprinting bypass)
      /* [ZeroLabs] 2026-08-21 7:27 PM - edited: feed the site's cookie to the fetcher */
      const ddResult = await fetchWithCurlCffi(url, getSiteConfig(url)?.cookie || undefined);
      if (ddResult.referer) console.log(`[API] curl_cffi used referer: ${ddResult.referer}`);
      wsjDocumentKey = ddResult.documentKey || null;
      if (wsjDocumentKey) console.log('[API] WSJ documentKey obtained, body is decryptable');
      html = ddResult.html;
      status = ddResult.status;
      fetchMethod = 'curl_cffi';
      finalUrl = ddResult.finalUrl;

      // curl_cffi blocked (datacenter IP) — try Googlebot UA as fallback
      // News sites serve full content to Googlebot for SEO indexing
      if (status >= 400) {
        try {
          console.log(`[API] curl_cffi returned ${status}, trying Googlebot UA fallback...`);
          const gbResp = await axios.get(url, {
            headers: {
              'User-Agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
              'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
              'Accept-Language': 'en-US,en;q=0.5',
            },
            timeout: 20000,
            maxRedirects: 5,
          });
          if (gbResp.status < 400 && gbResp.data && gbResp.data.length > 1000) {
            console.log(`[API] Googlebot UA success: ${gbResp.status}, ${gbResp.data.length} chars`);
            html = gbResp.data;
            status = gbResp.status;
            fetchMethod = 'googlebot-ua';
            finalUrl = gbResp.request?.res?.responseUrl || url;
          }
        } catch (e) {
          console.log(`[API] Googlebot UA fallback failed: ${e.message}`);
        }
      }
    } else {
      await withCycleTLS(async () => {
        const result = await fetchWithBpcRules(url);
        html = result.html;
        status = result.status;
        fetchMethod = result.fetchMethod;
        finalUrl = result.finalUrl;
      });
    }

    if (status === 413) {
      /* [ZeroLabs] 2026-07-11 11:54 AM - added: relay before 413 give-up */
      if (await tryAlwaysDataFallback(res, url, mode, autoArchive, isRelay)) return;
      return res.status(400).json({ error: 'PressReleased was unable to retrieve this article. This may be due to an invalid link or a server-side paywall that cannot be bypassed.' });
    }

    if (status >= 400) {
      /* [ZeroLabs] 2026-07-11 11:54 AM - edited: relay to AlwaysData before local archive */
      // Direct fetch failed. Relay to AlwaysData first (clean egress IP; it runs its
      // own direct + archive internally), so we don't settle for a thin local archive stub.
      if (await tryAlwaysDataFallback(res, url, mode, autoArchive, isRelay)) return;

      // AlwaysData unreachable/failed (or this IS the relay) — local archive as last resort
      if (autoArchive) {
        console.log(`[API] Direct fetch returned ${status}, trying archive fallback...`);
        const archiveResult = await fetchFromArchive(url);
        if (archiveResult) {
          console.log(`[API] Archive fallback success: ${archiveResult.textLength || 'unknown'} chars${archiveResult.incomplete ? ' (incomplete)' : ''}`);
          return res.json({
            html: archiveResult.html,
            title: archiveResult.title,
            url: url,
            source: archiveResult.source || 'archive',
            fetchMethod: 'archive-fallback',
            incomplete: archiveResult.incomplete,
            textLength: archiveResult.textLength
          });
        }
      }
      /* [ZeroLabs] 2026-11-25 1:12 PM - added: MSN syndicated copy before giving up */
      const msnPage = await fetchViaMsnSyndication(url, html);
      if (msnPage) return res.json(msnFallbackResponse(msnPage, url, mode));
      return res.status(status).json({ error: 'PressReleased was unable to retrieve this article. This may be due to an invalid link or a server-side paywall that cannot be bypassed.' });
    }

    // Unhide article content that paywall JS normally reveals for subscribers.
    // These sites put the article body in a display:none div and use JS to show it.
    // Since we strip scripts, we need to remove the inline hide manually.
    html = html.replace(/(<div[^>]+id="articleLock"[^>]*)style="display\s*:\s*none\s*;?"([^>]*>)/gi, '$1$2');
    html = html.replace(/(<div[^>]*)style="display\s*:\s*none\s*;?"([^>]*id="articleLock"[^>]*>)/gi, '$1$2');

    // Strip unrendered template syntax (Mustache/Handlebars {{...}} blocks left by JS-rendered widgets)
    html = html.replace(/\{\{[^}]*\}\}/g, '');

    // Process HTML based on mode
    let result;

    // Check if this is WSJ - needs __NEXT_DATA__ extraction
    const isWsj = url.includes('wsj.com');
    const isWapo = url.includes('washingtonpost.com');

    // Check if this is Bloomberg - needs special extraction
    const isBloomberg = url.includes('bloomberg.com');

    // Check if this is Daily Mail - needs content extraction (layout too complex)
    const isDailyMail = url.includes('dailymail.co.uk') || url.includes('mailonsunday.co.uk') || url.includes('thisismoney.co.uk');

    // Check if this is Daily Wire - needs __NEXT_DATA__ extraction
    const isDailyWire = url.includes('dailywire.com');

    // Check if this is a News Corp AU site - article is in <article> tag but subscription overlay blocks it
    const isNewsCorpAu = !!getPreseedCookies(url);

    // Check if this is a Groupe Rossel site - try API extraction
    const hostname = new URL(url).hostname.replace('www.', '');
    const isGroupeRossel = Object.keys(GROUPE_ROSSEL_SITES).includes(hostname);

    if (isGroupeRossel && source === 'direct') {
      console.log('[API] Detected Groupe Rossel site, trying API extraction...');
      const rosselResult = await fetchGroupeRosselArticle(url);
      if (rosselResult) {
        console.log(`[API] Groupe Rossel API success: ${rosselResult.html.length} chars`);
        return res.json({
          html: rosselResult.html,
          title: rosselResult.title,
          url: url,
          source: rosselResult.source,
          fetchMethod: 'groupe-rossel-api'
        });
      }
      console.log('[API] Groupe Rossel API failed, continuing with standard processing...');
    }

    if (mode === 'reader') {
      // Reader mode - extract article content
      if (isWsj) {
        const wsjContent = extractWsjContent(html, wsjDocumentKey);
        if (wsjContent && !wsjContent.isPaywalled) {
          console.log(`[API] WSJ: extracted ${wsjContent.paragraphCount} paragraphs`);
          result = extractReaderContent(wsjContent.html, url);
        } else {
          if (autoArchive) {
            console.log('[API] WSJ: paywalled, trying archive fallback...');
            const archiveResult = await fetchFromArchive(url);
            if (archiveResult && !archiveResult.incomplete && (archiveResult.textLength || 0) >= 2000) {
              console.log(`[API] WSJ: archive success (${archiveResult.textLength} chars)`);
              return res.json({ html: archiveResult.html, title: archiveResult.title, url, source: archiveResult.source, fetchMethod: 'archive-fallback' });
            }
            console.log(`[API] WSJ: archive failed or too short (${archiveResult?.textLength || 0} chars), falling back to snippet`);
          }
          /* [ZeroLabs] 2026-11-25 1:12 PM - added: MSN syndicated copy before the WSJ snippet */
          const msnPage = await fetchViaMsnSyndication(url, html);
          if (msnPage) return res.json(msnFallbackResponse(msnPage, url, mode));
          result = wsjContent ? extractReaderContent(wsjContent.html, url) : extractReaderContent(html, url);
        }
      // For Bloomberg, try __NEXT_DATA__ extraction first
      } else if (isBloomberg) {
        const bloombergContent = extractBloombergContent(html);
        if (bloombergContent) {
          console.log(`[API] Bloomberg: extracted ${bloombergContent.paragraphCount} paragraphs`);
          result = extractReaderContent(bloombergContent.html, url);
        } else {
          result = extractReaderContent(html, url);
        }
      } else if (isDailyWire) {
        // For Daily Wire, try __NEXT_DATA__ extraction first
        const dailyWireContent = extractDailyWireContent(html);
        if (dailyWireContent) {
          console.log(`[API] Daily Wire: extracted ${dailyWireContent.paragraphCount} paragraphs`);
          result = extractReaderContent(dailyWireContent.html, url);
        } else {
          result = extractReaderContent(html, url);
        }
      } else if (isNewsCorpAu) {
        const ncContent = extractNewsCorpAuContent(html, url, finalUrl);
        result = ncContent ? extractReaderContent(ncContent.html, url) : extractReaderContent(html, url);
      } else {
        result = extractReaderContent(html, url);
      }
    } else {
      // Standard mode
      if (isWsj) {
        const wsjContent = extractWsjContent(html, wsjDocumentKey);
        if (wsjContent && !wsjContent.isPaywalled) {
          console.log(`[API] WSJ: serving extracted content (${wsjContent.paragraphCount} paragraphs, ${wsjContent.textLength} chars)`);
          result = { html: wsjContent.html, title: wsjContent.title, url };
        } else {
          if (autoArchive) {
            console.log('[API] WSJ: paywalled, trying archive fallback...');
            const archiveResult = await fetchFromArchive(url);
            if (archiveResult && !archiveResult.incomplete && (archiveResult.textLength || 0) >= 2000) {
              console.log(`[API] WSJ: archive success (${archiveResult.textLength} chars)`);
              return res.json({ html: archiveResult.html, title: archiveResult.title, url, source: archiveResult.source, fetchMethod: 'archive-fallback' });
            }
            console.log(`[API] WSJ: archive failed or too short (${archiveResult?.textLength || 0} chars), falling back to snippet`);
          }
          /* [ZeroLabs] 2026-11-25 1:12 PM - added: MSN syndicated copy before the WSJ snippet */
          const msnPage = await fetchViaMsnSyndication(url, html);
          if (msnPage) return res.json(msnFallbackResponse(msnPage, url, mode));
          result = wsjContent
            ? { html: wsjContent.html, title: wsjContent.title, url, isPaywalled: true }
            : { html: htmlProcessor.process(html, url), title: extractTitle(html), url };
          if (!wsjContent) result.html = stripScripts(result.html, url);
        }
      // For Bloomberg, extract from __NEXT_DATA__ and serve clean HTML
      } else if (isBloomberg) {
        const bloombergContent = extractBloombergContent(html);
        if (bloombergContent) {
          console.log(`[API] Bloomberg: serving extracted content (${bloombergContent.paragraphCount} paragraphs, ${bloombergContent.textLength} chars)`);
          result = {
            html: bloombergContent.html,
            title: bloombergContent.title,
            url: url
          };
        } else {
          // Fallback to regular processing
          result = {
            html: htmlProcessor.process(html, url),
            title: extractTitle(html),
            url: url
          };
          result.html = stripScripts(result.html, url);
        }
      } else if (isDailyMail) {
        // Daily Mail: extract content (their layout is too complex without CSS)
        const dailyMailContent = extractDailyMailContent(html);
        if (dailyMailContent) {
          console.log(`[API] Daily Mail: serving extracted content (${dailyMailContent.paragraphCount} paragraphs, ${dailyMailContent.textLength} chars)`);
          result = {
            html: dailyMailContent.html,
            title: dailyMailContent.title,
            url: url
          };
        } else {
          // Fallback to regular processing
          result = {
            html: htmlProcessor.process(html, url),
            title: extractTitle(html),
            url: url
          };
          result.html = stripScripts(result.html, url);
        }
      } else if (isDailyWire) {
        // Daily Wire: extract from __NEXT_DATA__ JSON
        const dailyWireContent = extractDailyWireContent(html);
        if (dailyWireContent) {
          console.log(`[API] Daily Wire: serving extracted content (${dailyWireContent.paragraphCount} paragraphs, ${dailyWireContent.textLength} chars)`);
          result = {
            html: dailyWireContent.html,
            title: dailyWireContent.title,
            url: url
          };
        } else {
          // Fallback to regular processing
          result = {
            html: htmlProcessor.process(html, url),
            title: extractTitle(html),
            url: url
          };
          result.html = stripScripts(result.html, url);
        }
      } else if (isNewsCorpAu) {
        // News Corp AU: article is in <article> tag but blocked by subscription overlay
        const ncContent = extractNewsCorpAuContent(html, url, finalUrl);
        if (ncContent) {
          console.log(`[API] News Corp AU: extracted ${ncContent.textLength} chars${ncContent.isPaywalled ? ' (premium/teaser)' : ''}`);
          result = { html: ncContent.html, title: ncContent.title, url: url, isPaywalled: ncContent.isPaywalled };
        } else {
          result = { html: htmlProcessor.process(html, url), title: extractTitle(html), url: url };
          result.html = stripScripts(result.html, url);
        }
      } else {
        // Regular processing for other sites
        result = {
          html: htmlProcessor.process(html, url),
          title: extractTitle(html),
          url: url
        };

        // Strip all scripts to prevent paywall JS from running in iframe
        result.html = stripScripts(result.html, url);

        // Strip site chrome: nav, headers, footers, sidebars, ads
        result.html = htmlProcessor.stripSiteChrome(result.html);

        // WaPo: inject client-side script to collapse empty media containers
        // Must run after stripScripts so our script isn't removed
        if (isWapo) {
          result.html = htmlProcessor.cleanupWapo(result.html);
        }

        // Always try JSON-LD extraction - many sites include full article here
        const jsonLdContent = htmlProcessor.extractFromJsonLd(html, url);
        if (jsonLdContent && jsonLdContent.length > 500) {
          console.log(`[API] Found JSON-LD article content (${jsonLdContent.length} chars)`);
          result.extractedContent = jsonLdContent;
        }
      }
    }

    // Check if content still appears paywalled and try archive fallback
    // Skip archive for NC AU premium — archive doesn't work for them
    if (autoArchive && source === 'direct' && !(isNewsCorpAu && result.isPaywalled)) {
      const contentToCheck = mode === 'reader' ? (result.textContent || '') : result.html;
      const contentLength = mode === 'reader' ? (result.textContent?.length || 0) : (result.html?.length || 0);

      // For reader mode, check if article content is too short (likely truncated)
      const isTruncated = mode === 'reader' && contentLength > 0 && contentLength < 500;
      const stillPaywalled = isContentPaywalled(contentToCheck) || isTruncated;

      if (stillPaywalled) {
        console.log(`[API] Content appears paywalled (${mode} mode, length: ${contentLength}), trying archive fallback...`);
        const archiveResult = await fetchFromArchive(url);

        if (archiveResult) {
          console.log(`[API] Archive fallback successful`);
          const archiveHtml = archiveResult.html;

          if (mode === 'reader') {
            result = extractReaderContent(archiveHtml, url);
          } else {
            result = {
              html: htmlProcessor.process(archiveHtml, url),
              title: extractTitle(archiveHtml),
              url: url
            };
            result.html = htmlProcessor.removePaywallElements(result.html);
          }

          source = archiveResult.source || 'archive';
        } else {
          /* [ZeroLabs] 2026-11-25 1:12 PM - added: MSN syndicated copy when the archive has nothing */
          const msnPage = await fetchViaMsnSyndication(url, html);
          if (msnPage) return res.json(msnFallbackResponse(msnPage, url, mode));
        }
      }
    }

    // Add source info to result
    result.source = source;
    result.fetchMethod = source.startsWith('archive') ? 'archive' : fetchMethod;

    res.json(result);
  } catch (error) {
    console.error(`[API] Error: ${error.message}`);
    /* [ZeroLabs] 2026-07-11 11:54 AM - added: relay on thrown error before 500 */
    try {
      if (!res.headersSent && await tryAlwaysDataFallback(res, url, mode, autoArchive, isRelay)) return;
    } catch (relayErr) {
      console.log(`[API] Relay attempt in catch failed: ${relayErr.message}`);
    }
    if (!res.headersSent) {
      res.status(500).json({
        error: 'PressReleased was unable to retrieve this article. This may be due to an invalid link or a server-side paywall that cannot be bypassed.',
        message: error.message
      });
    }
  } finally {
    if (global.gc) global.gc();
    /* [ZeroLabs] 2026-08-21 5:52 PM - edited: drain queue instead of bare exit timer */
    const rssMb = Math.round(process.memoryUsage().rss / 1024 / 1024);
    if (rssMb > RSS_RESTART_MB) beginDrainAndRestart(rssMb);
  }
}

/**
 * Archive.is proxy endpoint
 */
/**
 * Health check endpoint
 */
/* [ZeroLabs] 2026-11-25 1:42 PM - added: other outlets endpoint (see also: findOtherOutlets) */
app.get('/api/other-outlets', async (req, res) => {
  const { url } = req.query;
  if (!url || !/^https?:\/\//i.test(url)) return res.status(400).json({ error: 'Missing or invalid url' });

  try {
    const found = await findOtherOutlets(url);
    res.json(found);
  } catch (e) {
    console.log(`[Outlets] Failed: ${e.message}`);
    res.json({ query: '', outlets: [] });
  }
});

app.get('/api/archive-redirect', async (req, res) => {
  const { service, url } = req.query;
  if (!service || !url) return res.status(400).json({ error: 'Missing service or url' });
  const domain = service === 'archive.is' ? 'archive.is' : 'archive.ph';
  try {
    const ipUrl = `https://${ARCHIVE_IP}/newest/${encodeURIComponent(url)}`;
    const response = await archiveAxios.get(ipUrl, {
      maxRedirects: 10,
      headers: {
        'Host': domain,
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
      },
      validateStatus: () => true
    });
    if (!response.data) return res.status(502).send('No content returned from archive');
    // Rewrite all archive.ph/archive.is URLs in the HTML to go through this proxy
    let html = response.data;
    html = html.replace(/https?:\/\/archive\.(ph|is|fo|li|vn|md)\//g, `/api/archive-proxy?domain=archive.$1&path=`);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(html);
  } catch (e) {
    res.status(502).json({ error: 'Could not reach archive service' });
  }
});

app.get('/api/archive-proxy', async (req, res) => {
  const { domain, path: p } = req.query;
  if (!domain || !p) return res.status(400).end();
  try {
    const ipUrl = `https://${ARCHIVE_IP}/${p}`;
    const response = await archiveAxios.get(ipUrl, {
      maxRedirects: 5,
      headers: {
        'Host': domain,
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
      },
      responseType: 'arraybuffer',
      validateStatus: () => true
    });
    const contentType = response.headers['content-type'] || 'application/octet-stream';
    res.setHeader('Content-Type', contentType);
    res.send(response.data);
  } catch (e) {
    res.status(502).end();
  }
});

const RESTART_TOKEN = '2f8622c5fbad4ca090a1710723729282';
app.get('/api/restart', (req, res) => {
  if (req.query.token !== RESTART_TOKEN) return res.status(403).end();
  res.json({ ok: true });
  console.log('[Server] Scheduled restart triggered');
  setTimeout(() => process.exit(1), 500);
});

app.get('/api/health', (req, res) => {
  const settings = dataManager.loadSettings();
  res.json({
    status: 'ok',
    /* [ZeroLabs] 2026-07-11 12:13 PM - edited: version from package.json */
    version: APP_VERSION,
    engine: 'cycletls',
    cycleTLSReady: cycleTLSReady,
    rulesLoaded: Object.keys(bpcRules.domainMap).length,
    siteConfigs: Object.keys(SITE_CONFIGS),
    autoUpdateEnabled: settings.autoUpdate,
    lastUpdateCheck: settings.lastUpdateCheck,
    rulesVersion: settings.rulesVersion
  });
});

/**
 * Settings API - Get current settings
 */
app.get('/api/settings', (req, res) => {
  const settings = dataManager.loadSettings();
  res.json(settings);
});

/**
 * Settings API - Update settings
 */
app.post('/api/settings', (req, res) => {
  const { autoUpdate, updateFrequency, updateUrl, fallbackUrls } = req.body;
  const settings = dataManager.loadSettings();

  if (autoUpdate !== undefined) settings.autoUpdate = autoUpdate;
  if (updateFrequency) settings.updateFrequency = updateFrequency;
  if (updateUrl) settings.updateUrl = updateUrl;
  if (fallbackUrls) settings.fallbackUrls = fallbackUrls;

  dataManager.saveSettings(settings);

  // Start or stop auto-update timer based on new setting
  if (settings.autoUpdate) {
    updateService.startAutoUpdate();
  } else {
    updateService.stopAutoUpdate();
  }

  console.log(`[Settings] Updated: autoUpdate=${settings.autoUpdate}, frequency=${settings.updateFrequency}`);
  res.json({ success: true, settings });
});

/**
 * Updates API - Check for updates manually
 * Body params:
 *   - checkOnly: boolean - If true, only check without applying updates
 *   - apply: boolean - If true, force apply updates
 */
app.post('/api/updates/check', async (req, res) => {
  try {
    const { checkOnly, apply } = req.body || {};
    const shouldCheckOnly = checkOnly === true && apply !== true;

    console.log(`[Updates] Update check triggered (checkOnly: ${shouldCheckOnly})`);
    const result = await updateService.checkForUpdates(true, shouldCheckOnly);
    res.json(result);
  } catch (error) {
    console.error('[Updates] Check failed:', error.message);
    res.status(500).json({ error: error.message });
  }
});

/**
 * Updates API - Get update status
 */
app.get('/api/updates/status', (req, res) => {
  const status = updateService.getStatus();
  const stats = bpcRules.getStats();
  res.json({
    ...status,
    ruleStats: stats,
    protectedSites: updateService.getProtectedSites()
  });
});

/**
 * Debug endpoint - get BPC rule for URL
 */
app.get('/api/debug/rule', (req, res) => {
  const { url } = req.query;

  if (!url) {
    return res.status(400).json({ error: 'URL is required' });
  }

  const rule = bpcRules.getRule(url);
  const headers = bpcRules.getHeaders(url);

  res.json({
    url,
    matched: !!rule,
    rule: rule || null,
    headers
  });
});

/**
 * Debug endpoint - test fetch with detailed logging
 */
app.get('/api/debug/fetch', async (req, res) => {
  const { url } = req.query;

  if (!url) {
    return res.status(400).json({ error: 'URL is required' });
  }

  /* [ZeroLabs] 2026-08-21 5:45 PM - edited: release JSDOM window after use */
  let dom;
  try {
    const result = await fetchWithBpcRules(url);

    // Extract some diagnostic info from the HTML
    dom = new JSDOM(result.html);
    const document = dom.window.document;

    // Check for common paywall indicators in the DOM
    const paywallSelectors = [
      '[class*="paywall"]',
      '[class*="Paywall"]',
      '[id*="paywall"]',
      '[class*="subscribe"]',
      '[data-paywall]',
      '.tp-modal',
      '.gate'
    ];

    const paywallElements = [];
    for (const sel of paywallSelectors) {
      try {
        const elems = document.querySelectorAll(sel);
        if (elems.length > 0) {
          paywallElements.push({ selector: sel, count: elems.length });
        }
      } catch (e) {}
    }

    // Get article body length estimate
    const articleBody = document.querySelector('article') || document.querySelector('[class*="article"]') || document.body;
    const textLength = articleBody ? articleBody.textContent.length : 0;

    res.json({
      url,
      fetchMethod: result.fetchMethod,
      status: result.status,
      htmlLength: result.html.length,
      textLength,
      paywallElements,
      title: document.querySelector('title')?.textContent || 'Unknown',
      // First 500 chars of article text
      preview: articleBody?.textContent?.substring(0, 500) || ''
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  } finally {
    if (dom) { try { dom.window.close(); } catch (e) {} }
  }
});

/**
 * Debug endpoint - get raw HTML (no processing)
 */
app.get('/api/debug/raw', async (req, res) => {
  const { url } = req.query;
  if (!url) return res.status(400).json({ error: 'URL required' });

  try {
    const result = await fetchWithBpcRules(url);
    res.type('html').send(result.html);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

/* [ZeroLabs] 2026-11-23 11:24 AM - added: WARP tunnel self-test (diagnose Reuters failures) */
// fetchReutersArticle swallows every WARP error and falls through, so a production
// failure is invisible. This endpoint runs each stage and reports it, so the real
// cause (files missing, bad exec bit, UDP blocked, IPv6 exit, or DataDome 401) is
// visible without server log access. Open like the other /api/debug routes.
app.get('/api/debug/warp', async (req, res) => {
  const steps = {};
  const binaryName = process.platform === 'win32' ? 'wireproxy.exe' : 'wireproxy';
  const binary = path.join(WARP_DIR, binaryName);
  const configPath = path.join(WARP_DIR, 'wireproxy.conf');
  const profilePath = path.join(WARP_DIR, 'wgcf-profile.conf');

  // Stage 1: report every WARP file (exists, size, mode bits).
  steps.dir = WARP_DIR;
  steps.files = {};
  for (const [label, filePath] of [['wireproxy', binary], ['wireproxy.conf', configPath], ['wgcf-profile.conf', profilePath]]) {
    try {
      const stat = fs.statSync(filePath);
      steps.files[label] = { exists: true, size: stat.size, mode: (stat.mode & 0o777).toString(8) };
    } catch (e) {
      steps.files[label] = { exists: false };
    }
  }

  if (!steps.files.wireproxy.exists || !steps.files['wireproxy.conf'].exists) {
    steps.result = 'files-missing';
    return res.json(steps);
  }

  try { fs.chmodSync(binary, 0o755); } catch (e) { steps.chmodError = e.message; }

  let tunnel;
  try {
    tunnel = spawn(binary, ['-c', configPath], { cwd: WARP_DIR, stdio: 'ignore' });
    const spawnFailed = new Promise((_, reject) => {
      tunnel.once('error', err => reject(new Error(`wireproxy failed to start: ${err.message}`)));
    });
    spawnFailed.catch(() => {});

    // Stage 2: does the SOCKS port come up?
    try {
      await Promise.race([waitForPort(WARP_SOCKS_HOST, WARP_SOCKS_PORT, 6000), spawnFailed]);
      steps.socksPort = 'up';
    } catch (e) {
      steps.socksPort = `failed: ${e.message}`;
      steps.result = 'tunnel-did-not-start';
      return res.json(steps);
    }

    // Stage 3: confirm the egress IP and WARP state through the tunnel.
    try {
      const traceSocket = await openWarpTlsSocket('www.cloudflare.com');
      const trace = await warpHttpsGet('https://www.cloudflare.com/cdn-cgi/trace', traceSocket, { 'User-Agent': 'curl/8' });
      const fields = {};
      for (const line of trace.text.split('\n')) {
        const eq = line.indexOf('=');
        if (eq > 0) fields[line.slice(0, eq)] = line.slice(eq + 1);
      }
      steps.egress = { status: trace.status, ip: fields.ip || null, warp: fields.warp || null, loc: fields.loc || null };
    } catch (e) {
      steps.egress = `failed: ${e.message}`;
    }

    // Stage 4: the real Reuters JSON fetch. Status is the decisive signal.
    try {
      const reutersSocket = await openWarpTlsSocket('www.reuters.com');
      const sample = await warpHttpsGet(
        'https://www.reuters.com/world/?outputType=json',
        reutersSocket,
        { 'User-Agent': REUTERS_APP_UA, 'Accept': 'application/json' }
      );
      steps.reuters = { status: sample.status, bytes: sample.text.length, snippet: sample.text.slice(0, 160) };
    } catch (e) {
      steps.reuters = `failed: ${e.message}`;
    }

    steps.result = 'ran';
    return res.json(steps);
  } finally {
    if (tunnel) { try { tunnel.kill(); } catch (e) {} }
  }
});

/**
 * Extract title from HTML
 */
function extractTitle(html) {
  const match = /<title[^>]*>([^<]*)<\/title>/i.exec(html);
  return match ? match[1].trim() : 'Untitled';
}

/**
 * Extract article content from Bloomberg's __NEXT_DATA__ JSON
 * Bloomberg stores full article in nested JSON structure
 */
/**
 * Extract Daily Mail article content and build clean HTML
 * Daily Mail's layout is too complex to render without their CSS
 */
/* [ZeroLabs] 2026-08-21 5:45 PM - edited: release JSDOM window after use */
function extractDailyMailContent(html) {
  let dom;
  try {
    dom = new JSDOM(html);
    const document = dom.window.document;

    // Get title
    const title = document.querySelector('h2[itemprop="headline"]')?.textContent?.trim() ||
                  document.querySelector('h1')?.textContent?.trim() ||
                  document.querySelector('title')?.textContent?.replace(' | Daily Mail Online', '').trim();

    // Get byline/author
    const byline = document.querySelector('.author-section')?.textContent?.trim() ||
                   document.querySelector('[itemprop="author"]')?.textContent?.trim() || '';

    // Get article body paragraphs
    const articleBody = document.querySelector('[itemprop="articleBody"]');
    if (!articleBody) return null;

    const paragraphs = [];
    const pTags = articleBody.querySelectorAll('p');
    for (const p of pTags) {
      const text = p.textContent?.trim();
      if (text && text.length > 10) { // Skip very short paragraphs (likely captions etc)
        paragraphs.push(text);
      }
    }

    if (paragraphs.length === 0) return null;

    // Get images
    const images = [];
    const imgTags = articleBody.querySelectorAll('img[src]');
    for (const img of imgTags) {
      const src = img.getAttribute('src') || img.getAttribute('data-src');
      const alt = img.getAttribute('alt') || '';
      if (src && !src.includes('spacer') && !src.includes('pixel')) {
        images.push({ src, alt });
      }
    }

    console.log(`[DailyMail] Extracted ${paragraphs.length} paragraphs, ${images.length} images`);

    // Build clean HTML
    const articleHtml = `
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>${title || 'Daily Mail Article'}</title>
  <style>
    body { font-family: Georgia, serif; max-width: 800px; margin: 0 auto; padding: 20px; line-height: 1.7; color: #333; }
    h1 { font-size: 1.8em; margin-bottom: 0.5em; line-height: 1.3; }
    .byline { color: #666; margin-bottom: 1.5em; font-size: 0.9em; }
    p { margin-bottom: 1em; }
    img { max-width: 100%; height: auto; margin: 1em 0; }
    figure { margin: 1.5em 0; }
    figcaption { font-size: 0.85em; color: #666; font-style: italic; }
  </style>
</head>
<body>
  <article>
    <h1>${title || ''}</h1>
    ${byline ? `<div class="byline">${byline}</div>` : ''}
    ${paragraphs.map(p => `<p>${p}</p>`).join('\n    ')}
  </article>
</body>
</html>`;

    return {
      html: articleHtml,
      title: title,
      paragraphCount: paragraphs.length,
      textLength: paragraphs.join(' ').length
    };
  } catch (e) {
    console.error('[DailyMail] Extraction error:', e.message);
    return null;
  } finally {
    if (dom) { try { dom.window.close(); } catch (e) {} }
  }
}

/* [ZeroLabs] 2026-08-21 7:58 PM - edited: use the decrypted body when we have the key */
function extractWsjContent(html, documentKey) {
  try {
    const nextDataMatch = html.match(/<script id="__NEXT_DATA__"[^>]*>([\s\S]*?)<\/script>/);
    if (!nextDataMatch) return null;

    const data = JSON.parse(nextDataMatch[1]);
    const props = data.props?.pageProps;
    if (!props) return null;

    const article = props.articleData;
    if (!article) return null;

    const title = article.headline?.text || '';
    const isFreeArticle = !!props.isFreeArticle;

    // Extract text from WSJ's body node array (ParagraphArticleBody items)
    function extractBodyText(nodes) {
      if (!Array.isArray(nodes)) return [];
      const paragraphs = [];
      for (const node of nodes) {
        if (node.__typename === 'ParagraphArticleBody' || node.type === 'paragraph') {
          const text = (node.content || []).map(c => c.text || '').join('');
          if (text.trim()) paragraphs.push(text.trim());
        }
      }
      return paragraphs;
    }

    let paragraphs = [];
    let isPaywalled = true;

    // Paid article with a documentKey: decrypt the real body out of encryptedDataHash
    if (documentKey) {
      const decrypted = decryptWsjBody(props.encryptedDataHash, documentKey);
      const fromCipher = extractBodyText(decrypted || []);
      if (fromCipher.length > 0) {
        console.log(`[WSJ] Decrypted body: ${decrypted.length} blocks, ${fromCipher.length} paragraphs`);
        paragraphs = fromCipher;
        isPaywalled = false;
      }
    }

    // Free article: full body in unlockedArticleBodyWithAds
    if (paragraphs.length === 0 && isFreeArticle && Array.isArray(props.unlockedArticleBodyWithAds) && props.unlockedArticleBodyWithAds.length > 0) {
      paragraphs = extractBodyText(props.unlockedArticleBodyWithAds);
      isPaywalled = false;
    }

    // Paid article / fallback: snippet from flattenedBody
    if (paragraphs.length === 0) {
      paragraphs = extractBodyText(article.flattenedBody || []);
    }

    if (paragraphs.length === 0) return null;

    // Build byline string
    const bylineParts = (article.byline || []).map(b => b.text || '').join('');

    // Sub-headline
    const summary = article.standFirst?.content?.text || '';

    const articleHtml = `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>${title}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 800px; margin: 0 auto; padding: 20px; line-height: 1.6; }
    h1 { font-size: 2em; margin-bottom: 0.5em; }
    .byline { color: #666; margin-bottom: 1em; }
    .summary { font-size: 1.1em; color: #444; margin-bottom: 1.5em; font-style: italic; }
    p { margin-bottom: 1em; }
    .paywall-note { color: #999; font-size: 0.9em; border-top: 1px solid #eee; margin-top: 1.5em; padding-top: 0.5em; }
  </style>
</head>
<body>
  <article>
    <h1>${title}</h1>
    ${bylineParts ? `<div class="byline">${bylineParts}</div>` : ''}
    ${summary ? `<div class="summary">${summary}</div>` : ''}
    ${paragraphs.map(p => `<p>${p}</p>`).join('\n    ')}
    ${isPaywalled ? '<p class="paywall-note">Article continues behind WSJ paywall.</p>' : ''}
  </article>
</body>
</html>`;

    return {
      html: articleHtml,
      title,
      paragraphCount: paragraphs.length,
      textLength: paragraphs.join(' ').length,
      isPaywalled
    };
  } catch (e) {
    console.error('[WSJ] Extraction error:', e.message);
    return null;
  }
}

function extractBloombergContent(html) {
  try {
    const nextDataMatch = html.match(/<script id="__NEXT_DATA__"[^>]*>([\s\S]*?)<\/script>/);
    if (!nextDataMatch) return null;

    const data = JSON.parse(nextDataMatch[1]);
    const pageProps = data.props?.pageProps || {};
    const story = pageProps.story;
    if (!story) {
      console.log('[Bloomberg] No story. pageProps keys:', Object.keys(pageProps).slice(0, 10).join(', '));
      return null;
    }
    if (!story.body?.content) {
      console.log('[Bloomberg] No body.content. story keys:', Object.keys(story).slice(0, 10).join(', '));
      return null;
    }

    // Recursively extract text from Bloomberg's nested content structure
    function extractText(node) {
      if (!node) return '';
      if (typeof node === 'string') return node;

      let text = '';
      if (node.value) text += node.value;

      if (node.content && Array.isArray(node.content)) {
        for (const child of node.content) {
          text += extractText(child);
        }
      }

      return text;
    }

    // Extract paragraphs from body
    const paragraphs = [];
    if (story.body?.content && Array.isArray(story.body.content)) {
      for (const item of story.body.content) {
        if (item.type === 'paragraph') {
          const text = extractText(item);
          if (text.trim()) {
            paragraphs.push(text.trim());
          }
        }
      }
    }

    if (paragraphs.length === 0) return null;

    console.log(`[Bloomberg] Extracted ${paragraphs.length} paragraphs from __NEXT_DATA__`);

    // Build clean HTML with extracted content
    const articleHtml = `
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>${story.headline || 'Bloomberg Article'}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 800px; margin: 0 auto; padding: 20px; line-height: 1.6; }
    h1 { font-size: 2em; margin-bottom: 0.5em; }
    .byline { color: #666; margin-bottom: 1em; }
    .summary { font-size: 1.1em; color: #444; margin-bottom: 1.5em; font-style: italic; }
    p { margin-bottom: 1em; }
  </style>
</head>
<body>
  <article>
    <h1>${story.headline || ''}</h1>
    ${story.byline ? `<div class="byline">${story.byline}</div>` : ''}
    ${story.summaryText ? `<div class="summary">${story.summaryText}</div>` : ''}
    ${paragraphs.map(p => `<p>${p}</p>`).join('\n    ')}
  </article>
</body>
</html>`;

    return {
      html: articleHtml,
      title: story.headline,
      paragraphCount: paragraphs.length,
      textLength: paragraphs.join(' ').length
    };
  } catch (e) {
    console.error('[Bloomberg] Extraction error:', e.message);
    return null;
  }
}

/**
 * Extract article content from News Corp Australia sites
 * Free articles serve full HTML; premium articles serve a subscribe page.
 * Uses Readability for full article pages; extracts teaser from og: tags for subscribe pages.
 */
function extractNewsCorpAuContent(html, url, finalUrl) {
  let dom;
  try {
    // Detect subscribe page: either via finalUrl redirect or subscribe page markers in HTML
    const isSubscribePage = (finalUrl && finalUrl.includes('/subscribe/')) ||
      html.includes('Unlock this story') ||
      html.includes('All your news for a great price');

    if (isSubscribePage) {
      // Extract teaser from og: meta tags — the article title and intro are present
      const title = html.match(/<meta[^>]+property="og:title"[^>]+content="([^"]+)"/i)?.[1] ||
                    html.match(/<title[^>]*>([^<|]+)/i)?.[1]?.trim() || '';
      const description = html.match(/<meta[^>]+property="og:description"[^>]+content="([^"]+)"/i)?.[1] || '';

      if (!title && !description) return null;

      console.log(`[NewsCorpAu] Subscribe page detected — returning teaser only`);

      const articleHtml = `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>${title}</title>
  <style>
    body { font-family: Georgia, serif; max-width: 800px; margin: 0 auto; padding: 20px; line-height: 1.7; color: #222; }
    h1 { font-size: 1.8em; margin-bottom: 0.5em; line-height: 1.3; }
    .teaser { font-size: 1.1em; color: #444; margin-bottom: 1.5em; }
    .paywall-notice { background: #fff3cd; border: 1px solid #ffc107; border-radius: 4px; padding: 12px 16px; font-size: 0.95em; color: #856404; }
  </style>
</head>
<body>
  <article>
    <h1>${title}</h1>
    ${description ? `<p class="teaser">${description}</p>` : ''}
    <div class="paywall-notice">Premium content — full article requires a News Corp Australia subscription.</div>
  </article>
</body>
</html>`;

      return { html: articleHtml, title, textLength: description.length, isPaywalled: true };
    }

    /* [ZeroLabs] 2026-08-21 5:45 PM - edited: release JSDOM window after use */
    dom = new JSDOM(html, { url });

    // Strip subscription overlay elements before Readability runs
    const doc = dom.window.document;
    doc.querySelectorAll('.subscription-cta, .dsf-content-manager, .login-subscribe-btn, .subscribe_button_text').forEach(el => el.remove());

    const reader = new Readability(doc);
    const article = reader.parse();
    if (!article || !article.content) return null;

    const title = article.title || extractTitle(html);

    const articleHtml = `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>${title}</title>
  <style>
    body { font-family: Georgia, serif; max-width: 800px; margin: 0 auto; padding: 20px; line-height: 1.7; color: #222; }
    h1 { font-size: 1.8em; margin-bottom: 0.5em; line-height: 1.3; }
    .byline { color: #666; font-size: 0.9em; margin-bottom: 1.5em; }
    p { margin-bottom: 1em; }
    img { max-width: 100%; height: auto; margin: 1em 0; }
    figure { margin: 1.5em 0; }
    figcaption { font-size: 0.85em; color: #666; font-style: italic; }
  </style>
</head>
<body>
  <article>
    <h1>${title}</h1>
    ${article.byline ? `<div class="byline">${article.byline}</div>` : ''}
    ${article.content}
  </article>
</body>
</html>`;

    const textLength = article.textContent?.length || 0;
    console.log(`[NewsCorpAu] Extracted article: ${textLength} chars, ${title}`);
    return { html: articleHtml, title, textLength };
  } catch (e) {
    console.error('[NewsCorpAu] Extraction error:', e.message);
    return null;
  } finally {
    if (dom) { try { dom.window.close(); } catch (e) {} }
  }
}

/**
 * Extract article content from Daily Wire's __NEXT_DATA__ JSON
 * Daily Wire stores full article HTML in articleData.article.content
 */
function extractDailyWireContent(html) {
  try {
    const nextDataMatch = html.match(/<script id="__NEXT_DATA__"[^>]*>([\s\S]*?)<\/script>/);
    if (!nextDataMatch) return null;

    const data = JSON.parse(nextDataMatch[1]);
    const article = data.props?.pageProps?.articleData?.article;
    if (!article || !article.content) return null;

    const title = article.title || '';
    const subHead = article.subHead || '';
    const author = article.author?.name || article.author || '';
    const publishedAt = article.publishedAt || '';

    // Format date if available
    let dateStr = '';
    if (publishedAt) {
      try {
        const date = new Date(publishedAt);
        dateStr = date.toLocaleDateString('en-US', {
          year: 'numeric',
          month: 'long',
          day: 'numeric'
        });
      } catch (e) {
        dateStr = publishedAt;
      }
    }

    // Content is already HTML
    const content = article.content;

    // Count paragraphs for logging
    const paragraphCount = (content.match(/<p[^>]*>/gi) || []).length;

    console.log(`[DailyWire] Extracted article with ${paragraphCount} paragraphs from __NEXT_DATA__`);

    // Build clean HTML with extracted content
    const articleHtml = `
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>${title}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 800px; margin: 0 auto; padding: 20px; line-height: 1.6; }
    h1 { font-size: 2em; margin-bottom: 0.5em; }
    .subhead { font-size: 1.2em; color: #444; margin-bottom: 1em; }
    .byline { color: #666; margin-bottom: 1.5em; }
    .content { }
    .content p { margin-bottom: 1em; }
    .content a { color: #1a73e8; }
  </style>
</head>
<body>
  <article>
    <h1>${title}</h1>
    ${subHead ? `<div class="subhead">${subHead}</div>` : ''}
    ${author || dateStr ? `<div class="byline">${author}${author && dateStr ? ' · ' : ''}${dateStr}</div>` : ''}
    <div class="content">${content}</div>
  </article>
</body>
</html>`;

    return {
      html: articleHtml,
      title: title,
      paragraphCount: paragraphCount,
      textLength: content.length
    };
  } catch (e) {
    console.error('[DailyWire] Extraction error:', e.message);
    return null;
  }
}

/**
 * Groupe Rossel sites (courrier-picard.fr, etc.) - fetch full article from JSON API
 * These sites have an internal API that returns the full article body
 */
const GROUPE_ROSSEL_SITES = {
  'courrier-picard.fr': 'cp',
  'aisnenouvelle.fr': 'an',
  'lardennais.fr': 'ar',
  'lest-eclair.fr': 'ee',
  'liberation-champagne.fr': 'lc',
  'lunion.fr': 'un',
  'lavoixdunord.fr': 'vdn',
  'nordlittoral.fr': 'nl',
  'paris-normandie.fr': 'pn',
  'lemessager.fr': 'msg',
  'lesoir.be': 'ls',
  'sudinfo.be': 'si'
};

async function fetchGroupeRosselArticle(url) {
  try {
    const urlObj = new URL(url);
    const hostname = urlObj.hostname.replace('www.', '');

    // Check if this is a Groupe Rossel site
    const siteCode = GROUPE_ROSSEL_SITES[hostname];
    if (!siteCode) return null;

    // Extract article ID from URL patterns like /id690329/article/... or /art/690329/...
    const match = urlObj.pathname.match(/^\/(art\/|id)?(\d+)\//);
    if (!match) {
      console.log('[GroupeRossel] Could not extract article ID from URL');
      return null;
    }

    const articleId = match[2];
    const apiUrl = `${urlObj.origin}/api/article/apps_${siteCode}/${articleId}.json`;

    console.log(`[GroupeRossel] Fetching article from API: ${apiUrl}`);

    // Fetch using CycleTLS (same method as regular fetch)
    const result = await fetchWithBpcRules(apiUrl);

    if (result.status !== 200) {
      console.log(`[GroupeRossel] API returned status ${result.status}`);
      return null;
    }

    // Parse JSON response
    let data;
    try {
      data = JSON.parse(result.html);
    } catch (e) {
      console.log('[GroupeRossel] Failed to parse API response as JSON');
      return null;
    }

    if (!data.body) {
      console.log('[GroupeRossel] No body field in API response');
      return null;
    }

    console.log(`[GroupeRossel] Got article body: ${data.body.length} chars`);

    // Build clean HTML with the article content
    const title = data.title || 'Article';
    const chapo = data.chapo || data.chapo_stripped || '';
    const byline = data.byline || '';
    const pubDate = data.pubDate ? new Date(parseInt(data.pubDate) * 1000).toLocaleDateString('fr-FR') : '';

    const articleHtml = `
<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${title}</title>
  <style>
    body { font-family: Georgia, serif; max-width: 800px; margin: 0 auto; padding: 20px; line-height: 1.6; }
    h1 { font-size: 2em; margin-bottom: 0.5em; }
    .chapo { font-size: 1.2em; color: #444; font-style: italic; margin-bottom: 1em; }
    .meta { color: #666; font-size: 0.9em; margin-bottom: 2em; }
    .article-body { font-size: 1.1em; }
    .article-body p { margin-bottom: 1em; }
    img { max-width: 100%; height: auto; }
    r-article--section { display: block; }
    r-embed { display: block; margin: 1em 0; }
    r-stories { display: block; background: #f5f5f5; padding: 1em; margin: 1em 0; }
    r-pub, i-pub { display: none; }
  </style>
</head>
<body>
  <article>
    <h1>${title}</h1>
    ${chapo ? `<p class="chapo">${chapo}</p>` : ''}
    ${byline || pubDate ? `<p class="meta">${byline}${byline && pubDate ? ' • ' : ''}${pubDate}</p>` : ''}
    <div class="article-body">
      ${data.body}
    </div>
  </article>
</body>
</html>`;

    return {
      html: articleHtml,
      title: title,
      source: 'groupe-rossel-api'
    };

  } catch (error) {
    console.error('[GroupeRossel] Error:', error.message);
    return null;
  }
}

/**
 * Strip all script tags from HTML to prevent paywall JS from running
 * Preserves JSON-LD for potential extraction
 */
function stripScripts(html, url = '') {
  const isDailyMail = url.includes('dailymail.co.uk') || url.includes('mailonsunday.co.uk') || url.includes('thisismoney.co.uk');
  const isINews = url.includes('inews.co.uk');

  // Only use JSDOM for sites that need CSS injection/manipulation
  if (isDailyMail || isINews) {
    /* [ZeroLabs] 2026-08-21 5:45 PM - edited: release JSDOM window after use */
    let dom;
    try {
      if (isDailyMail) {
        html = html
          .replace(/<!--\[if[^\]]*\]>[\s\S]*?<!\[endif\]-->/gi, '') // Remove IE conditionals
          .replace(/<!--\[if[^\]]*\]><!-->[\s\S]*?<!--<!\[endif\]-->/gi, ''); // Remove non-IE conditionals too
      }

      dom = new JSDOM(html);
      const document = dom.window.document;

      const scripts = document.querySelectorAll('script');
      scripts.forEach(script => {
        const type = script.getAttribute('type');
        if (type !== 'application/ld+json') {
          script.remove();
        }
      });

      const noscripts = document.querySelectorAll('noscript');
      noscripts.forEach(ns => ns.remove());

      if (isDailyMail) {
        const externalStyles = document.querySelectorAll('link[rel="stylesheet"]');
        externalStyles.forEach(link => link.remove());

        const cssLinks = document.querySelectorAll('link[href*=".css"]');
        cssLinks.forEach(link => link.remove());

        console.log(`[StripScripts] Daily Mail: removed ${externalStyles.length + cssLinks.length} stylesheets`);

        const baseStyle = document.createElement('style');
        baseStyle.textContent = `
        * { visibility: visible !important; opacity: 1 !important; }
        body { max-width: 900px; margin: 0 auto; padding: 20px; font-family: Georgia, serif; line-height: 1.7; color: #333; }
        img { max-width: 100%; height: auto; display: block; margin: 1em 0; }
        [itemprop="articleBody"], .article-text, .article-body { display: block !important; }
        p { margin: 1em 0; }
        h1 { font-size: 1.8em; margin-bottom: 0.5em; }
        h2, h3 { margin: 1.5em 0 0.5em; }
        figure { margin: 1.5em 0; }
        figcaption { font-size: 0.9em; color: #666; font-style: italic; }
        a { color: #0066cc; }
        .author, .byline { color: #666; font-size: 0.9em; }
      `;
        if (document.head) {
          document.head.insertBefore(baseStyle, document.head.firstChild);
        }
      }

      if (isINews) {
        const hideStyle = document.createElement('style');
        hideStyle.textContent = `
        .post-sidebar, aside.post-sidebar { display: none !important; }
        .inews__shorts { display: none !important; }
      `;
        if (document.head) {
          document.head.appendChild(hideStyle);
        }
        console.log('[StripScripts] iNews: added sidebar hide CSS');
      }

      const allElements = document.querySelectorAll('*');
      allElements.forEach(el => {
        const attrs = [...el.attributes];
        attrs.forEach(attr => {
          if (attr.name.startsWith('on')) {
            el.removeAttribute(attr.name);
          }
        });
      });

      console.log(`[StripScripts] Removed ${scripts.length} scripts`);
      return dom.serialize();
    } catch (e) {
      console.error('[StripScripts] Error:', e.message);
    } finally {
      if (dom) { try { dom.window.close(); } catch (e) {} }
    }
  }

  // Regex path for all other sites (memory-efficient; also fallback for DM/iNews on error)
  return html
    .replace(/<script(?![^>]*type="application\/ld\+json")[^>]*>[\s\S]*?<\/script>/gi, '')
    .replace(/<noscript[^>]*>[\s\S]*?<\/noscript>/gi, '');
}

/* [ZeroLabs] 2026-08-21 5:45 PM - added: pre-trim before Readability (see also: html-processor.js) */
// Readability only reads text and structure, so scripts/styles/svg are dead weight.
// Stripping them first cuts a 1.37MB page to ~140KB with byte-identical output,
// which matters on AlwaysData's 256MB account cap.
function pretrimForReader(html) {
  return html
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '')
    .replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, '')
    .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, '')
    .replace(/<!--[\s\S]*?-->/g, '');
}

/**
 * Extract reader-mode content
 */
/* [ZeroLabs] 2026-08-21 5:45 PM - edited: pre-trim input and release JSDOM window */
function extractReaderContent(html, url) {
  let dom;
  try {
    const trimmed = pretrimForReader(html);
    dom = new JSDOM(trimmed, { url });
    const reader = new Readability(dom.window.document);
    const article = reader.parse();

    if (article) {
      return {
        title: article.title,
        content: article.content,
        textContent: article.textContent,
        excerpt: article.excerpt,
        byline: article.byline,
        siteName: article.siteName,
        url
      };
    }

    return {
      error: 'Could not extract article content',
      html,
      url
    };
  } catch (error) {
    return {
      error: error.message,
      html,
      url
    };
  } finally {
    if (dom) { try { dom.window.close(); } catch (e) {} }
  }
}

/**
 * Check if content appears to be paywalled
 * Only triggers on strong indicators that suggest blocked content
 */
function isContentPaywalled(html) {
  // Strong indicators - these usually mean content is actually blocked
  const strongIndicators = [
    /you.{0,10}(have reached|used all).{0,20}(article|limit)/i,
    /article.{0,10}(limit|quota).{0,10}(reached|exceeded)/i,
    /subscribe.{0,10}to.{0,10}(continue reading|read this|unlock)/i,
    /sign.{0,5}in.{0,10}to.{0,10}(continue reading|read this)/i,
    /this.{0,10}(article|content).{0,10}is.{0,10}(for|available to).{0,10}(subscribers|members)/i,
    /create.{0,10}(a free|an).{0,10}account.{0,10}to.{0,10}(continue|read)/i,
    /Unlock this story/,
    /All your news for a great price/,
    /article-locked/,
    /Read this for free/
  ];

  for (const pattern of strongIndicators) {
    if (pattern.test(html)) {
      console.log(`[Paywall] Detected indicator: ${pattern}`);
      return true;
    }
  }

  return false;
}

// Serve frontend for all other routes
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Initialize data directory and reload rules with any saved updates
dataManager.ensureDirectories();
bpcRules.reloadFromDisk();

// Start server
app.listen(PORT, () => {
  const domainCount = Object.keys(bpcRules.domainMap).length;
  const ruleCount = Object.keys(bpcRules.sites).length;
  const settings = dataManager.loadSettings();
  const portStr = `  Port: ${String(PORT).padEnd(40)}`;
  const mappedStr = `  Mapped ${String(domainCount).padEnd(4)} domains`.padEnd(48);
  const loadedStr = `  Loaded ${String(ruleCount).padEnd(4)} site rules`.padEnd(48);
  const autoUpdateStr = settings.autoUpdate ? 'ON' : 'OFF';
  const updateStr = `  Auto-update: ${autoUpdateStr.padEnd(33)}`;
  /* [ZeroLabs] 2026-07-11 12:13 PM - edited: banner version from package.json */
  const versionStr = `  PressReleased v${APP_VERSION}`.padEnd(48);
  console.log(`
╔════════════════════════════════════════════════╗
║${versionStr}║
║  Engine: CycleTLS (TLS fingerprint spoofing)   ║
║${portStr}║
║${mappedStr}║
║${loadedStr}║
║${updateStr}║
╚════════════════════════════════════════════════╝
  `);

  // Start auto-update timer if enabled
  if (settings.autoUpdate) {
    console.log('[Server] Starting auto-update service...');
    updateService.startAutoUpdate();

    // Do an initial update check after a short delay
    setTimeout(() => {
      console.log('[Server] Running initial update check...');
      updateService.checkForUpdates().catch(err => {
        console.log('[Server] Initial update check failed:', err.message);
      });
    }, 5000);
  }
});

process.on('uncaughtException', (err) => {
  console.error('[Server] Uncaught exception (keeping alive):', err.message);
});

process.on('unhandledRejection', (reason) => {
  console.error('[Server] Unhandled rejection (keeping alive):', reason?.message || reason);
});
