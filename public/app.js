// Paywall Bypass PWA - Frontend JavaScript

// Configuration
const API_URL = window.location.origin;
let currentArticleUrl = '';
let selectedMode = 'standard'; // Default bypass mode
let articleDarkMode = localStorage.getItem('articleDarkMode') === 'true'; // Persist preference

// DOM Elements
const urlInput = document.getElementById('urlInput');
const fetchBtn = document.getElementById('fetchBtn');
const statusMessage = document.getElementById('statusMessage');
const articleDisplay = document.getElementById('articleDisplay');
const articleFrame = document.getElementById('articleFrame');
const articleMeta = document.getElementById('articleMeta');
const openOriginalBtn = document.getElementById('openOriginalBtn');
const clearBtn = document.getElementById('clearBtn');
const archiveButtons = document.querySelectorAll('.archive-btn');
const modeButtons = document.querySelectorAll('.mode-btn');

// Event Listeners
fetchBtn.addEventListener('click', handleFetchArticle);
urlInput.addEventListener('keypress', (e) => {
  if (e.key === 'Enter') {
    handleFetchArticle();
  }
});
openOriginalBtn.addEventListener('click', () => {
  if (currentArticleUrl) {
    window.open(currentArticleUrl, '_blank');
  }
});
clearBtn.addEventListener('click', handleClear);

// Dark mode toggle for article content
const darkModeBtn = document.getElementById('darkModeBtn');
const darkModeLabel = document.getElementById('darkModeLabel');

// Initialize dark mode button state
if (articleDarkMode) {
  darkModeBtn.classList.add('active');
  darkModeLabel.textContent = 'Light';
}

darkModeBtn.addEventListener('click', () => {
  articleDarkMode = !articleDarkMode;
  localStorage.setItem('articleDarkMode', articleDarkMode);
  darkModeBtn.classList.toggle('active', articleDarkMode);
  darkModeLabel.textContent = articleDarkMode ? 'Light' : 'Dark';
  applyArticleTheme();
});

// ============================================
// TEXT SIZE CONTROLS
// ============================================

const TEXT_SIZE_STEPS = [75, 85, 100, 115, 130, 150, 175];
let articleTextSize = parseInt(localStorage.getItem('articleTextSize')) || 100;
let currentTextSizeIndex = TEXT_SIZE_STEPS.indexOf(articleTextSize);
if (currentTextSizeIndex === -1) currentTextSizeIndex = TEXT_SIZE_STEPS.indexOf(100);

// Text size DOM elements
const decreaseTextBtn = document.getElementById('decreaseTextBtn');
const increaseTextBtn = document.getElementById('increaseTextBtn');
const resetTextBtn = document.getElementById('resetTextBtn');
const textSizeIndicator = document.getElementById('textSizeIndicator');

// Initialize text size indicator
if (textSizeIndicator) {
  textSizeIndicator.textContent = `${articleTextSize}%`;
}

// Text size event listeners
decreaseTextBtn?.addEventListener('click', () => {
  if (currentTextSizeIndex > 0) {
    currentTextSizeIndex--;
    articleTextSize = TEXT_SIZE_STEPS[currentTextSizeIndex];
    localStorage.setItem('articleTextSize', articleTextSize);
    textSizeIndicator.textContent = `${articleTextSize}%`;
    applyTextSize();
  }
});

increaseTextBtn?.addEventListener('click', () => {
  if (currentTextSizeIndex < TEXT_SIZE_STEPS.length - 1) {
    currentTextSizeIndex++;
    articleTextSize = TEXT_SIZE_STEPS[currentTextSizeIndex];
    localStorage.setItem('articleTextSize', articleTextSize);
    textSizeIndicator.textContent = `${articleTextSize}%`;
    applyTextSize();
  }
});

resetTextBtn?.addEventListener('click', () => {
  currentTextSizeIndex = TEXT_SIZE_STEPS.indexOf(100);
  articleTextSize = 100;
  localStorage.setItem('articleTextSize', articleTextSize);
  textSizeIndicator.textContent = '100%';
  applyTextSize();
});

// Apply text size to iframe content
function applyTextSize() {
  const iframeDoc = articleFrame.contentDocument || articleFrame.contentWindow?.document;
  if (!iframeDoc) return;

  let sizeStyle = iframeDoc.getElementById('article-text-size');
  if (!sizeStyle) {
    sizeStyle = iframeDoc.createElement('style');
    sizeStyle.id = 'article-text-size';
    iframeDoc.head?.appendChild(sizeStyle);
  }

  const scale = articleTextSize / 100;
  sizeStyle.textContent = `
    body {
      font-size: ${16 * scale}px !important;
    }
    p, li, td, th, span:not(.no-scale),
    div, article, section, aside, blockquote,
    a, strong, em, b, i, cite, address,
    figcaption, caption, label, summary {
      font-size: inherit !important;
    }
    h1 { font-size: ${2 * scale}em !important; }
    h2 { font-size: ${1.5 * scale}em !important; }
    h3 { font-size: ${1.25 * scale}em !important; }
    h4 { font-size: ${1.1 * scale}em !important; }
  `;
}


// Apply dark/light theme to article iframe
function applyArticleTheme() {
  const iframeDoc = articleFrame.contentDocument || articleFrame.contentWindow?.document;
  if (!iframeDoc) return;

  let themeStyle = iframeDoc.getElementById('article-theme');
  if (!themeStyle) {
    themeStyle = iframeDoc.createElement('style');
    themeStyle.id = 'article-theme';
    iframeDoc.head?.appendChild(themeStyle);
  }

  if (articleDarkMode) {
    themeStyle.textContent = `
      body, html {
        background: #1a1a2e !important;
        color: #e0e0e0 !important;
      }
      article, main, div, section, p, span, li, td, th {
        background-color: transparent !important;
        color: #e0e0e0 !important;
      }
      h1, h2, h3, h4, h5, h6 {
        color: #fff !important;
      }
      a {
        color: #63b3ed !important;
      }
      a:hover {
        color: #90cdf4 !important;
      }
      img {
        opacity: 0.9;
      }
      pre, code {
        background: #2d2d44 !important;
        color: #e0e0e0 !important;
      }
      blockquote {
        border-left-color: #4a5568 !important;
        color: #a0aec0 !important;
      }
      hr {
        border-color: #4a5568 !important;
      }
      table, th, td {
        border-color: #4a5568 !important;
      }
      .byline, .author, .date, figcaption, .caption {
        color: #a0aec0 !important;
      }
    `;
  } else {
    themeStyle.textContent = '';
  }
}

// Bypass mode button handlers
modeButtons.forEach(btn => {
  btn.addEventListener('click', () => {
    modeButtons.forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    selectedMode = btn.dataset.mode;
    console.log('Bypass mode changed to:', selectedMode);
  });
});

// Archive button handlers
archiveButtons.forEach(btn => {
  btn.addEventListener('click', () => {
    const service = btn.dataset.service;
    const url = urlInput.value.trim();

    if (!url) {
      showStatus('Please enter a URL first', 'error');
      urlInput.focus();
      return;
    }

    if (!isValidUrl(url)) {
      showStatus('Please enter a valid URL', 'error');
      return;
    }

    openArchiveService(service, url);
  });
});

/* [ZeroLabs] 2026-11-25 2:08 PM - edited: errors stay until the next search or a reload */
// A success message's 5 s hide timer was never cancelled, so an error shown within
// 5 s of an earlier success (fast repeated requests, e.g. a rate-limit 429) vanished.
// Every new message now cancels the pending timer; only success messages start one.
let statusHideTimer = null;

// Show status message
function showStatus(message, type = 'info') {
  clearTimeout(statusHideTimer);
  statusHideTimer = null;

  statusMessage.className = `status-message ${type}`;
  statusMessage.querySelector('.status-content').textContent = message;
  statusMessage.style.display = 'block';

  if (type === 'success') {
    statusHideTimer = setTimeout(() => {
      statusMessage.style.display = 'none';
    }, 5000);
  }
}

// Hide status message
function hideStatus() {
  clearTimeout(statusHideTimer);
  statusHideTimer = null;
  statusMessage.style.display = 'none';
}

/* [ZeroLabs] 2026-11-25 1:42 PM - added: other outlets list (see also: server.js /api/other-outlets) */
// Each outlet is a collapsed row with its name only; opening it shows the headline
// (which may wrap) and a button that loads that article through PressReleased.
const otherOutletsPanel = document.getElementById('otherOutlets');
const otherOutletsList = document.getElementById('otherOutletsList');
let otherOutletsRequest = 0;

function hideOtherOutlets() {
  otherOutletsRequest++;
  otherOutletsPanel.style.display = 'none';
  otherOutletsList.innerHTML = '';
}

function formatOutletDate(dateText) {
  const date = new Date(dateText);
  if (isNaN(date.getTime())) return '';
  return date.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

function buildOutletRow(outlet) {
  const row = document.createElement('details');
  row.className = 'outlet-row';
  /* [ZeroLabs] 2026-11-25 4:06 PM - added: feature the top match, opened, with a badge */
  if (outlet.topMatch) {
    row.classList.add('outlet-row-top');
    row.open = true;
  }

  const summary = document.createElement('summary');
  summary.className = 'outlet-name';

  const name = document.createElement('span');
  name.textContent = outlet.source;
  summary.appendChild(name);

  if (outlet.topMatch) {
    const badge = document.createElement('span');
    badge.className = 'outlet-badge';
    badge.textContent = 'Very likely the same story';
    summary.appendChild(badge);
  }
  row.appendChild(summary);

  const body = document.createElement('div');
  body.className = 'outlet-body';

  const headline = document.createElement('p');
  headline.className = 'outlet-headline';
  headline.textContent = outlet.title;
  body.appendChild(headline);

  const dateLabel = formatOutletDate(outlet.date);
  if (dateLabel) {
    const date = document.createElement('p');
    date.className = 'outlet-date';
    date.textContent = dateLabel;
    body.appendChild(date);
  }

  const loadButton = document.createElement('button');
  loadButton.className = 'archive-btn outlet-load-btn';
  loadButton.textContent = 'Load this article';
  loadButton.addEventListener('click', () => {
    urlInput.value = outlet.url;
    handleFetchArticle();
  });
  body.appendChild(loadButton);

  row.appendChild(body);
  return row;
}

async function loadOtherOutlets(url) {
  const requestId = ++otherOutletsRequest;
  otherOutletsList.innerHTML = '<p class="outlet-searching">Searching other outlets...</p>';
  otherOutletsPanel.style.display = 'block';

  let outlets = [];
  try {
    const response = await fetch(`${API_URL}/api/other-outlets?url=${encodeURIComponent(url)}`);
    const data = await response.json();
    outlets = Array.isArray(data.outlets) ? data.outlets : [];
  } catch (_) {
    outlets = [];
  }

  // A newer fetch or a clear happened while this search ran.
  if (requestId !== otherOutletsRequest) return;

  otherOutletsList.innerHTML = '';
  if (!outlets.length) {
    const none = document.createElement('p');
    none.className = 'outlet-searching';
    none.textContent = 'No other outlets with this story were found.';
    otherOutletsList.appendChild(none);
    return;
  }
  outlets.forEach(outlet => otherOutletsList.appendChild(buildOutletRow(outlet)));
}

// Normalize URL (add https:// if missing)
function normalizeUrl(string) {
  string = string.trim();
  if (!string.match(/^https?:\/\//i)) {
    string = 'https://' + string;
  }
  return string;
}

// Validate URL
function isValidUrl(string) {
  try {
    const url = new URL(string);
    return url.protocol === 'http:' || url.protocol === 'https:';
  } catch (_) {
    return false;
  }
}

// Set loading state
function setLoading(isLoading) {
  fetchBtn.disabled = isLoading;
  const btnText = fetchBtn.querySelector('.btn-text');
  const btnLoading = fetchBtn.querySelector('.btn-loading');

  if (isLoading) {
    btnText.style.display = 'none';
    btnLoading.style.display = 'inline-flex';
    urlInput.disabled = true;
  } else {
    btnText.style.display = 'inline';
    btnLoading.style.display = 'none';
    urlInput.disabled = false;
  }
}

// Main fetch article function
async function handleFetchArticle() {
  let url = urlInput.value.trim();

  if (!url) {
    showStatus('Please enter a URL', 'error');
    urlInput.focus();
    return;
  }

  url = normalizeUrl(url);
  urlInput.value = url;

  if (!isValidUrl(url)) {
    showStatus('Please enter a valid URL', 'error');
    urlInput.focus();
    return;
  }

  articleDisplay.style.display = 'none';
  hideStatus();
  hideOtherOutlets();
  setLoading(true);

  showStatus('Fetching article...', 'info');

  /* [ZeroLabs] 2026-11-19 9:15 PM - edited: show this request's own place in the queue */
  // queued is the whole queue, including this request and every request behind it,
  // so the old "N ahead of you" grew while others joined. The server now finds this
  // request by its queue id and reports how many are really ahead.
  const queueId = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
  let queuePoller = null;
  const startQueuePoller = () => {
    queuePoller = setInterval(async () => {
      try {
        const qs = await fetch(`${API_URL}/api/queue-status?id=${encodeURIComponent(queueId)}`).then(r => r.json());
        /* [ZeroLabs] 2026-11-25 2:08 PM - added: a late queue reply must not cover the result */
        // This reply can arrive after the request already finished and showed its
        // result or error; the poller is stopped by then, so drop the reply.
        if (queuePoller === null) return;
        let ahead = typeof qs.ahead === 'number' ? qs.ahead : -1;
        // An old server without ?id support: every queued request is ahead except ours.
        if (typeof qs.ahead !== 'number' && qs.queued > 0) ahead = qs.queued - 1;

        if (ahead >= 0) {
          const waitingFor = ahead + qs.active;
          showStatus(`Waiting in queue - ${waitingFor} request${waitingFor !== 1 ? 's' : ''} ahead of you...`, 'info');
        } else {
          showStatus('Fetching article...', 'info');
        }
      } catch (_) {}
    }, 1000);
  };
  const stopQueuePoller = () => { clearInterval(queuePoller); queuePoller = null; };
  startQueuePoller();

  try {
    let response, data;

    /* [ZeroLabs] 2026-08-21 5:52 PM - edited: retry through server memory restart (see also: server.js) */
    // The server drains and restarts itself when it nears AlwaysData's memory
    // cap, answering with 503 + restarting. Wait for it to come back instead of
    // surfacing an error the user can only fix by clicking again.
    const MAX_RESTART_RETRIES = 2;
    for (let attempt = 0; ; attempt++) {
      response = await fetch(`${API_URL}/api/proxy`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-PR-Queue-Id': queueId },
        body: JSON.stringify({ url, mode: selectedMode })
      });

      data = await response.json();

      if (response.status === 503 && data.restarting && attempt < MAX_RESTART_RETRIES) {
        const waitMs = (Number(data.retryAfter) || 5) * 1000;
        showStatus('Server is freeing memory, retrying shortly...', 'info');
        await new Promise(r => setTimeout(r, waitMs));
        continue;
      }
      break;
    }

    if (!response.ok || data.error) {
      throw new Error(data.message || data.error || 'Failed to fetch article');
    }

    /* [ZeroLabs] 2026-11-25 2:08 PM - added: stop queue updates before the result shows */
    stopQueuePoller();
    currentArticleUrl = url;
    displayArticle(data, url);

    // Show status with source info
    const isArchive = data.source?.startsWith('archive') || data.fetchMethod === 'archive';
    let sourceInfo = isArchive
      ? '📦 Plundered from the archives!'
      : (data.fetchMethod === 'axios' ? '🔄 Sailed an alternate route!' : '⛵ Treasure secured!');

    // Warn if content is incomplete
    /* [ZeroLabs] 2026-11-17 8:13 PM - changed: Times app API teasers get their own warning */
    /* [ZeroLabs] 2026-11-25 12:56 PM - added: note for Reuters text from MSN (see also: server.js) */
    if (data.incomplete && data.fetchMethod === 'times-app-api') {
      sourceInfo += ' ⚠️ Teaser only - the full article needs a Times subscriber login.';
    } else if (data.fetchMethod === 'reuters-msn') {
      sourceInfo += ' Text from the copy Reuters syndicated to MSN; it can be an earlier version of the story.';
    } else if (data.fetchMethod === 'msn-syndication') {
      /* [ZeroLabs] 2026-11-25 1:12 PM - added: note for publisher text from MSN */
      sourceInfo += ' Text from the copy the publisher syndicated to MSN; it can be an earlier version of the story.';
    } else if (data.incomplete) {
      sourceInfo += ' ⚠️ Content may be incomplete - archive might have partial paywall.';
    }
    showStatus(`${sourceInfo}`, data.incomplete ? 'warning' : 'success');

  } catch (error) {
    console.error('Error fetching article:', error);
    /* [ZeroLabs] 2026-11-25 2:08 PM - added: stop queue updates before the error shows */
    stopQueuePoller();
    /* [ZeroLabs] 2026-11-25 1:42 PM - edited: failed fetch offers other outlets */
    // Only the "unable to retrieve" failures get the outlet list; other errors
    // (blocked site, bad link, network) show their own message as before.
    if (/unable to retrieve this article/i.test(error.message)) {
      showStatus('PressReleased was unable to pull the article from the requested source. Try the Archive.today or UnWall options above, or continue to one of the other outlets below that cover the same story.', 'error');
      loadOtherOutlets(url);
    } else {
      showStatus(`Error: ${error.message}`, 'error');
    }
  } finally {
    stopQueuePoller();
    setLoading(false);
  }
}

// Display article in iframe
function displayArticle(data, originalUrl) {
  // Extract domain from URL
  let domain = 'Unknown';
  try {
    /* [ZeroLabs] 2026-07-11 12:13 PM - edited: strip leading www. from domain */
    domain = new URL(originalUrl || data.url).hostname.replace(/^www\./, '');
  } catch (e) {}

  // Determine display method
  let displayMethod = 'Direct';
  let methodIcon = '✅';
  const isArchiveSource = data.source?.startsWith('archive') || data.fetchMethod === 'archive';
  if (isArchiveSource) {
    displayMethod = 'Archive';
    methodIcon = '📦';
  } else if (data.fetchMethod === 'axios') {
    displayMethod = 'Fallback (axios)';
    methodIcon = '🔄';
  } else if (data.fetchMethod === 'httpcloak') {
    displayMethod = 'HTTPCloak';
    methodIcon = '🛡️';
  }

  /* [ZeroLabs] 2026-07-11 12:13 PM - added: show AlwaysData relay in status bar */
  const metaInfo = `
    <strong>Domain:</strong> ${domain} &nbsp;|&nbsp;
    <strong>Method:</strong> ${methodIcon} ${displayMethod}
    ${data.viaFallback === 'alwaysdata' ? `&nbsp;|&nbsp; <strong>Relay:</strong> AlwaysData` : ''}
    ${data.archiveUrl ? `&nbsp;|&nbsp; <a href="${data.archiveUrl}" target="_blank">View Archive</a>` : ''}
  `;
  articleMeta.innerHTML = metaInfo;

  const iframeDoc = articleFrame.contentDocument || articleFrame.contentWindow.document;
  iframeDoc.open();

  // Handle reader mode content (has title, content, textContent)
  if (data.content) {
    const readerHtml = `
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="UTF-8">
        <base target="_blank">
        <title>${data.title || 'Article'}</title>
        <style>
          *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
          html { font-size: 18px; }
          body {
            font-family: Georgia, 'Times New Roman', serif;
            background: #fff;
            color: #1a1a1a;
            line-height: 1.75;
            padding: 2.5rem 1.5rem 4rem;
          }
          article {
            max-width: 680px;
            margin: 0 auto;
          }
          h1 {
            font-family: Georgia, 'Times New Roman', serif;
            font-size: 2rem;
            font-weight: 700;
            line-height: 1.25;
            margin-bottom: 1rem;
            color: #111;
          }
          .byline {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
            font-size: 0.85rem;
            color: #666;
            margin-bottom: 0.35rem;
            font-weight: 500;
          }
          .excerpt {
            font-size: 1.1rem;
            color: #444;
            border-left: 3px solid #ccc;
            padding-left: 1rem;
            margin: 1rem 0 1.5rem;
            font-style: italic;
          }
          .meta-divider {
            border: none;
            border-top: 1px solid #e0e0e0;
            margin: 1.5rem 0;
          }
          .content p {
            margin-bottom: 1.4rem;
          }
          .content h2 {
            font-size: 1.4rem;
            font-weight: 700;
            margin: 2rem 0 0.75rem;
            color: #111;
          }
          .content h3 {
            font-size: 1.2rem;
            font-weight: 700;
            margin: 1.75rem 0 0.6rem;
            color: #111;
          }
          .content a {
            color: #1a6fa8;
            text-decoration: underline;
            text-underline-offset: 2px;
          }
          .content a:hover { color: #0e4d78; }
          .content img {
            max-width: 100%;
            height: auto;
            display: block;
            margin: 1.5rem auto;
            border-radius: 4px;
          }
          .content figure {
            margin: 1.5rem 0;
          }
          .content figcaption {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
            font-size: 0.8rem;
            color: #777;
            margin-top: 0.4rem;
            text-align: center;
          }
          .content blockquote {
            border-left: 3px solid #ccc;
            margin: 1.5rem 0;
            padding: 0.25rem 0 0.25rem 1.25rem;
            color: #555;
            font-style: italic;
          }
          .content ul, .content ol {
            padding-left: 1.5rem;
            margin-bottom: 1.4rem;
          }
          .content li { margin-bottom: 0.4rem; }
          .content hr {
            border: none;
            border-top: 1px solid #e0e0e0;
            margin: 2rem 0;
          }
          .content pre, .content code {
            font-family: 'Courier New', monospace;
            font-size: 0.875rem;
            background: #f5f5f5;
            border-radius: 3px;
          }
          .content pre {
            padding: 1rem;
            overflow-x: auto;
            margin-bottom: 1.4rem;
          }
          .content code { padding: 0.1em 0.3em; }
        </style>
      </head>
      <body>
        <article>
          <h1>${data.title || ''}</h1>
          ${data.byline ? `<p class="byline">By ${data.byline}${data.siteName ? ` &mdash; ${data.siteName}` : ''}</p>` : (data.siteName ? `<p class="byline">${data.siteName}</p>` : '')}
          ${data.excerpt ? `<p class="excerpt">${data.excerpt}</p>` : ''}
          <hr class="meta-divider">
          <div class="content">${data.content}</div>
        </article>
      </body>
      </html>
    `;
    iframeDoc.write(readerHtml);
  } else if (data.html) {
    iframeDoc.write(data.html);
  } else if (data.archiveRedirectUrl) {
    iframeDoc.close();
    articleFrame.src = data.archiveRedirectUrl;
  } else if (data.extractedContent) {
    // Fallback: JSON-LD extracted text (no HTML available)
    const extractedHtml = `
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="UTF-8">
        <base target="_blank">
        <title>${data.title || 'Article'}</title>
      </head>
      <body>
        <article>
          <h1>${data.title || ''}</h1>
          <div class="extracted-content">${data.extractedContent.replace(/\n/g, '<br>')}</div>
        </article>
      </body>
      </html>
    `;
    iframeDoc.write(extractedHtml);
  } else {
    iframeDoc.write('<p>No content available</p>');
  }
  iframeDoc.close();

  // Ensure all links open in new tab (prevents iframe nesting)
  if (!iframeDoc.querySelector('base')) {
    const base = iframeDoc.createElement('base');
    base.target = '_blank';
    iframeDoc.head?.insertBefore(base, iframeDoc.head.firstChild);
  }

  const style = iframeDoc.createElement('style');
  style.textContent = `
    html, body {
      overflow-x: hidden !important;
      width: 100% !important;
      max-width: 100% !important;
      box-sizing: border-box !important;
    }
    body {
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
      line-height: 1.6;
      color: #333;
      margin: 0 auto;
      padding: 20px;
      background: #fff;
    }
    * { max-width: 100vw !important; box-sizing: border-box !important; }
    img { max-width: 100% !important; height: auto !important; }
    a { color: #1a73e8; }
    pre, code { background: #f5f5f5; padding: 2px 6px; border-radius: 3px; }
    .extracted-content { padding: 20px 0; }
  `;
  iframeDoc.head.appendChild(style);

  // Apply dark mode and text size if enabled
  applyArticleTheme();
  applyTextSize();

  articleDisplay.style.display = 'block';
  articleDisplay.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// Clear and reset
function handleClear() {
  urlInput.value = '';
  currentArticleUrl = '';
  articleDisplay.style.display = 'none';
  hideStatus();
  hideOtherOutlets();
  urlInput.focus();

  const iframeDoc = articleFrame.contentDocument || articleFrame.contentWindow.document;
  iframeDoc.open();
  iframeDoc.write('');
  iframeDoc.close();
}

// Open archive service (find existing or create new snapshot)
async function openArchiveService(service, url) {
  /* [ZeroLabs] 2026-11-25 12:44 PM - edited: open archive.ph in the browser */
  // The old /api/archive-redirect route fetched the snapshot from the server and
  // got a connection timeout (502) or archive.ph's 429 CAPTCHA, which it serves
  // to datacenter IPs. The user's own browser gets the snapshot page normally.
  // /newest/ expects the article URL unencoded.
  if (service === 'archive.today' || service === 'archive.ph' || service === 'archive.is') {
    window.open(`https://archive.ph/newest/${url}`, '_blank');
    showStatus(`Opened Archive.today`, 'success');
    return;
  }

  // Archive.org - use Save Page Now API
  if (service === 'archive.org') {
    showStatus('Checking Wayback Machine...', 'info');

    // First check if it exists, if not trigger save
    const saveUrl = `https://web.archive.org/save/${url}`;
    const viewUrl = `https://web.archive.org/web/${url}`;

    // Try to save first (this also works if already archived)
    window.open(saveUrl, '_blank');
    showStatus('Opened Archive.org (saving if needed)', 'success');
    return;
  }

  /* [ZeroLabs] 2026-11-23 11:24 AM - changed: replaced Smry.ai with UnWall */
  // UnWall reads the article in the user's own browser, so Cloudflare's proof
  // gate on api.unwall.app is satisfied. The URL format is the article URL with
  // the scheme removed: https://unwall.app/www.reuters.com/...
  if (service === 'unwall.app') {
    const bareUrl = url.replace(/^https?:\/\//, '');
    window.open(`https://unwall.app/${bareUrl}`, '_blank');
    showStatus('Opened UnWall', 'success');
    return;
  }

  showStatus('Unknown archive service', 'error');
}

// Register Service Worker for PWA functionality
if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/service-worker.js')
      .then(registration => console.log('Service Worker registered:', registration))
      .catch(error => console.log('Service Worker registration failed:', error));
  });
}

// PWA Install prompt
let deferredPrompt;
window.addEventListener('beforeinstallprompt', (e) => {
  e.preventDefault();
  deferredPrompt = e;
  console.log('PWA install prompt available');
});

window.addEventListener('appinstalled', () => {
  console.log('PWA installed successfully');
  deferredPrompt = null;
});

// Auto-focus URL input on load
window.addEventListener('load', () => {
  urlInput.focus();
  loadRulesUpdateInfo();
  startQueueStatusPoller();
});

async function loadRulesUpdateInfo() {
  const el = document.getElementById('rulesUpdateInfo');
  if (!el) return;
  try {
    const response = await fetch(`${API_URL}/api/updates/status`);
    const status = await response.json();
    if (status.lastUpdateSuccess) {
      const date = new Date(status.lastUpdateSuccess);
      el.textContent = `Bypass Paywalls Clean rules last updated: ${date.toLocaleString()}`;
    } else {
      el.textContent = 'Bypass Paywalls Clean rules last updated: never';
    }
  } catch (e) {
    el.textContent = 'Bypass Paywalls Clean rules last updated: unknown';
  }
}

function startQueueStatusPoller() {
  const el = document.getElementById('queueStatus');
  if (!el) return;
  const poll = async () => {
    try {
      const qs = await fetch(`${API_URL}/api/queue-status`).then(r => r.json());
      if (qs.active === 0 && qs.queued === 0) {
        el.textContent = 'Queue: idle';
      } else if (qs.queued === 0) {
        el.textContent = 'Queue: 1 processing';
      } else {
        el.textContent = `Queue: 1 processing, ${qs.queued} waiting`;
      }
    } catch (_) {}
  };
  poll();
  setInterval(poll, 2000);
}

// Handle paste event
urlInput.addEventListener('paste', () => {
  setTimeout(() => {
    const pastedUrl = urlInput.value.trim();
    if (isValidUrl(pastedUrl)) {
      console.log('Valid URL pasted:', pastedUrl);
    }
  }, 100);
});
