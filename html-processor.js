/**
 * HTML Post-Processor
 * Applies BPC-style DOM manipulation to HTML responses
 */

const { JSDOM, VirtualConsole } = require('jsdom');
const createDOMPurify = require('dompurify');
const bpcRules = require('./bpc-rules');

// DOMPurify options matching BPC extension
const DOMPURIFY_OPTIONS = {
  ADD_TAGS: ['amp-img', 'iframe', 'list'],
  ADD_ATTR: ['allow', 'allowfullscreen', 'frameborder', 'itemprop', 'layout', 'target']
};

// Create a virtual console that suppresses CSS parsing errors
function createSilentConsole() {
  const vc = new VirtualConsole();
  vc.on('error', () => {}); // Suppress CSS parsing errors
  return vc;
}

/* [ZeroLabs] 2026-08-21 5:45 PM - added: shared JSDOM size guard + window release (see also: server.js) */
// AlwaysData free tier caps the account at 256MB total; a JSDOM window that is
// never closed keeps its timers/event loop alive and is never collected, so RSS
// ratchets up until the process is killed. Every JSDOM here must be released.
const JSDOM_SIZE_LIMIT = 200000;

function releaseDom(dom) {
  if (!dom) return;
  try { dom.window.close(); } catch (e) { /* already torn down */ }
}

class HtmlProcessor {
  /**
   * Process HTML based on BPC rules
   * @param {string} html - Raw HTML content
   * @param {string} url - The source URL
   * @returns {string} - Processed HTML
   */
  /* [ZeroLabs] 2026-08-21 5:45 PM - edited: release JSDOM window after use */
  process(html, url) {
    if (html.length > JSDOM_SIZE_LIMIT) return html;
    let dom;
    try {
      dom = new JSDOM(html, { virtualConsole: createSilentConsole() });
      const document = dom.window.document;

      // Apply cs_code rules (class removal, element hiding, etc.)
      this.applyCsCode(document, url);

      // Block/remove scripts matching block_regex
      this.removeBlockedScripts(document, url);

      // Remove inline JS if needed
      if (bpcRules.shouldBlockInlineJs(url)) {
        this.removeInlineScripts(document);
      }

      // Apply DOMPurify if needed
      if (bpcRules.needsDomPurify(url)) {
        return this.sanitizeHtml(dom.serialize(), dom.window);
      }

      return dom.serialize();
    } catch (error) {
      console.error('[Processor] Error processing HTML:', error.message);
      return html;
    } finally {
      releaseDom(dom);
    }
  }

  /**
   * Apply cs_code rules to the document
   * @param {Document} document
   * @param {string} url
   */
  applyCsCode(document, url) {
    const csCode = bpcRules.getCsCode(url);

    for (const rule of csCode) {
      try {
        // Add style
        if (rule.add_style) {
          const style = document.createElement('style');
          style.textContent = rule.add_style;
          if (document.head) {
            document.head.appendChild(style);
          }
        }

        // Hide element via CSS
        if (rule.hide_elem) {
          const style = document.createElement('style');
          style.textContent = `${rule.hide_elem} { display: none !important; }`;
          if (document.head) {
            document.head.appendChild(style);
          }
        }

        // Conditional rules
        if (rule.cond) {
          const elements = document.querySelectorAll(rule.cond);
          elements.forEach(elem => {
            // Remove element
            if (rule.rm_elem) {
              elem.remove();
            }

            // Remove classes
            if (rule.rm_class) {
              const classes = rule.rm_class.split(/[,|]/).map(c => c.trim());
              classes.forEach(cls => elem.classList.remove(cls));
            }

            // Remove attributes
            if (rule.rm_attrib) {
              const attrs = rule.rm_attrib.split('|');
              attrs.forEach(attr => elem.removeAttribute(attr));
            }

            // Set attribute
            if (rule.set_attrib && rule.set_attrib.includes('|')) {
              const [attr, value] = rule.set_attrib.split('|');
              elem.setAttribute(attr, value);
            }
          });
        }
      } catch (e) {
        console.error('[Processor] Error applying cs_code rule:', e.message);
      }
    }
  }

  /**
   * Remove scripts matching block_regex patterns
   * @param {Document} document
   * @param {string} url
   */
  removeBlockedScripts(document, url) {
    const patterns = bpcRules.getBlockPatterns(url);

    if (patterns.length === 0) return;

    // Remove script tags with src matching patterns
    const scripts = document.querySelectorAll('script[src]');
    scripts.forEach(script => {
      const src = script.getAttribute('src');
      for (const pattern of patterns) {
        if (pattern.test(src)) {
          script.remove();
          break;
        }
      }
    });

    // Remove link tags (preload, etc.) matching patterns
    const links = document.querySelectorAll('link[href]');
    links.forEach(link => {
      const href = link.getAttribute('href');
      for (const pattern of patterns) {
        if (pattern.test(href)) {
          link.remove();
          break;
        }
      }
    });
  }

  /**
   * Remove all inline scripts
   * @param {Document} document
   */
  removeInlineScripts(document) {
    const scripts = document.querySelectorAll('script:not([src])');
    scripts.forEach(script => script.remove());
  }

  /**
   * Sanitize HTML with DOMPurify
   * @param {string} html
   * @param {Window} window
   * @returns {string}
   */
  sanitizeHtml(html, window) {
    const DOMPurify = createDOMPurify(window);
    return DOMPurify.sanitize(html, DOMPURIFY_OPTIONS);
  }

  /**
   * Extract article content from JSON-LD
   * @param {string} html - Raw HTML
   * @param {string} url - Source URL
   * @returns {string|null} - Extracted article text or null
   */
  /* [ZeroLabs] 2026-08-21 6:01 PM - edited: extract without building a DOM */
  // This is a search, not a transform, so it never needed a tree. Building one
  // cost ~181MB over 20 calls and was the last unguarded JSDOM site; scanning
  // for the script bodies directly is flat on memory and ~58x faster, with
  // byte-identical output. No size guard needed, so big pages keep their JSON-LD.
  extractFromJsonLd(html, url) {
    try {
      const ldRe = /<script[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
      let match;
      while ((match = ldRe.exec(html)) !== null) {
        try {
          const json = JSON.parse(match[1].replace(/[\r\n\t]/g, ''));

          // Look for articleBody or text
          const articleBody = this.findJsonKey(json, /^articlebody$/i) ||
                             this.findJsonKey(json, /^text$/i);

          if (articleBody) {
            return articleBody;
          }
        } catch (e) {
          continue;
        }
      }

      // Try __NEXT_DATA__
      const nextData = html.match(/<script[^>]*id=["']__NEXT_DATA__["'][^>]*>([\s\S]*?)<\/script>/i);
      if (nextData) {
        try {
          const json = JSON.parse(nextData[1]);
          const text = this.findJsonKey(json, ['blocks', 'body', 'BodyPlainText', 'content', 'contentHtml', 'description', 'html']);
          if (text) {
            return typeof text === 'string' ? text : JSON.stringify(text);
          }
        } catch (e) {
          // Ignore
        }
      }

      return null;
    } catch (error) {
      console.error('[Processor] Error extracting JSON-LD:', error.message);
      return null;
    }
  }

  /**
   * Recursively find a key in JSON object
   * @param {any} json
   * @param {RegExp|string[]} keys
   * @returns {string|null}
   */
  findJsonKey(json, keys) {
    if (Array.isArray(json)) {
      for (const elem of json) {
        const result = this.findJsonKey(elem, keys);
        if (result) return result;
      }
    } else if (typeof json === 'object' && json !== null) {
      for (const [key, value] of Object.entries(json)) {
        let match = false;

        if (keys instanceof RegExp) {
          match = keys.test(key);
        } else if (Array.isArray(keys)) {
          match = keys.includes(key);
        }

        if (match && typeof value === 'string' && value.length > 100) {
          return value;
        }

        const result = this.findJsonKey(value, keys);
        if (result) return result;
      }
    }
    return null;
  }

  /**
   * Remove common paywall elements
   * @param {string} html
   * @returns {string}
   */
  /* [ZeroLabs] 2026-08-21 5:45 PM - edited: size guard + release JSDOM window */
  removePaywallElements(html) {
    if (html.length > JSDOM_SIZE_LIMIT) return html;
    let dom;
    try {
      dom = new JSDOM(html, { virtualConsole: createSilentConsole() });
      const document = dom.window.document;

      // Common paywall selectors
      const paywallSelectors = [
        '[class*="paywall"]',
        '[class*="Paywall"]',
        '[id*="paywall"]',
        '[class*="subscribe"]',
        '[class*="subscription"]',
        '[class*="metered"]',
        '[class*="premium-content"]',
        '.tp-modal',
        '.piano-modal',
        '[data-paywall]'
      ];

      for (const selector of paywallSelectors) {
        try {
          const elements = document.querySelectorAll(selector);
          elements.forEach(el => el.remove());
        } catch (e) {
          // Invalid selector, skip
        }
      }

      // Remove blur classes
      const blurSelectors = [
        '[class*="blur"]',
        '[class*="blurred"]',
        '[class*="truncated"]',
        '[class*="fade-out"]',
        '[class*="gradient-overlay"]'
      ];

      for (const selector of blurSelectors) {
        try {
          const elements = document.querySelectorAll(selector);
          elements.forEach(el => {
            // Remove blur-related classes but keep the element
            const classes = [...el.classList];
            classes.forEach(cls => {
              if (/blur|truncat|fade|gradient/i.test(cls)) {
                el.classList.remove(cls);
              }
            });
          });
        } catch (e) {
          // Invalid selector, skip
        }
      }

      return dom.serialize();
    } catch (error) {
      console.error('[Processor] Error removing paywall elements:', error.message);
      return html;
    } finally {
      releaseDom(dom);
    }
  }

  /**
   * Strip site chrome: nav, site header/footer, sidebars, cookie banners, ads.
   * Leaves article content, main content, and article-level headers intact.
   */
  /* [ZeroLabs] 2026-08-21 5:45 PM - edited: size guard + release JSDOM window */
  stripSiteChrome(html) {
    if (html.length > JSDOM_SIZE_LIMIT) return html;
    let dom;
    try {
      dom = new JSDOM(html, { virtualConsole: createSilentConsole() });
      const document = dom.window.document;

      const removeSelectors = [
        // Semantic chrome
        'nav', 'footer',
        // Site-level header only (not headers inside article/main/section)
        'body > header', 'body > div > header:first-child',
        // Common class patterns
        '[class*="site-header"]', '[class*="site-nav"]', '[class*="site-footer"]',
        '[class*="main-nav"]', '[class*="top-nav"]', '[class*="navbar"]',
        '[class*="sidebar"]', '[class*="side-bar"]',
        '[class*="cookie-banner"]', '[class*="cookie-notice"]', '[class*="gdpr"]',
        '[class*="newsletter-signup"]', '[class*="newsletter-banner"]',
        '[class*="breaking-news"]', '[class*="trending"]',
        '[class*="market-data"]', '[class*="ticker"]',
        '[class*="ad-slot"]', '[class*="advertisement"]', '[class*="banner-ad"]',
        // ARIA roles
        '[role="navigation"]', '[role="banner"]', '[role="contentinfo"]',
        // Common IDs
        '#header', '#site-header', '#navbar', '#navigation',
        '#footer', '#site-footer',
        '#sidebar', '#aside',
        '#cookie-banner', '#cookie-notice',
      ];

      for (const selector of removeSelectors) {
        try {
          document.querySelectorAll(selector).forEach(el => el.remove());
        } catch (e) { /* invalid selector, skip */ }
      }

      return dom.serialize();
    } catch (error) {
      console.error('[Processor] Error stripping site chrome:', error.message);
      return html;
    } finally {
      releaseDom(dom);
    }
  }

  /**
   * Inject CSS + JS into WaPo HTML to make embedded charts/iframes visible.
   * WaPo uses JS to set iframe heights and lazy-load via data-src; since we
   * strip scripts, we replicate that behavior here.
   * @param {string} html
   * @returns {string}
   */
  cleanupWapo(html) {
    // Strip sandbox attributes from iframes — WaPo's sandbox blocks JS redirects
    // (e.g. Datawrapper embeds use window.location.href to redirect; sandbox kills it)
    html = html.replace(/(<iframe[^>]*)\ssandbox="[^"]*"/gi, '$1');
    html = html.replace(/(<iframe[^>]*)\ssandbox='[^']*'/gi, '$1');

    const injection = `
<style id="wapo-cleanup">
/* High-specificity overrides for WaPo's JS-gated visibility patterns */
body iframe, body * iframe { display: block !important; visibility: visible !important; opacity: 1 !important; width: 100% !important; min-height: 450px !important; border: none !important; }
body img, body * img { display: block !important; visibility: visible !important; opacity: 1 !important; max-width: 100% !important; height: auto !important; }
/* Force embed/chart containers visible — WaPo hides these until JS runs */
body [class*="embed"], body [class*="inline-content"], body [class*="graphic"],
body [class*="chart"], body [class*="oembed"], body [class*="flourish"],
body [class*="datawrapper"], body [class*="media-wrapper"], body [class*="media-container"] {
  display: block !important; visibility: visible !important; opacity: 1 !important;
  overflow: visible !important; height: auto !important; min-height: 0 !important;
}
figure { min-height: 0 !important; }
</style>
<script>
(function() {
  // Datawrapper sends postMessage with chart height — listen and apply it
  window.addEventListener('message', function(e) {
    if (e.data && e.data['datawrapper-height']) {
      var iframes = document.querySelectorAll('iframe');
      for (var id in e.data['datawrapper-height']) {
        for (var i = 0; i < iframes.length; i++) {
          if (iframes[i].contentWindow === e.source) {
            iframes[i].style.height = e.data['datawrapper-height'][id] + 'px';
          }
        }
      }
    }
  });
  // Swap data-src -> src for lazy-loaded iframes/images
  function activateLazy() {
    document.querySelectorAll('iframe[data-src]').forEach(function(el) {
      el.src = el.getAttribute('data-src');
      el.removeAttribute('data-src');
    });
    document.querySelectorAll('img[data-src]').forEach(function(el) {
      el.src = el.getAttribute('data-src');
      el.removeAttribute('data-src');
    });
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', activateLazy);
  } else {
    activateLazy();
  }
})();
</script>`;

    if (html.includes('</body>')) {
      return html.replace('</body>', injection + '</body>');
    }
    return html + injection;
  }
}

module.exports = new HtmlProcessor();
