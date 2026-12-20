/**
 * BPC Rules Parser
 * Parses and matches Bypass Paywalls Clean site rules
 */

// Load the sites-full.js rules
const fs = require('fs');
const path = require('path');
const vm = require('vm');

// User agent strings (matching BPC extension)
const USER_AGENTS = {
  googlebot: {
    desktop: 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
    mobile: 'Chrome/137.0.7151.119 Mobile Safari/537.36 (compatible ; Googlebot/2.1 ; +http://www.google.com/bot.html)'
  },
  bingbot: {
    desktop: 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)',
    mobile: 'Chrome/137.0.7151.119 Mobile Safari/537.36 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)'
  },
  facebookbot: {
    desktop: 'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)',
    mobile: 'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)'
  }
};

// Referer strings
const REFERERS = {
  google: 'https://www.google.com/',
  facebook: 'https://www.facebook.com/',
  twitter: 'https://t.co/'
};

class BpcRules {
  constructor() {
    this.sites = {};
    this.domainMap = {};
    this.groupedSites = {};
    this.loadRules();
  }

  loadRules() {
    try {
      const sitesPath = path.join(__dirname, 'sites-full.js');
      const sitesContent = fs.readFileSync(sitesPath, 'utf8');

      // Create a sandbox to execute the sites-full.js
      const sandbox = { defaultSites: {} };
      vm.createContext(sandbox);
      vm.runInContext(sitesContent, sandbox);

      this.sites = sandbox.defaultSites;
      this.buildDomainMap();

      // Logging moved to server startup banner
    } catch (error) {
      console.error('[BPC] Error loading rules:', error.message);
    }
  }

  buildDomainMap() {
    for (const [name, rule] of Object.entries(this.sites)) {
      if (!rule.domain || rule.domain === '#options_on_update' || rule.domain === '#options_enable_new_sites' || rule.domain === '#options_optin_update_rules') {
        continue;
      }

      // Handle grouped sites (including ### group identifiers)
      if (rule.group && Array.isArray(rule.group)) {
        for (const domain of rule.group) {
          this.domainMap[domain] = { ...rule, name, domain };
        }
        this.groupedSites[rule.domain] = rule.group;
      } else if (!rule.domain.startsWith('###')) {
        // Only add non-group domains directly
        this.domainMap[rule.domain] = { ...rule, name };
      }
    }

    // Logging moved to server startup banner
  }

  /**
   * Match a URL to site rules
   * @param {string} url - The URL to match
   * @returns {object|null} - The matching rule or null
   */
  matchUrl(url) {
    try {
      const urlObj = new URL(url);
      let hostname = urlObj.hostname.replace(/^www\./, '');

      // Direct match
      if (this.domainMap[hostname]) {
        return this.domainMap[hostname];
      }

      // Subdomain match
      for (const domain of Object.keys(this.domainMap)) {
        if (hostname.endsWith('.' + domain)) {
          return this.domainMap[domain];
        }
      }

      return null;
    } catch (error) {
      console.error('[BPC] Error matching URL:', error.message);
      return null;
    }
  }

  /**
   * Get request headers for a URL based on BPC rules
   * @param {string} url - The URL to fetch
   * @param {boolean} isMobile - Whether to use mobile user agents
   * @returns {object} - Headers to apply
   */
  getHeaders(url, isMobile = false) {
    const rule = this.matchUrl(url);
    const headers = {};

    if (!rule) {
      return headers;
    }

    // User-Agent spoofing
    let usingGoogleBot = false;
    if (rule.useragent) {
      const uaType = isMobile ? 'mobile' : 'desktop';
      if (USER_AGENTS[rule.useragent]) {
        headers['User-Agent'] = USER_AGENTS[rule.useragent][uaType];
        if (rule.useragent === 'googlebot') {
          usingGoogleBot = true;
        }
      }
    } else if (rule.useragent_custom) {
      headers['User-Agent'] = rule.useragent_custom;
      // Check if it's a Google-related UA
      if (/google/i.test(rule.useragent_custom)) {
        usingGoogleBot = true;
      }
    }

    // Referer spoofing
    if (rule.referer) {
      if (REFERERS[rule.referer]) {
        headers['Referer'] = REFERERS[rule.referer];
      }
    } else if (rule.referer_custom) {
      headers['Referer'] = rule.referer_custom;
    } else if (usingGoogleBot && !headers['Referer']) {
      // Auto-add Google referer when using Google UA (helps bypass some protections)
      headers['Referer'] = REFERERS.google;
    }

    // Random IP (X-Forwarded-For)
    if (rule.random_ip) {
      headers['X-Forwarded-For'] = this.randomIP();
    }

    return headers;
  }

  /**
   * Get cookies to drop for a URL
   * @param {string} url - The URL
   * @returns {string[]} - Array of cookie names to drop
   */
  getCookiesToDrop(url) {
    const rule = this.matchUrl(url);
    if (rule && rule.remove_cookies_select_drop) {
      return rule.remove_cookies_select_drop;
    }
    return [];
  }

  /**
   * Get block regex patterns for a URL
   * @param {string} url - The URL
   * @returns {RegExp[]} - Array of regex patterns to block
   */
  getBlockPatterns(url) {
    const rule = this.matchUrl(url);
    const patterns = [];

    if (!rule) return patterns;

    if (rule.block_regex) {
      // Check for RegExp (including VM sandbox regex objects which fail instanceof)
      if (rule.block_regex instanceof RegExp || (rule.block_regex.source && rule.block_regex.flags !== undefined)) {
        // Recreate RegExp to ensure it works properly
        patterns.push(new RegExp(rule.block_regex.source, rule.block_regex.flags));
      } else if (typeof rule.block_regex === 'string') {
        // Handle template patterns like "temptation\\.{domain}\\/"
        let patternStr = rule.block_regex;
        if (patternStr.includes('{domain}')) {
          const urlObj = new URL(url);
          patternStr = patternStr.replace('{domain}', urlObj.hostname.replace(/\./g, '\\.'));
        }
        patterns.push(new RegExp(patternStr));
      }
    }

    if (rule.block_regex_general) {
      if (rule.block_regex_general instanceof RegExp || (rule.block_regex_general.source && rule.block_regex_general.flags !== undefined)) {
        patterns.push(new RegExp(rule.block_regex_general.source, rule.block_regex_general.flags));
      } else if (typeof rule.block_regex_general === 'string') {
        patterns.push(new RegExp(rule.block_regex_general));
      }
    }

    return patterns;
  }

  /**
   * Check if site needs DOMPurify processing
   * @param {string} url - The URL
   * @returns {boolean}
   */
  needsDomPurify(url) {
    const rule = this.matchUrl(url);
    return rule && rule.cs_dompurify === 1;
  }

  /**
   * Get cs_code rules for DOM manipulation
   * @param {string} url - The URL
   * @returns {object[]} - Array of cs_code rules
   */
  getCsCode(url) {
    const rule = this.matchUrl(url);
    if (rule && rule.cs_code) {
      try {
        if (typeof rule.cs_code === 'string') {
          return JSON.parse(rule.cs_code);
        }
        return rule.cs_code;
      } catch (e) {
        return [];
      }
    }
    return [];
  }

  /**
   * Check if inline JS should be blocked
   * @param {string} url - The URL
   * @returns {boolean}
   */
  shouldBlockInlineJs(url) {
    const rule = this.matchUrl(url);
    return rule && rule.block_js_inline === 1;
  }

  /**
   * Get ld_json extraction rule
   * @param {string} url - The URL
   * @returns {string|null}
   */
  getLdJson(url) {
    const rule = this.matchUrl(url);
    return rule ? (rule.ld_json || rule.ld_json_next || rule.ld_json_url || null) : null;
  }

  /**
   * Check if should fetch from archive.is
   * @param {string} url - The URL
   * @returns {string|null} - Archive selector rule or null
   */
  getArchiveRule(url) {
    const rule = this.matchUrl(url);
    return rule ? (rule.ld_archive_is || null) : null;
  }

  /**
   * Generate random IP for X-Forwarded-For
   * @returns {string}
   */
  randomIP() {
    const parts = [];
    parts.push(Math.floor(Math.random() * 223) + 1);
    for (let i = 0; i < 3; i++) {
      parts.push(Math.floor(Math.random() * 255) + 1);
    }
    return parts.join('.');
  }

  /**
   * Get full rule for debugging
   * @param {string} url - The URL
   * @returns {object|null}
   */
  getRule(url) {
    return this.matchUrl(url);
  }

  /**
   * Merge updated rules into existing rules
   * @param {object} updatedRules - Object of rules to merge
   * @returns {object} - { added: number, updated: number }
   */
  mergeUpdatedRules(updatedRules) {
    let added = 0;
    let updated = 0;

    for (const [name, rule] of Object.entries(updatedRules)) {
      if (this.sites[name]) {
        // Merge with existing rule - new fields take precedence
        this.sites[name] = { ...this.sites[name], ...rule };
        updated++;
        console.log(`[BPC] Updated rule: ${name}`);
      } else {
        // Add new rule
        this.sites[name] = rule;
        added++;
        console.log(`[BPC] Added new rule: ${name}`);
      }
    }

    // Rebuild domain map to reflect changes
    this.domainMap = {};
    this.groupedSites = {};
    this.buildDomainMap();

    console.log(`[BPC] Merge complete: ${added} added, ${updated} updated, ${Object.keys(this.domainMap).length} total domains`);

    return { added, updated };
  }

  /**
   * Reload rules from disk (base + saved updates)
   * Called on server startup
   */
  reloadFromDisk() {
    // Reload base rules
    this.loadRules();

    // Load and merge saved updates
    try {
      const dataManager = require('./data-manager');
      const savedUpdates = dataManager.loadUpdatedRules();
      if (savedUpdates && Object.keys(savedUpdates).length > 0) {
        console.log(`[BPC] Loading ${Object.keys(savedUpdates).length} saved rule updates`);
        this.mergeUpdatedRules(savedUpdates);
      }
    } catch (error) {
      console.error('[BPC] Failed to load saved updates:', error.message);
    }
  }

  /**
   * Get statistics about loaded rules
   * @returns {object}
   */
  getStats() {
    return {
      totalSites: Object.keys(this.sites).length,
      totalDomains: Object.keys(this.domainMap).length,
      groupedSites: Object.keys(this.groupedSites).length
    };
  }
}

module.exports = new BpcRules();
