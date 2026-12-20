/**
 * Update Service - Handles fetching, translating, and merging rule updates
 * Fetches from GitFlic BPC updates repository
 * Translates browser-extension rules to server-compatible format
 */

const axios = require('axios');
const dataManager = require('./data-manager');

// Server-compatible fields that can be extracted from remote updates
// These are fields that PressReleased can actually use server-side
const SERVER_COMPATIBLE_FIELDS = [
  'domain',
  'group',
  'useragent',
  'useragent_custom',
  'referer',
  'referer_custom',
  'headers_custom',
  'random_ip',
  'block_regex',
  'block_regex_general',
  'remove_cookies_select_drop',
  'remove_cookies_select_hold',
  'allow_cookies',
  'cs_dompurify',
  // These ARE supported by html-processor.js server-side:
  'cs_code',        // DOM manipulation (hide_elem, rm_class, rm_elem, etc.)
  'ld_json',        // JSON-LD content extraction
  'ld_json_next',   // Next.js JSON extraction
  'ld_json_url',    // URL-based JSON extraction
  'block_js_inline' // Block inline JS
];

// Browser-only fields that should be skipped (truly browser-specific)
const BROWSER_ONLY_FIELDS = [
  'cs_param',         // Content script parameters
  'ld_json_source',   // Source-based JSON (browser context)
  'ld_archive_is',    // Archive.is redirect (browser handles this)
  'ld_och_to_unlock', // OneClickHost (browser-specific)
  'block_js',         // Full JS blocking (browser webRequest API)
  'cs_block',         // Content script blocking
  'cs_all_frames',    // All frames directive (browser-specific)
  'cs_clear_lclstrg', // Clear localStorage (browser-specific)
  'amp_unhide',       // AMP unhide (browser-specific)
  'amp_redirect',     // AMP redirect (browser-specific)
  'add_ext_link',     // Extension link (browser UI)
  'add_ext_link_type',
  'nofix'             // Mark as unfixable
];

// Protected sites - these have custom PressReleased handling and should NEVER be updated
// Add domains here if you create custom handlers in server.js
const PROTECTED_SITES = [
  // Custom extractors in server.js
  'bloomberg.com',        // Custom __NEXT_DATA__ extractor
  'dailywire.com',        // Custom __NEXT_DATA__ extractor
  'welt.de',              // Archive fallback required
  'zeit.de',              // Archive fallback required
  'next.ink',             // Archive fallback required (ld_json_url)
  'wsj.com',              // Raw TLS + custom handling
  'washingtonpost.com',   // Raw TLS + custom handling
  'nytimes.com',          // Custom SITE_CONFIG
  'dailymail.co.uk',      // Custom DOM extractor
  'mailplus.co.uk',       // Daily Mail related
  // Groupe Rossel sites (custom API extraction)
  'courrier-picard.fr',
  'lardennais.fr',
  'lest-eclair.fr',
  'liberation-champagne.fr',
  'lunion.fr',
  'aisnenouvelle.fr',
  'lavoixdunord.fr',
  'nordeclair.fr',
  'nordlittoral.fr',
  // Other custom handling
  'inews.co.uk'           // Custom sidebar hiding
];

// Frequency intervals in milliseconds
const FREQUENCY_MS = {
  '1h': 60 * 60 * 1000,
  '6h': 6 * 60 * 60 * 1000,
  '24h': 24 * 60 * 60 * 1000,
  'weekly': 7 * 24 * 60 * 60 * 1000
};

class UpdateService {
  constructor() {
    this.isChecking = false;
    this.updateTimer = null;
    this.bpcRules = null; // Set via setBpcRules()
    this.lastStatus = {
      checking: false,
      error: null,
      newRules: 0,
      updatedRules: 0,
      skippedProtected: 0
    };
  }

  /**
   * Set reference to bpcRules instance (called from server.js)
   */
  setBpcRules(bpcRules) {
    this.bpcRules = bpcRules;
  }

  setCycleTLSFetch(fn) {
    this.cycleTLSFetch = fn;
  }

  /**
   * Check if a domain is protected
   */
  isProtectedSite(domain) {
    if (!domain) return false;
    const domainLower = domain.toLowerCase();
    return PROTECTED_SITES.some(protectedDomain =>
      domainLower === protectedDomain || domainLower.endsWith('.' + protectedDomain)
    );
  }

  /**
   * Check if a rule's domains are all protected
   */
  isProtectedRule(rule) {
    // Check main domain
    if (rule.domain && this.isProtectedSite(rule.domain)) {
      return true;
    }
    // Check grouped domains
    if (rule.group && Array.isArray(rule.group)) {
      return rule.group.some(d => this.isProtectedSite(d));
    }
    return false;
  }

  /**
   * Extract only server-compatible fields from a rule
   */
  extractCompatibleFields(rule) {
    const compatible = {};
    for (const field of SERVER_COMPATIBLE_FIELDS) {
      if (rule[field] !== undefined) {
        compatible[field] = rule[field];
      }
    }
    return compatible;
  }

  /**
   * Validate that a rule object is properly structured
   */
  validateRule(name, rule) {
    // Must be an object
    if (!rule || typeof rule !== 'object') {
      return false;
    }
    // Must have a domain field (unless it's a group identifier starting with ###)
    if (!rule.domain && !name.startsWith('###')) {
      return false;
    }
    return true;
  }

  /**
   * Fetch updates from remote URL
   */
  async fetchRemoteUpdates(url) {
    try {
      console.log(`[UpdateService] Fetching updates from: ${url}`);

      // Use CycleTLS if available (bypasses Cloudflare bot detection on gitflic.ru)
      if (this.cycleTLSFetch) {
        const result = await this.cycleTLSFetch(url, {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
          'Accept': 'application/json, text/plain, */*',
          'Accept-Language': 'en-US,en;q=0.9'
        });
        if (result.status !== 200) throw new Error(`HTTP ${result.status}`);
        return typeof result.data === 'string' ? JSON.parse(result.data) : result.data;
      }

      // Fallback: Use https module directly
      const https = require('https');
      const http = require('http');

      const fetchWithRedirects = (fetchUrl, redirectCount = 0, cookieJar = '') => {
        return new Promise((resolve, reject) => {
          if (redirectCount > 15) {
            reject(new Error('Too many redirects'));
            return;
          }

          const protocol = fetchUrl.startsWith('https') ? https : http;
          const headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Accept': 'application/json, text/plain, */*',
            'Accept-Language': 'en-US,en;q=0.9',
            'Accept-Encoding': 'gzip, deflate, br',
            'Referer': 'https://gitflic.ru/'
          };
          if (cookieJar) headers['Cookie'] = cookieJar;

          const req = protocol.get(fetchUrl, { headers, timeout: 30000 }, (res) => {
            // Collect cookies from response
            const setCookies = res.headers['set-cookie'] || [];
            const newCookies = setCookies.map(c => c.split(';')[0]).join('; ');
            const updatedJar = [cookieJar, newCookies].filter(Boolean).join('; ');

            // Handle redirects manually
            if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
              const redirectUrl = res.headers.location.startsWith('http')
                ? res.headers.location
                : new URL(res.headers.location, fetchUrl).href;
              console.log(`[UpdateService] Redirect ${redirectCount + 1}: ${redirectUrl}`);
              res.resume();
              resolve(fetchWithRedirects(redirectUrl, redirectCount + 1, updatedJar));
              return;
            }

            if (res.statusCode !== 200) {
              reject(new Error(`HTTP ${res.statusCode}`));
              return;
            }

            let data = '';
            res.on('data', chunk => data += chunk);
            res.on('end', () => {
              try {
                resolve(JSON.parse(data));
              } catch (e) {
                reject(new Error('Invalid JSON response'));
              }
            });
          });

          req.on('error', reject);
          req.on('timeout', () => {
            req.destroy();
            reject(new Error('Request timeout'));
          });
        });
      };

      return await fetchWithRedirects(url);
    } catch (error) {
      console.error(`[UpdateService] Fetch failed: ${error.message}`);
      throw error;
    }
  }

  /**
   * Process remote updates - extract compatible fields, skip protected sites
   */
  processRemoteUpdates(remoteData) {
    const processed = {};
    let skippedProtected = 0;
    let skippedInvalid = 0;

    for (const [name, rule] of Object.entries(remoteData)) {
      // Skip metadata entries
      if (name.startsWith('###_')) {
        continue;
      }

      // Validate rule structure
      if (!this.validateRule(name, rule)) {
        console.log(`[UpdateService] Skipping invalid rule: ${name}`);
        skippedInvalid++;
        continue;
      }

      // Check if protected
      if (this.isProtectedRule(rule)) {
        console.log(`[UpdateService] Skipping protected site: ${name}`);
        skippedProtected++;
        continue;
      }

      // Extract only server-compatible fields
      const compatible = this.extractCompatibleFields(rule);

      // Only include if there are useful fields beyond just domain/group
      const hasUsefulFields = Object.keys(compatible).some(
        k => k !== 'domain' && k !== 'group'
      );

      if (hasUsefulFields || compatible.domain) {
        processed[name] = compatible;
      }
    }

    console.log(`[UpdateService] Processed ${Object.keys(processed).length} rules, skipped ${skippedProtected} protected, ${skippedInvalid} invalid`);

    return {
      rules: processed,
      skippedProtected,
      skippedInvalid
    };
  }

  /**
   * Check for updates from remote server
   * @param {boolean} forceCheck - Force check even if recently checked
   * @param {boolean} checkOnly - If true, only check for updates without applying
   */
  async checkForUpdates(forceCheck = false, checkOnly = false) {
    if (this.isChecking) {
      console.log('[UpdateService] Update check already in progress');
      return { error: 'Update check already in progress' };
    }

    this.isChecking = true;
    this.lastStatus = { checking: true, error: null, newRules: 0, updatedRules: 0, skippedProtected: 0 };

    try {
      const settings = dataManager.loadSettings();
      const updateUrl = settings.updateUrl;
      const fallbackUrls = settings.fallbackUrls || [];

      // Try primary URL first, then fallbacks
      let remoteData = null;
      let successUrl = null;

      const urlsToTry = [updateUrl, ...fallbackUrls];

      for (const url of urlsToTry) {
        try {
          remoteData = await this.fetchRemoteUpdates(url);
          successUrl = url;
          break;
        } catch (error) {
          console.log(`[UpdateService] Failed to fetch from ${url}: ${error.message}`);
        }
      }

      if (!remoteData) {
        throw new Error('All update URLs failed');
      }

      // Process the remote updates
      const { rules, skippedProtected, skippedInvalid } = this.processRemoteUpdates(remoteData);

      const availableCount = Object.keys(rules).length;

      if (availableCount === 0) {
        console.log('[UpdateService] No applicable updates found');
        dataManager.updateSettings({
          lastUpdateCheck: new Date().toISOString(),
          newRulesCount: 0,
          updatesAvailable: 0
        });

        this.lastStatus = {
          checking: false,
          error: null,
          newRules: 0,
          updatedRules: 0,
          skippedProtected,
          updatesAvailable: 0
        };

        return {
          success: true,
          newRules: 0,
          updatedRules: 0,
          skippedProtected,
          updatesAvailable: 0,
          message: 'No applicable updates found'
        };
      }

      // If checkOnly mode, compare against already-applied rules
      if (checkOnly) {
        const existingUpdates = dataManager.loadUpdatedRules() || {};
        let newCount = 0;
        for (const [name, rule] of Object.entries(rules)) {
          if (!existingUpdates[name] || JSON.stringify(existingUpdates[name]) !== JSON.stringify(rule)) {
            newCount++;
          }
        }

        console.log(`[UpdateService] Check only: ${newCount} new/changed rules (${availableCount} total remote)`);
        dataManager.updateSettings({
          lastUpdateCheck: new Date().toISOString(),
          updatesAvailable: newCount
        });

        this.lastStatus = {
          checking: false,
          error: null,
          updatesAvailable: newCount,
          skippedProtected
        };

        return {
          success: true,
          updatesAvailable: newCount,
          skippedProtected,
          message: newCount > 0 ? `${newCount} updates available` : 'Up to date'
        };
      }

      // Merge with existing rules
      let mergeResult = { added: 0, updated: 0 };
      if (this.bpcRules) {
        mergeResult = this.bpcRules.mergeUpdatedRules(rules);
      }

      // Save the processed updates to disk
      const existingUpdates = dataManager.loadUpdatedRules() || {};
      const mergedUpdates = { ...existingUpdates, ...rules };
      dataManager.saveUpdatedRules(mergedUpdates);

      // Update settings with timestamp
      const now = new Date().toISOString();
      dataManager.updateSettings({
        lastUpdateCheck: now,
        lastUpdateSuccess: now,
        newRulesCount: mergeResult.added,
        updatesAvailable: 0, // Clear after applying
        rulesVersion: now.split('T')[0] // Use date as version
      });

      console.log(`[UpdateService] Update complete: ${mergeResult.added} added, ${mergeResult.updated} updated`);

      this.lastStatus = {
        checking: false,
        error: null,
        newRules: mergeResult.added,
        updatedRules: mergeResult.updated,
        skippedProtected,
        updatesAvailable: 0
      };

      return {
        success: true,
        updated: true,
        rulesAdded: mergeResult.added,
        rulesUpdated: mergeResult.updated,
        skippedProtected,
        updatesAvailable: 0,
        message: `${mergeResult.added} new rules, ${mergeResult.updated} updated`
      };

    } catch (error) {
      console.error(`[UpdateService] Update check failed: ${error.message}`);

      dataManager.updateSettings({
        lastUpdateCheck: new Date().toISOString()
      });

      this.lastStatus = {
        checking: false,
        error: error.message,
        newRules: 0,
        updatedRules: 0,
        skippedProtected: 0
      };

      return {
        success: false,
        error: error.message
      };

    } finally {
      this.isChecking = false;
    }
  }

  /**
   * Start auto-update timer based on settings
   */
  startAutoUpdate() {
    this.stopAutoUpdate(); // Clear any existing timer

    const settings = dataManager.loadSettings();
    if (!settings.autoUpdate) {
      console.log('[UpdateService] Auto-update disabled');
      return;
    }

    const frequency = settings.updateFrequency || '24h';
    const intervalMs = FREQUENCY_MS[frequency] || FREQUENCY_MS['24h'];

    console.log(`[UpdateService] Starting auto-update timer: ${frequency} (${intervalMs}ms)`);

    this.updateTimer = setInterval(() => {
      console.log('[UpdateService] Auto-update timer triggered');
      this.checkForUpdates().catch(err => {
        console.error('[UpdateService] Auto-update failed:', err.message);
      });
    }, intervalMs);
  }

  /**
   * Stop auto-update timer
   */
  stopAutoUpdate() {
    if (this.updateTimer) {
      clearInterval(this.updateTimer);
      this.updateTimer = null;
      console.log('[UpdateService] Auto-update timer stopped');
    }
  }

  /**
   * Get current status
   */
  getStatus() {
    const settings = dataManager.loadSettings();
    return {
      ...this.lastStatus,
      autoUpdate: settings.autoUpdate,
      updateFrequency: settings.updateFrequency,
      lastUpdateCheck: settings.lastUpdateCheck,
      lastUpdateSuccess: settings.lastUpdateSuccess,
      rulesVersion: settings.rulesVersion,
      updatesAvailable: settings.updatesAvailable || 0
    };
  }

  /**
   * Get list of protected sites
   */
  getProtectedSites() {
    return [...PROTECTED_SITES];
  }
}

module.exports = new UpdateService();
