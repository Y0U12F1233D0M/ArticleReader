/**
 * Data Manager - Handles persistence for settings and rule updates
 * Stores data in /data directory (configurable via DATA_DIR env var)
 * Works with Docker volumes and npm start installations
 */

const fs = require('fs');
const path = require('path');

// Data directory - defaults to ./data relative to project root
// Docker users can set DATA_DIR=/data and mount a volume
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const SETTINGS_FILE = path.join(DATA_DIR, 'settings.json');
const UPDATES_DIR = path.join(DATA_DIR, 'updates');
const UPDATES_FILE = path.join(UPDATES_DIR, 'sites_updated.json');

// Default settings
const DEFAULT_SETTINGS = {
  autoUpdate: true,
  updateFrequency: '1h',  // '1h', '6h', '24h', 'weekly'
  updateUrl: 'https://gitflic.ru/project/magnolia1234/bpc_updates/blob/raw?file=sites_updated.json&branch=main',
  fallbackUrls: [],
  lastUpdateCheck: null,
  lastUpdateSuccess: null,
  rulesVersion: null,
  newRulesCount: 0
};

class DataManager {
  constructor() {
    this.initialized = false;
  }

  /**
   * Ensure data directories exist
   * Creates /data and /data/updates if they don't exist
   */
  ensureDirectories() {
    try {
      if (!fs.existsSync(DATA_DIR)) {
        fs.mkdirSync(DATA_DIR, { recursive: true });
        console.log(`[DataManager] Created data directory: ${DATA_DIR}`);
      }
      if (!fs.existsSync(UPDATES_DIR)) {
        fs.mkdirSync(UPDATES_DIR, { recursive: true });
        console.log(`[DataManager] Created updates directory: ${UPDATES_DIR}`);
      }
      this.initialized = true;
      return true;
    } catch (error) {
      console.error(`[DataManager] Failed to create directories: ${error.message}`);
      console.warn('[DataManager] Continuing without persistence - settings will not be saved');
      return false;
    }
  }

  /**
   * Load settings from disk
   * Returns default settings if file doesn't exist or is invalid
   */
  loadSettings() {
    if (!this.initialized) {
      this.ensureDirectories();
    }

    try {
      if (fs.existsSync(SETTINGS_FILE)) {
        const data = fs.readFileSync(SETTINGS_FILE, 'utf8');
        const settings = JSON.parse(data);
        // Merge with defaults to ensure all keys exist
        return { ...DEFAULT_SETTINGS, ...settings };
      }
    } catch (error) {
      console.error(`[DataManager] Failed to load settings: ${error.message}`);
    }

    return { ...DEFAULT_SETTINGS };
  }

  /**
   * Save settings to disk
   * @param {Object} settings - Settings object to save
   */
  saveSettings(settings) {
    if (!this.initialized) {
      this.ensureDirectories();
    }

    try {
      const data = JSON.stringify(settings, null, 2);
      fs.writeFileSync(SETTINGS_FILE, data, 'utf8');
      console.log('[DataManager] Settings saved');
      return true;
    } catch (error) {
      console.error(`[DataManager] Failed to save settings: ${error.message}`);
      return false;
    }
  }

  /**
   * Update specific settings fields
   * @param {Object} updates - Object with settings to update
   */
  updateSettings(updates) {
    const settings = this.loadSettings();
    const newSettings = { ...settings, ...updates };
    return this.saveSettings(newSettings);
  }

  /**
   * Load downloaded rule updates from disk
   * Returns null if no updates exist
   */
  loadUpdatedRules() {
    if (!this.initialized) {
      this.ensureDirectories();
    }

    try {
      if (fs.existsSync(UPDATES_FILE)) {
        const data = fs.readFileSync(UPDATES_FILE, 'utf8');
        const rules = JSON.parse(data);
        console.log(`[DataManager] Loaded ${Object.keys(rules).length} updated rules from disk`);
        return rules;
      }
    } catch (error) {
      console.error(`[DataManager] Failed to load updated rules: ${error.message}`);
    }

    return null;
  }

  /**
   * Save downloaded rule updates to disk
   * @param {Object} rules - Rules object to save
   */
  saveUpdatedRules(rules) {
    if (!this.initialized) {
      this.ensureDirectories();
    }

    try {
      const data = JSON.stringify(rules, null, 2);
      fs.writeFileSync(UPDATES_FILE, data, 'utf8');
      console.log(`[DataManager] Saved ${Object.keys(rules).length} updated rules to disk`);
      return true;
    } catch (error) {
      console.error(`[DataManager] Failed to save updated rules: ${error.message}`);
      return false;
    }
  }

  /**
   * Get current update status for API responses
   */
  getUpdateStatus() {
    const settings = this.loadSettings();
    return {
      autoUpdate: settings.autoUpdate,
      updateFrequency: settings.updateFrequency,
      updateUrl: settings.updateUrl,
      lastUpdateCheck: settings.lastUpdateCheck,
      lastUpdateSuccess: settings.lastUpdateSuccess,
      rulesVersion: settings.rulesVersion,
      newRulesCount: settings.newRulesCount
    };
  }

  /**
   * Get data directory path (for debugging/info)
   */
  getDataDir() {
    return DATA_DIR;
  }
}

module.exports = new DataManager();
