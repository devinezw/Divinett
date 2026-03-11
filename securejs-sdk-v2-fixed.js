/**
 * SecureJS SDK v2.0.0
 * Security middleware, monitoring, threat detection & alarm system.
 * Modules: Auth · Validator · CSP · Monitor · Alarm
 */

(function (global, factory) {
  typeof exports === 'object' && typeof module !== 'undefined'
    ? module.exports = factory()
    : typeof define === 'function' && define.amd
    ? define(factory)
    : (global.SecureJS = factory());
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // ============================================================
  // UTILITIES
  // ============================================================
  const utils = {
    generateToken(length = 32) {
      const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
      let token = '';
      const randomValues = new Uint8Array(length);
      crypto.getRandomValues(randomValues);
      randomValues.forEach(v => token += chars[v % chars.length]);
      return token;
    },
    async hashPassword(password, salt = null) {
      if (!salt) salt = utils.generateToken(16);
      const encoder = new TextEncoder();
      const data = encoder.encode(password + salt);
      const hashBuffer = await crypto.subtle.digest('SHA-256', data);
      const hashArray = Array.from(new Uint8Array(hashBuffer));
      const hash = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
      return { hash, salt };
    },
    async verifyPassword(password, storedHash, salt) {
      const { hash } = await utils.hashPassword(password, salt);
      return hash === storedHash;
    },
    log(level, message, data = null) {
      const timestamp = new Date().toISOString();
      const entry = { timestamp, level, message, ...(data && { data }) };
      console[level === 'error' ? 'error' : level === 'warn' ? 'warn' : 'log'](
        `[SecureJS][${level.toUpperCase()}] ${message}`, data || ''
      );
      // Push to Monitor event log (deferred lookup avoids forward-reference error)
      try {
        if (typeof Monitor !== 'undefined' && Monitor && typeof Monitor._ingest === 'function') {
          Monitor._ingest({ timestamp, level, message, data });
        }
      } catch (_) { /* Monitor not yet initialised */ }
      return entry;
    }
  };

  // ============================================================
  // MODULE 1: AUTHENTICATION (unchanged from v1, condensed)
  // ============================================================
  const Auth = (() => {
    const _sessions = new Map();
    const _config = {
      sessionDuration: 60 * 60 * 1000,
      maxLoginAttempts: 5,
      lockoutDuration: 15 * 60 * 1000,
      tokenLength: 64,
      requireStrongPassword: true,
    };
    const _loginAttempts = new Map();

    function configure(options = {}) { Object.assign(_config, options); }

    function _isLockedOut(identifier) {
      const record = _loginAttempts.get(identifier);
      if (!record) return false;
      if (record.lockedUntil && Date.now() < record.lockedUntil)
        return { locked: true, remaining: Math.ceil((record.lockedUntil - Date.now()) / 1000) };
      if (record.lockedUntil && Date.now() >= record.lockedUntil) _loginAttempts.delete(identifier);
      return false;
    }

    function _recordFailedAttempt(identifier) {
      const record = _loginAttempts.get(identifier) || { count: 0 };
      record.count += 1;
      if (record.count >= _config.maxLoginAttempts) {
        record.lockedUntil = Date.now() + _config.lockoutDuration;
        utils.log('warn', `Account locked: ${identifier} after ${record.count} failed attempts`);
      }
      _loginAttempts.set(identifier, record);
    }

    function validatePasswordStrength(password) {
      const rules = [
        { test: /.{8,}/, message: 'At least 8 characters' },
        { test: /[A-Z]/, message: 'At least one uppercase letter' },
        { test: /[a-z]/, message: 'At least one lowercase letter' },
        { test: /[0-9]/, message: 'At least one number' },
        { test: /[^A-Za-z0-9]/, message: 'At least one special character' },
      ];
      const failed = rules.filter(r => !r.test.test(password)).map(r => r.message);
      return { valid: failed.length === 0, errors: failed };
    }

    async function register(identifier, password, metadata = {}) {
      if (_config.requireStrongPassword) {
        const strength = validatePasswordStrength(password);
        if (!strength.valid) return { success: false, errors: strength.errors };
      }
      const { hash, salt } = await utils.hashPassword(password);
      utils.log('info', `User registered: ${identifier}`);
      return { success: true, credentials: { identifier, hash, salt, metadata } };
    }

    async function login(identifier, password, storedCredentials) {
      const lockout = _isLockedOut(identifier);
      if (lockout) return { success: false, error: `Account locked. Try again in ${lockout.remaining}s.` };
      if (!storedCredentials || !storedCredentials.hash) {
        _recordFailedAttempt(identifier);
        return { success: false, error: 'Invalid credentials.' };
      }
      const valid = await utils.verifyPassword(password, storedCredentials.hash, storedCredentials.salt);
      if (!valid) {
        _recordFailedAttempt(identifier);
        utils.log('warn', `Failed login attempt for: ${identifier}`);
        return { success: false, error: 'Invalid credentials.' };
      }
      _loginAttempts.delete(identifier);
      const token = utils.generateToken(_config.tokenLength);
      const session = { identifier, token, createdAt: Date.now(), expiresAt: Date.now() + _config.sessionDuration, metadata: storedCredentials.metadata || {} };
      _sessions.set(token, session);
      utils.log('info', `Login successful: ${identifier}`);
      return { success: true, token, session };
    }

    function validateSession(token) {
      const session = _sessions.get(token);
      if (!session) return { valid: false, error: 'Session not found.' };
      if (Date.now() > session.expiresAt) { _sessions.delete(token); return { valid: false, error: 'Session expired.' }; }
      session.expiresAt = Date.now() + _config.sessionDuration;
      return { valid: true, session };
    }

    function logout(token) {
      const existed = _sessions.has(token);
      _sessions.delete(token);
      return { success: existed };
    }

    function generateCSRFToken() { return utils.generateToken(32); }
    function validateCSRFToken(req, sess) { return req === sess; }

    return { configure, register, login, logout, validateSession, validatePasswordStrength, generateCSRFToken, validateCSRFToken };
  })();

  // ============================================================
  // MODULE 2: INPUT VALIDATION & SANITIZATION (unchanged from v1)
  // ============================================================
  const Validator = (() => {
    function sanitizeHTML(input) {
      if (typeof input !== 'string') return '';
      return input.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#x27;').replace(/\//g,'&#x2F;');
    }
    function sanitizeSQL(input) {
      if (typeof input !== 'string') return '';
      return input.replace(/'/g,"''").replace(/;/g,'').replace(/--/g,'').replace(/\/\*/g,'').replace(/\*\//g,'').replace(/xp_/gi,'').replace(/\b(DROP|DELETE|INSERT|UPDATE|ALTER|CREATE|EXEC|UNION|SELECT)\b/gi,'');
    }
    function sanitizeFilePath(input) {
      if (typeof input !== 'string') return '';
      return input.replace(/\.\.\//g,'').replace(/\.\./g,'').replace(/[<>:"|?*]/g,'');
    }
    function stripTags(input) { return typeof input !== 'string' ? '' : input.replace(/<[^>]*>/g,''); }
    function sanitizeURL(input) {
      if (typeof input !== 'string') return '';
      try { const url = new URL(input); return ['http:','https:'].includes(url.protocol) ? url.toString() : ''; } catch { return ''; }
    }
    const patterns = {
      email: /^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$/,
      phone: /^\+?[\d\s\-().]{7,20}$/,
      url: /^https?:\/\/(www\.)?[-a-zA-Z0-9@:%._+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b([-a-zA-Z0-9()@:%_+.~#?&/=]*)$/,
      alphanumeric: /^[a-zA-Z0-9]+$/,
      numeric: /^-?\d+(\.\d+)?$/,
      integer: /^-?\d+$/,
      uuid: /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
      date: /^\d{4}-\d{2}-\d{2}$/,
      noScript: /<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi,
    };
    function validate(value, rules = {}) {
      const errors = [];
      if (rules.required && (value === null || value === undefined || value === '')) { errors.push('Field is required.'); return { valid: false, errors }; }
      if (value === null || value === undefined || value === '') return { valid: true, errors: [] };
      const str = String(value);
      if (rules.type) {
        const typeMap = { email: patterns.email, url: patterns.url, phone: patterns.phone, numeric: patterns.numeric, integer: patterns.integer, uuid: patterns.uuid, date: patterns.date, alphanumeric: patterns.alphanumeric };
        const msgs = { email:'Invalid email address.', url:'Invalid URL.', phone:'Invalid phone number.', numeric:'Must be a number.', integer:'Must be an integer.', uuid:'Invalid UUID format.', date:'Invalid date (YYYY-MM-DD).', alphanumeric:'Only letters and numbers allowed.' };
        if (typeMap[rules.type] && !typeMap[rules.type].test(str)) errors.push(msgs[rules.type]);
      }
      if (rules.minLength && str.length < rules.minLength) errors.push(`Min length is ${rules.minLength}.`);
      if (rules.maxLength && str.length > rules.maxLength) errors.push(`Max length is ${rules.maxLength}.`);
      if (rules.noXSS && /<[^>]*>/.test(str)) errors.push('HTML tags not allowed.');
      if (rules.allowedValues && !rules.allowedValues.includes(value)) errors.push(`Must be one of: ${rules.allowedValues.join(', ')}.`);
      // --- FIX: numeric range validation ---
      if ((rules.min !== undefined || rules.max !== undefined) && !isNaN(Number(value))) {
        const num = Number(value);
        if (rules.min !== undefined && num < rules.min) errors.push(`Value must be at least ${rules.min}.`);
        if (rules.max !== undefined && num > rules.max) errors.push(`Value must be at most ${rules.max}.`);
      }
      // --- FIX: age validation from date-of-birth (YYYY-MM-DD) ---
      if ((rules.minAge !== undefined || rules.maxAge !== undefined) && patterns.date.test(str)) {
        const dob = new Date(str);
        if (!isNaN(dob.getTime())) {
          const today = new Date();
          let age = today.getFullYear() - dob.getFullYear();
          const monthDiff = today.getMonth() - dob.getMonth();
          if (monthDiff < 0 || (monthDiff === 0 && today.getDate() < dob.getDate())) age--;
          if (age < 0 || dob > today) errors.push('Date of birth cannot be in the future.');
          else {
            if (rules.minAge !== undefined && age < rules.minAge) errors.push(`Must be at least ${rules.minAge} years old.`);
            if (rules.maxAge !== undefined && age > rules.maxAge) errors.push(`Must be at most ${rules.maxAge} years old.`);
          }
        } else {
          errors.push('Invalid date of birth.');
        }
      }
      // --- FIX: custom regex pattern validation ---
      if (rules.pattern) {
        const regex = rules.pattern instanceof RegExp ? rules.pattern : new RegExp(rules.pattern);
        if (!regex.test(str)) errors.push(rules.patternMessage || `Value does not match required pattern.`);
      }
      return { valid: errors.length === 0, errors };
    }
    function validateForm(data = {}, schema = {}) {
      const results = {}; let formValid = true;
      for (const [field, rules] of Object.entries(schema)) { const r = validate(data[field], rules); results[field] = r; if (!r.valid) formValid = false; }
      return { valid: formValid, fields: results };
    }
    function detectXSS(input) {
      if (typeof input !== 'string') return false;
      return [/<script/i,/javascript:/i,/on\w+\s*=/i,/data:text\/html/i,/<iframe/i,/<object/i,/<embed/i,/vbscript:/i,/expression\s*\(/i].some(p => p.test(input));
    }
    function detectSQLInjection(input) {
      if (typeof input !== 'string') return false;
      return [/(\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC|UNION)\b)/i,/(--|;|\/\*|\*\/)/,/\b(OR|AND)\b\s+\d+\s*=\s*\d+/i,/'\s*(OR|AND)\s*'/i].some(p => p.test(input));
    }
    return { sanitizeHTML, sanitizeSQL, sanitizeFilePath, sanitizeURL, stripTags, validate, validateForm, detectXSS, detectSQLInjection, patterns };
  })();

  // ============================================================
  // MODULE 3: CSP (unchanged from v1)
  // ============================================================
  const CSP = (() => {
    const _defaultPolicy = { 'default-src':["'self'"],'script-src':["'self'"],'style-src':["'self'"],'img-src':["'self'",'data:'],'font-src':["'self'"],'connect-src':["'self'"],'media-src':["'self'"],'object-src':["'none'"],'frame-src':["'none'"],'base-uri':["'self'"],'form-action':["'self'"],'frame-ancestors':["'none'"],'upgrade-insecure-requests':[] };
    let _policy = JSON.parse(JSON.stringify(_defaultPolicy)), _reportUri = null, _reportOnly = false, _nonces = new Set();
    function reset() { _policy = JSON.parse(JSON.stringify(_defaultPolicy)); _reportUri = null; _reportOnly = false; _nonces.clear(); }
    function setDirective(d,s=[]) { _policy[d] = Array.isArray(s)?s:[s]; return this; }
    function addSource(d,s) { if (!_policy[d]) _policy[d]=[]; if (!_policy[d].includes(s)) _policy[d].push(s); return this; }
    function removeSource(d,s) { if (_policy[d]) _policy[d]=_policy[d].filter(x=>x!==s); return this; }
    function allowInlineScripts(useNonce=true) { if(useNonce){const n=utils.generateToken(16);_nonces.add(n);addSource('script-src',`'nonce-${n}'`);return n;}addSource('script-src',"'unsafe-inline'");return null; }
    function setReportURI(u) { _reportUri=u; return this; }
    function setReportOnly(e=true) { _reportOnly=e; return this; }
    function usePreset(preset) {
      const presets = {
        strict:{'default-src':["'none'"],'script-src':["'self'"],'style-src':["'self'"],'img-src':["'self'"],'connect-src':["'self'"],'font-src':["'self'"],'object-src':["'none'"],'frame-src':["'none'"],'base-uri':["'none'"],'form-action':["'self'"],'frame-ancestors':["'none'"],'upgrade-insecure-requests':[]},
        moderate:{'default-src':["'self'"],'script-src':["'self'"],'style-src':["'self'","'unsafe-inline'"],'img-src':["'self'",'data:','https:'],'connect-src':["'self'"],'font-src':["'self'",'https://fonts.gstatic.com'],'object-src':["'none'"],'frame-ancestors':["'self'"],'upgrade-insecure-requests':[]},
        permissive:{'default-src':["'self'",'https:'],'script-src':["'self'",'https:',"'unsafe-inline'"],'style-src':["'self'",'https:',"'unsafe-inline'"],'img-src':['*','data:'],'connect-src':['*'],'font-src':['*'],'object-src':["'none'"],'upgrade-insecure-requests':[]},
      };
      if (presets[preset]) { _policy = JSON.parse(JSON.stringify(presets[preset])); }
      return this;
    }
    function build() { const parts=[]; for(const [d,s] of Object.entries(_policy)) parts.push(s.length===0?d:`${d} ${s.join(' ')}`); if(_reportUri) parts.push(`report-uri ${_reportUri}`); return parts.join('; '); }
    function getHeader() { return {[_reportOnly?'Content-Security-Policy-Report-Only':'Content-Security-Policy']:build()}; }
    function applyToDocument() {
      if(typeof document==='undefined') return false;
      const ex=document.querySelector('meta[http-equiv="Content-Security-Policy"]'); if(ex) ex.remove();
      const m=document.createElement('meta'); m.httpEquiv='Content-Security-Policy'; m.content=build(); document.head.prepend(m);
      return true;
    }
    function analyze() {
      const warnings=[], info=[];
      const ss=_policy['script-src']||[], ds=_policy['default-src']||[];
      if(ss.includes("'unsafe-inline'")||ds.includes("'unsafe-inline'")) warnings.push("'unsafe-inline' in script-src allows XSS.");
      if(ss.includes("'unsafe-eval'")||ds.includes("'unsafe-eval'")) warnings.push("'unsafe-eval' in script-src allows eval() abuse.");
      if(!_policy['frame-ancestors']) warnings.push("No 'frame-ancestors' — clickjacking risk.");
      if(!_reportUri) info.push("No 'report-uri' — violations won't be reported.");
      return { warnings, info, score: 100-(warnings.length*20) };
    }
    return { reset, setDirective, addSource, removeSource, allowInlineScripts, setReportURI, setReportOnly, usePreset, build, getHeader, applyToDocument, analyze };
  })();

  // ============================================================
  // MODULE 4: MONITOR — Real-time website/app surveillance
  // ============================================================
  const Monitor = (() => {
    const _targets = new Map();   // url/name → target config
    const _results = new Map();   // url/name → latest result
    const _history = new Map();   // url/name → last N results
    const _eventLog = [];         // internal SDK event log
    const _intervals = new Map(); // active polling intervals
    const _listeners = new Map(); // event listeners
    const MAX_HISTORY = 50;

    const STATUS = { UP: 'up', DOWN: 'down', DEGRADED: 'degraded', UNKNOWN: 'unknown' };

    // Internal event bus
    function _emit(event, data) {
      const handlers = _listeners.get(event) || [];
      handlers.forEach(fn => { try { fn(data); } catch(e) {} });
      const allHandlers = _listeners.get('*') || [];
      allHandlers.forEach(fn => { try { fn({ event, data }); } catch(e) {} });
    }

    function on(event, callback) {
      if (!_listeners.has(event)) _listeners.set(event, []);
      _listeners.get(event).push(callback);
      return () => off(event, callback);
    }

    function off(event, callback) {
      if (_listeners.has(event))
        _listeners.set(event, _listeners.get(event).filter(fn => fn !== callback));
    }

    // Ingest SDK-level log entries
    function _ingest(entry) {
      _eventLog.unshift(entry);
      if (_eventLog.length > 200) _eventLog.pop();
    }

    // Add a target to monitor
    function addTarget(config) {
      const target = {
        id: config.id || utils.generateToken(8),
        name: config.name || config.url,
        url: config.url,
        type: config.type || 'http',       // 'http' | 'ping' | 'custom'
        interval: config.interval || 30000, // ms
        timeout: config.timeout || 8000,
        expectedStatus: config.expectedStatus || 200,
        expectedKeyword: config.expectedKeyword || null,
        headers: config.headers || {},
        enabled: true,
        createdAt: Date.now(),
        tags: config.tags || [],
        alertThreshold: config.alertThreshold || 2, // failures before alarm
        consecutiveFails: 0,
      };
      _targets.set(target.id, target);
      _results.set(target.id, { status: STATUS.UNKNOWN, latency: null, lastCheck: null, error: null });
      _history.set(target.id, []);
      utils.log('info', `Monitor target added: ${target.name}`);
      return target.id;
    }

    function removeTarget(id) {
      stopPolling(id);
      _targets.delete(id);
      _results.delete(id);
      _history.delete(id);
    }

    function updateTarget(id, updates) {
      const target = _targets.get(id);
      if (target) _targets.set(id, { ...target, ...updates });
    }

    // Perform a single check on a target
    async function checkTarget(id) {
      const target = _targets.get(id);
      if (!target || !target.enabled) return null;

      const startTime = Date.now();
      let result = { status: STATUS.UNKNOWN, latency: null, lastCheck: Date.now(), error: null, statusCode: null, targetId: id, targetName: target.name };

      try {
        if (target.type === 'custom' && typeof target.checkFn === 'function') {
          const outcome = await target.checkFn();
          result.status = outcome.ok ? STATUS.UP : STATUS.DOWN;
          result.latency = Date.now() - startTime;
          result.error = outcome.error || null;
        } else {
          // HTTP check via fetch with timeout
          const controller = new AbortController();
          const timeout = setTimeout(() => controller.abort(), target.timeout);
          try {
            const res = await fetch(target.url, { method: 'GET', signal: controller.signal, headers: target.headers, mode: 'no-cors' });
            clearTimeout(timeout);
            result.latency = Date.now() - startTime;
            // no-cors doesn't expose status, so latency = alive check
            result.status = result.latency < target.timeout ? STATUS.UP : STATUS.DEGRADED;
            result.statusCode = res.status || 0;
          } catch (err) {
            clearTimeout(timeout);
            if (err.name === 'AbortError') {
              result.status = STATUS.DOWN;
              result.error = `Timeout after ${target.timeout}ms`;
            } else if (err.message.includes('Failed to fetch') || err.message.includes('NetworkError')) {
              // Could be CORS block (target alive) or truly down
              result.latency = Date.now() - startTime;
              result.status = result.latency < 2000 ? STATUS.UP : STATUS.DOWN;
              result.error = 'CORS/Network (may still be reachable)';
            } else {
              result.status = STATUS.DOWN;
              result.error = err.message;
            }
          }
        }
      } catch (err) {
        result.status = STATUS.DOWN;
        result.error = err.message;
      }

      // Degraded detection: latency > 3s
      if (result.status === STATUS.UP && result.latency > 3000) {
        result.status = STATUS.DEGRADED;
      }

      // Consecutive failure tracking
      if (result.status === STATUS.DOWN || result.status === STATUS.DEGRADED) {
        target.consecutiveFails = (target.consecutiveFails || 0) + 1;
      } else {
        const wasFailing = target.consecutiveFails >= target.alertThreshold;
        target.consecutiveFails = 0;
        if (wasFailing) {
          _emit('recovery', { target, result });
          Alarm._trigger({ type: 'recovery', target, result, severity: 'info' });
        }
      }

      // Store result
      _results.set(id, result);
      const history = _history.get(id) || [];
      history.unshift({ ...result });
      if (history.length > MAX_HISTORY) history.pop();
      _history.set(id, history);

      // Emit events
      _emit('check', { target, result });
      if (result.status === STATUS.DOWN || result.status === STATUS.DEGRADED) {
        _emit('issue', { target, result });
        if (target.consecutiveFails >= target.alertThreshold) {
          Alarm._trigger({ type: result.status === STATUS.DOWN ? 'down' : 'degraded', target, result, severity: result.status === STATUS.DOWN ? 'critical' : 'warning' });
        }
      }

      return result;
    }

    // Check all targets once
    async function checkAll() {
      const ids = [..._targets.keys()];
      const results = await Promise.all(ids.map(id => checkTarget(id)));
      return results;
    }

    // Start auto-polling for a target
    function startPolling(id) {
      if (_intervals.has(id)) return;
      const target = _targets.get(id);
      if (!target) return;
      checkTarget(id); // immediate first check
      const intervalId = setInterval(() => checkTarget(id), target.interval);
      _intervals.set(id, intervalId);
    }

    // Start polling all targets
    function startAll() {
      _targets.forEach((_, id) => startPolling(id));
    }

    function stopPolling(id) {
      if (_intervals.has(id)) { clearInterval(_intervals.get(id)); _intervals.delete(id); }
    }

    function stopAll() {
      _intervals.forEach((_, id) => stopPolling(id));
    }

    // Get summary stats
    function getSummary() {
      const all = [..._results.entries()].map(([id, r]) => ({ id, ...r, target: _targets.get(id) }));
      const up = all.filter(r => r.status === STATUS.UP).length;
      const down = all.filter(r => r.status === STATUS.DOWN).length;
      const degraded = all.filter(r => r.status === STATUS.DEGRADED).length;
      const unknown = all.filter(r => r.status === STATUS.UNKNOWN).length;
      const avgLatency = all.filter(r => r.latency).reduce((a,b) => a + b.latency, 0) / (all.filter(r=>r.latency).length || 1);
      return { total: all.length, up, down, degraded, unknown, avgLatency: Math.round(avgLatency), uptime: all.length ? Math.round((up/all.length)*100) : 100 };
    }

    function getTarget(id) { return _targets.get(id); }
    function getResult(id) { return _results.get(id); }
    function getHistory(id) { return _history.get(id) || []; }
    function getAllTargets() { return [..._targets.values()]; }
    function getAllResults() { return [..._results.entries()].map(([id, r]) => ({ id, ...r, name: _targets.get(id)?.name })); }
    function getEventLog() { return [..._eventLog]; }

    // Uptime % for a target over last N checks
    function getUptimePercent(id, n = 20) {
      const history = (_history.get(id) || []).slice(0, n);
      if (!history.length) return 100;
      const up = history.filter(r => r.status === STATUS.UP).length;
      return Math.round((up / history.length) * 100);
    }

    return { STATUS, addTarget, removeTarget, updateTarget, checkTarget, checkAll, startPolling, startAll, stopPolling, stopAll, getSummary, getTarget, getResult, getHistory, getAllTargets, getAllResults, getEventLog, getUptimePercent, on, off, _ingest };
  })();

  // ============================================================
  // MODULE 5: ALARM — Alerting, threat scoring & notifications
  // ============================================================
  const Alarm = (() => {
    const _alarms = [];
    const _rules = [];
    const _listeners = new Map();
    const _config = {
      maxAlarms: 500,
      soundEnabled: true,
      desktopNotifications: false,
      webhook: null,
    };

    const SEVERITY = { INFO: 'info', WARNING: 'warning', CRITICAL: 'critical' };

    function configure(options = {}) { Object.assign(_config, options); }

    function on(event, callback) {
      if (!_listeners.has(event)) _listeners.set(event, []);
      _listeners.get(event).push(callback);
    }

    function _emit(event, data) {
      (_listeners.get(event) || []).forEach(fn => { try { fn(data); } catch(e) {} });
      (_listeners.get('*') || []).forEach(fn => { try { fn({ event, data }); } catch(e) {} });
    }

    // Internal: trigger an alarm (called by Monitor or manually)
    function _trigger(options) {
      const alarm = {
        id: utils.generateToken(12),
        timestamp: new Date().toISOString(),
        type: options.type || 'unknown',
        severity: options.severity || SEVERITY.WARNING,
        message: options.message || _buildMessage(options),
        target: options.target ? { id: options.target.id, name: options.target.name, url: options.target.url } : null,
        result: options.result || null,
        acknowledged: false,
        resolvedAt: null,
      };
      _alarms.unshift(alarm);
      if (_alarms.length > _config.maxAlarms) _alarms.pop();

      _emit('alarm', alarm);
      _emit(alarm.severity, alarm);

      // Sound alert
      if (_config.soundEnabled && typeof AudioContext !== 'undefined') {
        _playAlert(alarm.severity);
      }

      // Desktop notification
      if (_config.desktopNotifications && typeof Notification !== 'undefined' && Notification.permission === 'granted') {
        new Notification(`SecureJS Alert — ${alarm.severity.toUpperCase()}`, {
          body: alarm.message,
          icon: null,
        });
      }

      // Webhook
      if (_config.webhook) {
        fetch(_config.webhook, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(alarm) }).catch(() => {});
      }

      return alarm;
    }

    function _buildMessage(options) {
      const name = options.target?.name || 'Unknown';
      const msgs = {
        down: `🔴 ${name} is DOWN`,
        degraded: `🟡 ${name} is DEGRADED (slow response)`,
        recovery: `✅ ${name} has RECOVERED`,
        xss: `⚠️ XSS attack detected on ${name}`,
        sqli: `⚠️ SQL Injection detected on ${name}`,
        auth_lockout: `🔒 Account locked after repeated failed logins`,
        csp_violation: `📋 CSP violation reported`,
        custom: options.message || 'Custom alarm triggered',
      };
      return msgs[options.type] || `Alert: ${options.type}`;
    }

    // Play a beep/tone via Web Audio API
    function _playAlert(severity) {
      try {
        const ctx = new AudioContext();
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.connect(gain); gain.connect(ctx.destination);
        const freqs = { critical: 880, warning: 440, info: 220 };
        osc.frequency.value = freqs[severity] || 440;
        osc.type = severity === 'critical' ? 'sawtooth' : 'sine';
        gain.gain.setValueAtTime(0.3, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + (severity === 'critical' ? 0.8 : 0.4));
        osc.start(ctx.currentTime);
        osc.stop(ctx.currentTime + (severity === 'critical' ? 0.8 : 0.4));
      } catch(e) {}
    }

    // Manually fire an alarm
    function fire(options) {
      return _trigger(options);
    }

    // Add a custom rule that auto-fires alarms
    function addRule(rule) {
      const r = {
        id: utils.generateToken(8),
        name: rule.name || 'Custom Rule',
        condition: rule.condition, // function(data) → bool
        severity: rule.severity || SEVERITY.WARNING,
        message: rule.message || 'Rule triggered',
        type: rule.type || 'custom',
        cooldown: rule.cooldown || 60000, // ms between repeated alarms
        lastFired: 0,
      };
      _rules.push(r);
      return r.id;
    }

    // Evaluate all rules against a data object
    function evaluate(data) {
      const fired = [];
      _rules.forEach(rule => {
        if (Date.now() - rule.lastFired < rule.cooldown) return;
        try {
          if (rule.condition(data)) {
            rule.lastFired = Date.now();
            const alarm = _trigger({ type: rule.type, severity: rule.severity, message: rule.message });
            fired.push(alarm);
          }
        } catch(e) {}
      });
      return fired;
    }

    function acknowledge(id) {
      const alarm = _alarms.find(a => a.id === id);
      if (alarm) alarm.acknowledged = true;
      return !!alarm;
    }

    function acknowledgeAll() {
      _alarms.forEach(a => a.acknowledged = true);
    }

    function resolve(id) {
      const alarm = _alarms.find(a => a.id === id);
      if (alarm) alarm.resolvedAt = new Date().toISOString();
      return !!alarm;
    }

    function getAll(filter = {}) {
      let result = [..._alarms];
      if (filter.severity) result = result.filter(a => a.severity === filter.severity);
      if (filter.unacknowledged) result = result.filter(a => !a.acknowledged);
      if (filter.type) result = result.filter(a => a.type === filter.type);
      if (filter.limit) result = result.slice(0, filter.limit);
      return result;
    }

    function getUnread() { return _alarms.filter(a => !a.acknowledged); }
    function getCount() { return { total: _alarms.length, critical: _alarms.filter(a=>a.severity===SEVERITY.CRITICAL&&!a.acknowledged).length, warning: _alarms.filter(a=>a.severity===SEVERITY.WARNING&&!a.acknowledged).length, info: _alarms.filter(a=>a.severity===SEVERITY.INFO&&!a.acknowledged).length }; }
    function clear() { _alarms.length = 0; }

    // Request desktop notification permission
    async function requestNotificationPermission() {
      if (typeof Notification === 'undefined') return 'not-supported';
      if (Notification.permission === 'granted') return 'granted';
      const perm = await Notification.requestPermission();
      if (perm === 'granted') _config.desktopNotifications = true;
      return perm;
    }

    return { SEVERITY, configure, on, fire, addRule, evaluate, acknowledge, acknowledgeAll, resolve, getAll, getUnread, getCount, clear, requestNotificationPermission, _trigger };
  })();

  // ============================================================
  // SECUREJS — PUBLIC API v2
  // ============================================================
  const SecureJS = {
    version: '2.0.0',
    auth: Auth,
    validator: Validator,
    csp: CSP,
    monitor: Monitor,
    alarm: Alarm,
    utils,

    init(options = {}) {
      const preset = options.cspPreset || 'moderate';
      CSP.usePreset(preset);
      if (options.reportUri) CSP.setReportURI(options.reportUri);
      CSP.applyToDocument();
      if (options.auth) Auth.configure(options.auth);
      if (options.alarm) Alarm.configure(options.alarm);

      // Auto-register targets if provided
      if (options.targets) {
        options.targets.forEach(t => {
          const id = Monitor.addTarget(t);
          Monitor.startPolling(id);
        });
      }

      utils.log('info', `SecureJS v${this.version} initialized`);
      return this;
    },

    scanInput(formOrData) {
      const threats = []; let data = {};
      if (typeof document !== 'undefined' && formOrData instanceof HTMLFormElement) {
        new FormData(formOrData).forEach((val, key) => { data[key] = val; });
      } else { data = formOrData; }
      for (const [key, value] of Object.entries(data)) {
        if (typeof value === 'string') {
          if (Validator.detectXSS(value)) { threats.push({ field: key, type: 'XSS', value }); Alarm._trigger({ type:'xss', severity:'critical', message:`XSS in field "${key}"` }); }
          if (Validator.detectSQLInjection(value)) { threats.push({ field: key, type: 'SQLi', value }); Alarm._trigger({ type:'sqli', severity:'critical', message:`SQLi in field "${key}"` }); }
        }
      }
      return { safe: threats.length === 0, threats };
    },
  };

  return SecureJS;
}));
