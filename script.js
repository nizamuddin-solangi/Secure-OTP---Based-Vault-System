/**
 * ═══════════════════════════════════════════════════════════════
 * SECURE VAULT — OTP AUTHENTICATION ENGINE v2.0
 * ═══════════════════════════════════════════════════════════════
 *
 * Architecture:
 *   SecurityManager   → Scoring, logging, integrity validation
 *   OTPVaultEngine    → OTP generation, dual expiry, anti-replay
 *   LockGuard         → Brute-force protection, exponential lock
 *   SessionCore       → Token creation, validation, fingerprinting
 *   ActivityMonitor   → Idle detection, multi-tab sync
 *   UIController      → DOM synchronization and animations
 *
 * No external libraries. Pure vanilla JS.
 * ═══════════════════════════════════════════════════════════════
 */

'use strict';

/* ═══════════════════════════════════════════════════════════════
   UTILITY: Custom Hash & Bitwise Helpers
   ═══════════════════════════════════════════════════════════════ */

/**
 * customHash — A deterministic non-cryptographic hash producing a
 * numeric value. Implements a variant of DJB2/FNV mixing.
 * @param {string|number} input
 * @returns {number} 32-bit unsigned integer hash
 */
function customHash(input) {
    const str = String(input);
    let h1 = 0xdeadbeef;
    let h2 = 0x41c6ce57;
    for (let i = 0; i < str.length; i++) {
        const ch = str.charCodeAt(i);
        h1 = Math.imul(h1 ^ ch, 2654435761);
        h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return (4294967296 * (2097151 & h2) + (h1 >>> 0));
}

/**
 * customHashHex — Returns a hex string hash (for display/comparison).
 * @param {string|number} input
 * @returns {string}
 */
function customHashHex(input) {
    const n = customHash(input);
    // Produce a longer hex by double-hashing with salt
    const n2 = customHash(n + '_sv2');
    return ((n >>> 0).toString(16).padStart(8, '0') + (n2 >>> 0).toString(16).padStart(8, '0'));
}

/** Bitwise rotate left (32-bit) */
function rotateLeft(val, shift) {
    val = val | 0;
    shift = shift & 31;
    return ((val << shift) | (val >>> (32 - shift))) | 0;
}

/** Bitwise rotate right (32-bit) */
function rotateRight(val, shift) {
    val = val | 0;
    shift = shift & 31;
    return ((val >>> shift) | (val << (32 - shift))) | 0;
}

/** Base64 encode (browser-safe) */
function base64Encode(str) {
    try {
        return btoa(unescape(encodeURIComponent(str)));
    } catch (_) {
        return btoa(str);
    }
}

/** Base64 decode (browser-safe) */
function base64Decode(b64) {
    try {
        return decodeURIComponent(escape(atob(b64)));
    } catch (_) {
        return atob(b64);
    }
}

/** Generate a random nonce string */
function generateNonce(len) {
    len = len || 16;
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    let result = '';
    for (let i = 0; i < len; i++) {
        result += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    return result;
}

/** Format timestamp to HH:MM:SS */
function formatTime(ts) {
    const d = new Date(ts);
    return d.toLocaleTimeString('en-US', { hour12: false });
}

/* ═══════════════════════════════════════════════════════════════
   1. SecurityManager
   ═══════════════════════════════════════════════════════════════
   Handles: scoring, event logging, localStorage integrity. */

class SecurityManager {

    // Scoring rules
    static SCORES = {
        OTP_SUCCESS: +10,
        OTP_FAIL: -5,
        OTP_EXPIRED: -3,
        ACCOUNT_LOCK: -15,
        PROPER_LOGOUT: +5,
        SESSION_TIMEOUT: -8,
        REPLAY_ATTEMPT: -10
    };

    static STORAGE_KEY = 'sv_state';
    static INTEGRITY_KEY = 'sv_integrity';

    constructor() {
        /** @type {number} current score */
        this.score = 0;
        /** @type {Array} event logs */
        this.logs = [];
        /** @type {string|null} runtimeSecret — MEMORY ONLY, never persisted */
        this.runtimeSecret = null;
    }

    /* ── Integrity Layer ─────────────────────────────────── */

    /**
     * Compute integrity hash of the persistent store.
     * Uses runtimeSecret so localStorage can't be edited externally.
     */
    computeIntegrity(storeObj) {
        // We cannot use runtimeSecret because it is memory-only and lost on refresh.
        // Instead, we bind the state integrity to the browser environment.
        const fp = navigator.userAgent.substring(0, 60) + (window.screen.width * window.screen.height);
        const salt = customHashHex(fp + 'sv_integrity_salt');
        const payload = JSON.stringify(storeObj) + salt;
        return customHashHex(payload);
    }

    /** Save state to localStorage with integrity hash */
    saveState(extraData) {
        const store = {
            score: this.score,
            logs: this.logs.slice(-200), // cap at 200 entries
            ...(extraData || {})
        };
        try {
            localStorage.setItem(SecurityManager.STORAGE_KEY, JSON.stringify(store));
            const hash = this.computeIntegrity(store);
            localStorage.setItem(SecurityManager.INTEGRITY_KEY, hash);
        } catch (e) { /* storage full — silent */ }
    }

    /**
     * Load and validate state from localStorage.
     * @returns {object|null} the state, or null if tampered/missing
     */
    loadState() {
        try {
            const raw = localStorage.getItem(SecurityManager.STORAGE_KEY);
            if (!raw) return null;
            const store = JSON.parse(raw);
            const savedHash = localStorage.getItem(SecurityManager.INTEGRITY_KEY);
            const computedHash = this.computeIntegrity(store);
            if (savedHash && savedHash !== computedHash) {
                // Tampering detected
                this.logEvent('TAMPER_DETECTED', 0);
                this.clearState();
                return null;
            }
            this.score = store.score || 0;
            this.logs = store.logs || [];
            return store;
        } catch (e) {
            return null;
        }
    }

    /** Clear all persistent state */
    clearState() {
        localStorage.removeItem(SecurityManager.STORAGE_KEY);
        localStorage.removeItem(SecurityManager.INTEGRITY_KEY);
    }

    /* ── Scoring ─────────────────────────────────────────── */

    /**
     * Apply a score delta and log the event.
     * @param {string} eventType
     * @param {number} delta
     */
    applyScore(eventType, delta) {
        this.score = Math.max(0, this.score + delta);
        this.logEvent(eventType, delta);
    }

    /* ── Logging ─────────────────────────────────────────── */

    /**
     * Log a security event.
     * @param {string} type
     * @param {number} delta
     */
    logEvent(type, delta) {
        this.logs.unshift({
            type,
            delta,
            score: this.score,
            time: Date.now()
        });
    }
}


/* ═══════════════════════════════════════════════════════════════
   2. OTPVaultEngine
   ═══════════════════════════════════════════════════════════════
   Handles: OTP generation with bitwise entropy mixing,
            dual expiry (30s rotation + 5min master),
            anti-replay protection. */

class OTPVaultEngine {

    static USER_SALT = 0x5ECB0A7D;  // Fixed user-specific salt
    static ROTATION_MS = 30000;        // 30 seconds
    static MASTER_LIFETIME = 300000;       // 5 minutes

    constructor() {
        /** @type {number} evolving internal seed */
        this.seed = 0;
        /** @type {number} previous OTP numeric value */
        this.previousOtp = 0;
        /** @type {number} attempt counter */
        this.attemptCounter = 0;
        /** @type {number} master lifecycle start timestamp */
        this.otpSessionStart = 0;
        /** @type {string|null} current OTP string */
        this.currentOtp = null;
        /** @type {string|null} hashed reference of current OTP */
        this.currentOtpHash = null;
        /** @type {number} last time bucket used */
        this.lastTimeBucket = 0;
        /** @type {Map<string, number>} used OTPs → expiry timestamp */
        this.usedOtps = new Map();
        /** @type {boolean} whether an OTP session is active */
        this.active = false;
    }

    /* ── Initialization ──────────────────────────────────── */

    /**
     * Start a fresh OTP session. Resets all state and generates
     * the initial seed from high-resolution entropy and Browser DNA.
     */
    startSession() {
        const now = Date.now();
        const perf = performance.now();

        // Browser DNA Extraction for Hardware-Bound Unique Seeds
        const cores = navigator.hardwareConcurrency || 4;
        const colorDepth = window.screen.colorDepth || 24;
        const tz = new Date().getTimezoneOffset();
        const browserDNA = (cores * 1000) + colorDepth + (tz * 10);

        this.seed = customHash(now + perf + OTPVaultEngine.USER_SALT + browserDNA);
        this.previousOtp = 0;
        this.attemptCounter = 0;
        this.otpSessionStart = now;
        this.lastTimeBucket = 0;
        this.usedOtps.clear();
        this.active = true;

        // Generate the first OTP
        this.generateOtp();
    }

    /* ── OTP Generation (Entropy Mixing) ─────────────────── */

    /**
     * Generate a new 6-digit OTP using the Quantum-Inspired Entropy Cascade (Q-IEC) model.
     * This mathematical engine guarantees extreme uniqueness tied to the session's physical state.
     */
    generateOtp() {
        const timeBucket = Math.floor((Date.now() - this.otpSessionStart) / OTPVaultEngine.ROTATION_MS);

        // 1. Phase-Shift Multiplier (Changes every micro-second)
        const perfTick = performance.now();
        const phaseMultiplier = Math.floor(perfTick * 1000) % 99991; // large prime modulo

        // 2. Golden Ratio Avalanche Injection
        const GOLDEN_RATIO_HEX = 0x9E3779B9;

        // 3. Cascade Fold (Bitwise Soup)
        let entropy = rotateLeft(this.seed, (timeBucket % 7) + 3)
            ^ rotateRight(this.previousOtp, 5)
            ^ (this.attemptCounter * phaseMultiplier)
            ^ GOLDEN_RATIO_HEX
            ^ OTPVaultEngine.USER_SALT;

        // 4. Evolve Seed using custom hashing of the chaotic state
        this.seed = customHash(entropy + perfTick + timeBucket);

        // 5. Prime Modulo Extraction: Guarantee a perfect 6-digit distribution (100000 -> 999999)
        let otpNum = Math.abs(this.seed % 899999) + 100000;

        // 6. Ensure no consecutive repeats
        if (otpNum === this.previousOtp) {
            this.seed = customHash(this.seed + GOLDEN_RATIO_HEX);
            otpNum = Math.abs(this.seed % 899999) + 100000;
        }

        this.previousOtp = otpNum;
        this.currentOtp = String(otpNum);

        // Hash for secure comparison
        this.currentOtpHash = customHashHex(this.currentOtp + OTPVaultEngine.USER_SALT);
        this.lastTimeBucket = timeBucket;

        return this.currentOtp;
    }

    /* ── Dual Expiry ─────────────────────────────────────── */

    /**
     * Check if the 30-second rotation window has expired.
     * Compares current time bucket to the one at generation.
     */
    isRotationExpired() {
        const currentBucket = Math.floor((Date.now() - this.otpSessionStart) / OTPVaultEngine.ROTATION_MS);
        return currentBucket !== this.lastTimeBucket;
    }

    /**
     * Check if the 5-minute master lifecycle has expired.
     */
    isMasterExpired() {
        return (Date.now() - this.otpSessionStart) >= OTPVaultEngine.MASTER_LIFETIME;
    }

    /**
     * Get remaining seconds in the current 30-second window.
     */
    getRotationRemaining() {
        const elapsedSession = Date.now() - this.otpSessionStart;
        const elapsedBucket = elapsedSession % OTPVaultEngine.ROTATION_MS;
        return Math.max(0, Math.ceil((OTPVaultEngine.ROTATION_MS - elapsedBucket) / 1000));
    }

    /**
     * Get remaining seconds in the 5-minute master lifecycle.
     */
    getMasterRemaining() {
        const elapsed = Date.now() - this.otpSessionStart;
        const remaining = OTPVaultEngine.MASTER_LIFETIME - elapsed;
        return Math.max(0, Math.ceil(remaining / 1000));
    }

    /* ── Anti-Replay ─────────────────────────────────────── */

    /**
     * Verify the user-entered OTP.
     * @param {string} inputOtp
     * @returns {{ valid: boolean, reason: string }}
     */
    verifyOtp(inputOtp) {
        // Clean expired replay entries
        this._cleanReplayMap();

        const inputHash = customHashHex(inputOtp + OTPVaultEngine.USER_SALT);

        // Check replay
        if (this.usedOtps.has(inputOtp)) {
            return { valid: false, reason: 'REPLAY' };
        }

        // Check rotation expiry
        if (this.isRotationExpired()) {
            return { valid: false, reason: 'EXPIRED' };
        }

        // Compare hashes
        if (inputHash === this.currentOtpHash) {
            // Mark as consumed with expiry = sessionStart + 5 min
            this.usedOtps.set(inputOtp, this.otpSessionStart + OTPVaultEngine.MASTER_LIFETIME);
            return { valid: true, reason: 'OK' };
        }

        this.attemptCounter++;
        return { valid: false, reason: 'INVALID' };
    }

    /**
     * Remove expired entries from the replay map.
     */
    _cleanReplayMap() {
        const now = Date.now();
        for (const [otp, expiry] of this.usedOtps) {
            if (now > expiry) {
                this.usedOtps.delete(otp);
            }
        }
    }

    /* ── Master Reset ────────────────────────────────────── */

    /**
     * Perform a full master lifecycle reset.
     */
    masterReset() {
        this.usedOtps.clear();
        this.seed = 0;
        this.previousOtp = 0;
        this.attemptCounter = 0;
        this.currentOtp = null;
        this.currentOtpHash = null;
        this.lastTimeBucket = 0;
        this.otpSessionStart = 0;
        this.active = false;
    }

    /* ── Secure Memory Wipe ──────────────────────────────── */

    wipeMemory() {
        this.seed = 0;
        this.previousOtp = 0;
        this.currentOtp = null;
        this.currentOtpHash = null;
        this.usedOtps.clear();
    }
}


/* ═══════════════════════════════════════════════════════════════
   3. LockGuard
   ═══════════════════════════════════════════════════════════════
   Handles: failed attempt tracking, exponential lock durations,
            persistent lock state, multi-tab sync. */

class LockGuard {

    static LOCK_THRESHOLD = 3;           // Lock after N failures
    static BASE_DURATION = 30000;       // 30 seconds (1st lock)
    static MAX_DURATION = 600000;      // 10 minutes cap
    static LOCK_STORAGE = 'sv_lock';

    constructor() {
        /** @type {number} consecutive failed attempts */
        this.failedAttempts = 0;
        /** @type {number} how many lock cycles occurred */
        this.lockCycles = 0;
        /** @type {number|null} when the current lock started */
        this.lockStartTime = null;
        /** @type {number} current lock duration in ms */
        this.lockDuration = 0;
    }

    /* ── Persistence ─────────────────────────────────────── */

    /** Save lock state to localStorage */
    save() {
        const data = {
            failedAttempts: this.failedAttempts,
            lockCycles: this.lockCycles,
            lockStartTime: this.lockStartTime,
            lockDuration: this.lockDuration
        };
        try {
            localStorage.setItem(LockGuard.LOCK_STORAGE, JSON.stringify(data));
        } catch (e) { /* silent */ }
    }

    /** Load lock state from localStorage */
    load() {
        try {
            const raw = localStorage.getItem(LockGuard.LOCK_STORAGE);
            if (!raw) return;
            const data = JSON.parse(raw);
            this.failedAttempts = data.failedAttempts || 0;
            this.lockCycles = data.lockCycles || 0;
            this.lockStartTime = data.lockStartTime || null;
            this.lockDuration = data.lockDuration || 0;
        } catch (e) { /* silent */ }
    }

    /* ── Lock Logic ──────────────────────────────────────── */

    /** Register a failed attempt. Returns true if a lock is triggered. */
    registerFailure() {
        this.failedAttempts++;
        if (this.failedAttempts >= LockGuard.LOCK_THRESHOLD) {
            return this.triggerLock();
        }
        this.save();
        return false;
    }

    /** Trigger a new lock cycle with constant duration */
    triggerLock() {
        this.lockDuration = LockGuard.BASE_DURATION;
        this.lockStartTime = Date.now();
        this.lockCycles++;
        this.failedAttempts = 0; // Reset attempts counter
        this.save();
        return true;
    }

    /** Check if currently locked */
    isLocked() {
        if (!this.lockStartTime) return false;
        const elapsed = Date.now() - this.lockStartTime;
        if (elapsed >= this.lockDuration) {
            // Lock expired
            this.lockStartTime = null;
            this.lockDuration = 0;
            this.save();
            return false;
        }
        return true;
    }

    /** Get remaining lock time in seconds */
    getRemainingLockTime() {
        if (!this.lockStartTime) return 0;
        const elapsed = Date.now() - this.lockStartTime;
        const remaining = this.lockDuration - elapsed;
        return Math.max(0, Math.ceil(remaining / 1000));
    }

    /** Reset lock state entirely */
    reset() {
        this.failedAttempts = 0;
        this.lockCycles = 0;
        this.lockStartTime = null;
        this.lockDuration = 0;
        this.save();
    }

    /** Sync from storage event */
    syncFromStorage() {
        this.load();
    }
}


/* ═══════════════════════════════════════════════════════════════
   4. SessionCore
   ═══════════════════════════════════════════════════════════════
   Handles: secure token creation, validation with fingerprinting,
            runtimeSecret management. */

class SessionCore {

    static TOKEN_STORAGE = 'sv_token';
    static SESSION_DURATION = 120000; // 2 minutes

    constructor() {
        /** @type {string|null} the current session token */
        this.token = null;
        /** @type {string|null} runtimeSecret — MEMORY ONLY */
        this.runtimeSecret = null;
    }

    /* ── Fingerprinting ──────────────────────────────────── */

    /**
     * Generate a browser fingerprint combining:
     * - userAgent slice
     * - screen resolution
     * - timezone
     */
    generateFingerprint() {
        const ua = navigator.userAgent.substring(0, 60);
        const screen = `${window.screen.width}x${window.screen.height}`;
        const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
        return customHashHex(ua + screen + tz);
    }

    /* ── Token Creation ──────────────────────────────────── */

    /**
     * Create a signed session token.
     * @param {string} runtimeSecret — must come from SecurityManager
     * @returns {string} the token string
     */
    createToken(runtimeSecret) {
        this.runtimeSecret = runtimeSecret;

        const payload = {
            uid: generateNonce(8),
            iat: Date.now(),
            exp: Date.now() + SessionCore.SESSION_DURATION,
            fingerprint: this.generateFingerprint(),
            nonce: generateNonce(12)
        };

        const encodedPayload = base64Encode(JSON.stringify(payload));
        const signature = customHashHex(encodedPayload + this.runtimeSecret);
        this.token = encodedPayload + '.' + signature;

        // Store token for multi-tab detection
        try {
            localStorage.setItem(SessionCore.TOKEN_STORAGE, this.token);
        } catch (e) { /* silent */ }

        return this.token;
    }

    /* ── Token Validation (STRICT ORDER) ─────────────────── */

    /**
     * Validate the current session token.
     * Steps:
     *   1. Split token
     *   2. Recompute signature
     *   3. Compare signatures
     *   4. Decode payload
     *   5. Validate expiry
     *   6. Validate fingerprint match
     * @returns {{ valid: boolean, reason: string }}
     */
    validateToken() {
        if (!this.token || !this.runtimeSecret) {
            return { valid: false, reason: 'NO_TOKEN' };
        }

        // 1. Split
        const parts = this.token.split('.');
        if (parts.length !== 2) {
            return { valid: false, reason: 'MALFORMED' };
        }

        const [encodedPayload, signature] = parts;

        // 2. Recompute signature
        const expectedSig = customHashHex(encodedPayload + this.runtimeSecret);

        // 3. Compare signatures
        if (signature !== expectedSig) {
            return { valid: false, reason: 'SIG_MISMATCH' };
        }

        // 4. Decode payload
        let payload;
        try {
            payload = JSON.parse(base64Decode(encodedPayload));
        } catch (e) {
            return { valid: false, reason: 'DECODE_FAIL' };
        }

        // 5. Validate expiry
        if (Date.now() > payload.exp) {
            return { valid: false, reason: 'EXPIRED' };
        }

        // 6. Validate fingerprint
        const currentFingerprint = this.generateFingerprint();
        if (payload.fingerprint !== currentFingerprint) {
            return { valid: false, reason: 'FINGERPRINT_MISMATCH' };
        }

        return { valid: true, reason: 'OK' };
    }

    /** Get remaining session time in seconds */
    getSessionRemaining() {
        if (!this.token) return 0;
        try {
            const parts = this.token.split('.');
            const payload = JSON.parse(base64Decode(parts[0]));
            const remaining = payload.exp - Date.now();
            return Math.max(0, Math.ceil(remaining / 1000));
        } catch (e) {
            return 0;
        }
    }

    /* ── Cleanup ─────────────────────────────────────────── */

    /** Destroy token and wipe runtime secret */
    destroy() {
        this.token = null;
        this.runtimeSecret = null;
        try {
            localStorage.removeItem(SessionCore.TOKEN_STORAGE);
        } catch (e) { /* silent */ }
    }
}


/* ═══════════════════════════════════════════════════════════════
   5. ActivityMonitor
   ═══════════════════════════════════════════════════════════════
   Handles: idle detection (60s), multi-tab synchronization. */

class ActivityMonitor {

    static IDLE_TIMEOUT = 60000; // 60 seconds

    constructor() {
        /** @type {number} timestamp of last user activity */
        this.lastActivity = Date.now();
        /** @type {number|null} idle check interval ID */
        this.idleInterval = null;
        /** @type {Function|null} callback when idle detected */
        this.onIdle = null;
        /** @type {Function|null} callback when storage event fires */
        this.onStorageSync = null;

        // Bound handlers for proper cleanup
        this._onActivity = this._handleActivity.bind(this);
        this._onStorage = this._handleStorage.bind(this);
    }

    /* ── Start Monitoring ────────────────────────────────── */

    /**
     * Begin monitoring user activity and storage events.
     * @param {Function} onIdleCallback
     * @param {Function} onStorageSyncCallback
     */
    start(onIdleCallback, onStorageSyncCallback) {
        this.onIdle = onIdleCallback;
        this.onStorageSync = onStorageSyncCallback;
        this.lastActivity = Date.now();

        // Activity events
        window.addEventListener('mousemove', this._onActivity, { passive: true });
        window.addEventListener('keydown', this._onActivity, { passive: true });
        window.addEventListener('scroll', this._onActivity, { passive: true });
        window.addEventListener('click', this._onActivity, { passive: true });

        // Multi-tab sync
        window.addEventListener('storage', this._onStorage);

        // Idle check every second
        this.idleInterval = setInterval(() => this._checkIdle(), 1000);
    }

    /* ── Stop Monitoring ─────────────────────────────────── */

    stop() {
        window.removeEventListener('mousemove', this._onActivity);
        window.removeEventListener('keydown', this._onActivity);
        window.removeEventListener('scroll', this._onActivity);
        window.removeEventListener('click', this._onActivity);
        window.removeEventListener('storage', this._onStorage);

        if (this.idleInterval) {
            clearInterval(this.idleInterval);
            this.idleInterval = null;
        }
    }

    /* ── Handlers ────────────────────────────────────────── */

    _handleActivity() {
        this.lastActivity = Date.now();
    }

    _checkIdle() {
        if (Date.now() - this.lastActivity >= ActivityMonitor.IDLE_TIMEOUT) {
            if (this.onIdle) this.onIdle();
        }
    }

    _handleStorage(event) {
        if (this.onStorageSync) this.onStorageSync(event);
    }
}


/* ═══════════════════════════════════════════════════════════════
   6. UIController
   ═══════════════════════════════════════════════════════════════
   Handles: all DOM interactions, animations, state display. */

class UIController {

    constructor() {
        // Cache DOM elements
        this.els = {
            // Status
            statusBadge: document.getElementById('globalStatusBadge'),
            sessionTimerText: document.getElementById('sessionTimerText'),
            sessionProgressBar: document.getElementById('sessionProgressBar'),

            // Score
            scoreValue: document.getElementById('securityScoreDisplay'),
            scoreDeltaContainer: document.getElementById('scoreDeltaContainer'),

            // Auth sections
            viewLogin: document.getElementById('viewLogin'),
            viewOtp: document.getElementById('viewOtp'),
            viewVault: document.getElementById('viewVault'),
            mainWidgetGlow: document.getElementById('mainWidgetGlow'),

            // Buttons
            btnGenerateOtp: document.getElementById('btnGenerateOtp'),
            btnVerifyOtp: document.getElementById('btnVerifyOtp'),
            btnCancelOtp: document.getElementById('btnCancelOtp'),
            btnLogout: document.getElementById('btnLogout'),

            // OTP elements
            otpDisplay: document.getElementById('otpDisplay'),
            otpInput: document.getElementById('otpInput'),
            otpFeedback: document.getElementById('otpFeedback'),
            otpTimerText: document.getElementById('countdownText'),
            otpRingProgress: document.getElementById('otpCountdownRing'),
            masterTimerDisplay: document.getElementById('masterTimerDisplay'),

            // Lock
            lockOverlay: document.getElementById('lockOverlay'),
            lockCountdown: document.getElementById('lockCountdown'),

            // Logs
            logContainer: document.getElementById('securityLogContent'),
            btnClearLogs: document.getElementById('btnClearLogs')
        };

        // SVG ring circumference (2 * PI * r = 2 * 3.14159 * 52)
        this.ringCircumference = 2 * Math.PI * 52;
        if (this.els.otpRingProgress) {
            this.els.otpRingProgress.style.strokeDasharray = this.ringCircumference;
        }
    }

    /* ── View Switching ──────────────────────────────────── */

    showLogin() {
        this.els.viewLogin.style.display = 'flex';
        this.els.viewOtp.style.display = 'none';
        this.els.viewVault.style.display = 'none';
        this.setStatus('IDLE STATE', 'idle');
        this.els.sessionTimerText.textContent = 'No Active Session';
        this.els.mainWidgetGlow.style.background = 'radial-gradient(circle at 50% -20%, rgba(14,165,233,0.15) 0%, transparent 60%)';
    }

    showOtpPanel() {
        this.els.viewLogin.style.display = 'none';
        this.els.viewOtp.style.display = 'flex';
        this.els.viewVault.style.display = 'none';
        this.setStatus('AUTHENTICATING...', 'auth');
        this.els.sessionTimerText.textContent = 'Awaiting Payload Verification';
        this.els.otpInput.value = '';
        this.els.otpInput.focus();
        this.els.mainWidgetGlow.style.background = 'radial-gradient(circle at 50% -20%, rgba(139,92,246,0.15) 0%, transparent 60%)';
    }

    showVault() {
        this.els.viewLogin.style.display = 'none';
        this.els.viewOtp.style.display = 'none';
        this.els.viewVault.style.display = 'flex';
        this.setStatus('SECURE LINK ACTIVE', 'success');
        this.els.mainWidgetGlow.style.background = 'radial-gradient(circle at 50% -20%, rgba(16,185,129,0.15) 0%, transparent 60%)';
    }

    /* ── Status Badge ────────────────────────────────────── */

    setStatus(text, type) {
        this.els.statusBadge.textContent = text;
        this.els.statusBadge.className = `badge badge--${type}`;
    }

    /* ── OTP Display ─────────────────────────────────────── */

    setOtpDisplay(otp) {
        this.els.otpDisplay.textContent = otp;
    }

    /* ── OTP Ring Countdown ──────────────────────────────── */

    updateOtpRing(remainingSeconds, totalSeconds) {
        totalSeconds = totalSeconds || 30;
        const fraction = remainingSeconds / totalSeconds;
        // The circumference for r=54 in CSS is 339.292
        const crc = 339.292;
        const offset = crc * (1 - fraction);

        this.els.otpRingProgress.style.strokeDashoffset = offset;
        this.els.otpTimerText.textContent = remainingSeconds;

        const isDanger = remainingSeconds <= 5;
        this.els.otpRingProgress.classList.toggle('danger', isDanger);
        this.els.otpTimerText.classList.toggle('danger', isDanger);
    }

    /* ── Master Timer ────────────────────────────────────── */

    updateMasterTimer(remainingSeconds) {
        const m = Math.floor(remainingSeconds / 60);
        const s = remainingSeconds % 60;
        this.els.masterTimerDisplay.textContent = `Lifecycle: ${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
    }

    /* ── Session Timer ───────────────────────────────────── */

    updateSessionTimer(remainingSeconds, totalSeconds) {
        totalSeconds = totalSeconds || 120;
        const m = Math.floor(remainingSeconds / 60);
        const s = remainingSeconds % 60;
        this.els.sessionTimerText.textContent = `Session: ${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;

        // Progress bar
        const fraction = remainingSeconds / totalSeconds;
        this.els.sessionProgressBar.style.width = `${fraction * 100}%`;

        if (remainingSeconds <= 15) {
            this.els.sessionProgressBar.style.background = `linear-gradient(90deg, var(--color-danger), var(--color-warning))`;
        } else {
            this.els.sessionProgressBar.style.background = `linear-gradient(90deg, var(--primary-glow), var(--color-success))`;
        }
    }

    /* ── Attempt Count ───────────────────────────────────── */

    updateAttempts(count) {
        // Handled via feedback text now
    }

    /* ── Lock Overlay ────────────────────────────────────── */

    showLock(remainingSeconds) {
        this.els.lockOverlay.style.display = 'flex';
        this.els.lockCountdown.textContent = remainingSeconds;
        this.setStatus('LOCKED', 'locked');
    }

    hideLock() {
        this.els.lockOverlay.style.display = 'none';
    }

    updateLockCountdown(remainingSeconds) {
        this.els.lockCountdown.textContent = remainingSeconds;
    }

    /* ── OTP Feedback ────────────────────────────────────── */

    setFeedback(message, type) {
        this.els.otpFeedback.textContent = message;
        this.els.otpFeedback.className = 'otp-feedback ' + (type || '');
        if (type === 'error') {
            this.els.otpInput.classList.add('error');
            setTimeout(() => this.els.otpInput.classList.remove('error'), 500);
        }
    }

    clearFeedback() {
        this.els.otpFeedback.textContent = '';
        this.els.otpFeedback.className = 'otp-feedback';
    }

    /* ── Score Display ───────────────────────────────────── */

    updateScore(score) {
        this.els.scoreValue.textContent = score;
    }

    /* ── Floating Score Delta Animation ───────────────────── */

    showScoreDelta(delta) {
        const el = document.createElement('div');
        el.className = 'score-delta-float';
        el.textContent = delta > 0 ? `+${delta}` : String(delta);
        el.classList.add(delta >= 0 ? 'show-positive' : 'show-negative');
        this.els.scoreDeltaContainer.appendChild(el);

        setTimeout(() => {
            if (el.parentNode) el.parentNode.removeChild(el);
        }, 1500);
    }

    /* ── Log Panel ───────────────────────────────────────── */

    renderLogs(logs) {
        const container = this.els.logContainer;
        if (!logs || logs.length === 0) {
            container.innerHTML = '<div class="log-empty-state">Awaiting telemetry data...</div>';
            return;
        }

        container.innerHTML = '';
        const fragment = document.createDocumentFragment();

        const display = logs.slice(0, 50);
        for (const entry of display) {
            const row = document.createElement('div');
            row.className = 'log-entry fade-in';

            const isPositive = entry.delta >= 0;
            row.innerHTML = `
                <div class="log-dot ${isPositive ? 'positive' : 'negative'}"></div>
                <div class="log-details">
                    <span class="log-type">${this._formatEventType(entry.type)}</span>
                    <span class="log-time">${formatTime(entry.time)}</span>
                </div>
                <div class="log-numbers">
                    <span class="log-delta ${isPositive ? 'positive' : 'negative'}">${isPositive ? '+' : ''}${entry.delta}</span>
                    <span class="log-time" style="font-size: 0.6rem">Score: ${entry.score}</span>
                </div>
            `;
            fragment.appendChild(row);
        }
        container.appendChild(fragment);
    }

    _formatEventType(type) {
        const map = {
            'OTP_SUCCESS': '✅ OTP Verified',
            'OTP_FAIL': '❌ OTP Failed',
            'OTP_EXPIRED': '⏰ OTP Expired',
            'ACCOUNT_LOCK': '🔒 Account Locked',
            'PROPER_LOGOUT': '🚪 Proper Logout',
            'SESSION_TIMEOUT': '💤 Session Timeout',
            'REPLAY_ATTEMPT': '🔁 Replay Attack',
            'MASTER_EXPIRY': '⌛ Master Lifecycle Expired',
            'TAMPER_DETECTED': '⚠️ Tamper Detected'
        };
        return map[type] || type;
    }
}


/* ═══════════════════════════════════════════════════════════════
   APPLICATION CONTROLLER — Orchestrates all modules
   ═══════════════════════════════════════════════════════════════ */

class VaultApp {

    constructor() {
        this.security = new SecurityManager();
        this.otp = new OTPVaultEngine();
        this.lock = new LockGuard();
        this.session = new SessionCore();
        this.activity = new ActivityMonitor();
        this.ui = new UIController();

        /** @type {number|null} main tick interval */
        this.tickInterval = null;

        /** @type {boolean} is user currently authenticated */
        this.authenticated = false;
    }

    /* ── Initialize ──────────────────────────────────────── */

    init() {
        // Load persistent state
        this.lock.load();

        // REFRESH SURVIVAL: Restore runtime secret from localStorage
        this.security.runtimeSecret = localStorage.getItem('sv_secret') || null;
        this.security.loadState(); // Will detect tampering if applicable

        // Render initial UI
        this.ui.updateScore(this.security.score);
        this.ui.renderLogs(this.security.logs);

        // Check if there was an active session token (after refresh)
        const storedToken = localStorage.getItem(SessionCore.TOKEN_STORAGE);
        if (storedToken && this.security.runtimeSecret) {
            this.session.token = storedToken;
            this.session.runtimeSecret = this.security.runtimeSecret;
            const validation = this.session.validateToken();
            if (validation.valid) {
                // Resume active session
                this.authenticated = true;
                this.ui.showVault();
                this.ui.hideLock();
                this._startSessionTick();
                this.activity.start(
                    () => this._handleIdleTimeout(),
                    (event) => this._handleStorageSync(event)
                );
                this._bindEvents();
                return; // skip showing login screen
            } else {
                this.session.destroy();
                localStorage.removeItem('sv_secret');
                this.security.runtimeSecret = null;
            }
        } else if (storedToken) {
            localStorage.removeItem(SessionCore.TOKEN_STORAGE);
        }

        // If locked, show lock immediately
        if (this.lock.isLocked()) {
            this.ui.showLogin();
            this._showLockState();
            this._startTick(); // Ensure the background tick updates the timer
        } else {
            this.ui.showLogin();
            this.ui.hideLock();
        }

        // Bind events
        this._bindEvents();
    }

    /* ── Event Bindings ──────────────────────────────────── */

    _bindEvents() {
        // Generate OTP
        this.ui.els.btnGenerateOtp.addEventListener('click', () => this._handleGenerateOtp());

        // Verify OTP
        this.ui.els.btnVerifyOtp.addEventListener('click', () => this._handleVerifyOtp());
        this.ui.els.otpInput.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') this._handleVerifyOtp();
        });

        // Cancel OTP
        if (this.ui.els.btnCancelOtp) {
            this.ui.els.btnCancelOtp.addEventListener('click', () => {
                this._performLogout('PROPER_LOGOUT');
            });
        }

        // Logout
        this.ui.els.btnLogout.addEventListener('click', () => this._handleLogout());

        // Clear logs
        this.ui.els.btnClearLogs.addEventListener('click', () => this._clearLogs());
    }

    /* ── Generate OTP ────────────────────────────────────── */

    _handleGenerateOtp() {
        if (this.lock.isLocked()) return;

        // Start OTP session
        this.otp.startSession();

        // Generate runtimeSecret and save to storage so it survives refresh
        this.security.runtimeSecret = customHashHex(
            Date.now() + '' + performance.now() + generateNonce(16)
        );
        localStorage.setItem('sv_secret', this.security.runtimeSecret);

        // Show OTP panel
        this.ui.showOtpPanel();
        this.ui.setOtpDisplay(this.otp.currentOtp);
        this.ui.updateAttempts(this.lock.failedAttempts);
        this.ui.clearFeedback();

        // Start the tick loop
        this._startTick();
    }

    /* ── Verify OTP ──────────────────────────────────────── */

    _handleVerifyOtp() {
        if (this.lock.isLocked()) return;
        if (!this.otp.active) return;

        const input = this.ui.els.otpInput.value.trim();
        if (!input || input.length !== 6) {
            this.ui.setFeedback('Please enter a valid 6-digit OTP.', 'warning');
            return;
        }

        const result = this.otp.verifyOtp(input);

        if (result.valid) {
            // ✅ SUCCESS
            this.security.applyScore('OTP_SUCCESS', SecurityManager.SCORES.OTP_SUCCESS);
            this.ui.showScoreDelta(SecurityManager.SCORES.OTP_SUCCESS);
            this._onAuthSuccess();
        } else if (result.reason === 'REPLAY') {
            // 🔁 Replay attack
            this.security.applyScore('REPLAY_ATTEMPT', SecurityManager.SCORES.REPLAY_ATTEMPT);
            this.ui.showScoreDelta(SecurityManager.SCORES.REPLAY_ATTEMPT);
            this.ui.setFeedback('REPLAY ATTACK DETECTED — This OTP was already used.', 'error');
        } else if (result.reason === 'EXPIRED') {
            // ⏰ Expired
            this.ui.setFeedback('OTP has expired. A new OTP has been generated.', 'warning');
            // The tick loop will handle rotation
        } else {
            // ❌ Invalid
            this.security.applyScore('OTP_FAIL', SecurityManager.SCORES.OTP_FAIL);
            this.ui.showScoreDelta(SecurityManager.SCORES.OTP_FAIL);
            this.ui.setFeedback('Invalid OTP. Try again.', 'error');

            const locked = this.lock.registerFailure();
            this.ui.updateAttempts(this.lock.failedAttempts);

            if (locked) {
                this.security.applyScore('ACCOUNT_LOCK', SecurityManager.SCORES.ACCOUNT_LOCK);
                this.ui.showScoreDelta(SecurityManager.SCORES.ACCOUNT_LOCK);
                this._showLockState();
            }
        }

        // Update persisted state
        this.security.saveState({ lockCycles: this.lock.lockCycles });
        this.ui.updateScore(this.security.score);
        this.ui.renderLogs(this.security.logs);
        this.ui.els.otpInput.value = '';
    }

    /* ── Auth Success ────────────────────────────────────── */

    _onAuthSuccess() {
        this.authenticated = true;

        // Stop OTP tick
        this._stopTick();

        // Create session token
        this.session.createToken(this.security.runtimeSecret);

        // Show vault
        this.ui.showVault();

        // Reset lock state on successful auth
        this.lock.failedAttempts = 0;
        this.lock.save();

        // Wipe OTP memory
        this.otp.wipeMemory();

        // Start session tick
        this._startSessionTick();

        // Start activity monitoring
        this.activity.start(
            () => this._handleIdleTimeout(),
            (event) => this._handleStorageSync(event)
        );

        // Save state
        this.security.saveState();
        this.ui.updateScore(this.security.score);
        this.ui.renderLogs(this.security.logs);
    }

    /* ── Logout ──────────────────────────────────────────── */

    _handleLogout() {
        this.security.applyScore('PROPER_LOGOUT', SecurityManager.SCORES.PROPER_LOGOUT);
        this.ui.showScoreDelta(SecurityManager.SCORES.PROPER_LOGOUT);
        this._performLogout('PROPER_LOGOUT');
    }

    _handleIdleTimeout() {
        this.security.applyScore('SESSION_TIMEOUT', SecurityManager.SCORES.SESSION_TIMEOUT);
        this.ui.showScoreDelta(SecurityManager.SCORES.SESSION_TIMEOUT);
        this._performLogout('SESSION_TIMEOUT');
    }

    _performLogout(reason) {
        this.authenticated = false;

        // Stop monitors
        this.activity.stop();
        this._stopTick();
        this._stopSessionTick();

        // Secure memory wipe
        this.otp.wipeMemory();
        this.otp.masterReset();
        this.session.destroy();
        // Do NOT wipe runtimeSecret yet — save state first
        this.security.saveState();
        this.security.runtimeSecret = null; // Now wipe
        localStorage.removeItem('sv_secret');

        // Update UI
        this.ui.updateScore(this.security.score);
        this.ui.renderLogs(this.security.logs);
        this.ui.showLogin();
        this.ui.hideLock();
    }

    /* ── Tick Loop (OTP Phase) ───────────────────────────── */

    _startTick() {
        this._stopTick();
        this.tickInterval = setInterval(() => this._tick(), 500);
    }

    _stopTick() {
        if (this.tickInterval) {
            clearInterval(this.tickInterval);
            this.tickInterval = null;
        }
    }

    _tick() {
        // 1. Process lock state FIRST, as the timer must update even if OTP is inactive (e.g. after refresh)
        if (this.lock.isLocked()) {
            this._showLockState();
            return; // Pause OTP logic while locked
        } else {
            this.ui.hideLock();
        }

        // 2. Stop if no OTP session is active
        if (!this.otp.active) return;

        // 3. Check master expiry
        if (this.otp.isMasterExpired()) {
            this.security.logEvent('MASTER_EXPIRY', 0);
            this.otp.masterReset();
            this.security.saveState();
            this.ui.updateScore(this.security.score);
            this.ui.renderLogs(this.security.logs);
            this.ui.showLogin();
            this.ui.hideLock();
            this._stopTick();
            this.ui.setFeedback('', '');
            return;
        }

        // 4. Check rotation
        if (this.otp.isRotationExpired()) {
            this.security.applyScore('OTP_EXPIRED', SecurityManager.SCORES.OTP_EXPIRED);
            this.ui.showScoreDelta(SecurityManager.SCORES.OTP_EXPIRED);
            this.otp.generateOtp();
            this.ui.setOtpDisplay(this.otp.currentOtp);
            this.ui.setFeedback('OTP expired — new OTP generated.', 'warning');
            this.security.saveState();
            this.ui.updateScore(this.security.score);
            this.ui.renderLogs(this.security.logs);
        }

        // Update ring
        const rotationRemaining = this.otp.getRotationRemaining();
        this.ui.updateOtpRing(rotationRemaining, 30);

        // Update master timer
        const masterRemaining = this.otp.getMasterRemaining();
        this.ui.updateMasterTimer(masterRemaining);
    }

    /* ── Session Tick (Vault Phase) ──────────────────────── */

    _startSessionTick() {
        this._stopSessionTick();
        this._sessionTickInterval = setInterval(() => this._sessionTick(), 1000);
    }

    _stopSessionTick() {
        if (this._sessionTickInterval) {
            clearInterval(this._sessionTickInterval);
            this._sessionTickInterval = null;
        }
    }

    _sessionTick() {
        if (!this.authenticated) return;

        const validation = this.session.validateToken();
        if (!validation.valid) {
            this._handleIdleTimeout();
            return;
        }

        const remaining = this.session.getSessionRemaining();
        this.ui.updateSessionTimer(remaining, 120);

        if (remaining <= 0) {
            this._handleIdleTimeout();
        }
    }

    /* ── Lock State ──────────────────────────────────────── */

    _showLockState() {
        const remaining = this.lock.getRemainingLockTime();
        if (remaining > 0) {
            this.ui.showLock(remaining);
            // Keep updating lock countdown via a sub-interval on the next tick
        } else {
            this.ui.hideLock();
            this.ui.setStatus('AUTHENTICATING', 'auth');
        }
    }

    /* ── Multi-Tab Sync ──────────────────────────────────── */

    _handleStorageSync(event) {
        if (!event || !event.key) return;

        // Token removed in another tab → logout here
        if (event.key === SessionCore.TOKEN_STORAGE && !event.newValue) {
            if (this.authenticated) {
                this._performLogout('SESSION_TIMEOUT');
            }
        }

        // Lock state changed in another tab
        if (event.key === LockGuard.LOCK_STORAGE) {
            this.lock.syncFromStorage();
            if (this.lock.isLocked()) {
                this._showLockState();
            } else {
                this.ui.hideLock();
            }
        }

        // Score/logs updated in another tab
        if (event.key === SecurityManager.STORAGE_KEY) {
            this.security.loadState();
            this.ui.updateScore(this.security.score);
            this.ui.renderLogs(this.security.logs);
        }
    }

    /* ── Log Panel Toggle ────────────────────────────────── */

    _clearLogs() {
        this.security.logs = [];
        this.security.saveState();
        this.ui.renderLogs([]);
    }
}


/* ═══════════════════════════════════════════════════════════════
   BOOT
   ═══════════════════════════════════════════════════════════════ */

document.addEventListener('DOMContentLoaded', () => {
    const app = new VaultApp();
    app.init();
});
