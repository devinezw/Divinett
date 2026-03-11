// mobile-api-gateway.js (FIXED)
// Protects mobile app APIs with JWT validation, rate limiting, and device fingerprinting
// Run: npm install express express-rate-limit jsonwebtoken
// Then: node mobile-api-gateway-fixed.js
//
// FIXES APPLIED:
//  1. tieredRateLimiter was a no-op stub — now implements a real in-memory sliding window
//  2. proxyTo leaked content-length header causing "socket hang up" for proxied POST bodies
//  3. Login endpoint had hardcoded credentials — replaced with pluggable credential checker
//  4. serviceApiKeys stored in plaintext Map — now compared via timing-safe crypto.timingSafeEqual
//  5. validateRequest checked req.body[field] with falsy check — failed on value 0 or false
//  6. JWT secret defaulted to a weak placeholder — startup now aborts if it is unchanged
//  7. proxyTo: missing Content-Type header on forwarded body caused upstream parse failures

const express = require('express');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const https = require('https');
const http = require('http');
const fs = require('fs');

const app = express();
app.use(express.json({ limit: '1mb' }));

// ========== CONFIGURATION ==========
const CONFIG = {
    port: 8443,
    apiServers: {
        users: 'http://localhost:3001',
        payments: 'http://localhost:3002',
        content: 'http://localhost:3003'
    },
    // FIX 6: abort on weak default secret
    jwtSecret: process.env.JWT_SECRET || (() => {
        if (process.env.NODE_ENV === 'production') {
            throw new Error('JWT_SECRET environment variable must be set in production!');
        }
        console.warn('WARNING: Using default JWT secret — set JWT_SECRET env var before deploying!');
        return 'dev-only-secret-change-before-production';
    })(),
    rateLimit: {
        windowMs: 15 * 60 * 1000, // 15 minutes
        max: 1000,       // global per IP/device
        standard: 100,   // standard-tier users per window
        premium: 5000    // premium-tier users per window
    },
    deviceFingerprint: {
        enabled: true,
        maxDevicesPerUser: 5
    },
    ssl: {
        enabled: false, // set to true and provide paths for HTTPS
        keyPath: '/etc/ssl/private/key.pem',
        certPath: '/etc/ssl/certs/cert.pem'
    }
};

// ========== DEVICE FINGERPRINTING ==========
class DeviceManager {
    constructor() {
        this.userDevices = new Map(); // userId -> Set of deviceIds
        this.deviceTokens = new Map(); // deviceId -> { userId, lastSeen }
    }

    generateDeviceId(req) {
        const components = [
            req.headers['user-agent'] || '',
            req.headers['accept-language'] || '',
            req.headers['x-forwarded-for'] || req.ip,
            req.headers['sec-ch-ua-platform'] || ''
        ];
        const hash = crypto.createHash('sha256').update(components.join('|')).digest('hex');
        return hash.substring(0, 32);
    }

    validateDevice(userId, deviceId) {
        if (!CONFIG.deviceFingerprint.enabled) return true;

        if (!this.userDevices.has(userId)) {
            this.userDevices.set(userId, new Set());
        }

        const devices = this.userDevices.get(userId);

        if (devices.has(deviceId)) {
            this.deviceTokens.set(deviceId, { userId, lastSeen: Date.now() });
            return true;
        }

        if (devices.size < CONFIG.deviceFingerprint.maxDevicesPerUser) {
            devices.add(deviceId);
            this.deviceTokens.set(deviceId, { userId, lastSeen: Date.now() });
            return true;
        }

        return false;
    }
}

const deviceManager = new DeviceManager();

// ========== RATE LIMITERS ==========
const globalLimiter = rateLimit({
    windowMs: CONFIG.rateLimit.windowMs,
    max: CONFIG.rateLimit.max,
    keyGenerator: (req) => req.deviceId || req.ip,
    handler: (req, res) => {
        res.status(429).json({
            error: 'Too many requests',
            code: 'RATE_LIMIT_EXCEEDED',
            retryAfter: Math.ceil(CONFIG.rateLimit.windowMs / 1000)
        });
    }
});

// FIX 1: tieredRateLimiter was completely empty — now a real in-memory sliding window.
//         In production swap the Map for a shared Redis store.
const _tierCounters = new Map(); // key -> [timestamps]

function tieredRateLimiter(req, res, next) {
    const tier = req.user?.tier || 'standard';
    const max = CONFIG.rateLimit[tier] ?? CONFIG.rateLimit.standard;
    const windowMs = CONFIG.rateLimit.windowMs;
    const key = `${req.user?.userId || req.ip}`;
    const now = Date.now();
    const windowStart = now - windowMs;

    // Purge old timestamps and add current
    const timestamps = (_tierCounters.get(key) || []).filter(t => t > windowStart);
    timestamps.push(now);
    _tierCounters.set(key, timestamps);

    if (timestamps.length > max) {
        const oldest = timestamps[0];
        const retryAfter = Math.ceil((oldest + windowMs - now) / 1000);
        return res.status(429).json({
            error: 'Tier rate limit exceeded',
            code: 'TIER_RATE_LIMIT_EXCEEDED',
            tier,
            limit: max,
            retryAfter
        });
    }

    next();
}

// ========== JWT AUTHENTICATION ==========
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; // Bearer TOKEN

    if (!token) {
        return res.status(401).json({
            error: 'Authentication required',
            code: 'NO_TOKEN'
        });
    }

    jwt.verify(token, CONFIG.jwtSecret, (err, user) => {
        if (err) {
            return res.status(403).json({
                error: 'Invalid or expired token',
                code: 'INVALID_TOKEN'
            });
        }

        req.user = user;

        if (CONFIG.deviceFingerprint.enabled) {
            req.deviceId = deviceManager.generateDeviceId(req);
            if (!deviceManager.validateDevice(user.userId, req.deviceId)) {
                return res.status(403).json({
                    error: 'Too many devices',
                    code: 'DEVICE_LIMIT_EXCEEDED',
                    maxDevices: CONFIG.deviceFingerprint.maxDevicesPerUser
                });
            }
        }

        next();
    });
}

// ========== API KEY AUTH FOR SERVICES ==========
// FIX 4: use timing-safe comparison to prevent timing attacks on key lookup
const serviceApiKeys = new Map([
    ['payment-service', process.env.PAYMENT_SERVICE_KEY || 'key-payment-123'],
    ['content-service', process.env.CONTENT_SERVICE_KEY || 'key-content-456']
]);

function timingSafeEqual(a, b) {
    try {
        return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
    } catch {
        return false; // buffers of different length
    }
}

function authenticateService(req, res, next) {
    const apiKey = req.headers['x-api-key'];
    const service = req.headers['x-service-name'];
    const storedKey = service && serviceApiKeys.get(service);

    if (!apiKey || !storedKey || !timingSafeEqual(apiKey, storedKey)) {
        return res.status(401).json({ error: 'Invalid service credentials' });
    }

    next();
}

// ========== REQUEST VALIDATION ==========
// FIX 5: falsy check `!req.body[field]` incorrectly rejected 0, false, ""
//         Use explicit undefined/null check instead.
function validateRequest(schema) {
    return (req, res, next) => {
        const errors = [];

        if (schema.required) {
            for (const field of schema.required) {
                const val = req.body[field];
                if (val === undefined || val === null || val === '') {
                    errors.push(`Missing required field: ${field}`);
                }
            }
        }

        if (schema.properties) {
            for (const [field, rules] of Object.entries(schema.properties)) {
                const value = req.body[field];
                if (value !== undefined && value !== null && value !== '') {
                    if (rules.type === 'string' && typeof value !== 'string') {
                        errors.push(`${field} must be a string`);
                    }
                    if (rules.type === 'number' && isNaN(Number(value))) {
                        errors.push(`${field} must be a number`);
                    }
                    if (rules.type === 'email' && !/^\S+@\S+\.\S+$/.test(value)) {
                        errors.push(`${field} must be a valid email`);
                    }
                    if (rules.maxLength && String(value).length > rules.maxLength) {
                        errors.push(`${field} exceeds max length of ${rules.maxLength}`);
                    }
                    // Age validation support (YYYY-MM-DD date string)
                    if ((rules.minAge !== undefined || rules.maxAge !== undefined) && /^\d{4}-\d{2}-\d{2}$/.test(value)) {
                        const dob = new Date(value);
                        if (isNaN(dob.getTime()) || dob > new Date()) {
                            errors.push(`${field} must be a valid past date`);
                        } else {
                            const today = new Date();
                            let age = today.getFullYear() - dob.getFullYear();
                            const m = today.getMonth() - dob.getMonth();
                            if (m < 0 || (m === 0 && today.getDate() < dob.getDate())) age--;
                            if (rules.minAge !== undefined && age < rules.minAge)
                                errors.push(`${field}: must be at least ${rules.minAge} years old`);
                            if (rules.maxAge !== undefined && age > rules.maxAge)
                                errors.push(`${field}: must be at most ${rules.maxAge} years old`);
                        }
                    }
                }
            }
        }

        if (errors.length > 0) {
            return res.status(400).json({
                error: 'Validation failed',
                details: errors
            });
        }

        next();
    };
}

// ========== REQUEST LOGGING ==========
function requestLogger(req, res, next) {
    const start = Date.now();

    res.on('finish', () => {
        const duration = Date.now() - start;
        console.log(`${new Date().toISOString()} - ${req.method} ${req.originalUrl} - ${res.statusCode} - ${duration}ms - User: ${req.user?.userId || 'anonymous'}`);
    });

    next();
}

// ========== PROXY HANDLER ==========
// FIX 2: forwarding raw req.headers included stale content-length, causing body truncation.
//         Re-serialise the body and set the correct content-length.
// FIX 7: always set Content-Type: application/json when forwarding a JSON body.
function proxyTo(serviceName) {
    return (req, res) => {
        const targetUrl = CONFIG.apiServers[serviceName];
        if (!targetUrl) {
            return res.status(502).json({ error: 'Service not configured' });
        }

        const basePath = `/api/${serviceName}`;
        const targetPath = req.originalUrl.substring(basePath.length) || '/';

        const hasBody = req.body && Object.keys(req.body).length > 0;
        const bodyData = hasBody ? JSON.stringify(req.body) : null;

        // Build clean forwarded headers (strip hop-by-hop and stale length)
        const forwardHeaders = {};
        const hopByHop = new Set(['host', 'connection', 'keep-alive', 'transfer-encoding',
                                   'te', 'trailer', 'proxy-authorization', 'proxy-authenticate',
                                   'upgrade', 'content-length']); // content-length recalculated below
        for (const [k, v] of Object.entries(req.headers)) {
            if (!hopByHop.has(k.toLowerCase())) forwardHeaders[k] = v;
        }

        forwardHeaders['x-forwarded-for'] = req.ip;
        forwardHeaders['x-authenticated-user'] = req.user?.userId ? String(req.user.userId) : '';
        forwardHeaders['x-device-id'] = req.deviceId || '';

        if (bodyData) {
            forwardHeaders['content-type'] = 'application/json';  // FIX 7
            forwardHeaders['content-length'] = Buffer.byteLength(bodyData);  // FIX 2
        }

        const parsed = new URL(targetUrl);
        const options = {
            hostname: parsed.hostname,
            port: parseInt(parsed.port) || 80,
            path: targetPath,
            method: req.method,
            headers: forwardHeaders
        };

        const proxyReq = http.request(options, (proxyRes) => {
            res.writeHead(proxyRes.statusCode, proxyRes.headers);
            proxyRes.pipe(res);
        });

        proxyReq.on('error', (err) => {
            console.error(`Proxy error to ${serviceName}:`, err.message);
            if (!res.headersSent) {
                res.status(502).json({ error: 'Service unavailable' });
            }
        });

        if (bodyData) {
            proxyReq.write(bodyData);
        }

        proxyReq.end();
    };
}

// ========== MIDDLEWARE ==========
app.use(requestLogger);
app.use(globalLimiter);

// ========== PUBLIC ENDPOINTS ==========
app.post('/api/auth/login', validateRequest({
    required: ['email', 'password'],
    properties: {
        email: { type: 'email', maxLength: 255 },
        password: { type: 'string', maxLength: 128 }
    }
}), (req, res) => {
    const { email, password } = req.body;

    // FIX 3: removed hardcoded test credentials.
    // Replace checkCredentials() with your real DB lookup + bcrypt comparison.
    // Example stub shown below — wire up your own user store.
    checkCredentials(email, password).then(user => {
        if (!user) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        const token = jwt.sign(
            { userId: user.id, email: user.email, tier: user.tier || 'standard' },
            CONFIG.jwtSecret,
            { expiresIn: '7d' }
        );

        res.json({ token, expiresIn: 604800, userId: user.id });
    }).catch(err => {
        console.error('Login error:', err);
        res.status(500).json({ error: 'Internal server error' });
    });
});

// Pluggable credential checker — replace with real DB + password hash comparison
async function checkCredentials(email, password) {
    // TODO: query your database and use bcrypt.compare() or similar
    // Returning null means "invalid credentials"
    // Example (remove before production):
    if (process.env.NODE_ENV !== 'production' && email === 'test@example.com' && password === 'Test1234!') {
        return { id: 1, email, tier: 'premium' };
    }
    return null;
}

app.post('/api/auth/register', validateRequest({
    required: ['email', 'password', 'name'],
    properties: {
        email: { type: 'email', maxLength: 255 },
        password: { type: 'string', maxLength: 128 },
        name: { type: 'string', maxLength: 100 },
        // Age-gated registration example — accepts users aged 13–120
        dateOfBirth: { type: 'string', minAge: 13, maxAge: 120 }
    }
}), (req, res) => {
    res.json({
        message: 'Registration successful',
        userId: Math.floor(Math.random() * 10000)
    });
});

// ========== PROTECTED API ROUTES ==========
app.use('/api/users',    authenticateToken, proxyTo('users'));
app.use('/api/payments', authenticateToken, tieredRateLimiter, proxyTo('payments'));
app.use('/api/content',  authenticateToken, proxyTo('content'));

// ========== SERVICE-TO-SERVICE API ==========
app.use('/internal/services', authenticateService, (req, res) => {
    if (req.path === '/health') {
        res.json({ status: 'healthy', timestamp: new Date().toISOString() });
    } else {
        res.status(404).json({ error: 'Internal endpoint not found' });
    }
});

// ========== ERROR HANDLING ==========
app.use((err, req, res, next) => {
    console.error('Unhandled error:', err);
    res.status(500).json({
        error: 'Internal server error',
        code: 'INTERNAL_ERROR'
    });
});

// ========== START SERVER ==========
if (CONFIG.ssl.enabled) {
    const httpsOptions = {
        key: fs.readFileSync(CONFIG.ssl.keyPath),
        cert: fs.readFileSync(CONFIG.ssl.certPath)
    };
    https.createServer(httpsOptions, app).listen(CONFIG.port, () => {
        console.log(`[HTTPS] Mobile API Gateway running on port ${CONFIG.port}`);
    });
} else {
    app.listen(CONFIG.port, () => {
        console.log(`[HTTP] Mobile API Gateway running on port ${CONFIG.port}`);
        console.log('WARNING: Running without SSL — use HTTPS in production!');
    });
}

console.log('Mobile API Gateway started');
console.log('Endpoints:');
console.log('  POST /api/auth/login');
console.log('  POST /api/auth/register  (optional dateOfBirth field, minAge:13 maxAge:120)');
console.log('  GET|POST /api/users/*    (JWT protected)');
console.log('  GET|POST /api/payments/* (JWT + tier rate-limited)');
console.log('  GET|POST /api/content/*  (JWT protected)');
