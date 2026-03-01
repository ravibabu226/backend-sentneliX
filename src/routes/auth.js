const express = require('express');
const router = express.Router();
const jwt = require('jsonwebtoken');
const AccessCode = require('../models/AccessCode');
const UserActivity = require('../models/UserActivity');
const BlockedIP = require('../models/BlockedIP');
const ThreatLog = require('../models/ThreatLog');
const { sendAdminAlert } = require('../utils/mailer');

// Generate JWT Helper
const generateToken = (payload) => {
    return jwt.sign(payload, process.env.JWT_SECRET || 'secret', { expiresIn: '12h' });
};

// @route   POST /api/auth/admin-login
router.post('/admin-login', async (req, res) => {
    try {
        const { email, password } = req.body;

        if (email === 'admin@gmail.com' && password === 'password') {
            const ipAddress = req.ip || req.connection.remoteAddress;
            const io = req.app.get('io');

            const logEntry = {
                ipAddress,
                endpoint: '/admin-login',
                method: 'POST',
                riskScore: 0,
                status: 'Safe',
                classification: 'Admin Login Success',
                timestamp: new Date()
            };
            await ThreatLog.create(logEntry);
            if (io) io.emit('new_threat', logEntry);

            const token = generateToken({ user: { id: 'admin', role: 'Admin', email } });
            res.json({ token, role: 'Admin', email });
        } else {
            const ipAddress = req.ip || req.connection.remoteAddress;
            const io = req.app.get('io');

            const logEntry = {
                ipAddress,
                endpoint: '/admin-login',
                method: 'POST',
                riskScore: 60,
                status: 'Monitoring',
                classification: 'Failed Admin Auth',
                timestamp: new Date()
            };
            await ThreatLog.create(logEntry);
            if (io) io.emit('new_threat', logEntry);

            res.status(401).json({ msg: 'Invalid Admin Credentials' });
        }
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// @route   POST /api/auth/user-login
router.post('/user-login', async (req, res) => {
    const { name, email, accessCode } = req.body;
    const ipAddress = req.ip || req.connection.remoteAddress;
    const io = req.app.get('io');

    try {
        let willBeBlocked = false;

        // Check if Blocked First
        const isCurrentlyBlocked = await BlockedIP.findOne({ ipAddress });
        if (isCurrentlyBlocked) {
            willBeBlocked = true;
        }

        // 2. Validate Access Code (Simple pattern: Name + any digit(s))
        // Escape the name string to avoid ReDoS or regex errors, then allow 1 or more digits
        const escapedName = name ? name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : '';
        const regex = new RegExp(`^${escapedName}\\d+$`, 'i');
        const validCode = regex.test(accessCode);

        if (!validCode) {
            // Log Failed Attempt
            await UserActivity.create({
                email, ipAddress, action: 'LOGIN_FAILED', details: 'Invalid access code'
            });

            const logEntry = {
                ipAddress,
                endpoint: '/user-login',
                method: 'POST',
                riskScore: 25,
                status: 'Monitoring',
                classification: 'Failed User Auth',
                timestamp: new Date()
            };
            await ThreatLog.create(logEntry);

            if (io) {
                io.emit('new_activity_feed', { type: 'failed_login', email, ipAddress });
                io.emit('new_threat', logEntry);
            }

            return res.status(401).json({ msg: 'Invalid Access Code. Format should be Name + Digits.' });
        }

        // 3. Log Success
        await UserActivity.create({
            email, ipAddress, action: 'LOGIN_SUCCESS', details: `User ${name} logged in.`
        });

        const logEntry = {
            ipAddress,
            endpoint: '/user-login',
            method: 'POST',
            riskScore: 0,
            status: 'Safe',
            classification: 'User Login Success',
            timestamp: new Date()
        };
        await ThreatLog.create(logEntry);

        if (io) {
            io.emit('new_activity_feed', { type: 'login', email, name, ipAddress });
            io.emit('new_threat', logEntry);
        }

        // 4. Check for Rapid Logins (Dynamic Threat Detection)
        const recentAttempts = await UserActivity.countDocuments({
            ipAddress,
            action: { $in: ['LOGIN_SUCCESS', 'LOGIN_FAILED'] },
            createdAt: { $gte: new Date(Date.now() - 30 * 1000) } // within last 30 seconds
        });

        let isHackerSim = false;
        if (recentAttempts > 3) {
            console.warn(`[SentinelX Security] High Velocity Logins detected from ${ipAddress}`);
            isHackerSim = true;
        }

        // 5. Issue Token
        const token = generateToken({ user: { id: email, role: 'User', name, email } });
        res.json({ token, role: 'User', name, email, isHackerSim });

    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error during login' });
    }
});

// @route   POST /api/auth/activity-time
// @desc    Log time spent on a feature
router.post('/activity-time', async (req, res) => {
    try {
        const { email, feature, timeSpent } = req.body;
        const ipAddress = req.ip || req.connection.remoteAddress;

        if (!email || !feature || !timeSpent) {
            return res.status(400).json({ msg: 'Missing required fields' });
        }

        await UserActivity.create({
            email,
            ipAddress,
            action: 'FEATURE_EXIT',
            details: `Exited ${feature}`,
            timeSpent: parseInt(timeSpent, 10)
        });

        res.json({ msg: 'Time tracked successfully' });
    } catch (error) {
        console.error('Time tracking error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// @route   POST /api/auth/log-client-activity
// @desc    Log general client activities to SentinelX
router.post('/log-client-activity', async (req, res) => {
    try {
        const { email, action, details } = req.body;
        const ipAddress = req.ip || req.connection.remoteAddress;
        const io = req.app.get('io');

        if (!email || !action || !details) {
            return res.status(400).json({ msg: 'Missing fields' });
        }

        await UserActivity.create({
            email, ipAddress, action, details
        });

        // Add to live threat feed as INFO/Safe
        const logEntry = {
            ipAddress,
            endpoint: details.substring(0, 50),
            method: 'INFO',
            riskScore: 0,
            status: 'Safe',
            classification: 'User Navigation',
            timestamp: new Date()
        };
        await ThreatLog.create(logEntry);

        if (io) {
            io.emit('new_threat', logEntry);
        }

        res.json({ msg: 'Activity logged' });
    } catch (err) {
        console.error('Client activity log error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// @route   POST /api/auth/hacker-login
// @desc    Login wrapper for Hacker Simulation
router.post('/hacker-login', async (req, res) => {
    try {
        const { email } = req.body;
        const name = "Unidentified Actor";

        // Log the initial "safe" login just to get them into the dashboard quietly
        const ipAddress = req.ip || req.connection.remoteAddress;
        await UserActivity.create({
            email, ipAddress, action: 'LOGIN_SUCCESS', details: `User ${name} logged in via Simulation.`
        });

        const token = generateToken({ user: { id: email, role: 'User', name, email } });
        res.json({ token, role: 'User', name, email, isHackerSim: true });
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// Helper for delay
const delay = (ms) => new Promise(res => setTimeout(res, ms));

// @route   POST /api/auth/run-hacker-simulation
// @desc    Executes the automated hacker simulation and triggers the block
router.post('/run-hacker-simulation', async (req, res) => {
    try {
        const io = req.app.get('io');
        // Generate a random scary-looking IP for the simulation to avoid cluttering local IPs
        const spoofedIp = `185.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;

        // --- STEP 1: Route Scanning ---
        const scanThreat = {
            ipAddress: spoofedIp,
            endpoint: '/api/v1/system/config',
            method: 'GET',
            riskScore: 40,
            status: 'Monitoring',
            classification: 'Route Abuse & Scanning',
            timestamp: new Date()
        };
        await ThreatLog.create(scanThreat);
        if (io) io.emit('new_threat', scanThreat);

        await delay(1200);

        // --- STEP 2: Rapid API / Brute Force Burst ---
        // Emit a few visual failed logins to activity feed
        if (io) {
            io.emit('new_activity_feed', { type: 'failed_login', email: 'admin@sentinelx.io', ipAddress: spoofedIp });
            io.emit('new_activity_feed', { type: 'failed_login', email: 'root@sentinelx.io', ipAddress: spoofedIp });
            io.emit('new_activity_feed', { type: 'failed_login', email: 'system@sentinelx.io', ipAddress: spoofedIp });
        }

        const bruteForceThreat = {
            ipAddress: spoofedIp,
            endpoint: '/api/auth/admin-login',
            method: 'POST',
            riskScore: 50,
            status: 'Monitoring',
            classification: 'Brute Force Attempts',
            timestamp: new Date()
        };
        await ThreatLog.create(bruteForceThreat);
        if (io) io.emit('new_threat', bruteForceThreat);

        await delay(1800);

        // --- STEP 3: API Abuse & Block Trigger ---
        const apiAbuseThreat = {
            ipAddress: spoofedIp,
            endpoint: '/api/data/export',
            method: 'POST',
            riskScore: 30, // Cumulative risk is now 120
            status: 'Monitoring',
            classification: 'DDoS / API Abuse',
            timestamp: new Date()
        };
        await ThreatLog.create(apiAbuseThreat);
        if (io) io.emit('new_threat', apiAbuseThreat);

        await delay(500);

        // TRIGGER BLOCK
        const newBlockedIP = new BlockedIP({
            ipAddress: spoofedIp,
            reason: 'Simulated Threat Detected: Brute Force + Route Abuse',
            riskScore: 120
        });
        await newBlockedIP.save();

        if (io) {
            io.emit('ip_blocked', newBlockedIP);
            io.emit('new_alert', {
                type: 'critical',
                message: `Automated DefenseTriggered: Blocked IP ${spoofedIp} for critical cumulative risk.`
            });
        }

        await sendAdminAlert(
            `HIGH SEVERITY: IP Blocked (${spoofedIp})`,
            `An automated defense was triggered against IP ${spoofedIp} due to critical cumulative risk (Score: 120).\n\nDetails: Simulated Threat Detected: Brute Force + Route Abuse.\n\nTake immediate action on the SentinelX dashboard.`
        );

        // Return successfully so the frontend can show the popup
        res.json({ msg: 'Simulation completed and blocked.', blockedIp: spoofedIp });

    } catch (err) {
        console.error('Simulation error:', err);
        res.status(500).json({ error: 'Server error during simulation' });
    }
});

module.exports = router;
