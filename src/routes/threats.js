const express = require('express');
const router = express.Router();
const ThreatLog = require('../models/ThreatLog');
const BlockedIP = require('../models/BlockedIP');
const UserActivity = require('../models/UserActivity');
const { sendAdminAlert } = require('../utils/mailer');

// @route   POST /api/threats/simulate
// @desc    Run hackathon simulation script
router.post('/simulate', async (req, res) => {
    const io = req.app.get('io');
    const attackerIp = `13.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.88`;
    const attackerEmail = 'hacker@anonymous.net';

    res.json({ msg: 'Simulation started in background.' });

    const delay = ms => new Promise(res => setTimeout(res, ms));

    // Step 1: 15 Failed Logins (Fast)
    for (let i = 0; i < 15; i++) {
        await UserActivity.create({
            email: attackerEmail, ipAddress: attackerIp, action: 'LOGIN_FAILED', details: 'Invalid access code', riskScoreAdded: 15
        });
        io.emit('new_activity_feed', { type: 'failed_login', email: attackerEmail, ipAddress: attackerIp });
        await delay(50);
    }

    io.emit('new_alert', { type: 'warning', message: `Brute force login detected from ${attackerIp}` });

    // Step 2: 100 Rapid Requests
    for (let i = 0; i < 100; i++) {
        await UserActivity.create({
            email: attackerEmail, ipAddress: attackerIp, action: 'PAGE_VIEW', details: 'Accessed GET /user/resume', riskScoreAdded: 1
        });
        await delay(20);
    }

    // Step 3: Admin Route Attempt
    await UserActivity.create({
        email: attackerEmail, ipAddress: attackerIp, action: 'ADMIN_ROUTE_ATTEMPT', details: 'Attempted GET /admin/dashboard', riskScoreAdded: 40
    });

    io.emit('new_threat', {
        ipAddress: attackerIp,
        endpoint: '/admin/dashboard',
        method: 'GET',
        device: 'Kali Linux/SqlMap',
        country: 'Russia',
        riskScore: 95,
        status: 'Monitoring',
        classification: 'Admin Route Abuse',
        timestamp: new Date()
    });

    await delay(100);

    const newBlockedIP = await BlockedIP.create({
        ipAddress: attackerIp,
        reason: 'Exceeded dynamic risk threshold (Score 95) [SIMULATION]',
        riskScore: 95
    });

    io.emit('ip_blocked', newBlockedIP);
    io.emit('new_alert', {
        type: 'critical',
        message: `Threat Neutralized: Auto-blocked IP ${attackerIp} for severe behavioral offenses.`
    });

    await sendAdminAlert(
        `CRITICAL: IP Auto-Blocked (${attackerIp})`,
        `SentinelX has automatically blocked the IP Address ${attackerIp} due to severe behavioral offenses resulting in a risk score of 95.\n\nTake immediate action on the SentinelX dashboard.`
    );
});

// @route   GET /api/threats
// @desc    Get all threats (recent first)
router.get('/', async (req, res) => {
    try {
        const threats = await ThreatLog.find().sort({ timestamp: -1 }).limit(100);
        res.json(threats);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error fetching threats' });
    }
});

// @route   GET /api/threats/stats
// @desc    Get dashboard statistics
router.get('/stats', async (req, res) => {
    try {
        const totalThreats = await ThreatLog.countDocuments();
        const activeThreats = await ThreatLog.countDocuments({ status: { $in: ['Monitoring', 'Blocked'] } });
        const blockedCount = await BlockedIP.countDocuments();

        // Calculate average risk score
        const aggregation = await ThreatLog.aggregate([
            { $group: { _id: null, avgRisk: { $avg: '$riskScore' } } }
        ]);
        const avgRiskScore = aggregation.length > 0 ? Math.round(aggregation[0].avgRisk) : 0;

        res.json({
            totalThreats,
            activeThreats,
            blockedCount,
            avgRiskScore
        });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error fetching stats' });
    }
});

module.exports = router;
