const express = require('express');
const router = express.Router();
const BlockedIP = require('../models/BlockedIP');

// @route   GET /api/blocked-ips
// @desc    Get all blocked IPs
router.get('/', async (req, res) => {
    try {
        const ips = await BlockedIP.find().sort({ blockedAt: -1 });
        res.json(ips);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error fetching blocked IPs' });
    }
});

// @route   POST /api/blocked-ips
// @desc    Manually block an IP
router.post('/', async (req, res) => {
    try {
        const { ipAddress, reason } = req.body;

        let ip = await BlockedIP.findOne({ ipAddress });
        if (ip) {
            return res.status(400).json({ msg: 'IP already blocked' });
        }

        ip = new BlockedIP({
            ipAddress,
            reason: reason || 'Manual Admin Block',
            riskScore: 100, // Manual blocks get max risk
            autoBlocked: false
        });

        await ip.save();

        const io = req.app.get('io');
        io.emit('ip_blocked', ip);
        io.emit('new_alert', {
            type: 'warning',
            message: `Admin manually blocked IP ${ipAddress}`
        });

        res.status(201).json(ip);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error blocking IP' });
    }
});

// @route   DELETE /api/blocked-ips/:id
// @desc    Unblock an IP (Whitelist)
router.delete('/:id', async (req, res) => {
    try {
        const ip = await BlockedIP.findById(req.params.id);
        if (!ip) {
            return res.status(404).json({ msg: 'Blocked IP not found' });
        }

        await BlockedIP.findByIdAndDelete(req.params.id);

        const io = req.app.get('io');
        io.emit('ip_unblocked', req.params.id);

        res.json({ msg: 'IP Unblocked successfully' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error unblocking IP' });
    }
});

module.exports = router;
