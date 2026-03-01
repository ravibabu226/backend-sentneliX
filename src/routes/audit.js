const express = require('express');
const router = express.Router();
const UserActivity = require('../models/UserActivity');

// @route   GET /api/audit
// @desc    Get all user activities / audit logs (recent first)
router.get('/', async (req, res) => {
    try {
        const activities = await UserActivity.find().sort({ timestamp: -1 }).limit(100);
        res.json(activities);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Server error fetching audit logs' });
    }
});

module.exports = router;
