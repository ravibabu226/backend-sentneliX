const mongoose = require('mongoose');

const userActivitySchema = new mongoose.Schema({
    email: {
        type: String,
        required: true,
        index: true
    },
    ipAddress: {
        type: String,
        required: true,
        index: true
    },
    action: {
        type: String, // 'LOGIN_SUCCESS', 'LOGIN_FAILED', 'PAGE_VIEW', 'LOGOUT', 'ADMIN_ROUTE_ATTEMPT'
        required: true
    },
    details: {
        type: String // e.g. "Accessed /resume", "Invalid access code"
    },
    riskScoreAdded: {
        type: Number,
        default: 0
    },
    timeSpent: {
        type: Number,
        default: 0
    },
    timestamp: {
        type: Date,
        default: Date.now,
        index: true
    }
});

module.exports = mongoose.model('UserActivity', userActivitySchema);
