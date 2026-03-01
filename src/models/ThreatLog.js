const mongoose = require('mongoose');

const threatLogSchema = new mongoose.Schema({
    ipAddress: {
        type: String,
        required: true
    },
    endpoint: {
        type: String,
        required: true
    },
    method: {
        type: String,
        required: true
    },
    device: {
        type: String,
        default: 'Unknown'
    },
    country: {
        type: String,
        default: 'Unknown'
    },
    city: {
        type: String,
        default: 'Unknown'
    },
    coordinates: {
        lat: { type: Number, default: 0 },
        lng: { type: Number, default: 0 }
    },
    riskScore: {
        type: Number,
        default: 0
    },
    status: {
        type: String,
        enum: ['Safe', 'Monitoring', 'Blocked'],
        default: 'Safe'
    },
    classification: {
        type: String,
        default: 'Normal Traffic'
    },
    timestamp: {
        type: Date,
        default: Date.now
    }
});

const ThreatLog = mongoose.model('ThreatLog', threatLogSchema);
module.exports = ThreatLog;
