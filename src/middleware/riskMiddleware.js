const UserActivity = require('../models/UserActivity');
const BlockedIP = require('../models/BlockedIP');

const riskMiddleware = async (req, res, next) => {
    // Skip stat/monitoring endpoints to prevent infinite loops
    if (req.path === '/api/health' || req.path.includes('/api/threats') || req.path.includes('/api/blocked-ips') || req.path.includes('/api/auth') || req.path.includes('/api/audit') || req.path.includes('/api/user-stats')) {
        return next();
    }

    const ipAddress = req.ip || req.connection.remoteAddress;
    // For authenticated users, we track by email. For guests, we only have IP.
    const email = req.user ? req.user.email : 'guest';
    const io = req.app.get('io');

    try {
        // 1. Is already blocked?
        const isBlocked = await BlockedIP.findOne({ ipAddress });
        if (isBlocked) {
            return res.status(403).json({ msg: 'Access Denied. Suspicious Activity Detected.' });
        }

        let addedRisk = 0;
        let actionEnum = 'PAGE_VIEW';
        let actDetails = `Accessed ${req.method} ${req.path}`;

        const oneMinuteAgo = new Date(Date.now() - 60 * 1000);
        const thirtySecAgo = new Date(Date.now() - 30 * 1000);

        // Rule A: Check Request frequency (> 20 req/min = +25)
        const recentReqs = await UserActivity.countDocuments({
            ipAddress,
            timestamp: { $gte: oneMinuteAgo }
        });

        if (recentReqs > 20) {
            addedRisk += 25;
            actDetails += ' | High Request Frequency';
        }

        // Rule B: Failed Logins Check (5 = +30, 10 = +60)
        // Handled mostly in auth route, but we can aggregate here
        const failedLogins = await UserActivity.countDocuments({
            ipAddress,
            action: 'LOGIN_FAILED',
            timestamp: { $gte: oneMinuteAgo }
        });

        if (failedLogins >= 10) addedRisk += 60;
        else if (failedLogins >= 5) addedRisk += 30;

        // Rule C: Admin Route Access by non-admin (+40)
        if (req.path.includes('/admin') && (!req.user || req.user.role !== 'Admin')) {
            addedRisk += 40;
            actionEnum = 'ADMIN_ROUTE_ATTEMPT';
            actDetails = 'Attempted unauthorized admin access';
        }

        // Rule D: Rapid Login/Logout (<30s = +30)
        // Requires checking previous activity
        if (req.path.includes('/logout') || req.path.includes('/login')) {
            const lastAuthAction = await UserActivity.findOne({
                ipAddress,
                action: { $in: ['LOGIN_SUCCESS', 'LOGOUT'] },
                timestamp: { $gte: thirtySecAgo }
            }).sort({ timestamp: -1 });

            if (lastAuthAction) {
                addedRisk += 30;
                actDetails += ' | Rapid Auth Cycle';
            }
        }

        // Log this activity
        const newAct = await UserActivity.create({
            email,
            ipAddress,
            action: actionEnum,
            details: actDetails,
            riskScoreAdded: addedRisk
        });

        // Calculate Total Risk (sliding window last hour)
        const oneHourAgo = new Date(Date.now() - 60 * 60 * 1000);
        const allRecent = await UserActivity.find({
            ipAddress,
            timestamp: { $gte: oneHourAgo }
        });

        const totalRisk = allRecent.reduce((acc, curr) => acc + curr.riskScoreAdded, 0);

        if (totalRisk >= 85) {
            // BLOCK IP
            const newBlockedIP = new BlockedIP({
                ipAddress,
                reason: 'Exceeded dynamic risk threshold (Score ' + totalRisk + ')',
                riskScore: totalRisk
            });
            await newBlockedIP.save();

            io.emit('ip_blocked', newBlockedIP);
            io.emit('new_alert', {
                type: 'critical',
                message: `Threat Neutralized: Auto-blocked IP ${ipAddress} for severe behavioral offenses.`
            });

            await sendAdminAlert(
                `CRITICAL: IP Auto-Blocked (${ipAddress})`,
                `SentinelX has automatically blocked the IP Address ${ipAddress} due to severe behavioral offenses resulting in a risk score of ${totalRisk}.\n\nTake immediate action on the SentinelX dashboard.`
            );

            return res.status(403).json({ msg: 'You have been blocked due to suspicious activity.' });
        } else if (totalRisk >= 70 && addedRisk > 0) {
            io.emit('new_alert', {
                type: 'warning',
                message: `High Risk User Detected: IP ${ipAddress} approaching block threshold.`
            });
        }

        if (addedRisk > 0) {
            // Emit to dashboard
            const threatObj = {
                ipAddress,
                endpoint: req.path,
                method: req.method,
                device: req.headers['user-agent'] || 'Unknown',
                country: 'Unknown',
                riskScore: totalRisk,
                status: totalRisk >= 70 ? 'Monitoring' : 'Safe',
                classification: actionEnum === 'ADMIN_ROUTE_ATTEMPT' ? 'Admin Route Abuse' : (recentReqs > 20 ? 'High Request Frequency' : 'Behavioral Anomaly'),
                timestamp: new Date()
            };

            io.emit('new_threat', threatObj);
        }

        next();
    } catch (err) {
        console.error('Risk Middleware Error:', err);
        next();
    }
};

module.exports = riskMiddleware;
