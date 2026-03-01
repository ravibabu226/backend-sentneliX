const express = require('express');
const router = express.Router();
const UserActivity = require('../models/UserActivity');

// @route   GET /api/user-stats
// @desc    Get aggregated user statistics for the admin dashboard
router.get('/', async (req, res) => {
    try {
        const stats = await UserActivity.aggregate([
            {
                $group: {
                    _id: "$email", // Group by user email
                    ipAddress: { $last: "$ipAddress" }, // Get latest IP
                    totalLogins: {
                        $sum: {
                            $cond: [{ $eq: ["$action", "LOGIN_SUCCESS"] }, 1, 0]
                        }
                    },
                    featuresVisited: {
                        $addToSet: {
                            $cond: [
                                { $eq: ["$action", "FEATURE_EXIT"] },
                                { $arrayElemAt: [{ $split: ["$details", "Exited "] }, 1] },
                                null
                            ]
                        }
                    },
                    totalTimeSpent: {
                        $sum: "$timeSpent"
                    },
                    lastActive: { $max: "$timestamp" }
                }
            },
            {
                // Clean up the featuresVisited array to remove nulls
                $project: {
                    email: "$_id",
                    ipAddress: 1,
                    totalLogins: 1,
                    featuresVisited: {
                        $filter: {
                            input: "$featuresVisited",
                            as: "feature",
                            cond: { $ne: ["$$feature", null] }
                        }
                    },
                    totalTimeSpent: 1,
                    lastActive: 1,
                    _id: 0
                }
            },
            { $sort: { lastActive: -1 } }
        ]);

        res.json(stats);
    } catch (err) {
        console.error("User Stats Aggregation Error:", err);
        res.status(500).json({ error: 'Server error fetching user stats' });
    }
});

module.exports = router;
