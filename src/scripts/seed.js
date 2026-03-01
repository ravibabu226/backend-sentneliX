require('dotenv').config();
const mongoose = require('mongoose');
const ThreatLog = require('../models/ThreatLog');
const BlockedIP = require('../models/BlockedIP');
const AccessCode = require('../models/AccessCode');
const UserActivity = require('../models/UserActivity');

const connectDB = async () => {
    try {
        await mongoose.connect(process.env.MONGODB_URI);
        console.log('MongoDB Connected for Seeding...');
    } catch (error) {
        console.error(`Error: ${error.message}`);
        process.exit(1);
    }
};

const generateRandomIP = () => {
    return `${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
};

const seedData = async () => {
    await connectDB();

    // Clear existing
    await ThreatLog.deleteMany();
    await BlockedIP.deleteMany();
    await AccessCode.deleteMany();
    await UserActivity.deleteMany();
    console.log('Cleared existing data.');

    // Seed valid Hackathon access code
    await AccessCode.create({
        code: 'CODE123',
        description: 'SentinelX Hackathon Judge Access',
        isActive: true,
        createdBy: 'admin',
        generatedAt: new Date()
    });
    console.log('Access code CODE123 generated.');

    const endpoints = ['/login', '/api/data', '/api/users', '/dashboard', '/register'];
    const methods = ['GET', 'POST', 'PUT'];
    const countries = ['Russia', 'China', 'USA', 'Brazil', 'Germany', 'Unknown', 'Tor Network'];
    const devices = ['Chrome/Windows', 'Safari/Mac', 'Mobile/iOS', 'Bot/Scraper', 'Unknown'];

    const logs = [];

    // Generate 50 historical logs spanning last 24 hours
    for (let i = 0; i < 50; i++) {
        const timestamp = new Date(Date.now() - Math.floor(Math.random() * 86400000));
        const endpoint = endpoints[Math.floor(Math.random() * endpoints.length)];
        const method = methods[Math.floor(Math.random() * methods.length)];
        const country = countries[Math.floor(Math.random() * countries.length)];
        const device = devices[Math.floor(Math.random() * devices.length)];
        const ipAddress = generateRandomIP();

        // simple simulation formula
        let riskScore = 10;
        if (endpoint === '/login' && method === 'POST') riskScore += 30;
        if (country === 'Unknown' || country === 'Tor Network') riskScore += 25;
        if (device.includes('Bot') || device === 'Unknown') riskScore += 20;

        let status = 'Safe';
        let classification = 'Normal Traffic';

        if (riskScore > 70) {
            status = 'Blocked';
            classification = 'High Risk Threat';
        } else if (riskScore > 30) {
            status = 'Monitoring';
            classification = 'Suspicious Activity';
        }

        logs.push({
            ipAddress,
            endpoint,
            method,
            device,
            country,
            city: 'Simulated City',
            riskScore,
            status,
            classification,
            timestamp
        });
    }

    // Sort by timestamp asc
    logs.sort((a, b) => a.timestamp - b.timestamp);

    // Insert logs
    await ThreatLog.insertMany(logs);

    // Add 2 automatically blocked IPs from the historical data
    const highRiskLogs = logs.filter(l => l.riskScore > 70).slice(0, 2);
    for (const log of highRiskLogs) {
        const existing = await BlockedIP.findOne({ ipAddress: log.ipAddress });
        if (!existing) {
            await BlockedIP.create({
                ipAddress: log.ipAddress,
                reason: 'Historical High Risk',
                riskScore: log.riskScore,
                blockedAt: log.timestamp,
                autoBlocked: true
            });
        }
    }

    console.log('Seed data inserted successfully!');
    process.exit();
};

seedData();
