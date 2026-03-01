require('dotenv').config();
const express = require('express');
const http = require('http');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
const { Server } = require('socket.io');
const connectDB = require('./src/config/db');

// Connect Database
connectDB();

const app = express();
const server = http.createServer(app);

// Middleware
app.use(cors());
app.use(helmet());
app.use(express.json());
app.use(morgan('dev'));

const riskMiddleware = require('./src/middleware/riskMiddleware');

// Apply risk tracking to ALL routes after basic security middleware
app.use(riskMiddleware);

// WebSocket Setup
const io = new Server(server, {
    cors: {
        origin: '*',
        methods: ['GET', 'POST']
    }
});

io.on('connection', (socket) => {
    console.log('Client connected to WebSocket:', socket.id);

    socket.on('disconnect', () => {
        console.log('Client disconnected:', socket.id);
    });
});

// Pass io to routes via req.app.set
app.set('io', io);

// API Routes
app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', message: 'SentinelX Backend is running.' });
});

// Load routes
app.use('/api/auth', require('./src/routes/auth'));
app.use('/api/threats', require('./src/routes/threats'));
app.use('/api/blocked-ips', require('./src/routes/blockedIps'));
app.use('/api/audit', require('./src/routes/audit'));
app.use('/api/user-stats', require('./src/routes/userStats'));

const PORT = process.env.PORT || 5000;

server.listen(PORT, () => {
    console.log(`Server started on port ${PORT}`);
});
