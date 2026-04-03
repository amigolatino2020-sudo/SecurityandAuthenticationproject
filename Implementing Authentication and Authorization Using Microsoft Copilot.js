const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const express = require('express');
const app = express();
app.use(express.json());

const SECRET_KEY = process.env.JWT_SECRET || 'fallback-change-in-prod';
const users = [
    { id: 1, username: 'alice', passwordHash: '$2b$10$...', role: 'user' },
    { id: 2, username: 'admin', passwordHash: '$2b$10$...', role: 'admin' }
];

// Login endpoint
app.post('/login', async (req, res) => {
    const { username, password } = req.body;
    const user = users.find(u => u.username === username);
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });

    const valid = await bcrypt.compare(password, user.passwordHash);
    if (!valid) return res.status(401).json({ error: 'Invalid credentials' });

    const token = jwt.sign(
        { userId: user.id, role: user.role },
        SECRET_KEY,
        { expiresIn: '1h' }
    );
    res.json({ token });
});

// Middleware to verify JWT
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.sendStatus(401);

    jwt.verify(token, SECRET_KEY, (err, user) => {
        if (err) return res.sendStatus(403);
        req.user = user;
        next();
    });
}

// Role-based authorization middleware
function authorize(roles = []) {
    return (req, res, next) => {
        if (!roles.includes(req.user.role)) {
            return res.status(403).json({ error: 'Forbidden' });
        }
        next();
    };
}

// Public route
app.get('/tasks', authenticateToken, (req, res) => {
    res.json({ message: `Tasks for user ${req.user.userId}` });
});

// Admin-only route
app.delete('/tasks/:id', authenticateToken, authorize(['admin']), (req, res) => {
    res.json({ message: `Task ${req.params.id} deleted by admin` });
});

app.listen(3000);