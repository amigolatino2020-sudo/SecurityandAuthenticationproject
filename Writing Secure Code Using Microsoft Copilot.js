const express = require('express');
const db = require('./db'); // assume a parameterized query helper
const router = express.Router();

// Secure endpoint to create a new task
router.post('/tasks', async (req, res) => {
    try {
        const { title, description, userId } = req.body;

        // Input validation
        if (!title || typeof title !== 'string' || title.trim().length === 0) {
            return res.status(400).json({ error: 'Valid title is required' });
        }
        if (userId && typeof userId !== 'number') {
            return res.status(400).json({ error: 'userId must be a number' });
        }

        // Use parameterized query to prevent SQL injection
        const sql = 'INSERT INTO tasks (title, description, user_id) VALUES (?, ?, ?)';
        const params = [title.trim(), description || null, userId || null];

        const result = await db.query(sql, params);

        res.status(201).json({
            message: 'Task created securely',
            taskId: result.insertId
        });
    } catch (error) {
        // Log error internally without exposing details to client
        console.error('Secure task creation failed:', error.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

module.exports = router;