require('dotenv').config();
const express = require('express');
const http = require('http');
const { WebSocketServer } = require('ws');
const helmet = require('helmet');
const cors = require('cors');
const { rateLimit } = require('express-rate-limit');
const { parsePhoneNumberFromString } = require('libphonenumber-js');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const pool = require('./db');
const advent = require('./advent');

const app = express();
app.set('trust proxy', 1);
const PORT = process.env.PORT || 3000;

const AVATAR_DIR = path.join(__dirname, 'uploads', 'avatars');
fs.mkdirSync(AVATAR_DIR, { recursive: true });
app.use('/avatars', express.static(AVATAR_DIR, {
    dotfiles: 'deny',
    index: false,
    maxAge: '7d'
}));


app.use(helmet());
app.use(cors());
app.use(express.json({ limit: '10kb' }));

app.use('/api/', rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 100
}));

const codeLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 3,
    handler: (req, res) => {
        res.status(429).json({
            success: false,
            error: 'Слишком много запросов. Попробуйте позже.'
        });
    }
});

const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    handler: (req, res) => {
        res.status(429).json({
            success: false,
            error: 'Слишком много попыток входа. Попробуйте позже.'
        });
    }
});

app.get('/health', async (req, res) => {
    try {
        await pool.query('SELECT 1');
        res.json({
            status: 'ok',
            server: 'KS Messenger',
            database: 'connected'
        });
    } catch {
        res.status(503).json({ status: 'error' });
    }
});

app.post('/api/phone/validate', (req, res) => {
    const { phone } = req.body;

    if (typeof phone !== 'string' || phone.length > 30) {
        return res.status(400).json({
            valid: false,
            error: 'Invalid phone'
        });
    }

    const parsed = parsePhoneNumberFromString(phone);

    if (!parsed || !parsed.isValid()) {
        return res.status(400).json({
            valid: false,
            error: 'Invalid phone'
        });
    }

    res.json({
        valid: true,
        country: parsed.country || null,
        callingCode: parsed.countryCallingCode,
        international: parsed.formatInternational(),
        number: parsed.number
    });
});

async function twilioPost(endpoint, params) {
    const key = process.env.TWILIO_API_KEY;
    const secret = process.env.TWILIO_API_SECRET;
    const service = process.env.TWILIO_VERIFY_SERVICE_SID;

    if (!key || !secret || !service) {
        throw new Error('Twilio is not configured');
    }

    const auth = Buffer.from(`${key}:${secret}`).toString('base64');

    const response = await fetch(
        `https://verify.twilio.com/v2/Services/${service}/${endpoint}`,
        {
            method: 'POST',
            headers: {
                Authorization: `Basic ${auth}`,
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            body: new URLSearchParams(params),
            signal: AbortSignal.timeout(15000)
        }
    );

    const data = await response.json();

    if (!response.ok) {
        throw new Error(`Twilio request failed: ${response.status}`);
    }

    return data;
}



app.post('/api/auth/request-code', codeLimiter, async (req, res) => {
    try {
        const { phone } = req.body || {};

        if (typeof phone !== 'string' || phone.length > 30) {
            return res.status(400).json({ error: 'Invalid phone' });
        }

        const parsed = parsePhoneNumberFromString(phone);

        if (!parsed || !parsed.isValid()) {
            return res.status(400).json({ error: 'Invalid phone' });
        }

        const number = parsed.number;

        const existing = await pool.query(
            'SELECT id FROM users WHERE phone_e164 = $1',
            [number]
        );

        if (existing.rows.length) {
            return res.status(409).json({
                success: false,
                error: 'Этот номер уже зарегистрирован'
            });
        }

        res.json({
            success: true,
            status: 'available'
        });

    } catch (error) {
        console.error('Phone check failed:', error.message);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/auth/verify-code', async (req, res) => {
    const { phone, code } = req.body || {};

    if (typeof phone !== 'string' ||
        typeof code !== 'string' ||
        !/^\d{6}$/.test(code)) {
        return res.status(400).json({ error: 'Invalid request' });
    }

    const parsed = parsePhoneNumberFromString(phone);

    if (!parsed || !parsed.isValid()) {
        return res.status(400).json({ error: 'Invalid request' });
    }

    let client;

    try {
        const result = await twilioPost('VerificationCheck', {
            To: parsed.number,
            Code: code
        });

        if (result.status !== 'approved') {
            return res.status(401).json({
                error: 'Неверный или просроченный код'
            });
        }

        client = await pool.connect();
        await client.query('BEGIN');

        const userResult = await client.query(
            `INSERT INTO users (phone_e164)
             VALUES ($1)
             ON CONFLICT (phone_e164)
             DO UPDATE SET phone_e164 = EXCLUDED.phone_e164
             RETURNING id`,
            [parsed.number]
        );

        const token = crypto.randomBytes(32).toString('hex');
        const tokenHash = crypto.createHash('sha256')
            .update(token).digest('hex');

        await client.query(
            `INSERT INTO sessions (user_id, token_hash, expires_at)
             VALUES ($1, $2, NOW() + INTERVAL '30 days')`,
            [userResult.rows[0].id, tokenHash]
        );

        await client.query('COMMIT');

        res.json({
            success: true,
            token,
            userId: userResult.rows[0].id
        });

    } catch (error) {
        if (client) {
            await client.query('ROLLBACK').catch(() => {});
        }

        console.error('Verification failed:', error.message);
        res.status(502).json({
            error: 'Verification service unavailable'
        });

    } finally {
        if (client) client.release();
    }
});




app.post('/api/auth/register-demo', codeLimiter, async (req, res) => {
    const { phone, password } = req.body || {};

    if (typeof phone !== 'string' || phone.length > 30 ||
        typeof password !== 'string' || password.length < 8 ||
        password.length > 72) {
        return res.status(400).json({
            success: false,
            error: 'Введите номер и пароль от 8 до 72 символов'
        });
    }

    const parsed = parsePhoneNumberFromString(phone);
    if (!parsed || !parsed.isValid()) {
        return res.status(400).json({ error: 'Invalid phone' });
    }

    let client;
    try {
        client = await pool.connect();
        await client.query('BEGIN');

        const passwordHash = await bcrypt.hash(password, 12);
        const user = await client.query(
            `INSERT INTO users (phone_e164, password_hash)
             VALUES ($1, $2)
             ON CONFLICT (phone_e164) DO NOTHING
             RETURNING id`,
            [parsed.number, passwordHash]
        );

        if (!user.rows.length) {
            await client.query('ROLLBACK');
            return res.status(409).json({
                success: false,
                error: 'Этот номер уже зарегистрирован. Войдите в аккаунт.'
            });
        }

        const token = crypto.randomBytes(32).toString('hex');
        const hash = crypto.createHash('sha256')
            .update(token).digest('hex');

        await client.query(
            `INSERT INTO sessions (user_id, token_hash, expires_at)
             VALUES ($1, $2, NOW() + INTERVAL '30 days')`,
            [user.rows[0].id, hash]
        );

        await client.query('COMMIT');
        res.json({
            success: true,
            token,
            userId: user.rows[0].id
        });
    } catch (error) {
        if (client) await client.query('ROLLBACK').catch(() => {});
        console.error('Registration failed:', error.message);
        res.status(500).json({ error: 'Server error' });
    } finally {
        if (client) client.release();
    }
});

app.post('/api/auth/login', loginLimiter, async (req, res) => {
    const { phone, password } = req.body || {};

    if (typeof phone !== 'string' ||
        typeof password !== 'string' || password.length > 72) {
        return res.status(400).json({ error: 'Неверный номер или пароль' });
    }

    const parsed = parsePhoneNumberFromString(phone);
    if (!parsed || !parsed.isValid()) {
        return res.status(400).json({ error: 'Неверный номер или пароль' });
    }

    try {
        const result = await pool.query(
            'SELECT id, password_hash FROM users WHERE phone_e164 = $1',
            [parsed.number]
        );

        const user = result.rows[0];
        if (!user || !user.password_hash ||
            !(await bcrypt.compare(password, user.password_hash))) {
            return res.status(401).json({
                success: false,
                error: 'Неверный номер или пароль. Для старого аккаунта потребуется восстановление.'
            });
        }

        const token = crypto.randomBytes(32).toString('hex');
        const hash = crypto.createHash('sha256')
            .update(token).digest('hex');

        await pool.query(
            `INSERT INTO sessions (user_id, token_hash, expires_at)
             VALUES ($1, $2, NOW() + INTERVAL '30 days')`,
            [user.id, hash]
        );

        res.json({ success: true, token, userId: user.id });
    } catch (error) {
        console.error('Login failed:', error.message);
        res.status(500).json({ error: 'Server error' });
    }
});

async function authenticate(req, res, next) {
    try {
        const header = req.headers.authorization || '';
        const token = header.startsWith('Bearer ')
            ? header.slice(7)
            : '';

        if (!/^[a-f0-9]{64}$/.test(token)) {
            return res.status(401).json({ error: 'Unauthorized' });
        }

        const hash = crypto.createHash('sha256')
            .update(token).digest('hex');

        const result = await pool.query(
            `SELECT u.id, u.phone_e164, u.username,
                    u.display_name, u.about, u.is_verified,
                    u.avatar_url, u.ks_stars
             FROM sessions s
             JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = $1
             AND s.expires_at > NOW()`,
            [hash]
        );

        if (!result.rows.length) {
            return res.status(401).json({ error: 'Session expired' });
        }

        req.user = result.rows[0];
        req.tokenHash = hash;
        next();

    } catch (error) {
        res.status(500).json({ error: 'Server error' });
    }
}

app.get('/api/users/search', authenticate, async (req, res) => {
    try {
        const q = String(req.query.q || '').trim().replace(/^@/, '');

        if (q.length < 2 || q.length > 40) {
            return res.status(400).json({
                error: 'Введите от 2 до 40 символов'
            });
        }

        const result = await pool.query(
            `SELECT id, username, display_name, about,
                    avatar_url, is_verified
             FROM users
             WHERE id <> $1
               AND (
                   username ILIKE $2
                   OR display_name ILIKE $2
               )
             ORDER BY
               CASE WHEN username ILIKE $3 THEN 0 ELSE 1 END,
               display_name NULLS LAST
             LIMIT 30`,
            [req.user.id, `%${q}%`, q]
        );

        const users = result.rows.map(user => ({
            ...user,
            online: onlineUsers.has(String(user.id))
        }));

        res.json({ success: true, users });
    } catch (error) {
        console.error('User search error:', error.message);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/chats/private', authenticate, async (req, res) => {
    const { phone } = req.body || {};

    try {
        const parsed = typeof phone === 'string'
            ? parsePhoneNumberFromString(phone)
            : null;

        if (!parsed || !parsed.isValid()) {
            return res.status(400).json({ error: 'Invalid phone' });
        }

        const target = await pool.query(
            'SELECT id FROM users WHERE phone_e164 = $1',
            [parsed.number]
        );

        if (!target.rows.length) {
            return res.status(404).json({ error: 'User not found' });
        }

        const otherId = target.rows[0].id;

        if (String(otherId) === String(req.user.id)) {
            return res.status(400).json({ error: 'Cannot chat with yourself' });
        }

        const client = await pool.connect();

        try {
            await client.query('BEGIN');

            const existing = await client.query(
                `SELECT c.id
                 FROM chats c
                 JOIN chat_members a ON a.chat_id = c.id
                 JOIN chat_members b ON b.chat_id = c.id
                 WHERE c.is_group = FALSE
                 AND a.user_id = $1
                 AND b.user_id = $2
                 GROUP BY c.id
                 HAVING COUNT(*) = 2
                 LIMIT 1`,
                [req.user.id, otherId]
            );

            let chatId;

            if (existing.rows.length) {
                chatId = existing.rows[0].id;
            } else {
                const created = await client.query(
                    'INSERT INTO chats (is_group) VALUES (FALSE) RETURNING id'
                );

                chatId = created.rows[0].id;

                await client.query(
                    `INSERT INTO chat_members (chat_id, user_id)
                     VALUES ($1, $2), ($1, $3)`,
                    [chatId, req.user.id, otherId]
                );
            }

            await client.query('COMMIT');
            res.json({ success: true, chatId });
        } catch (error) {
            await client.query('ROLLBACK');
            throw error;
        } finally {
            client.release();
        }
    } catch (error) {
        console.error('Private chat error:', error.message);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/chats/private-by-id', authenticate, async (req, res) => {
    const { userId } = req.body || {};

    if (!/^\d+$/.test(String(userId || ''))) {
        return res.status(400).json({ error: 'Invalid user ID' });
    }

    try {
        const target = await pool.query(
            'SELECT id FROM users WHERE id = $1',
            [userId]
        );

        if (!target.rows.length) {
            return res.status(404).json({ error: 'User not found' });
        }

        const otherId = target.rows[0].id;

        if (String(otherId) === String(req.user.id)) {
            return res.status(400).json({ error: 'Cannot chat with yourself' });
        }

        const client = await pool.connect();

        try {
            await client.query('BEGIN');

            const existing = await client.query(
                `SELECT c.id
                 FROM chats c
                 WHERE c.is_group = FALSE
                   AND EXISTS (
                       SELECT 1 FROM chat_members
                       WHERE chat_id = c.id AND user_id = $1
                   )
                   AND EXISTS (
                       SELECT 1 FROM chat_members
                       WHERE chat_id = c.id AND user_id = $2
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM chat_members
                       WHERE chat_id = c.id
                         AND user_id NOT IN ($1, $2)
                   )
                 ORDER BY c.id ASC
                 LIMIT 1`,
                [req.user.id, otherId]
            );

            let chatId;

            if (existing.rows.length) {
                chatId = existing.rows[0].id;
            } else {
                const created = await client.query(
                    'INSERT INTO chats (is_group) VALUES (FALSE) RETURNING id'
                );

                chatId = created.rows[0].id;

                await client.query(
                    `INSERT INTO chat_members (chat_id, user_id)
                     VALUES ($1, $2), ($1, $3)`,
                    [chatId, req.user.id, otherId]
                );
            }

            await client.query('COMMIT');
            res.json({ success: true, chatId, userId: otherId });
        } catch (error) {
            await client.query('ROLLBACK');
            throw error;
        } finally {
            client.release();
        }
    } catch (error) {
        console.error('Private chat by ID error:', error.message);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/chats', authenticate, async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT c.id, c.title, c.is_group,
                    MAX(m.created_at) AS last_message_at
             FROM chats c
             JOIN chat_members cm ON cm.chat_id = c.id
             LEFT JOIN messages m ON m.chat_id = c.id
             WHERE cm.user_id = $1
             GROUP BY c.id
             ORDER BY last_message_at DESC NULLS LAST, c.id DESC`,
            [req.user.id]
        );

        res.json({ success: true, chats: result.rows });
    } catch (error) {
        console.error('Chats list error:', error.message);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/chats/:id/messages', authenticate, async (req, res) => {
    try {
        const chatId = req.params.id;

        if (!/^\d+$/.test(chatId)) {
            return res.status(400).json({ error: 'Invalid chat ID' });
        }

        const member = await pool.query(
            'SELECT 1 FROM chat_members WHERE chat_id = $1 AND user_id = $2',
            [chatId, req.user.id]
        );

        if (!member.rows.length) {
            return res.status(403).json({ error: 'Not a chat member' });
        }

        const result = await pool.query(
            `SELECT id, chat_id, sender_id, body, attachment_url, created_at
             FROM messages
             WHERE chat_id = $1
             ORDER BY created_at DESC, id DESC
             LIMIT 100`,
            [chatId]
        );

        res.json({ success: true, messages: result.rows.reverse() });
    } catch (error) {
        console.error('Messages history error:', error.message);
        res.status(500).json({ error: 'Server error' });
    }
});


app.put('/api/profile', authenticate, async (req, res) => {
    const displayName = typeof req.body.displayName === 'string'
        ? req.body.displayName.trim() : null;
    const about = typeof req.body.about === 'string'
        ? req.body.about.trim() : null;
    const username = typeof req.body.username === 'string'
        ? req.body.username.trim().replace(/^@/, '').toLowerCase()
        : null;

    if (displayName === null || about === null || username === null) {
        return res.status(400).json({ error: 'Invalid profile data' });
    }

    if (displayName.length < 1 || displayName.length > 50 ||
        about.length > 300 ||
        !/^[a-z0-9_]{3,20}$/.test(username)) {
        return res.status(400).json({
            error: 'Username must be 3-20 characters: a-z, 0-9, _'
        });
    }

    try {
        const result = await pool.query(
            `UPDATE users
             SET username = $1, display_name = $2, about = $3
             WHERE id = $4
             RETURNING id, username, display_name, about, avatar_url`,
            [username, displayName, about, req.user.id]
        );

        if (!result.rows.length) {
            return res.status(404).json({ error: 'User not found' });
        }

        res.json({ success: true, user: result.rows[0] });
    } catch (error) {
        if (error.code === '23505') {
            return res.status(409).json({
                error: 'Этот username уже занят'
            });
        }
        console.error('Profile update error:', error.message);
        res.status(500).json({ error: 'Server error' });
    }
});

app.put(
    '/api/profile/avatar',
    authenticate,
    express.raw({
        type: ['image/jpeg', 'image/png', 'image/webp'],
        limit: '5mb'
    }),
    async (req, res) => {
        const mime = req.headers['content-type'];
        const data = req.body;

        if (!Buffer.isBuffer(data) || data.length === 0) {
            return res.status(400).json({ error: 'Image is missing' });
        }

        if (mime === 'image/jpeg' &&
            !(data[0] === 0xff && data[1] === 0xd8 && data[2] === 0xff)) {
            return res.status(400).json({ error: 'Invalid JPEG image' });
        }

        if (mime === 'image/png' &&
            !data.subarray(0, 8).equals(
                Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])
            )) {
            return res.status(400).json({ error: 'Invalid PNG image' });
        }

        if (mime === 'image/webp' &&
            (data.toString('ascii', 0, 4) !== 'RIFF' ||
             data.toString('ascii', 8, 12) !== 'WEBP')) {
            return res.status(400).json({ error: 'Invalid WebP image' });
        }

        const ext = {
            'image/jpeg': '.jpg',
            'image/png': '.png',
            'image/webp': '.webp'
        }[mime];

        if (!ext) {
            return res.status(415).json({ error: 'Unsupported image format' });
        }

        const filename = crypto.randomUUID() + ext;
        const filePath = path.join(AVATAR_DIR, filename);
        const avatarUrl = '/avatars/' + filename;

        try {
            await fs.promises.writeFile(filePath, data, { flag: 'wx' });

            const result = await pool.query(
                `UPDATE users
                 SET avatar_url = $1
                 WHERE id = $2
                 RETURNING id, avatar_url`,
                [avatarUrl, req.user.id]
            );

            if (!result.rows.length) {
                await fs.promises.unlink(filePath).catch(() => {});
                return res.status(404).json({ error: 'User not found' });
            }

            const oldUrl = req.user.avatar_url;
            if (oldUrl && oldUrl.startsWith('/avatars/')) {
                const oldName = path.basename(oldUrl);
                if (oldName !== filename) {
                    await fs.promises.unlink(
                        path.join(AVATAR_DIR, oldName)
                    ).catch(() => {});
                }
            }

            res.json({
                success: true,
                avatarUrl,
                user: result.rows[0]
            });
        } catch (error) {
            await fs.promises.unlink(filePath).catch(() => {});
            console.error('Avatar upload error:', error.message);
            res.status(500).json({ error: 'Avatar upload failed' });
        }
    }
);

app.get('/api/auth/me', authenticate, (req, res) => {
    res.json({ success: true, user: req.user });
});

app.post('/api/auth/logout', authenticate, async (req, res) => {
    try {
        await pool.query(
            'DELETE FROM sessions WHERE token_hash = $1',
            [req.tokenHash]
        );

        res.json({ success: true });
    } catch {
        res.status(500).json({ error: 'Server error' });
    }
});



app.get('/api/advent', authenticate, advent.status);
app.post('/api/advent/claim', authenticate, advent.claim);

const httpServer = http.createServer(app);
const wss = new WebSocketServer({ noServer: true, maxPayload: 8192 });
const onlineUsers = new Map();

app.post('/api/chats/:id/messages', authenticate, async (req, res) => {
    try {
        const chatId = req.params.id;
        const body = typeof req.body?.body === 'string'
            ? req.body.body.trim() : '';

        if (!/^\d+$/.test(chatId) || !body || body.length > 4000) {
            return res.status(400).json({ error: 'Некорректное сообщение' });
        }

        const member = await pool.query(
            'SELECT 1 FROM chat_members WHERE chat_id = $1 AND user_id = $2',
            [chatId, req.user.id]
        );

        if (!member.rows.length) {
            return res.status(403).json({ error: 'Вы не состоите в этом чате' });
        }

        const saved = await pool.query(
            `INSERT INTO messages (chat_id, sender_id, body)
             VALUES ($1, $2, $3)
             RETURNING id, chat_id, sender_id, body, attachment_url, created_at`,
            [chatId, req.user.id, body]
        );

        const message = saved.rows[0];

        const members = await pool.query(
            'SELECT user_id FROM chat_members WHERE chat_id = $1',
            [chatId]
        );

        const allowedUsers = new Set(members.rows.map(row => String(row.user_id)));
        const event = JSON.stringify({ type: 'message', message });

        for (const [userId, sockets] of onlineUsers) {
            if (allowedUsers.has(userId)) {
                for (const client of sockets) {
                    if (client.readyState === 1) client.send(event);
                }
            }
        }

        res.status(201).json({ success: true, message });
    } catch (error) {
        console.error('HTTP send message error:', error.message);
        res.status(500).json({ error: 'Не удалось отправить сообщение' });
    }
});

httpServer.on('upgrade', async (req, socket, head) => {
    if (req.url !== '/ws') {
        socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
        socket.destroy();
        return;
    }

    try {
        const header = req.headers.authorization || '';
        const token = header.startsWith('Bearer ') ? header.slice(7) : '';

        if (!/^[a-f0-9]{64}$/.test(token)) {
            socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
            socket.destroy();
            return;
        }

        const hash = crypto.createHash('sha256').update(token).digest('hex');
        const result = await pool.query(
            `SELECT user_id FROM sessions
             WHERE token_hash = $1 AND expires_at > NOW()`,
            [hash]
        );

        if (!result.rows.length) {
            socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
            socket.destroy();
            return;
        }

        wss.handleUpgrade(req, socket, head, (ws) => {
            ws.userId = String(result.rows[0].user_id);
            wss.emit('connection', ws);
        });
    } catch (error) {
        console.error('WebSocket authentication error:', error.message);
        socket.write('HTTP/1.1 500 Internal Server Error\r\n\r\n');
        socket.destroy();
    }
});

wss.on('connection', (ws) => {
    console.log('[WS] Подключился пользователь:', ws.userId);
    ws.rateWindowStart = Date.now();
    ws.messageCount = 0;

    const userSockets = onlineUsers.get(ws.userId) || new Set();
        userSockets.add(ws);
        onlineUsers.set(ws.userId, userSockets);

        ws.send(JSON.stringify({ type: 'connected' }));
        ws.send(JSON.stringify({
            type: 'presence',
            onlineUsers: Array.from(onlineUsers.keys())
        }));

        const onlineEvent = JSON.stringify({
            type: 'presence_update',
            userId: ws.userId,
            online: true
        });
        for (const client of wss.clients) {
            if (client.readyState === 1) client.send(onlineEvent);
        }

    ws.on('message', async (raw) => {
        console.log('[WS] Получен пакет от пользователя:', ws.userId);
        try {
            if (Date.now() - ws.rateWindowStart > 60000) {
                ws.rateWindowStart = Date.now();
                ws.messageCount = 0;
            }

            ws.messageCount++;
            if (ws.messageCount > 30) {
                ws.send(JSON.stringify({
                    type: 'error',
                    error: 'Слишком много сообщений. Подождите минуту.'
                }));
                return;
            }

            const data = JSON.parse(raw.toString());

            if (data.type !== 'message' ||
                !/^\d+$/.test(String(data.chatId || '')) ||
                typeof data.body !== 'string' ||
                !data.body.trim() ||
                data.body.length > 4000) {
                ws.send(JSON.stringify({
                    type: 'error',
                    error: 'Некорректное сообщение'
                }));
                return;
            }

            const member = await pool.query(
                `SELECT 1 FROM chat_members
                 WHERE chat_id = $1 AND user_id = $2`,
                [data.chatId, ws.userId]
            );

            if (!member.rows.length) {
                ws.send(JSON.stringify({
                    type: 'error',
                    error: 'Вы не состоите в этом чате'
                }));
                return;
            }

            const saved = await pool.query(
                `INSERT INTO messages (chat_id, sender_id, body)
                 VALUES ($1, $2, $3)
                 RETURNING id, chat_id, sender_id, body,
                           attachment_url, created_at`,
                [data.chatId, ws.userId, data.body.trim()]
            );

            const members = await pool.query(
                'SELECT user_id FROM chat_members WHERE chat_id = $1',
                [data.chatId]
            );

            const allowedUsers = new Set(
                members.rows.map(row => String(row.user_id))
            );

            const event = JSON.stringify({
                type: 'message',
                message: saved.rows[0]
            });

            for (const client of wss.clients) {
                if (client.readyState === 1 &&
                    allowedUsers.has(client.userId)) {
                    client.send(event);
                }
            }
            ws.send(JSON.stringify({
                type: 'message_sent',
                messageId: saved.rows[0].id
            }));
        } catch (error) {
            console.error('WebSocket message error:', error.message);
            if (ws.readyState === 1) {
                ws.send(JSON.stringify({
                    type: 'error',
                    error: 'Не удалось отправить сообщение'
                }));
            }
        }
    });

    ws.on('close', () => {
        const sockets = onlineUsers.get(ws.userId);
        if (!sockets) return;

        sockets.delete(ws);

        if (sockets.size === 0) {
            onlineUsers.delete(ws.userId);

            const offlineEvent = JSON.stringify({
                type: 'presence_update',
                userId: ws.userId,
                online: false
            });

            for (const client of wss.clients) {
                if (client.readyState === 1) {
                    client.send(offlineEvent);
                }
            }
        }
    });
});

httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`KS Messenger server started on port ${PORT}`);
});

