const crypto = require('crypto');
const pool = require('./db');

const ZONE = 'Europe/Warsaw';
const GIFTS = ['heart_anatomical', 'parrot', 'lighter'];

function getLocalDate() {
    const parts = new Intl.DateTimeFormat('en-CA', {
        timeZone: ZONE,
        year: 'numeric',
        month: '2-digit',
        day: '2-digit'
    }).formatToParts(new Date());

    const get = type => parts.find(p => p.type === type).value;
    return `${get('year')}-${get('month')}-${get('day')}`;
}

function randomInt(min, max) {
    return crypto.randomInt(min, max + 1);
}

function getDay(date) {
    if (date < '2026-12-18' || date > '2027-01-02') return null;
    return Number(date.slice(8, 10));
}

function rewardFor(day) {
    if (day === 18) return {
        type: 'stars', stars: randomInt(10, 30), gifts: []
    };
    if (day === 20) return {
        type: 'stars', stars: randomInt(10, 20), gifts: []
    };
    if (day >= 25 && day <= 28) return {
        type: 'gift', stars: 0, gifts: ['heart_anatomical']
    };
    if (day === 1) return {
        type: 'new_year_bundle', stars: 0, gifts: [...GIFTS]
    };
    if (day === 2) return {
        type: 'gift_and_stars',
        stars: randomInt(500, 1000),
        gifts: [GIFTS[randomInt(0, GIFTS.length - 1)]]
    };
    return null;
}

async function status(req, res) {
    try {
        const date = getLocalDate();
        const day = getDay(date);

        const [claims, gifts, user] = await Promise.all([
            pool.query(
                'SELECT day_key, reward_type, stars, gift_code FROM advent_claims WHERE user_id = $1 ORDER BY day_key',
                [req.user.id]
            ),
            pool.query(
                'SELECT gift_code, quantity FROM user_gifts WHERE user_id = $1 ORDER BY gift_code',
                [req.user.id]
            ),
            pool.query(
                'SELECT ks_stars FROM users WHERE id = $1',
                [req.user.id]
            )
        ]);

        res.json({
            success: true,
            date,
            day,
            active: day !== null,
            stars: user.rows[0]?.ks_stars ?? 0,
            claims: claims.rows,
            gifts: gifts.rows
        });
    } catch (error) {
        console.error('Advent status error:', error.message);
        res.status(500).json({ error: 'Не удалось загрузить календарь' });
    }
}

async function claim(req, res) {
    const date = getLocalDate();
    const day = getDay(date);

    if (day === null) {
        return res.status(403).json({ error: 'Адвент-календарь сейчас недоступен' });
    }

    const reward = rewardFor(day);
    if (!reward) {
        return res.status(400).json({ error: 'Сегодня день поздравления без награды' });
    }

    const client = await pool.connect();
    let transaction = false;

    try {
        await client.query('BEGIN');
        transaction = true;

        const inserted = await client.query(
            `INSERT INTO advent_claims
             (user_id, day_key, reward_type, stars, gift_code)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (user_id, day_key) DO NOTHING
             RETURNING id`,
            [
                req.user.id,
                date,
                reward.type,
                reward.stars,
                reward.gifts.length === 1 ? reward.gifts[0] : null
            ]
        );

        if (!inserted.rows.length) {
            await client.query('ROLLBACK');
            transaction = false;
            return res.status(409).json({
                error: 'Награда за сегодня уже получена'
            });
        }

        if (reward.stars > 0) {
            await client.query(
                'UPDATE users SET ks_stars = ks_stars + $1 WHERE id = $2',
                [reward.stars, req.user.id]
            );
        }

        for (const gift of reward.gifts) {
            await client.query(
                `INSERT INTO user_gifts (user_id, gift_code, quantity)
                 VALUES ($1, $2, 1)
                 ON CONFLICT (user_id, gift_code)
                 DO UPDATE SET quantity = user_gifts.quantity + 1,
                               updated_at = NOW()`,
                [req.user.id, gift]
            );
        }

        const balance = await client.query(
            'SELECT ks_stars FROM users WHERE id = $1',
            [req.user.id]
        );

        await client.query('COMMIT');
        transaction = false;

        res.json({
            success: true,
            day,
            reward,
            balance: balance.rows[0].ks_stars
        });
    } catch (error) {
        if (transaction) await client.query('ROLLBACK').catch(() => {});
        console.error('Advent claim error:', error.message);
        res.status(500).json({ error: 'Не удалось получить награду' });
    } finally {
        client.release();
    }
}

module.exports = { status, claim };
