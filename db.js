const { Pool } = require('pg');

const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: { rejectUnauthorized: false }
    })
  : new Pool({
      host: '127.0.0.1',
      port: 5432,
      database: 'ks_messenger',
      user: 'u0_a310'
    });

module.exports = pool;
