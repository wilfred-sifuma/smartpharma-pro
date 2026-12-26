const fs = require('fs');
const crypto = require('crypto');
const mysql = require('mysql2/promise');

// Load environment variables
const env = {};

const envContent = fs.readFileSync('.env', 'utf8');

envContent.split(/\r?\n/).forEach(line => {
    const match = line.match(/^([A-Z_]+)=(.*)$/);

    if (match) {
        env[match[1]] = match[2].trim();
    }
});

// Administrator details
const adminEmail = env.ADMIN_EMAIL;
const adminPassword = env.ADMIN_PASSWORD;

// Generate secure password hash
function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');

    const hashedPassword = crypto
        .scryptSync(password, salt, 64)
        .toString('hex');

    return `${salt}:${hashedPassword}`;
}

// Reset administrator password
async function resetAdmin() {
    if (!adminEmail ||
        !adminPassword ||
        adminPassword.length < 12
    ) {
        console.error(
            'ERROR: Check ADMIN_EMAIL and ADMIN_PASSWORD in .env'
        );
        return;
    }

    let connection;

    try {
        connection = await mysql.createConnection({
            host: env.MYSQL_HOST || 'localhost',
            user: env.MYSQL_USER || 'root',
            password: env.MYSQL_PASSWORD || '',
            database: env.MYSQL_DATABASE || 'smartpharma'
        });

        console.log('Database connected successfully.');

        const passwordHash = hashPassword(adminPassword);

        const [result] = await connection.execute(
            `UPDATE users
             SET password_hash = ?
             WHERE email = ?
             AND role = 'admin'`, [passwordHash, adminEmail]
        );

        if (result.affectedRows > 0) {
            console.log(
                'Administrator password reset successfully!'
            );
        } else {
            console.log(
                'No administrator account matches ADMIN_EMAIL.'
            );
        }

    } catch (error) {
        console.error('Reset failed:', error.message);

    } finally {
        if (connection) {
            await connection.end();
        }
    }
}

// Run password reset
resetAdmin();