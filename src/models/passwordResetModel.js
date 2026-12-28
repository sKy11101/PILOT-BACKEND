import pool from "../config/db.js";

// Database transaction helper
async function withTransaction(operation) {
    const client = await pool.connect();

    try {
        await client.query("BEGIN");

        const result = await operation(client);

        await client.query("COMMIT");

        return result;

    } catch (error) {
        await client.query("ROLLBACK").catch(() => {});
        throw error;

    } finally {
        client.release();
    }
}


// CREATE PASSWORD RESET TOKEN

export async function createPasswordResetToken({
    userId,
    tokenHash,
    authVersion
}) {
    return withTransaction(async (client) => {

        const user = await client.query(
            `SELECT auth_version
             FROM public.users
             WHERE id = $1
             FOR UPDATE`,
            [userId]
        );

        if (
            !user.rows[0] ||
            user.rows[0].auth_version !== authVersion
        ) {
            return false;
        }

        await client.query(
            `INSERT INTO public.password_reset_tokens
                (user_id, token_hash, auth_version,
                 created_at, expires_at, used_at)
             VALUES (
                $1, $2, $3,
                clock_timestamp(),
                clock_timestamp() + INTERVAL '15 minutes',
                NULL
             )
             ON CONFLICT (user_id)
             DO UPDATE SET
                token_hash = EXCLUDED.token_hash,
                auth_version = EXCLUDED.auth_version,
                created_at = EXCLUDED.created_at,
                expires_at = EXCLUDED.expires_at,
                used_at = NULL`,
            [userId, tokenHash, authVersion]
        );

        return true;
    });
}


// VERIFY TOKEN AND RESET PASSWORD

export async function resetPasswordWithToken({
    tokenHash,
    passwordHash
}) {
    return withTransaction(async (client) => {

        const tokenResult = await client.query(
            `SELECT user_id
             FROM public.password_reset_tokens
             WHERE token_hash = $1`,
            [tokenHash]
        );

        if (!tokenResult.rows[0]) {
            return false;
        }

        const userId = tokenResult.rows[0].user_id;

        const userResult = await client.query(
            `SELECT auth_version
             FROM public.users
             WHERE id = $1
             FOR UPDATE`,
            [userId]
        );

        if (!userResult.rows[0]) {
            return false;
        }

        const authVersion =
            userResult.rows[0].auth_version;

        const consumedToken = await client.query(
            `UPDATE public.password_reset_tokens
             SET used_at = clock_timestamp()
             WHERE user_id = $1
               AND token_hash = $2
               AND auth_version = $3
               AND used_at IS NULL
               AND expires_at > clock_timestamp()
             RETURNING user_id`,
            [userId, tokenHash, authVersion]
        );

        if (consumedToken.rowCount !== 1) {
            return false;
        }

        await client.query(
            `UPDATE public.users
             SET password_hash = $1,
                 auth_version = auth_version + 1
             WHERE id = $2`,
            [passwordHash, userId]
        );

        return true;
    });
}
