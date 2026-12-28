import bcrypt from "bcryptjs";
import { randomBytes } from "node:crypto";
import { sessionMaxAge } from "../config/env.js";

import {
    createUser,
    findUserByEmail
} from "../models/userModel.js";

import {
    establishSession,
    revokeSession
} from "../services/sessionService.js";

import {
    requestPasswordReset,
    resetPassword as completePasswordReset
} from "../services/passwordResetService.js";

const COST = 12;

const dummyHash = await bcrypt.hash(
    randomBytes(32).toString("hex"), COST
);

// SESSION METADATA

function getSessionMetadata(req) {
    const authenticatedAt = req.session.authenticatedAt;

    return {
        authenticatedAt,
        expiresAt: authenticatedAt + sessionMaxAge,
        serverTime: Date.now(),
        maxAge: sessionMaxAge
    };
}

// REGISTER

export async function register(req, res) {
    const { name, email, password } = req.validated;

    const passwordHash = await bcrypt.hash(password, COST);

    try {
        const user = await createUser({
            name,
            email,
            passwordHash
        });

        return res.status(201).json({ user });

    } catch (err) {
        if (
            err.code === "23505" &&
            err.constraint === "users_email_key"
        ) {
            return res.status(409).json({
                error: "Email unavailable"
            });
        }

        throw err;
    }
}

// LOGIN

export async function login(req, res) {
    const { email, password } = req.validated;

    const user = await findUserByEmail(email);

    const matches = await bcrypt.compare(
        password,
        user?.password_hash ?? dummyHash
    );

    if (!user || !matches) {
        return res.status(401).json({
            error: "Invalid credentials"
        });
    }

    await establishSession(
        req,
        user.id,
        user.auth_version
    );

    return res.status(200).json({
        user: {
            id: user.id,
            name: user.name,
            email: user.email,
            role: user.role
        },
        session: getSessionMetadata(req)
    });
}

// CURRENT USER

export function getCurrentUser(req, res) {
    return res.json({
        user: req.user,
        session: getSessionMetadata(req)
    });
}

// LOGOUT

export async function logout(req, res) {
    await revokeSession(req, res);

    return res.sendStatus(204);
}

// FORGOT PASSWORD

export function forgotPassword(req, res) {
    const { email } = req.validated;

    setImmediate(() => {
        requestPasswordReset(email).catch(() => {
            console.error("Password reset request failed");
        });
    });

    return res.status(202).json({
        message:
            "If an account exists with this email, a password reset link will be sent."
    });
}

// RESET PASSWORD

export async function resetPassword(req, res) {
    const { token, password } = req.validated;

    const success = await completePasswordReset({
        token,
        password
    });

    if (!success) {
        return res.status(400).json({
            error: "Invalid or expired password reset token"
        });
    }

    return res.status(200).json({
        message:
            "Password updated successfully. Please login again."
    });
}
