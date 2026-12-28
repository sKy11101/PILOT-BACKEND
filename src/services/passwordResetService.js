import "dotenv/config";
import bcrypt from "bcryptjs";
import { randomBytes, createHash } from "node:crypto";

import {
    findUserByEmail
} from "../models/userModel.js";

import {
    createPasswordResetToken,
    resetPasswordWithToken
} from "../models/passwordResetModel.js";

import {
    sendPasswordResetEmail
} from "./emailService.js";

const COST = 12;


// HASH RESET TOKEN

function hashToken(token) {
    return createHash("sha256")
        .update(token)
        .digest();
}


// REQUEST PASSWORD RESET

export async function requestPasswordReset(email) {

    const user = await findUserByEmail(email);

    if (!user) {
        return;
    }

    // Generate a secure random token
    const token = randomBytes(32).toString("hex");

    // Hash token before database storage
    const tokenHash = hashToken(token);

    // Generate reset link
    const resetUrl = new URL(
        "/reset-password",
        process.env.FRONTEND_URL
    );

    resetUrl.searchParams.set("token", token);

    // Store hashed token in database
    const created = await createPasswordResetToken({
        userId: user.id,
        tokenHash,
        authVersion: user.auth_version
    });

    if (!created) {
        return;
    }

    // Send reset link using Amazon SES
    try {
        await sendPasswordResetEmail({
            email: user.email,
            resetUrl: resetUrl.toString()
        });
    } catch (error) {
        console.error("Password reset email delivery failed", {
            name: error?.name,
            code: error?.code,
            responseCode: error?.responseCode,
            command: error?.command
        });
    }
}


// COMPLETE PASSWORD RESET

export async function resetPassword({
    token,
    password
}) {

    // Validate token format
    if (
        typeof token !== "string" ||
        !/^[a-f0-9]{64}$/.test(token)
    ) {
        return false;
    }

    // Validate password length
    if (
        typeof password !== "string" ||
        password.length < 8 ||
        Buffer.byteLength(password, "utf8") > 72
    ) {
        return false;
    }

    // Hash received token
    const tokenHash = hashToken(token);

    // Hash new password
    const passwordHash = await bcrypt.hash(
        password,
        COST
    );

    // Update password using database transaction
    return resetPasswordWithToken({
        tokenHash,
        passwordHash
    });
}
