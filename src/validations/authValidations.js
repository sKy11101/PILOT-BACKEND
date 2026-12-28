import { z } from "zod";


// REGISTER VALIDATION

export const registerSchema = z.object({

    name: z.string().trim().min(2).max(100),

    email: z.string().trim().toLowerCase().email().max(255),

    password: z.string().min(8).refine(
        value => Buffer.byteLength(value, "utf8") <= 72,
        "Password must not exceed 72 bytes"
    )
});


// LOGIN VALIDATION

export const loginSchema = z.object({

    email: z.string().trim().toLowerCase().email().max(255),

    password: z.string().min(1).refine(
        value => Buffer.byteLength(value, "utf8") <= 72,
        "Password must not exceed 72 bytes"
    )
});


// FORGOT PASSWORD VALIDATION

export const forgotPasswordSchema = z.object({

    email: z.string().trim().toLowerCase().email().max(255)

});


// RESET PASSWORD VALIDATION

export const resetPasswordSchema = z.object({

    token: z.string().regex(
        /^[a-f0-9]{64}$/,
        "Invalid reset token"
    ),

    password: z.string().min(
        8,
        "Password must contain at least 8 characters"
    ).refine(
        value => Buffer.byteLength(value, "utf8") <= 72,
        "Password must not exceed 72 bytes"
    )

});
