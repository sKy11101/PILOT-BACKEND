import { rateLimit } from "express-rate-limit";
import { createHash } from "node:crypto";


// REGISTER AND LOGIN RATE LIMITER

export const authLimiter = rateLimit({

    windowMs: 15 * 60 * 1000,

    limit: 10,

    standardHeaders: "draft-7",
    legacyHeaders: false,

    message: {
        error: "Too many attempts. Try again later."
    }
});


// FORGOT PASSWORD IP RATE LIMITER

export const forgotPasswordLimiter = rateLimit({

    windowMs: 15 * 60 * 1000,

    limit: 10,

    standardHeaders: "draft-8",
    legacyHeaders: false,

    message: {
        error: "Too many password reset requests. Try again later."
    }
});


// FORGOT PASSWORD EMAIL RATE LIMITER

export const forgotPasswordEmailLimiter = rateLimit({

    windowMs: 15 * 60 * 1000,

    limit: 3,

    standardHeaders: "draft-8",
    legacyHeaders: false,

    keyGenerator: (req) => {

        return createHash("sha256")
            .update(req.validated.email)
            .digest("hex");

    },

    message: {
        error: "Too many password reset requests. Try again later."
    }
});


// RESET PASSWORD RATE LIMITER

export const resetPasswordLimiter = rateLimit({

    windowMs: 15 * 60 * 1000,

    limit: 10,

    standardHeaders: "draft-8",
    legacyHeaders: false,

    message: {
        error: "Too many password reset attempts. Try again later."
    }
});
