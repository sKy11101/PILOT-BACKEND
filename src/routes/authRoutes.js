import { Router } from "express";

import {
    register,
    login,
    getCurrentUser,
    logout,
    forgotPassword,
    resetPassword
} from "../controllers/authController.js";

import {
    registerSchema,
    loginSchema,
    forgotPasswordSchema,
    resetPasswordSchema
} from "../validations/authValidations.js";

import {
    validate
} from "../middleware/validateMiddleware.js";

import {
    authLimiter,
    forgotPasswordLimiter,
    forgotPasswordEmailLimiter,
    resetPasswordLimiter
} from "../middleware/rateLimitMiddleware.js";

import {
    requireAuth
} from "../middleware/authMiddleware.js";


const router = Router();


// REGISTER

router.post(
    "/register",
    authLimiter,
    validate(registerSchema),
    register
);


// LOGIN

router.post(
    "/login",
    authLimiter,
    validate(loginSchema),
    login
);


// CURRENT USER

router.get(
    "/me",
    requireAuth,
    getCurrentUser
);


// LOGOUT

router.post(
    "/logout",
    logout
);


// FORGOT PASSWORD

router.post(
    "/forgot-password",
    forgotPasswordLimiter,
    validate(forgotPasswordSchema),
    forgotPasswordEmailLimiter,
    forgotPassword
);


// RESET PASSWORD

router.post(
    "/reset-password",
    resetPasswordLimiter,
    validate(resetPasswordSchema),
    resetPassword
);


export default router;
