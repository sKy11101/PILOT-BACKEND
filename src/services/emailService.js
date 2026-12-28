import "dotenv/config";
import nodemailer from "nodemailer";

// SMTP configuration
const smtpPort = Number(process.env.SMTP_PORT);

const transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: smtpPort,

    secure: smtpPort === 465 || smtpPort === 2465,
    requireTLS: true,

    auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS
    }
});


// VERIFY SMTP CONNECTION

export async function verifyEmailConnection() {
    await transporter.verify();

    return true;
}


// SEND EMAIL

export async function sendEmail({
    to,
    subject,
    text
}) {
    return transporter.sendMail({
        from: process.env.EMAIL_FROM,
        to,
        subject,
        text
    });
}


// SEND PASSWORD RESET EMAIL

export async function sendPasswordResetEmail({
    email,
    resetUrl
}) {
    return sendEmail({
        to: email,

        subject: "PILOT - Reset Your Password",

        text: `
Hello,

We received a request to reset your PILOT account password.

Click the following link to reset your password:

${resetUrl}

This link will expire in 15 minutes.

If you did not request a password reset,
you can safely ignore this email.

Regards,
PILOT Team
        `.trim()
    });
}
