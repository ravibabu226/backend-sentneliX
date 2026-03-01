const nodemailer = require('nodemailer');

// Use ethereal email for testing without setup
let transporter;

async function createTestTransporter() {
    try {
        const testAccount = await nodemailer.createTestAccount();
        transporter = nodemailer.createTransport({
            host: "smtp.ethereal.email",
            port: 587,
            secure: false, // true for 465, false for other ports
            auth: {
                user: testAccount.user, // generated ethereal user
                pass: testAccount.pass, // generated ethereal password
            },
        });
        console.log(`[Mailer] Ethereal Email Ready: ${testAccount.user}`);
    } catch (err) {
        console.error('[Mailer] Failed to create test account:', err);
    }
}

// Initialize on load
createTestTransporter();

/**
 * Sends an email alert to the admin
 * @param {string} subject 
 * @param {string} text 
 */
const sendAdminAlert = async (subject, text) => {
    try {
        if (!transporter) {
            console.warn('[Mailer] Transporter not ready. Skipping email.');
            return;
        }

        const adminEmail = process.env.ADMIN_EMAIL || 'admin@sentinelx.local';

        const info = await transporter.sendMail({
            from: '"SentinelX Defense" <security@sentinelx.local>',
            to: adminEmail,
            subject: `[SentinelX ALERT] ${subject}`,
            text: text,
            html: `<h2>SentinelX Security Alert</h2><p>${text}</p><p><i>Action required on SentinelX Dashboard.</i></p>`,
        });

        console.log("------------------------------------------");
        console.log("📧 ADMIN ALERT EMAIL SENT!");
        console.log(`Subject: ${subject}`);
        console.log(`Preview URL: ${nodemailer.getTestMessageUrl(info)}`);
        console.log("------------------------------------------");

    } catch (error) {
        console.error('[Mailer] Error sending admin alert:', error);
    }
};

module.exports = {
    sendAdminAlert
};
