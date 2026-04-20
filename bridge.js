require('dotenv').config();
const express = require('express');
const { spawn, execSync } = require('child_process');
const cors = require('cors');
const bodyParser = require('body-parser');
const path = require('path');
const fs = require('fs');
const os = require('os');
const nodemailer = require('nodemailer');

console.log("Starting Bridge...");

const app = express();
app.use(cors());
app.use(bodyParser.json({ limit: "10mb" }));

const PORT = 8000;

/*
======================================================
CONFIG
======================================================
*/
const OPENSSL_PATH = "C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe";
//const CERT_PATH = "C:\\Users\\NGPKI-1\\Desktop\\cert.pem";
const CERT_PATH = "C:\\Users\\NGPKI-1\\Desktop\\fullchain.pem";
const OPENSSL_CONF_PATH = "C:\\openssl-pkcs11.cnf";

/*
======================================================
DYNAMIC PKCS11 KEY
======================================================
*/
function getDynamicPKCS11Key() {

    const cmd = `"C:\\Program Files\\OpenSC Project\\OpenSC\\tools\\pkcs11-tool.exe" \
--module "C:\\Windows\\System32\\SignatureP11.dll" \
--list-objects`;

    const output = execSync(cmd, { encoding: 'utf8' });

    // Extract ID from CERTIFICATE
    const match = output.match(/Certificate Object[\s\S]*?ID:\s*([0-9a-fA-F:]+)/);

    if (!match) {
        throw new Error("Certificate ID not found on token");
    }

    const id = match[1];

    console.log("Detected CERT ID:", id);

    // Convert 32:38:30 → %32%38%30
    const encoded = id
        .split(':')
        .map(b => `%${b}`)
        .join('');

    console.log("Encoded PKCS11 ID:", encoded);

    return `pkcs11:id=${encoded};type=private`;
}
/*
======================================================
SMTP CONFIG
======================================================
*/
const transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: parseInt(process.env.SMTP_PORT, 10),
    secure: false,
    newline: 'windows',
    auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS
    }
});

/*
======================================================
HELPERS
======================================================
*/
function extractHeader(mime, name) {
    const match = mime.match(new RegExp(`^${name}:\\s*(.+)$`, 'mi'));
    return match ? match[1].trim() : '';
}

function extractEmails(value) {
    if (!value) return [];
    return [...value.matchAll(/<?([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-z]{2,})>?/g)]
        .map(m => m[1]);
}

function wrapBase64(str) {
    return str.match(/.{1,76}/g).join("\r\n");
}

/*
======================================================
TOKEN DETECTION
======================================================
*/
app.get('/token/status', (req, res) => {

    const ps = spawn('powershell.exe', [
        '-NoProfile',
        '-Command',
        `
        try {
            $t = Get-PnpDevice -PresentOnly |
                 Where-Object { $_.Class -eq "SmartCardReader" }

            if ($t) { "TOKEN_PRESENT" } else { "TOKEN_NOT_PRESENT" }
        } catch {
            "TOKEN_NOT_PRESENT"
        }
        `
    ]);

    let output = "";

    ps.stdout.on('data', d => output += d.toString());

    ps.on('close', () => {
        res.json({
            status: "success",
            tokenPresent: output.trim() === "TOKEN_PRESENT"
        });
    });
});

/*
======================================================
OPENSSL SIGN FUNCTION
======================================================
*/
function signWithOpenSSL(data) {

    const tempDir = os.tmpdir();
    const inputPath = path.join(tempDir, 'smime_input.txt');
    const outputPath = path.join(tempDir, 'smime_sig.pem');

    if (fs.existsSync(outputPath)) {
        fs.unlinkSync(outputPath);
    }

    fs.writeFileSync(inputPath, data, { encoding: 'binary' });

    //  Dynamic key
    const PKCS11_KEY = getDynamicPKCS11Key();

    const cmd = `"${OPENSSL_PATH}" smime -sign \
-engine pkcs11 \
-keyform engine \
-in "${inputPath}" \
-signer "${CERT_PATH}" \
-inkey "${PKCS11_KEY}" \
-out "${outputPath}" \
-outform PEM \
-binary`;

    execSync(cmd, {
        stdio: 'inherit',
        env: {
            ...process.env,
            OPENSSL_CONF: OPENSSL_CONF_PATH
        }
    });

    let signature = fs.readFileSync(outputPath, 'utf8');

    return signature
        .replace(/-----BEGIN PKCS7-----/g, '')
        .replace(/-----END PKCS7-----/g, '')
        .replace(/\r?\n/g, '');
}

/*
======================================================
FINAL SIGN + SEND
======================================================
*/
app.post('/sign-send', async (req, res) => {

    try {
        let mime = req.body.mime;

        mime = mime.replace(/\r?\n/g, "\r\n");

        const from = extractHeader(mime, "From");
        const to = extractHeader(mime, "To");
        const subject = extractHeader(mime, "Subject");

        const mimeEntityMatch = mime.match(/Content-Type:[\s\S]*/i);

        if (!mimeEntityMatch) {
            throw new Error("MIME entity not found");
        }

        const originalMime = mimeEntityMatch[0];

        console.log("Signing FULL MIME ENTITY (attachments preserved)");

        const signature = wrapBase64(signWithOpenSSL(originalMime));

        const boundary = 'signed_' + Date.now();

        const finalMime =
            `From: ${from}\r\n` +
            `To: ${to}\r\n` +
            `Subject: ${subject}\r\n` +
            `MIME-Version: 1.0\r\n` +
            `Content-Type: multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="${boundary}"\r\n\r\n` +

            `--${boundary}\r\n` +
            originalMime + "\r\n" +

            `--${boundary}\r\n` +
            `Content-Type: application/pkcs7-signature; name="smime.p7s"\r\n` +
            `Content-Transfer-Encoding: base64\r\n` +
            `Content-Disposition: attachment; filename="smime.p7s"\r\n\r\n` +
            signature + "\r\n" +

            `--${boundary}--\r\n`;

        const recipients = extractEmails(to);

        await transporter.sendMail({
            envelope: {
                from: process.env.SMTP_USER,
                to: recipients
            },
            raw: finalMime
        });

        console.log("Mail sent (DYNAMIC TOKEN SUCCESS)");

        res.json({ status: "success" });

    } catch (err) {
        console.error("ERROR:", err.message);
        res.json({ status: "failed", error: err.message });
    }
});

app.listen(PORT, () => {
    console.log(`Bridge running on http://localhost:${PORT}`);
});