const express = require('express');
const { spawn } = require('child_process');
const cors = require('cors');
const bodyParser = require('body-parser');
const path = require('path');
const fs = require('fs');
const os = require('os');

const app = express();
app.use(cors());
app.use(bodyParser.json({ limit: "10mb" }));

const PORT = 8000;


// ===============================
// HARDWARE-ONLY SIGN SCRIPT
// ===============================

const SIGN_SCRIPT = `
param(
    [string]$ChallengeData
)

Add-Type -AssemblyName System.Security

try {

    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store("My", "CurrentUser")
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)

    # Select ONLY hardware-backed certificates
    $cert = $store.Certificates | Where-Object {

        $_.HasPrivateKey -eq $true -and
        $_.PrivateKey -and
        $_.PrivateKey.CspKeyContainerInfo -and
        $_.PrivateKey.CspKeyContainerInfo.HardwareDevice -eq $true -and

        (
            $_.Extensions | Where-Object {
                $_ -is [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension] -and
                ($_.KeyUsages -band [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature)
            }
        )

    } | Select-Object -First 1

    if (-not $cert) {
        Write-Output "ERROR:No_Hardware_Signing_Certificate_Found"
        exit 1
    }

    # Convert challenge to bytes
    # $dataBytes = [System.Text.Encoding]::UTF8.GetBytes($ChallengeData)
    $normalized = $ChallengeData -replace "\`r?\`n","\`r\`n"
    $dataBytes = [System.Text.Encoding]::ASCII.GetBytes($normalized)

    $contentInfo = New-Object System.Security.Cryptography.Pkcs.ContentInfo -ArgumentList (,$dataBytes)

    # Detached CMS signature
    $signedCms = New-Object System.Security.Cryptography.Pkcs.SignedCms($contentInfo, $true)

    $cmsSigner = New-Object System.Security.Cryptography.Pkcs.CmsSigner($cert)

    $cmsSigner.IncludeOption = [System.Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly

    # SHA256
    $cmsSigner.DigestAlgorithm = New-Object System.Security.Cryptography.Oid("2.16.840.1.101.3.4.2.1")

    $signedCms.ComputeSignature($cmsSigner, $false)

    $encodedBytes = $signedCms.Encode()

    $signatureBase64 = [Convert]::ToBase64String($encodedBytes)

    Write-Output $signatureBase64
}
catch {
    Write-Output "ERROR:$($_.Exception.Message)"
    exit 1
}
finally {
    if ($store) { $store.Close() }
}
`;


// ===============================
// HARDWARE TOKEN DETECTION SCRIPT
// ===============================

const TOKEN_CHECK_SCRIPT = `
try {

    $t = Get-PnpDevice -PresentOnly |
         Where-Object { $_.Class -eq "SmartCardReader" }

    if ($t) {
        Write-Output "TOKEN_PRESENT"
    } else {
        Write-Output "TOKEN_NOT_PRESENT"
    }
}
catch {
    Write-Output "TOKEN_NOT_PRESENT"
}
`;


// ===============================
// Helper: write temp script
// ===============================

function writeTempScript(name, content) {
    const tempPath = path.join(os.tmpdir(), name);
    fs.writeFileSync(tempPath, content);
    return tempPath;
}


// ===============================
// SIGN ENDPOINT
// ===============================

app.post('/sign', (req, res) => {

    let challenge = req.body.challenge;

    if (!challenge) {
        return res.status(400).json({
            status: "failed",
            error: "No challenge provided"
        });
    }

    // Normalize CRLF for S/MIME
    challenge = challenge.replace(/\r\n/g, "\n").replace(/\n/g, "\r\n");

    const scriptPath = writeTempScript("sign.ps1", SIGN_SCRIPT);

    const ps = spawn('powershell.exe', [
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', scriptPath,
        '-ChallengeData', challenge
    ]);

    let output = "";
    let errorLog = "";

    ps.stdout.on('data', d => output += d.toString());
    ps.stderr.on('data', d => errorLog += d.toString());

    ps.on('close', code => {

        output = output.trim();

        if (code !== 0 || output.startsWith("ERROR:")) {
            return res.status(500).json({
                status: "failed",
                error: output || errorLog
            });
        }

        res.json({
            status: "success",
            signature: output
        });
    });
});


// ===============================
// TOKEN STATUS ENDPOINT
// ===============================

app.get('/token/status', (req, res) => {

    const scriptPath = writeTempScript("tokencheck.ps1", TOKEN_CHECK_SCRIPT);

    const ps = spawn('powershell.exe', [
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', scriptPath
    ]);

    let output = "";

    ps.stdout.on('data', d => output += d.toString());

    ps.on('close', () => {

        output = output.trim();

        res.json({
            status: "success",
            tokenPresent: output === "TOKEN_PRESENT"
        });
    });
});


// ===============================
// BASIC STATUS ENDPOINT
// ===============================

app.get('/status', (req, res) => {
    res.json({
        status: "online",
        service: "HSM Bridge"
    });
});


// ===============================
// START SERVER
// ===============================

app.listen(PORT, () => {
    console.log(`HSM Bridge running on http://localhost:${PORT}`);
});