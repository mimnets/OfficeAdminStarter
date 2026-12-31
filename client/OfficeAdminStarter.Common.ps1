# OfficeAdminStarter.Common.ps1 - shared functions. Loaded by the other scripts, not run on its own.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$PrivateDir = Join-Path $PSScriptRoot 'private'
$ConfigFile = Join-Path $PrivateDir 'config.json'

# MeshCentral can use a 32-bit agent. The Defender commands exist only in 64-bit PowerShell.
# Returns the path of the 64-bit PowerShell when the caller must start itself again.
function Get-NativePowerShell {
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        Join-Path $env:SystemRoot 'sysnative\WindowsPowerShell\v1.0\powershell.exe'
    }
}

function Test-Administrator {
    $me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Read-OfficeAdminStarterConfig {
    if (Test-Path -LiteralPath $ConfigFile) {
        [IO.File]::ReadAllText($ConfigFile) | ConvertFrom-Json
    }
}

function Write-OfficeAdminStarterConfig([hashtable]$Config) {
    # Write a new file first, so a power cut cannot leave half a file.
    $new = "$ConfigFile.new"
    [IO.File]::WriteAllText($new, ($Config | ConvertTo-Json))
    Move-Item -LiteralPath $new -Destination $ConfigFile -Force
}

# The server has its own self-signed certificate. We accept exactly that one, by fingerprint.
# This is compiled code because a script block as the callback is unreliable in PowerShell 5.1.
function Initialize-PinnedClient {
    if ('OfficeAdminStarter.PinnedClient' -as [type]) { return }
    # Compile in our own folder. Other users can write to the shared Temp folder.
    $old = $env:TEMP, $env:TMP
    $work = Join-Path $PrivateDir 'tmp'
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    try {
        $env:TEMP = $work; $env:TMP = $work
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace OfficeAdminStarter
{
    public sealed class Answer
    {
        public int Status;          // 0 means there was no answer
        public string Body = "";
        public string Error = "";
        public bool WrongCertificate;
    }

    public static class PinnedClient
    {
        public static Answer Post(string url, string certSha256, string key, byte[] body, int timeoutMs)
        {
            Answer answer = new Answer();
            string expected = (certSha256 ?? "").Trim().ToLowerInvariant();
            if (!url.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || expected.Length != 64)
            {
                answer.Error = "bad server address or fingerprint in the settings";
                return answer;
            }
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            HttpWebRequest request = (HttpWebRequest)WebRequest.Create(url);
            request.Method = "POST";
            request.ContentType = "application/json; charset=utf-8";
            request.Timeout = timeoutMs;
            request.ReadWriteTimeout = timeoutMs;
            request.AllowAutoRedirect = false;
            request.KeepAlive = false;
            request.Proxy = null;
            request.ServicePoint.Expect100Continue = false;
            if (!String.IsNullOrEmpty(key)) request.Headers["Authorization"] = "Bearer " + key;
            request.ServerCertificateValidationCallback =
                delegate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors)
                {
                    bool same = cert != null && Fingerprint(cert) == expected;
                    if (!same) answer.WrongCertificate = true;
                    return same;
                };
            try
            {
                using (Stream s = request.GetRequestStream()) s.Write(body, 0, body.Length);
                using (HttpWebResponse r = (HttpWebResponse)request.GetResponse()) Fill(answer, r);
            }
            catch (WebException e)
            {
                answer.Error = e.Message;
                HttpWebResponse r = e.Response as HttpWebResponse;
                if (r != null) using (r) Fill(answer, r);
            }
            catch (Exception e)
            {
                answer.Error = e.Message;
            }
            return answer;
        }

        static string Fingerprint(X509Certificate cert)
        {
            using (SHA256 sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(cert.GetRawCertData())).Replace("-", "").ToLowerInvariant();
        }

        static void Fill(Answer answer, HttpWebResponse r)
        {
            // The answer is always short. Reading at most 4 KB stops a bad server from filling the memory.
            byte[] buffer = new byte[4096];
            int used = 0, n;
            using (Stream s = r.GetResponseStream())
                while (used < buffer.Length && (n = s.Read(buffer, used, buffer.Length - used)) > 0) used += n;
            answer.Status = (int)r.StatusCode;
            answer.Body = Encoding.UTF8.GetString(buffer, 0, used);
        }
    }
}
'@
    } finally {
        $env:TEMP, $env:TMP = $old
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# Sends an object as JSON. Returns Ok, Data (the server's answer) and Message (one ASCII line for the screen).
# The answer is only read as data. Nothing in it is ever run.
function Send-OfficeAdminStarterJson([string]$ServerUrl, [string]$CertSha256, [string]$Key, [string]$Path, $Data) {
    Initialize-PinnedClient
    $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Data -Depth 10 -Compress))
    $a = [OfficeAdminStarter.PinnedClient]::Post("$ServerUrl$Path", $CertSha256, $Key, $bytes, 30000)
    $reply = $null
    try { $reply = $a.Body | ConvertFrom-Json } catch { $reply = $null }
    if ($a.Status -eq 200 -and $reply -and $reply.ok -eq $true) {
        return New-Object psobject -Property @{ Ok = $true; Data = $reply; Message = '' }
    }
    $code = if ($reply) { [string]$reply.error } else { '' }
    $message = if ($a.WrongCertificate) { 'The certificate is not the one from our server. Someone may be in between, or the server was installed again.' }
        elseif ($a.Status -eq 0) { "The server did not answer ($($a.Error))" }
        elseif ($code -eq 'bad_token') { 'The enrolment code is expired or cancelled. Download a new OfficeAdminStarter-client.zip from the web page.' }
        elseif ($code -eq 'waiting_for_approval') { 'This PC waits for your approval. Open the web page and approve it, then scan again.' }
        elseif ($code -in 'bad_key', 'key_cancelled') { 'The server does not accept the key of this PC. Run Uninstall-OfficeAdminStarter.ps1, then install again.' }
        elseif ($a.Status -eq 403 -and -not $code) { 'The server refused the address of this PC. Check allowed_networks on the server.' }
        else { "The server answered $($a.Status) $code" }
    New-Object psobject -Property @{ Ok = $false; Data = $null; Message = ($message -replace '[^\x20-\x7E]', '?') }
}
