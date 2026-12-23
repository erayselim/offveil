# Shows which process carries the connections of two programs, curl.exe and this
# PowerShell, while protection is on. Changes nothing. ciadpi = protected,
# sing-box = passed on directly, anything else = never entered the gateway.
$ErrorActionPreference = 'Stop'

function Get-Carrier([string]$ip, [int]$app) {
    $names = foreach ($c in Get-NetTCPConnection -RemoteAddress $ip -RemotePort 443 -State Established -ErrorAction SilentlyContinue) {
        if ($c.OwningProcess -ne $app) { (Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).Name }
    }
    if ($names -contains 'ciadpi') { 'protected (ciadpi)' }
    elseif ($names -contains 'sing-box') { 'direct (sing-box)' }
    else { 'not in the gateway' }
}

function Get-IPv4([string]$name) {
    (Resolve-DnsName $name -Type A -DnsOnly | Where-Object IPAddress | Select-Object -First 1).IPAddress
}

$status = & "$env:ProgramFiles\offveil\offveil-core.exe" client -method status | ConvertFrom-Json
if ($status.result) { $status = $status.result }
if (-not $status.protection -or -not (Get-Process sing-box -ErrorAction SilentlyContinue)) {
    'Protection is off or the TCP layer is not running; nothing to check.'
    exit 1
}
"offveil: $($status.summary)  mode: $($status.split_tunnel.mode)  apps: $($status.split_tunnel.app_count)"
"sing-box processes: $(@(Get-Process sing-box -ErrorAction SilentlyContinue).Count)  ciadpi processes: $(@(Get-Process ciadpi -ErrorAction SilentlyContinue).Count)"

$curlHost, $psHost = 'proof.ovh.net', 'example.com'
$curlIP, $psIP = (Get-IPv4 $curlHost), (Get-IPv4 $psHost)
$curl = Start-Process "$env:SystemRoot\System32\curl.exe" -PassThru -WindowStyle Hidden -ArgumentList `
    "-4 -s -o NUL --max-time 15 --limit-rate 50k --resolve ${curlHost}:443:$curlIP https://$curlHost/files/10Mb.dat"
$tcp = [Net.Sockets.TcpClient]::new()
try {
    $tcp.Connect($psIP, 443)
    $tls = [Net.Security.SslStream]::new($tcp.GetStream())
    $tls.AuthenticateAsClient($psHost)
    Start-Sleep -Seconds 3
    "curl.exe   : $(Get-Carrier $curlIP $curl.Id)$(if ($curl.HasExited) { "  (curl ended early, code $($curl.ExitCode))" })"
    "PowerShell : $(Get-Carrier $psIP $PID)"
} finally {
    $tcp.Dispose()
    if (-not $curl.HasExited) { Stop-Process -Id $curl.Id }
}
