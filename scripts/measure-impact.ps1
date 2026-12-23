# Compares the cost of offveil's states on one line: off, DNS only, and the TCP
# layer. It never changes the state; switch it in the app and run this once per
# state. Three rounds take about a minute; do not switch the state meanwhile.
# Works without administrator rights.
#
#   .\scripts\measure-impact.ps1 -State Off
#   .\scripts\measure-impact.ps1 -State Auto
#   .\scripts\measure-impact.ps1 -State Full
#   .\scripts\measure-impact.ps1 -Summary
#
# Measure the three states close together: a line changes over the day.
# Every state downloads the same file from the same server at one fixed address.
# Not a CDN: its nearest node could change with the DNS that a state uses.
#
# Saved results hold numbers only: no address, adapter or network name.
[CmdletBinding(DefaultParameterSetName = 'Measure')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Measure')][ValidateSet('Off', 'Auto', 'Full')][string]$State,
    [Parameter(Mandatory, ParameterSetName = 'Summary')][switch]$Summary,
    [Parameter(ParameterSetName = 'Measure')][ValidateRange(1, 20)][int]$Rounds = 3,
    [Parameter(ParameterSetName = 'Measure')][ValidateRange(2, 60)][int]$DownloadSeconds = 8,
    [Parameter(ParameterSetName = 'Measure')][ValidateRange(2, 60)][int]$UdpSeconds = 8,
    [string]$OutputPath = (Join-Path $PSScriptRoot '..\offveil-diag\impact-results.csv'),
    [string]$CorePath = (Join-Path $env:ProgramFiles 'offveil\offveil-core.exe')
)
$ErrorActionPreference = 'Stop'
# One plain 1 GiB file over one connection that stays open for the whole run and
# is only not read between rounds. Test servers limit parallel connections per
# address, count closed ones for a while, and answer 429 beyond two or so.
$downloadHost = 'proof.ovh.net'
$downloadPath = '/files/1Gb.dat'
$connections = 1
$stunHost = 'stun.cloudflare.com'

function Get-Median([double[]]$Values) {
    $sorted = @($Values | Sort-Object)
    $half = [math]::Floor($sorted.Count / 2)
    if ($sorted.Count % 2) { $sorted[$half] } else { ($sorted[$half - 1] + $sorted[$half]) / 2 }
}

function Show-Summary {
    if (-not (Test-Path -LiteralPath $OutputPath)) { throw "No results yet: $OutputPath" }
    $rows = @(Import-Csv -LiteralPath $OutputPath)
    $columns = 'Mbps', 'CpuTotal', 'CpuOffveil', 'CpuSecPerGB', 'UdpMs', 'UdpP95Ms', 'JitterMs', 'LossPct'
    $table = foreach ($name in 'Off', 'Auto', 'Full') {
        $set = @($rows | Where-Object State -eq $name)
        if (-not $set.Count) { continue }
        $times = @($set.Time | Sort-Object)
        $line = [ordered]@{ State = $name; Rounds = $set.Count; Time = '{0} - {1}' -f $times[0], $times[-1] }
        foreach ($c in $columns) {
            $values = [double[]]@($set | ForEach-Object { [double]::Parse($_.$c, [cultureinfo]::InvariantCulture) })
            $spread = $values | Measure-Object -Minimum -Maximum
            $line[$c] = '{0:0.##} ({1:0.##}-{2:0.##})' -f (Get-Median $values), $spread.Minimum, $spread.Maximum
        }
        [pscustomobject]$line
    }
    'Median (lowest-highest). CpuTotal: percent of the whole processor. CpuOffveil: percent of one core, offveil processes.'
    $table | Format-List | Out-String
}
if ($Summary) { Show-Summary; return }

# The state is read, never assumed: the core's own answer, its processes and
# its adapter must all agree with the name the result is saved under.
function Get-ActualState {
    $layer = @(Get-Process -Name 'sing-box', 'ciadpi' -ErrorAction SilentlyContinue).Count -gt 0
    $adapter = [bool]([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object { $_.Name -eq 'offveil' -and $_.OperationalStatus -eq 'Up' })
    $status = $null
    if (Get-Process -Name 'offveil-core' -ErrorAction SilentlyContinue) {
        try { $status = (& $CorePath client -method status 2>$null | Out-String) | ConvertFrom-Json } catch { }
        if ($status -and $status.PSObject.Properties['result']) { $status = $status.result }
        if (-not $status) { throw "offveil is running but its status could not be read: $CorePath" }
    }
    $network = if ($status) { $status.network }
    $detail = 'mode={0} tcp={1} reason={2} dpi={3} layerProcess={4} adapter={5}' -f $network.mode, $network.layers.tcp, $network.reason, $network.dpi, $layer, $adapter
    $name = if (-not $status -or -not $status.protection) {
        if ($layer -or $adapter) { 'Unclear' } else { 'Off' }
    } elseif ($network.mode -eq 'dns_only' -and $network.layers.tcp -eq 'off' -and -not $layer -and -not $adapter) {
        'Auto'
    } elseif ($network.mode -eq 'selective' -and $network.layers.tcp -eq 'up' -and $layer -and $adapter) {
        'Full'
    } else { 'Unclear' }
    if ($network.reason) { $name = 'Unclear' }
    [pscustomobject]@{ Name = $name; Detail = $detail; Transition = if ($status) { $status.transition } }
}

function Assert-State {
    $actual = Get-ActualState
    if ($actual.Name -eq $State -and -not $actual.Transition) { return $actual }
    $why = switch ($State) {
        'Off' { 'Turn protection off.' }
        'Auto' { 'Turn protection on and "Skip block detection" off. If the TCP layer still runs, this line is filtered and DNS only cannot be measured on it.' }
        'Full' { 'Turn protection and "Skip block detection" on and wait for "Protected".' }
    }
    throw "Not measured: wanted $State, actual state is $($actual.Name) ($($actual.Detail)). $why"
}

Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Threading;

public static class OffveilImpact {
    static long received;
    static volatile bool stop;
    static readonly ManualResetEvent flowing = new ManualResetEvent(false);
    static volatile string error;

    public static long Received { get { return Interlocked.Read(ref received); } }
    public static string Error { get { return error; } }

    // IPv4 only: the TCP layer answers names with IPv4, so every state must.
    public static IPAddress Resolve(string host) {
        foreach (IPAddress a in Dns.GetHostAddresses(host))
            if (a.AddressFamily == AddressFamily.InterNetwork) return a;
        throw new Exception("no IPv4 address: " + host);
    }

    public static Thread[] StartDownload(string host, string path, int connections) {
        received = 0; stop = false; error = null; flowing.Reset();
        IPAddress address = Resolve(host);
        Thread[] threads = new Thread[connections];
        for (int i = 0; i < connections; i++) {
            threads[i] = new Thread(delegate() {
                try { Download(host, path, address); }
                catch (Exception e) { if (!stop) error = e.GetBaseException().Message; }
            });
            threads[i].IsBackground = true;
            threads[i].Start();
        }
        return threads;
    }

    public static void Resume() { flowing.Set(); }
    public static void Pause() { flowing.Reset(); }

    public static void StopDownload(Thread[] threads) {
        stop = true;
        flowing.Set();
        foreach (Thread t in threads) t.Join(3000);
    }

    static void Download(string host, string path, IPAddress address) {
        byte[] request = Encoding.ASCII.GetBytes("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: speed-test\r\nAccept: */*\r\n\r\n");
        byte[] buffer = new byte[131072];
        using (TcpClient client = new TcpClient(AddressFamily.InterNetwork)) {
            client.ReceiveTimeout = 5000;
            client.Connect(address, 443);
            using (SslStream tls = new SslStream(client.GetStream())) {
                tls.AuthenticateAsClient(host, null, SslProtocols.Tls12, false);
                while (!stop) {
                    tls.Write(request, 0, request.Length);
                    long left = Header(tls);
                    while (left > 0) {
                        flowing.WaitOne();
                        if (stop) return;
                        int n = tls.Read(buffer, 0, (int)Math.Min(buffer.Length, left));
                        if (n <= 0) throw new IOException("connection closed");
                        left -= n;
                        Interlocked.Add(ref received, n);
                    }
                }
            }
        }
    }

    // Everything the computer receives, so another download is noticed too.
    static long LineBytes() {
        long sum = 0;
        foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces())
            if (n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                sum += n.GetIPStatistics().BytesReceived;
        return sum;
    }

    // A paused download keeps arriving until every buffer on the way is full,
    // and the TCP layer adds buffers. UDP is measured once the line is quiet.
    public static bool WaitQuiet(int seconds) {
        Stopwatch clock = Stopwatch.StartNew();
        int quiet = 0;
        long last = LineBytes();
        while (clock.Elapsed.TotalSeconds < seconds) {
            Thread.Sleep(250);
            long now = LineBytes();
            quiet = now - last < 62500 ? quiet + 1 : 0; // 2 Mbps
            if (quiet == 3) return true;
            last = now;
        }
        return false;
    }

    static long Header(Stream s) {
        StringBuilder text = new StringBuilder();
        while (!text.ToString().EndsWith("\r\n\r\n")) {
            int b = s.ReadByte();
            if (b < 0 || text.Length > 16384) throw new IOException("bad response");
            text.Append((char)b);
        }
        string[] lines = text.ToString().Split(new string[] { "\r\n" }, StringSplitOptions.None);
        if (lines[0].IndexOf(" 200") < 0) throw new IOException("server answered: " + lines[0]);
        foreach (string line in lines)
            if (line.StartsWith("content-length:", StringComparison.OrdinalIgnoreCase)) return long.Parse(line.Substring(15).Trim());
        throw new IOException("no content length");
    }

    // One STUN question every interval on one socket, like a game's packet
    // stream. Returns the round trip of each in milliseconds, -1 when lost.
    public static double[] Udp(string host, int port, int seconds, int intervalMs) {
        IPAddress address = Resolve(host);
        int count = seconds * 1000 / intervalMs;
        double[] result = new double[count];
        long[] sent = new long[count];
        for (int i = 0; i < count; i++) result[i] = -1;
        using (Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)) {
            socket.Connect(new IPEndPoint(address, port));
            socket.ReceiveTimeout = 100;
            bool done = false;
            Thread reader = new Thread(delegate() {
                byte[] buffer = new byte[1500];
                while (!Volatile.Read(ref done)) {
                    int n;
                    try { n = socket.Receive(buffer); }
                    catch (SocketException) { continue; }
                    catch (ObjectDisposedException) { return; }
                    long now = Stopwatch.GetTimestamp();
                    if (n < 20) continue;
                    int id = BitConverter.ToInt32(buffer, 16);
                    if (id >= 0 && id < count && result[id] < 0)
                        result[id] = (now - Interlocked.Read(ref sent[id])) * 1000.0 / Stopwatch.Frequency;
                }
            });
            reader.IsBackground = true;
            reader.Start();
            byte[] request = new byte[20];
            request[1] = 1;                                                            // binding request
            request[4] = 0x21; request[5] = 0x12; request[6] = 0xA4; request[7] = 0x42; // magic cookie
            Stopwatch clock = Stopwatch.StartNew();
            for (int i = 0; i < count; i++) {
                BitConverter.GetBytes(i).CopyTo(request, 16);
                Interlocked.Exchange(ref sent[i], Stopwatch.GetTimestamp());
                try { socket.Send(request); } catch (SocketException) { }
                long wait = (long)(i + 1) * intervalMs - clock.ElapsedMilliseconds;
                if (wait > 0) Thread.Sleep((int)wait);
            }
            Thread.Sleep(1000); // later answers count as lost
            Volatile.Write(ref done, true);
            reader.Join(1000);
        }
        return result;
    }
}
'@

# Readable without administrator rights, unlike the times of a service process.
function Get-Cpu {
    $offveil = 0.0
    Get-CimInstance Win32_PerfRawData_PerfProc_Process -Property Name, PercentProcessorTime |
        Where-Object Name -Match '^(offveil-core|sing-box|ciadpi)(#\d+)?$' |
        ForEach-Object { $offveil += $_.PercentProcessorTime }
    $total = Get-CimInstance Win32_PerfRawData_PerfOS_Processor -Filter "Name='_Total'" -Property PercentProcessorTime, Timestamp_Sys100NS
    [pscustomobject]@{ Offveil = $offveil; Idle = [double]$total.PercentProcessorTime; Time = [double]$total.Timestamp_Sys100NS }
}

$number = { param($value) ([double]$value).ToString('0.###', [cultureinfo]::InvariantCulture) }
$before = Assert-State
"State confirmed: $State ($($before.Detail))"
[void][OffveilImpact]::Udp($stunHost, 3478, 1, 100) # the first call pays for compilation
$busy = 'The line is busy with another download, stream or update. Stop it and run this again. Nothing was saved.'
if (-not [OffveilImpact]::WaitQuiet(5)) { throw $busy }
$threads = [OffveilImpact]::StartDownload($downloadHost, $downloadPath, $connections)
try {
$results = foreach ($round in 1..$Rounds) {
    [OffveilImpact]::Resume()
    Start-Sleep -Milliseconds 3000 # leave out connection setup and slow start
    $cpu0 = Get-Cpu
    $bytes0 = [OffveilImpact]::Received
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Start-Sleep -Seconds $DownloadSeconds
    $bytes = [OffveilImpact]::Received - $bytes0
    $elapsed = $clock.Elapsed.TotalSeconds
    $cpu1 = Get-Cpu
    $failure = [OffveilImpact]::Error
    [OffveilImpact]::Pause()
    if ($failure -match ' (429|503)') { throw "The download server limits requests ($failure). Nothing was saved. Run the same command again in a few minutes; another server would spoil the comparison." }
    if ($failure) { throw "Download failed: $failure. Nothing was saved." }
    if ($bytes -le 0) { throw 'Download failed: no data arrived.' }
    if (-not [OffveilImpact]::WaitQuiet(10)) { throw $busy }

    $udp = [OffveilImpact]::Udp($stunHost, 3478, $UdpSeconds, 40)
    $answers = [double[]]@($udp | Where-Object { $_ -ge 0 })
    if ($answers.Count -lt 10) { throw 'UDP failed: the server does not answer.' }
    $steps = for ($i = 1; $i -lt $udp.Count; $i++) {
        if ($udp[$i] -ge 0 -and $udp[$i - 1] -ge 0) { [math]::Abs($udp[$i] - $udp[$i - 1]) }
    }
    $sorted = @($answers | Sort-Object)
    [void](Assert-State) # a state that changed meanwhile spoils the round

    $span = $cpu1.Time - $cpu0.Time
    $offveil = ($cpu1.Offveil - $cpu0.Offveil) / $span
    $row = [pscustomobject][ordered]@{
        Time        = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss'
        State       = $State
        Mbps        = & $number ($bytes * 8 / $elapsed / 1e6)
        CpuTotal    = & $number (100 * (1 - ($cpu1.Idle - $cpu0.Idle) / $span))
        CpuOffveil  = & $number (100 * $offveil)
        CpuSecPerGB = & $number ($offveil * $elapsed / ($bytes / 1e9))
        UdpMs       = & $number (Get-Median $answers)
        UdpP95Ms    = & $number $sorted[[math]::Floor(0.95 * ($sorted.Count - 1))]
        JitterMs    = & $number ($steps | Measure-Object -Average).Average
        LossPct     = & $number (100 * ($udp.Count - $answers.Count) / $udp.Count)
        Packets     = $udp.Count
        Detail      = $before.Detail
    }
    Write-Host ("Round {0}/{1}: {2} Mbps, CPU {3}% (offveil {4}%), UDP {5} ms, jitter {6} ms, loss {7}%" -f
        $round, $Rounds, $row.Mbps, $row.CpuTotal, $row.CpuOffveil, $row.UdpMs, $row.JitterMs, $row.LossPct)
    $row
}
} finally { [OffveilImpact]::StopDownload($threads) }
# Written at the end, so an interrupted run leaves no partial set.
[void](New-Item -ItemType Directory -Force -Path (Split-Path -Parent $OutputPath))
$results | Export-Csv -LiteralPath $OutputPath -Append -NoTypeInformation -Encoding UTF8
"Saved: $([IO.Path]::GetFullPath($OutputPath))"
Show-Summary
