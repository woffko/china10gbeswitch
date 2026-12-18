# Serial console helper for the switch. Windows PowerShell 5.1, no extra software.
#
#   swcon.ps1 -Mode listen -Log FILE [-Seconds N]
#   swcon.ps1 -Mode send   -Log FILE [-Text CMD] [-Hex "1b 03"] [-Expect REGEX] [-Seconds N]
#   swcon.ps1 -Mode catch  -Log FILE [-Text CMD] [-Expect REGEX] [-Seconds N]
#   swcon.ps1 -Mode ymodem -Log FILE -File IMAGE [-Text "loady ADDR"] [-Name NAME]
#
# Every call opens the port, appends all received bytes to the log and prints
# what it received. "catch" waits for boot output and keeps sending Esc until
# the text given by -Expect has been seen, to stop the loader's countdown.
# "ymodem" sends one file to a receiver that already waits (or that -Text starts).
param(
    [Parameter(Mandatory = $true)][ValidateSet('listen', 'send', 'catch', 'ymodem')][string]$Mode,
    [Parameter(Mandatory = $true)][string]$Log,
    [string]$Port = 'COM1',
    [int]$Baud = 115200,
    [string]$Text = '',
    [string]$Hex = '',
    [string]$Expect = '',
    [double]$Seconds = 5,
    [string]$File = '',
    [string]$Name = 'image.bin',
    [switch]$NoNewline
)
$ErrorActionPreference = 'Stop'

$source = @'
using System;
using System.Diagnostics;
using System.IO;
using System.IO.Ports;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

public class SwCon : IDisposable
{
    const int SOH = 0x01, STX = 0x02, EOT = 0x04, ACK = 0x06, NAK = 0x15, CAN = 0x18, CRC_REQUEST = 0x43;

    SerialPort port;
    FileStream log;
    StringBuilder seen = new StringBuilder();
    public int Resent;

    public SwCon(string name, int baud, string logPath)
    {
        port = new SerialPort(name, baud, Parity.None, 8, StopBits.One);
        port.Handshake = Handshake.None;
        port.DtrEnable = false;
        port.RtsEnable = false;
        port.ReadBufferSize = 1 << 16;
        port.WriteTimeout = 10000;
        port.Open();
        log = new FileStream(logPath, FileMode.Append, FileAccess.Write, FileShare.Read);
    }

    public void Dispose()
    {
        port.Close();
        log.Close();
    }

    public string Seen()
    {
        return seen.ToString();
    }

    public void SendBytes(byte[] data)
    {
        port.Write(data, 0, data.Length);
    }

    int Pump()
    {
        int n = port.BytesToRead;
        if (n <= 0) return 0;
        byte[] buf = new byte[n];
        int got = port.Read(buf, 0, n);
        log.Write(buf, 0, got);
        log.Flush();
        for (int i = 0; i < got; i++) seen.Append((char)buf[i]);
        return got;
    }

    // Reads until the pattern matches the text received by this object, or
    // the time is over. With an empty pattern and quietMs > 0 it returns once
    // data has arrived and the line has then been silent for quietMs.
    public bool WaitFor(string pattern, double seconds, int quietMs)
    {
        Regex re = String.IsNullOrEmpty(pattern) ? null : new Regex(pattern);
        Stopwatch total = Stopwatch.StartNew();
        Stopwatch quiet = Stopwatch.StartNew();
        bool any = false;
        while (total.Elapsed.TotalSeconds < seconds)
        {
            if (Pump() > 0)
            {
                any = true;
                quiet.Restart();
                if (re != null && re.IsMatch(seen.ToString())) return true;
            }
            else
            {
                if (re == null && quietMs > 0 && any && quiet.ElapsedMilliseconds >= quietMs) return true;
                Thread.Sleep(10);
            }
        }
        return re == null;
    }

    // Waits for the first received byte, then sends Esc every 40 ms until the
    // pattern has been seen and holdSeconds more have passed.
    public string CatchLoader(string pattern, double seconds, double holdSeconds)
    {
        Regex re = new Regex(pattern);
        byte[] esc = new byte[] { 0x1b };
        Stopwatch total = Stopwatch.StartNew();
        Stopwatch sinceSeen = new Stopwatch();
        int sent = 0;
        while (total.Elapsed.TotalSeconds < seconds)
        {
            Pump();
            if (seen.Length > 0)
            {
                if (!sinceSeen.IsRunning && re.IsMatch(seen.ToString())) sinceSeen.Start();
                if (sinceSeen.IsRunning && sinceSeen.Elapsed.TotalSeconds >= holdSeconds)
                {
                    WaitFor("", 1.0, 0);
                    return "countdown text seen after " + total.Elapsed.TotalSeconds.ToString("F1") + " s, Esc sent " + sent + " times";
                }
                port.Write(esc, 0, 1);
                sent++;
            }
            Thread.Sleep(40);
        }
        return "TIMEOUT: countdown text not seen in " + seconds + " s, Esc sent " + sent + " times";
    }

    static ushort Crc16(byte[] d, int off, int len)
    {
        ushort crc = 0;
        for (int i = 0; i < len; i++)
        {
            crc ^= (ushort)(d[off + i] << 8);
            for (int bit = 0; bit < 8; bit++)
                crc = (crc & 0x8000) != 0 ? (ushort)((crc << 1) ^ 0x1021) : (ushort)(crc << 1);
        }
        return crc;
    }

    static byte[] Packet(int head, int number, byte[] data, int off, int len, int size, byte pad, bool crc)
    {
        byte[] p = new byte[3 + size + (crc ? 2 : 1)];
        p[0] = (byte)head;
        p[1] = (byte)number;
        p[2] = (byte)(255 - number);
        for (int i = 0; i < size; i++) p[3 + i] = i < len ? data[off + i] : pad;
        if (crc)
        {
            ushort c = Crc16(p, 3, size);
            p[3 + size] = (byte)(c >> 8);
            p[4 + size] = (byte)c;
        }
        else
        {
            byte sum = 0;
            for (int i = 0; i < size; i++) sum += p[3 + i];
            p[3 + size] = sum;
        }
        return p;
    }

    int ReadControl(int ms)
    {
        port.ReadTimeout = ms < 1 ? 1 : ms;
        try { return port.ReadByte(); }
        catch (TimeoutException) { return -1; }
    }

    // Returns the first of the two wanted bytes, or -1 after the time.
    int WaitControl(int a, int b, int ms)
    {
        Stopwatch sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < ms)
        {
            int c = ReadControl(ms - (int)sw.ElapsedMilliseconds);
            if (c == a || c == b) return c;
        }
        return -1;
    }

    // 1 acknowledged, 0 gave up, -1 cancelled by the receiver.
    // In CRC mode U-Boot asks for a repeat with 'C' instead of NAK.
    int SendBlock(byte[] pkt)
    {
        for (int attempt = 0; attempt < 12; attempt++)
        {
            if (attempt > 0) Resent++;
            port.DiscardInBuffer();
            port.Write(pkt, 0, pkt.Length);
            Stopwatch sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < 10000)
            {
                int c = ReadControl(10000 - (int)sw.ElapsedMilliseconds);
                if (c == ACK) return 1;
                if (c == CAN && ReadControl(1000) == CAN) return -1;
                if (c == NAK || c == CRC_REQUEST || c < 0) break;
            }
        }
        return 0;
    }

    public string Ymodem(string path, string name, double startSeconds)
    {
        byte[] data = File.ReadAllBytes(path);
        int request = WaitControl(CRC_REQUEST, NAK, (int)(startSeconds * 1000));
        if (request < 0) return "FAILED: the receiver did not ask for the file";
        bool crc = request == CRC_REQUEST;
        Stopwatch sw = Stopwatch.StartNew();

        byte[] info = new byte[128];
        byte[] nameBytes = Encoding.ASCII.GetBytes(name);
        byte[] sizeBytes = Encoding.ASCII.GetBytes(data.Length.ToString() + " ");
        Array.Copy(nameBytes, 0, info, 0, nameBytes.Length);
        Array.Copy(sizeBytes, 0, info, nameBytes.Length + 1, sizeBytes.Length);
        int r = SendBlock(Packet(SOH, 0, info, 0, 128, 128, 0, crc));
        if (r != 1) return "FAILED: name block " + (r < 0 ? "cancelled" : "not acknowledged");
        // U-Boot asks for the data only after a pause of about two seconds.
        WaitControl(CRC_REQUEST, NAK, 4000);

        int number = 1;
        int nextReport = 10;
        for (int off = 0; off < data.Length; off += 1024, number++)
        {
            int len = Math.Min(1024, data.Length - off);
            r = SendBlock(Packet(STX, number & 0xFF, data, off, len, 1024, 0x1A, crc));
            if (r != 1) return "FAILED at offset " + off + (r < 0 ? ": cancelled by the receiver" : ": no acknowledgement") + ", repeats " + Resent;
            int percent = (int)((long)(off + len) * 100 / data.Length);
            if (percent >= nextReport)
            {
                Console.WriteLine("ymodem: " + percent + " % after " + sw.Elapsed.TotalSeconds.ToString("F0") + " s, repeats " + Resent);
                nextReport += 10;
            }
        }

        byte[] eot = new byte[] { (byte)EOT };
        bool ended = false;
        for (int attempt = 0; attempt < 6 && !ended; attempt++)
        {
            port.Write(eot, 0, 1);
            ended = WaitControl(ACK, ACK, 5000) == ACK;
        }
        if (!ended) return "FAILED: end of file not acknowledged";
        // A YMODEM receiver then asks for the next file; an empty name ends the batch.
        if (WaitControl(CRC_REQUEST, NAK, 4000) >= 0)
            SendBlock(Packet(SOH, 0, new byte[128], 0, 128, 128, 0, crc));
        return "OK: " + data.Length + " bytes in " + sw.Elapsed.TotalSeconds.ToString("F0") + " s, "
            + (crc ? "CRC-16" : "checksum") + " mode, repeats " + Resent;
    }
}
'@
Add-Type -TypeDefinition $source -Language CSharp

function Get-Payload {
    $bytes = New-Object System.Collections.Generic.List[byte]
    if ($Hex) { foreach ($h in ($Hex -split '\s+')) { if ($h) { $bytes.Add([Convert]::ToByte($h, 16)) } } }
    if ($Text -or (-not $Hex -and -not $NoNewline)) {
        $bytes.AddRange([Text.Encoding]::ASCII.GetBytes($Text))
        if (-not $NoNewline) { $bytes.Add(13) }
    }
    return ,$bytes.ToArray()
}

$con = New-Object SwCon $Port, $Baud, $Log
try {
    switch ($Mode) {
        'listen' { [void]$con.WaitFor('', $Seconds, 0) }
        'send' {
            $con.SendBytes((Get-Payload))
            $matched = $con.WaitFor($Expect, $Seconds, 700)
            if ($Expect) { "expect: " + $(if ($matched) { 'matched' } else { 'NOT matched' }) }
        }
        'catch' {
            if ($Text) { $con.SendBytes((Get-Payload)) }
            if (-not $Expect) { $Expect = '(?i)autoboot' }
            "catch: " + $con.CatchLoader($Expect, $Seconds, 1.5)
        }
        'ymodem' {
            if ($Text) {
                $con.SendBytes((Get-Payload))
                [void]$con.WaitFor('(?i)ymodem[^\r\n]*[\r\n]', 5, 0)
            }
            "ymodem: " + $con.Ymodem($File, $Name, 40)
            [void]$con.WaitFor('Total Size[^\r\n]*[\r\n]', 20, 0)
            [void]$con.WaitFor('', 3, 700)
        }
    }
    "----- received:"
    $con.Seen()
}
finally {
    $con.Dispose()
}
