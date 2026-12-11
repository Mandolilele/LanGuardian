using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace LanGuardian
{
    public class AdapterInfo
    {
        public string Id = "";
        public string Name = "";
        public string Description = "";
        public string Mac = "";
        public string Ip = "";
        public string Mask = "";
        public string Cidr = "";
        public string Gateway = "";
        public string Dns = "";
        public long SpeedMbps = 0;
        public string PcapDeviceName = "";
        public bool IsUp = true;
        public bool IsMirrorCandidate = false;
    }

    public class HostStats
    {
        public string Ip = "";
        public string Mac = "";
        public string Vendor = "未知厂商";
        public string Hostname = "";
        public bool IsLocalSubnet = true;
        public bool IsGateway = false;
        public DateTime FirstSeen = DateTime.Now;
        public DateTime LastSeen = DateTime.Now;
        public double LastPingMs = -1;

        // Cumulative counters
        public long TotalTxBytes = 0;
        public long TotalRxBytes = 0;
        public long TotalTxPkts = 0;
        public long TotalRxPkts = 0;
        public long BroadcastPkts = 0;
        public long ArpReqPkts = 0;
        public long ArpReplyPkts = 0;
        public long SynPkts = 0;
        public long RstPkts = 0;
        public long TcpTotalPkts = 0;
        public long TcpRetransPkts = 0;
        public long LanTcpTotalPkts = 0;
        public long LanTcpRetransPkts = 0;
        public long TcpZeroWinPkts = 0;
        public long DnsQueryPkts = 0;
        public long DhcpServerPkts = 0;

        // Window counters (1-second tick)
        public long WinTxBytes = 0;
        public long WinRxBytes = 0;
        public long WinTxPkts = 0;
        public long WinRxPkts = 0;
        public long WinBcastPkts = 0;
        public long WinArpReqPkts = 0;
        public long WinSynPkts = 0;
        public long WinRstPkts = 0;

        // Real-time calculated rates (per second)
        public double TxBps = 0;
        public double RxBps = 0;
        public double EwmaTotalBps = 0;
        public double Pps = 0;
        public double BcastPps = 0;
        public double ArpPps = 0;
        public double SynRate = 0;
        public double RetransRatePct = 0;

        // Historical MACs seen for this IP within sliding window (to detect ARP conflict / spoofing)
        public ConcurrentDictionary<string, DateTime> SeenMacs = new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        // Recent MAC flip-flop timestamps within 120s window (distinguishes true A<->B conflict from one-way DHCP handoff A->B)
        public ConcurrentQueue<DateTime> MacFlipTimes = new ConcurrentQueue<DateTime>();
        public string LastSeenMac = "";
        // Recent target ports & IPs (to detect port scanning)
        public ConcurrentDictionary<string, DateTime> RecentSynTargets = new ConcurrentDictionary<string, DateTime>();
        // Recent domains / SNI / ports
        public ConcurrentQueue<string> RecentActivities = new ConcurrentQueue<string>();
        // Recent TCP sequence tracking (maxSeq, lastUtcTicks) for lightweight retransmission detection
        public ConcurrentDictionary<ulong, Tuple<uint, long>> FlowMaxSeq = new ConcurrentDictionary<ulong, Tuple<uint, long>>();

        public void AddActivity(string act)
        {
            if (string.IsNullOrEmpty(act)) return;
            foreach (var existing in RecentActivities)
            {
                if (existing == act) return;
            }
            RecentActivities.Enqueue(act);
            while (RecentActivities.Count > 8)
            {
                string _;
                RecentActivities.TryDequeue(out _);
            }
        }
    }

    public class AnomalyAlert
    {
        public string Id = "";
        public string Code = "";
        public string Severity = "warning"; // critical, warning, info
        public string Title = "";
        public string TargetIp = "";
        public string TargetMac = "";
        public string TargetVendor = "";
        public string Evidence = "";
        public string Cause = "";
        public string FixGeneral = "";
        public string FixWayOS = "";
        public string FixTpLink = "";
        public DateTime FirstTime = DateTime.Now;
        public DateTime LastTime = DateTime.Now;
        public int Count = 1;
    }

    public class TrafficPoint
    {
        public string Time = "";
        public double TotalKBps = 0;
        public double TotalPps = 0;
        public double BcastPps = 0;
    }

    public class FlowLink
    {
        public string Key = "";
        public string SrcIp = "";
        public string DstIp = "";
        public string Label = "";
        public long WinBytes = 0;
        public long TotalBytes = 0;
        public double KBps = 0;
        public DateTime LastSeen = DateTime.Now;
    }

    public class KeyDeviceRecord
    {
        public string Mac = "";
        public string Ip = "";
        public string Vendor = "";
        public string Role = "netdev";
        public string Hostname = "";
        public string FirstSeen = "";
        public string LastSeen = "";
    }

    public class NetworkProfile
    {
        public string Id = "";
        public string Cidr = "";
        public string GatewayIp = "";
        public string GatewayMac = "";
        public string GatewayVendor = "";
        public string AdapterName = "";
        public string FirstSeen = "";
        public string LastSeen = "";
        public int VisitCount = 1;
        public ConcurrentDictionary<string, KeyDeviceRecord> KeyDevices = new ConcurrentDictionary<string, KeyDeviceRecord>(StringComparer.OrdinalIgnoreCase);
    }

    public class DeviceNote
    {
        public string Mac = "";
        public string Alias = "";
        public string Owner = "";
        public string Location = "";
        public string Note = "";
        public string LastIp = "";
        public string UpdatedAt = "";
    }

    public class GhostHostRecord
    {
        public string Ip = "";
        public string Mac = "";
        public string Vendor = "";
        public string Hostname = "";
        public string Role = "pc";
        public bool IsLocal = true;
        public double TotalMB = 0;
        public DateTime LastSeen = DateTime.Now;
    }

    public class HostTrendPoint
    {
        public string Time = "";
        public int Total = 0;
        public int Pc = 0;
        public int Mobile = 0;
        public int NetDev = 0;
        public int Camera = 0;
        public int Rogue = 0;
    }

    internal static class NativeWin
    {
        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        public static extern int SendARP(uint destIp, uint srcIp, byte[] macAddr, ref int phyAddrLen);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        public static extern IntPtr LoadLibrary(string lpFileName);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool SetDllDirectory(string lpPathName);

        // Npcap / WinPcap P/Invoke
        [StructLayout(LayoutKind.Sequential)]
        public struct pcap_pkthdr
        {
            public int tv_sec;
            public int tv_usec;
            public uint caplen;
            public uint len;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct pcap_if
        {
            public IntPtr next;
            public IntPtr name;
            public IntPtr description;
            public IntPtr addresses;
            public uint flags;
        }

        [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern int pcap_findalldevs(ref IntPtr alldevs, StringBuilder errbuf);

        [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
        public static extern void pcap_freealldevs(IntPtr alldevs);

        [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern IntPtr pcap_open_live(string device, int snaplen, int promisc, int to_ms, StringBuilder errbuf);

        [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
        public static extern int pcap_next_ex(IntPtr p, ref IntPtr pkt_header, ref IntPtr pkt_data);

        [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
        public static extern int pcap_datalink(IntPtr p);

        [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
        public static extern void pcap_close(IntPtr p);

        // Native Windows Terminal Services API (works on Windows Home/Pro/Server without msg.exe)
        [StructLayout(LayoutKind.Sequential)]
        public struct WTS_SESSION_INFO
        {
            public int SessionId;
            public IntPtr pWinStationName;
            public int State; // 0 = WTSActive, 1 = WTSConnected
        }

        [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr WTSOpenServer(string pServerName);

        [DllImport("wtsapi32.dll")]
        public static extern void WTSCloseServer(IntPtr hServer);

        [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool WTSEnumerateSessions(IntPtr hServer, int Reserved, int Version, out IntPtr ppSessionInfo, out int pCount);

        [DllImport("wtsapi32.dll")]
        public static extern void WTSFreeMemory(IntPtr pMemory);

        [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool WTSSendMessage(
            IntPtr hServer,
            int SessionId,
            string pTitle,
            int TitleLength,
            string pMessage,
            int MessageLength,
            int Style,
            int Timeout,
            out int pResponse,
            bool bWait);
    }

    public static class OuiDb
    {
        private static readonly Dictionary<string, string> Map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            {"80:81:00", "维盟 (WayOS)"},
            {"3C:06:A7", "TP-LINK (普联)"},
            {"B8:F8:83", "TP-LINK (普联)"},
            {"BC:46:99", "TP-LINK (普联)"},
            {"50:BD:5F", "TP-LINK (普联)"},
            {"60:3A:7C", "TP-LINK (普联)"},
            {"EC:17:2F", "TP-LINK (普联)"},
            {"14:CF:92", "TP-LINK (普联)"},
            {"F4:83:CD", "TP-LINK (普联)"},
            {"24:5E:BE", "威联通 (QNAP NAS)"},
            {"00:11:32", "群晖 (Synology NAS)"},
            {"78:45:C4", "戴尔 (Dell)"},
            {"18:F2:2C", "Intel / 网卡"},
            {"3C:46:D8", "TP-LINK / 网卡"},
            {"C0:25:A5", "戴尔 / Realtek"},
            {"20:4E:7F", "网件 (Netgear)"},
            {"00:26:F2", "网件 (Netgear)"},
            {"E4:AA:EC", "小米 / 创米科技"},
            {"58:B6:23", "小米 / 领普科技"},
            {"6C:1F:F7", "Realtek / 终端"},
            {"34:BD:F9", "小米 / 终端"},
            {"AC:C9:06", "华为 / 荣耀"},
            {"34:04:9E", "海康威视 / 网络设备"},
            {"70:B5:E8", "联发科 / 无线网卡"},
            {"78:55:36", "Realtek / 有线网卡"},
            {"9C:76:0E", "Apple (苹果 Mac)"},
            {"90:09:D0", "群晖 (Synology NAS)"},
            {"00:08:9B", "威联通 (QNAP NAS)"},
            {"34:6B:5B", "新华三 (H3C)"},
            {"5C:C9:99", "新华三 (H3C AP)"},
            {"EC:DA:59", "新华三 (H3C AP)"},
            {"00:DD:B6", "新华三 (H3C AP)"},
            {"10:24:07", "华为 (Huawei)"},
            {"8C:EC:4B", "戴尔 (Dell)"},
            {"DC:CD:2F", "爱普生 (Epson)"},
            {"B8:5C:EE", "小度 (百度智能音箱)"},
            {"64:90:C1", "绿米 (小米智能家居)"},
            {"28:16:7F", "小米 (Xiaomi / Redmi)"},
            {"98:F6:21", "小米 (Xiaomi / Redmi)"},
            {"00:15:5D", "Microsoft (Hyper-V)"},
            {"00:0C:29", "VMware 虚拟机"},
            {"00:50:56", "VMware 虚拟机"},
            {"08:00:27", "VirtualBox 虚拟机"}
        };

        public static string Lookup(string mac)
        {
            if (string.IsNullOrEmpty(mac) || mac.Length < 8) return "未知设备";
            string norm = mac.Replace("-", ":").ToUpperInvariant();
            string prefix = norm.Substring(0, 8);
            string vendor;
            if (Map.TryGetValue(prefix, out vendor)) return vendor;

            // Check Locally Administered Address (Randomized MAC on modern phones/laptops)
            char secondHex = norm[1];
            if (secondHex == '2' || secondHex == '6' || secondHex == 'A' || secondHex == 'E')
            {
                return "移动终端 (随机隐私MAC)";
            }
            return "通用网卡 (" + prefix + ")";
        }
    }

    public class NicDataset
    {
        public string Id { get { return Adapter != null ? Adapter.Id : ""; } }
        public AdapterInfo Adapter = new AdapterInfo();
        public string ActiveCidr = "";
        public uint SubnetNetUint = 0;
        public uint SubnetMaskUint = 0;
        public volatile bool ManualCidrOverride = false;
        public string GatewayMac = "";
        public string MatchedProfileId = "";
        public string CaptureEngineName = "初始化中...";

        public bool LastIsUp = true;
        public string LastIpSig = "";

        public volatile int CaptureGen = 0;
        public IntPtr PcapHandle = IntPtr.Zero;
        public Socket RawSocket = null;

        public ConcurrentDictionary<string, HostStats> Hosts = new ConcurrentDictionary<string, HostStats>(StringComparer.OrdinalIgnoreCase);
        public ConcurrentDictionary<string, GhostHostRecord> Recent24hHosts = new ConcurrentDictionary<string, GhostHostRecord>(StringComparer.OrdinalIgnoreCase);
        public ConcurrentDictionary<string, AnomalyAlert> Alerts = new ConcurrentDictionary<string, AnomalyAlert>(StringComparer.OrdinalIgnoreCase);
        public ConcurrentDictionary<string, FlowLink> ActiveLinks = new ConcurrentDictionary<string, FlowLink>(StringComparer.OrdinalIgnoreCase);
        public ConcurrentQueue<TrafficPoint> History = new ConcurrentQueue<TrafficPoint>();
        public ConcurrentQueue<HostTrendPoint> HostTrendHistory = new ConcurrentQueue<HostTrendPoint>();

        public int TrendTick = 55;
        public int SummaryTick = 0;

        public double GatewayLatencyMs = -1;
        public double GatewayLossPct = 0;
        public string UpstreamGatewayIp = "";
        public double UpstreamLatencyMs = -1;
        public double DnsLatencyMs = -1;
        public double WanLatencyMs = -1;
        public double WanLossPct = 0;

        public long TotalCapturedPackets = 0;
        public long TotalCapturedBytes = 0;
        public double CurrentTotalKBps = 0;
        public double CurrentTotalPps = 0;
        public double CurrentBcastPps = 0;

        public long WinPkts = 0;
        public long WinBytes = 0;
        public double LivePps = 0;
        public double LiveKBps = 0;
        public ConcurrentDictionary<string, string> SeenMacToIp = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public ConcurrentDictionary<string, DateTime> SeenMacLastSeen = new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        public ConcurrentDictionary<string, int> ObservedSubnets = new ConcurrentDictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        private const int MirrorDedupSize = 1024;
        private readonly ulong[] _dedupSigs = new ulong[MirrorDedupSize];
        private readonly long[] _dedupTicks = new long[MirrorDedupSize];
        private int _dedupCursor = 0;
        private readonly object _dedupLock = new object();

        public bool IsMirrorDuplicatePacket(ulong sig)
        {
            long now = Environment.TickCount & 0x7FFFFFFF;
            lock (_dedupLock)
            {
                for (int i = 0; i < MirrorDedupSize; i++)
                {
                    if (_dedupSigs[i] == sig)
                    {
                        long diff = (now - _dedupTicks[i]) & 0x7FFFFFFF;
                        if (diff < 100) return true;
                    }
                }
                _dedupSigs[_dedupCursor] = sig;
                _dedupTicks[_dedupCursor] = now;
                _dedupCursor = (_dedupCursor + 1) & (MirrorDedupSize - 1);
            }
            return false;
        }

        public bool IsInSubnet(string ip)
        {
            if (SubnetMaskUint == 0 || SubnetNetUint == 0) return false;
            uint u = MonitorEngine.IpToUint(ip);
            if (u == 0) return false;
            return (u & SubnetMaskUint) == SubnetNetUint;
        }

        public void ApplyCidr(string cidr, bool isManual)
        {
            ManualCidrOverride = isManual && !string.IsNullOrEmpty(cidr);
            ActiveCidr = !string.IsNullOrEmpty(cidr) ? cidr : (Adapter != null ? Adapter.Cidr : "");
            MonitorEngine.ParseCidr(ActiveCidr, out SubnetNetUint, out SubnetMaskUint);
        }

        public void ResetData()
        {
            Hosts.Clear();
            Recent24hHosts.Clear();
            Alerts.Clear();
            ActiveLinks.Clear();
            SeenMacToIp.Clear();
            SeenMacLastSeen.Clear();
            ObservedSubnets.Clear();
            TrafficPoint tp;
            while (History.TryDequeue(out tp)) { }
            HostTrendPoint htp;
            while (HostTrendHistory.TryDequeue(out htp)) { }
            Interlocked.Exchange(ref TotalCapturedPackets, 0);
            Interlocked.Exchange(ref TotalCapturedBytes, 0);
            Interlocked.Exchange(ref WinPkts, 0);
            Interlocked.Exchange(ref WinBytes, 0);
            CurrentTotalKBps = 0;
            CurrentTotalPps = 0;
            CurrentBcastPps = 0;
            LivePps = 0;
            LiveKBps = 0;
            GatewayMac = "";
            TrendTick = 55;
            ManualCidrOverride = false;
        }
    }

    public class MonitorEngine
    {
        public const string AppVersion = "v2.0.7";
        public string LogDirectory = "";
        private readonly object _logLock = new object();
        private readonly object _notesLock = new object();
        private readonly object _profilesLock = new object();
        public ConcurrentDictionary<string, DeviceNote> DeviceNotes = new ConcurrentDictionary<string, DeviceNote>(StringComparer.OrdinalIgnoreCase);
        public ConcurrentDictionary<string, NetworkProfile> NetworkProfiles = new ConcurrentDictionary<string, NetworkProfile>(StringComparer.OrdinalIgnoreCase);
        private volatile bool _profilesDirty = false;
        public ConcurrentDictionary<string, string> MacToObservedHostname = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, DateTime> _lastAlertLogTime = new ConcurrentDictionary<string, DateTime>();

        private string ResolveLogDirectory()
        {
            try
            {
                string docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
                // When running as Windows Scheduled Task under SYSTEM, MyDocuments points to systemprofile; locate real user's Documents folder
                if (string.IsNullOrEmpty(docs) || docs.IndexOf("systemprofile", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    string usersRoot = @"C:\Users";
                    if (Directory.Exists(usersRoot))
                    {
                        foreach (var dir in Directory.GetDirectories(usersRoot))
                        {
                            string name = Path.GetFileName(dir);
                            if (string.Equals(name, "Public", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(name, "Default", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(name, "Default User", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(name, "All Users", StringComparison.OrdinalIgnoreCase)) continue;
                            string cand = Path.Combine(dir, "Documents");
                            if (Directory.Exists(cand))
                            {
                                docs = cand;
                                break;
                            }
                        }
                    }
                }
                if (string.IsNullOrEmpty(docs))
                {
                    docs = AppDomain.CurrentDomain.BaseDirectory;
                }
                string logDir = Path.Combine(docs, "LanGuardianLogs");
                Directory.CreateDirectory(logDir);
                return logDir;
            }
            catch
            {
                string fallback = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "LanGuardianLogs");
                try { Directory.CreateDirectory(fallback); } catch { }
                return fallback;
            }
        }

        public void WriteLog(string level, string message)
        {
            try
            {
                if (string.IsNullOrEmpty(LogDirectory)) LogDirectory = ResolveLogDirectory();
                string fileName = "LanGuardian_" + DateTime.Now.ToString("yyyy-MM-dd") + ".log";
                string fullPath = Path.Combine(LogDirectory, fileName);
                string line = string.Format("[{0}] [{1}] {2}{3}",
                    DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                    level,
                    message,
                    Environment.NewLine);
                lock (_logLock)
                {
                    if (!File.Exists(fullPath))
                    {
                        File.WriteAllText(fullPath, "\uFEFF# LanGuardian 局域网实时监控日志 (" + DateTime.Now.ToString("yyyy-MM-dd") + ") - " + AppVersion + Environment.NewLine, Encoding.UTF8);
                    }
                    File.AppendAllText(fullPath, line, Encoding.UTF8);
                }
            }
            catch { }
        }

        public List<string> ListLogDates()
        {
            var dates = new List<string>();
            try
            {
                if (string.IsNullOrEmpty(LogDirectory)) LogDirectory = ResolveLogDirectory();
                if (Directory.Exists(LogDirectory))
                {
                    foreach (var f in Directory.GetFiles(LogDirectory, "LanGuardian_*.log"))
                    {
                        string fn = Path.GetFileNameWithoutExtension(f);
                        if (fn.Length > 12) dates.Add(fn.Substring(12));
                    }
                }
                dates.Sort((a, b) => string.Compare(b, a, StringComparison.Ordinal));
            }
            catch { }
            return dates;
        }

        public string ReadLogByDate(string dateStr, int maxLines = 400)
        {
            try
            {
                if (string.IsNullOrEmpty(dateStr) || dateStr.IndexOfAny(new[] { '/', '\\', '.' }) >= 0) return "";
                if (string.IsNullOrEmpty(LogDirectory)) LogDirectory = ResolveLogDirectory();
                string fullPath = Path.Combine(LogDirectory, "LanGuardian_" + dateStr + ".log");
                if (!File.Exists(fullPath)) return "";
                string[] all;
                lock (_logLock) { all = File.ReadAllLines(fullPath, Encoding.UTF8); }
                if (maxLines > 0 && all.Length > maxLines)
                {
                    return string.Join("\n", all.Skip(all.Length - maxLines));
                }
                return string.Join("\n", all);
            }
            catch { return ""; }
        }
        public List<AdapterInfo> Adapters = new List<AdapterInfo>();
        public ConcurrentDictionary<string, NicDataset> Datasets = new ConcurrentDictionary<string, NicDataset>(StringComparer.OrdinalIgnoreCase);
        public string ActiveAdapterId = "";
        public bool IsSinglePhysicalNic = false;
        private readonly NicDataset _fallbackDataset = new NicDataset();

        public NicDataset ActiveDataset
        {
            get
            {
                NicDataset ds;
                if (!string.IsNullOrEmpty(ActiveAdapterId) && Datasets.TryGetValue(ActiveAdapterId, out ds)) return ds;
                var first = Datasets.Values.FirstOrDefault();
                return first ?? _fallbackDataset;
            }
        }

        // Delegating properties to the currently viewed NIC dataset (instant view switching, zero cross-contamination)
        public AdapterInfo ActiveAdapter { get { return ActiveDataset.Adapter; } }
        public string ActiveCidr { get { return ActiveDataset.ActiveCidr; } }
        public uint SubnetNetUint { get { return ActiveDataset.SubnetNetUint; } }
        public uint SubnetMaskUint { get { return ActiveDataset.SubnetMaskUint; } }
        public string CaptureEngineName { get { return ActiveDataset.CaptureEngineName; } }
        public ConcurrentDictionary<string, HostStats> Hosts { get { return ActiveDataset.Hosts; } }
        public ConcurrentDictionary<string, GhostHostRecord> Recent24hHosts { get { return ActiveDataset.Recent24hHosts; } }
        public ConcurrentDictionary<string, AnomalyAlert> Alerts { get { return ActiveDataset.Alerts; } }
        public ConcurrentDictionary<string, FlowLink> ActiveLinks { get { return ActiveDataset.ActiveLinks; } }
        public ConcurrentQueue<TrafficPoint> History { get { return ActiveDataset.History; } }
        public ConcurrentQueue<HostTrendPoint> HostTrendHistory { get { return ActiveDataset.HostTrendHistory; } }
        public double GatewayLatencyMs { get { return ActiveDataset.GatewayLatencyMs; } }
        public double GatewayLossPct { get { return ActiveDataset.GatewayLossPct; } }
        public string UpstreamGatewayIp { get { return ActiveDataset.UpstreamGatewayIp; } }
        public double UpstreamLatencyMs { get { return ActiveDataset.UpstreamLatencyMs; } }
        public double DnsLatencyMs { get { return ActiveDataset.DnsLatencyMs; } }
        public double WanLatencyMs { get { return ActiveDataset.WanLatencyMs; } }
        public double WanLossPct { get { return ActiveDataset.WanLossPct; } }
        public long TotalCapturedPackets { get { return ActiveDataset.TotalCapturedPackets; } }
        public long TotalCapturedBytes { get { return ActiveDataset.TotalCapturedBytes; } }
        public double CurrentTotalKBps { get { return ActiveDataset.CurrentTotalKBps; } }
        public double CurrentTotalPps { get { return ActiveDataset.CurrentTotalPps; } }
        public double CurrentBcastPps { get { return ActiveDataset.CurrentBcastPps; } }
        public string GatewayMac { get { return ActiveDataset.GatewayMac; } }

        public List<string> IgnoredLocalSubnets = new List<string>();
        public HashSet<string> LocalHostIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> LocalHostMacs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public volatile bool IsolateCrossWireCheck = false;
        public long CrossWireSyncHits = 0;
        public List<string> CrossWireSharedMacs = new List<string>();
        public bool DualNicSameSegment = true;
        private readonly ConcurrentDictionary<ulong, Tuple<string, long>> _crossBcastWindow = new ConcurrentDictionary<ulong, Tuple<string, long>>();
        public bool NpcapAvailable = false;
        public volatile bool IsPaused = false;

        private volatile bool _running = false;
        private string _preferredAdapterHint = "";

        private static string GetConfigPath()
        {
            try
            {
                return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "LanGuardian.cfg");
            }
            catch { return "LanGuardian.cfg"; }
        }

        public static string LoadSavedAdapterPreference()
        {
            try
            {
                string p = GetConfigPath();
                if (File.Exists(p))
                {
                    foreach (string line in File.ReadAllLines(p))
                    {
                        if (line.StartsWith("adapter=", StringComparison.OrdinalIgnoreCase))
                            return line.Substring(8).Trim();
                    }
                }
            }
            catch { }
            return "";
        }

        public static void SaveAdapterPreference(string adapterId)
        {
            try
            {
                if (!string.IsNullOrEmpty(adapterId))
                {
                    File.WriteAllText(GetConfigPath(), "adapter=" + adapterId + Environment.NewLine, Encoding.UTF8);
                }
            }
            catch { }
        }

        public void Start(string preferredIpOrAdapter)
        {
            LogDirectory = ResolveLogDirectory();
            LoadDeviceNotes();
            LoadNetworkProfiles();
            if (string.IsNullOrEmpty(preferredIpOrAdapter))
            {
                preferredIpOrAdapter = LoadSavedAdapterPreference();
            }
            _preferredAdapterHint = preferredIpOrAdapter ?? "";
            DetectNpcap();
            RefreshAdapters();
            SelectBestAdapter(_preferredAdapterHint);
            WriteLog("INFO", string.Format("LanGuardian {0} 启动成功 | 日志目录: {1} | 活动网卡: {2} ({3}) | 网段: {4}",
                AppVersion, LogDirectory, ActiveAdapter.Name, ActiveAdapter.Ip, ActiveCidr));

            _running = true;
            Task.Run(() => TickerLoop());
            Task.Run(() => HealthAndDiscoveryLoop());
            RestartPacketCapture();
        }

        private void DetectNpcap()
        {
            try
            {
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                {
                    string npcapDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Npcap");
                    if (Directory.Exists(npcapDir))
                    {
                        NativeWin.SetDllDirectory(npcapDir);
                    }
                    IntPtr h = NativeWin.LoadLibrary("wpcap.dll");
                    if (h != IntPtr.Zero)
                    {
                        NpcapAvailable = true;
                    }
                }
            }
            catch
            {
                NpcapAvailable = false;
            }
        }

        public static bool IsVirtualAdapter(string name, string desc)
        {
            string s = ((name ?? "") + " " + (desc ?? "")).ToLowerInvariant();
            string[] kw = new[] {
                "zerotier", "tailscale", "wireguard", "wintun", "tap-windows", "tap-", "openvpn",
                "hyper-v", "vethernet", "vmware", "virtualbox", "virtual", "wan miniport",
                "bluetooth", "loopback", "radmin", "hamachi", "anyconnect", "sangfor", "vpn", "teredo", "isatap"
            };
            foreach (var k in kw)
            {
                if (s.Contains(k)) return true;
            }
            return false;
        }

        public void RefreshAdapters()
        {
            var list = new List<AdapterInfo>();
            var ignoredSubs = new List<string>();
            var localIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var localMacs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var pcapMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var pcapEntries = new List<Tuple<string, string, string>>();

            if (NpcapAvailable)
            {
                try
                {
                    IntPtr alldevs = IntPtr.Zero;
                    var err = new StringBuilder(256);
                    if (NativeWin.pcap_findalldevs(ref alldevs, err) == 0 && alldevs != IntPtr.Zero)
                    {
                        IntPtr cur = alldevs;
                        while (cur != IntPtr.Zero)
                        {
                            var pif = Marshal.PtrToStructure<NativeWin.pcap_if>(cur);
                            string name = pif.name != IntPtr.Zero ? Marshal.PtrToStringAnsi(pif.name) : "";
                            string desc = pif.description != IntPtr.Zero ? Marshal.PtrToStringAnsi(pif.description) : "";
                            if (!string.IsNullOrEmpty(name))
                            {
                                // Extract GUID {xxxx-...}
                                int brace = name.IndexOf('{');
                                if (brace >= 0)
                                {
                                    string guid = name.Substring(brace);
                                    pcapMap[guid] = name;
                                    pcapEntries.Add(Tuple.Create(guid, name, desc));
                                }
                            }
                            cur = pif.next;
                        }
                        NativeWin.pcap_freealldevs(alldevs);
                    }
                }
                catch { }
            }

            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;

                var ipProps = ni.GetIPProperties();
                var ipv4 = ipProps.UnicastAddresses
                    .FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(u.Address));

                string ipStr = ipv4 != null ? ipv4.Address.ToString() : "";
                string maskStr = (ipv4 != null && ipv4.IPv4Mask != null) ? ipv4.IPv4Mask.ToString() : "255.255.255.0";
                string cidr = (!string.IsNullOrEmpty(ipStr) && !ipStr.StartsWith("169.254.")) ? ComputeCidr(ipStr, maskStr) : "";

                // Strictly isolate virtual VPN / ZeroTier / Hyper-V adapters so they never affect LAN monitoring
                if (IsVirtualAdapter(ni.Name, ni.Description))
                {
                    if (!string.IsNullOrEmpty(cidr)) ignoredSubs.Add(cidr);
                    if (!string.IsNullOrEmpty(ipStr)) localIps.Add(ipStr);
                    continue;
                }

                bool isUp = ni.OperationalStatus == OperationalStatus.Up;
                bool isPhysicalEth = (ni.NetworkInterfaceType == NetworkInterfaceType.Ethernet ||
                                      ni.NetworkInterfaceType == NetworkInterfaceType.GigabitEthernet ||
                                      ni.NetworkInterfaceType == NetworkInterfaceType.FastEthernetT);

                if (!isUp && string.IsNullOrEmpty(ipStr) && !isPhysicalEth) continue;

                var gw = ipProps.GatewayAddresses
                    .FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork && g.Address.ToString() != "0.0.0.0");
                var dns = ipProps.DnsAddresses
                    .FirstOrDefault(d => d.AddressFamily == AddressFamily.InterNetwork);

                string gwStr = gw != null ? gw.Address.ToString() : "";
                string mac = FormatMac(ni.GetPhysicalAddress().GetAddressBytes());
                if (!string.IsNullOrEmpty(ipStr)) localIps.Add(ipStr);
                if (IsValidUnicastMac(mac)) localMacs.Add(mac);

                string pcapDev = "";
                if (!string.IsNullOrEmpty(ni.Id) && pcapMap.ContainsKey(ni.Id))
                {
                    pcapDev = pcapMap[ni.Id];
                }

                bool isMirrorCand = isPhysicalEth && string.IsNullOrEmpty(gwStr);

                list.Add(new AdapterInfo
                {
                    Id = ni.Id,
                    Name = ni.Name,
                    Description = ni.Description,
                    Mac = mac,
                    Ip = ipStr,
                    Mask = maskStr,
                    Cidr = cidr,
                    Gateway = gwStr,
                    Dns = dns != null ? dns.ToString() : "223.5.5.5",
                    SpeedMbps = ni.Speed > 0 ? ni.Speed / 1000000 : 1000,
                    PcapDeviceName = pcapDev,
                    IsUp = isUp,
                    IsMirrorCandidate = isMirrorCand
                });
            }

            // Also include pure L2 Npcap adapters (e.g. mirror NICs with IPv4/IPv6 disabled so .NET NetworkInterface hides them)
            foreach (var pe in pcapEntries)
            {
                string guid = pe.Item1;
                string pcapName = pe.Item2;
                string pcapDesc = pe.Item3 ?? "";
                if (list.Any(a => string.Equals(a.Id, guid, StringComparison.OrdinalIgnoreCase))) continue;
                if (IsVirtualAdapter(pcapName, pcapDesc)) continue;

                string friendlyName = !string.IsNullOrEmpty(pcapDesc) ? ("镜像口: " + pcapDesc) : "纯二层镜像网卡";

                list.Add(new AdapterInfo
                {
                    Id = guid,
                    Name = friendlyName,
                    Description = pcapDesc,
                    Mac = "",
                    Ip = "",
                    Mask = "255.255.255.0",
                    Cidr = "",
                    Gateway = "",
                    Dns = "223.5.5.5",
                    SpeedMbps = 1000,
                    PcapDeviceName = pcapName,
                    IsUp = true,
                    IsMirrorCandidate = true
                });
            }

            // Single-NIC protection: if machine only has 1 physical NIC, it must NOT be treated as an IP-less mirror NIC
            IsSinglePhysicalNic = (list.Count <= 1);
            if (IsSinglePhysicalNic)
            {
                foreach (var a in list)
                {
                    a.IsMirrorCandidate = false;
                }
            }
            else
            {
                // Multi-NIC: give IP-less mirror NIC an initial fallback CIDR hint (never inherit primary's Gateway so separate L2 segments stay pure)
                var primary = list.FirstOrDefault(a => !string.IsNullOrEmpty(a.Gateway) && !string.IsNullOrEmpty(a.Cidr));
                if (primary != null)
                {
                    foreach (var a in list)
                    {
                        if (string.IsNullOrEmpty(a.Cidr)) a.Cidr = primary.Cidr;
                    }
                }
            }

            IgnoredLocalSubnets = ignoredSubs;
            LocalHostIps = localIps;
            LocalHostMacs = localMacs;
            Adapters = list;
            SyncDatasetsWithAdapters();
        }

        private void SyncDatasetsWithAdapters()
        {
            foreach (var a in Adapters)
            {
                NicDataset ds;
                if (!Datasets.TryGetValue(a.Id, out ds))
                {
                    ds = new NicDataset
                    {
                        Adapter = a,
                        LastIsUp = a.IsUp,
                        LastIpSig = (a.Ip ?? "") + "|" + (a.Cidr ?? "")
                    };
                    ds.ApplyCidr(a.Cidr, false);
                    Datasets[a.Id] = ds;
                    SeedDatasetLocalAndGateway(ds);
                }
                else
                {
                    // Preserve auto-calibrated CIDR & Gateway on IP-less mirror NICs
                    bool keepCalibrated = string.IsNullOrEmpty(a.Ip) && !string.IsNullOrEmpty(ds.ActiveCidr);
                    string savedGw = ds.Adapter != null ? ds.Adapter.Gateway : "";
                    ds.Adapter = a;
                    if (keepCalibrated)
                    {
                        ds.Adapter.Cidr = ds.ActiveCidr;
                        if (!string.IsNullOrEmpty(savedGw) && ds.IsInSubnet(savedGw))
                        {
                            ds.Adapter.Gateway = savedGw;
                        }
                    }
                    else if (!ds.ManualCidrOverride && !string.IsNullOrEmpty(a.Cidr))
                    {
                        ds.ApplyCidr(a.Cidr, false);
                    }
                }
            }
        }

        private void SeedDatasetLocalAndGateway(NicDataset ds)
        {
            if (ds == null || ds.Adapter == null) return;
            if (!string.IsNullOrEmpty(ds.Adapter.Ip))
            {
                var self = GetOrAddHost(ds, ds.Adapter.Ip, ds.Adapter.Mac);
                self.Hostname = Dns.GetHostName() + " (本机)";
                if (!string.IsNullOrEmpty(ds.Adapter.Gateway) && ds.IsInSubnet(ds.Adapter.Gateway))
                {
                    var gw = GetOrAddHost(ds, ds.Adapter.Gateway, "");
                    gw.IsGateway = true;
                    if (string.IsNullOrEmpty(gw.Hostname)) gw.Hostname = "默认网关 / 路由器";
                }
            }
        }

        public void SelectBestAdapter(string preferred)
        {
            AdapterInfo chosen = null;
            if (!string.IsNullOrEmpty(preferred))
            {
                chosen = Adapters.FirstOrDefault(a =>
                    string.Equals(a.Id, preferred, StringComparison.OrdinalIgnoreCase) ||
                    (!string.IsNullOrEmpty(a.Ip) && string.Equals(a.Ip, preferred, StringComparison.OrdinalIgnoreCase)) ||
                    a.Name.IndexOf(preferred, StringComparison.OrdinalIgnoreCase) >= 0);
            }
            if (chosen == null && NpcapAvailable && !IsSinglePhysicalNic)
            {
                // Auto-select connected L2 mirror NIC if present alongside a primary uplink NIC
                chosen = Adapters.FirstOrDefault(a =>
                    a.IsMirrorCandidate && a.IsUp &&
                    !string.IsNullOrEmpty(a.PcapDeviceName));
            }
            if (chosen == null)
            {
                // Prefer physical adapter with a valid IPv4 gateway and non-APIPA IP
                chosen = Adapters
                    .OrderByDescending(a => !string.IsNullOrEmpty(a.Gateway))
                    .ThenByDescending(a => !string.IsNullOrEmpty(a.Ip) && !a.Ip.StartsWith("169.254."))
                    .FirstOrDefault();
            }
            if (chosen != null)
            {
                SetActiveAdapter(chosen, chosen.Cidr, false);
            }
        }

        public void SetActiveAdapter(AdapterInfo adapter, string overrideCidr, bool isManualOverride = false)
        {
            if (adapter == null) return;
            ActiveAdapterId = adapter.Id;
            NicDataset ds;
            if (!Datasets.TryGetValue(adapter.Id, out ds))
            {
                ds = new NicDataset
                {
                    Adapter = adapter,
                    LastIsUp = adapter.IsUp,
                    LastIpSig = (adapter.Ip ?? "") + "|" + (adapter.Cidr ?? "")
                };
                ds.ApplyCidr(overrideCidr, isManualOverride);
                Datasets[adapter.Id] = ds;
                SeedDatasetLocalAndGateway(ds);
            }
            else if (isManualOverride && !string.IsNullOrEmpty(overrideCidr))
            {
                ds.ApplyCidr(overrideCidr, true);
                ds.Adapter.Cidr = ds.ActiveCidr;
                foreach (var hh in ds.Hosts.Values)
                {
                    hh.IsLocalSubnet = ds.IsInSubnet(hh.Ip);
                    if (hh.IsLocalSubnet)
                    {
                        AnomalyAlert _rm;
                        ds.Alerts.TryRemove("CROSS_SUBNET_" + hh.Ip, out _rm);
                    }
                }
                WriteLog("INFO", string.Format("网卡 [{0}] 手动指定目标网段为 {1}", ds.Adapter.Name, ds.ActiveCidr));
            }
        }

        public void TogglePause(bool? forceState = null)
        {
            bool next = forceState.HasValue ? forceState.Value : !IsPaused;
            IsPaused = next;
            if (IsPaused)
            {
                foreach (var ds in Datasets.Values)
                {
                    StopCaptureForDataset(ds);
                    ds.CaptureEngineName = "⏸️ 监控已暂停 (点击顶部【恢复】可随时继续抓包)";
                }
            }
            else
            {
                RestartPacketCapture();
            }
        }

        public void ResetDataset(NicDataset ds, string reason, bool restartCapture = true)
        {
            if (ds == null) return;
            RecordNetworkProfileSnapshot(ds, true);
            bool preserveLearnedL2 = !restartCapture && string.IsNullOrEmpty(ds.Adapter.Ip) &&
                !string.IsNullOrEmpty(ds.ActiveCidr) && !string.IsNullOrEmpty(ds.GatewayMac);
            string prevCidr = ds.ActiveCidr;
            string prevGwIp = ds.Adapter.Gateway;
            string prevGwMac = ds.GatewayMac;
            string prevProfileId = ds.MatchedProfileId;

            WriteLog("INFO", string.Format("重置网卡 [{0}] 独立数据集 ({1})（按天日志文件与网络档案完整保留）", ds.Adapter.Name, reason));
            ds.ResetData();
            if (!string.IsNullOrEmpty(ds.Adapter.Ip))
            {
                ds.ApplyCidr(ds.Adapter.Cidr, false);
                SeedDatasetLocalAndGateway(ds);
                ApplyKnownNetworkProfileIfMatched(ds, false);
            }
            else if (preserveLearnedL2)
            {
                ds.Adapter.Cidr = prevCidr;
                ds.Adapter.Gateway = prevGwIp;
                ds.GatewayMac = prevGwMac;
                ds.MatchedProfileId = prevProfileId;
                ds.ApplyCidr(prevCidr, false);
                WriteLog("INFO", string.Format("纯二层网卡 [{0}] 手动重置已保留已知网关档案 {1} ({2})，避免网关 MAC 误报",
                    ds.Adapter.Name, prevGwIp, prevGwMac));
            }
            else
            {
                ds.Adapter.Gateway = "";
                ds.Adapter.Cidr = "";
                ds.MatchedProfileId = "";
                ds.ApplyCidr("", false);
            }
            if (restartCapture && !IsPaused && ds.Adapter.IsUp)
            {
                StartCaptureForDataset(ds);
            }
        }

        public void ResetAllStats(bool allNics = false)
        {
            if (allNics)
            {
                WriteLog("INFO", "用户执行【全部重置】（清空所有物理网卡独立数据集，按天日志文件与网络档案完整保留）");
                var savedL2 = new Dictionary<string, Tuple<string, string, string, string>>(StringComparer.OrdinalIgnoreCase);
                foreach (var ds in Datasets.Values)
                {
                    RecordNetworkProfileSnapshot(ds, false);
                    if (string.IsNullOrEmpty(ds.Adapter.Ip) && !string.IsNullOrEmpty(ds.ActiveCidr) && !string.IsNullOrEmpty(ds.GatewayMac))
                    {
                        savedL2[ds.Id] = Tuple.Create(ds.ActiveCidr, ds.Adapter.Gateway, ds.GatewayMac, ds.MatchedProfileId);
                    }
                }
                if (_profilesDirty) SaveNetworkProfilesToDisk();
                _crossBcastWindow.Clear();
                CrossWireSyncHits = 0;
                CrossWireSharedMacs = new List<string>();
                RefreshAdapters();
                foreach (var ds in Datasets.Values)
                {
                    ds.ResetData();
                    Tuple<string, string, string, string> l2Memo;
                    if (!string.IsNullOrEmpty(ds.Adapter.Ip))
                    {
                        ds.ApplyCidr(ds.Adapter.Cidr, false);
                        SeedDatasetLocalAndGateway(ds);
                        ApplyKnownNetworkProfileIfMatched(ds, false);
                    }
                    else if (savedL2.TryGetValue(ds.Id, out l2Memo))
                    {
                        ds.Adapter.Cidr = l2Memo.Item1;
                        ds.Adapter.Gateway = l2Memo.Item2;
                        ds.GatewayMac = l2Memo.Item3;
                        ds.MatchedProfileId = l2Memo.Item4;
                        ds.ApplyCidr(l2Memo.Item1, false);
                    }
                    else
                    {
                        ds.Adapter.Gateway = "";
                        ds.Adapter.Cidr = "";
                        ds.MatchedProfileId = "";
                        ds.ApplyCidr("", false);
                    }
                }
                RestartPacketCapture();
            }
            else
            {
                ResetDataset(ActiveDataset, "用户手动重置当前网卡", false);
            }
        }

        private void StopCaptureForDataset(NicDataset ds)
        {
            if (ds == null) return;
            Interlocked.Increment(ref ds.CaptureGen);
            try
            {
                if (ds.PcapHandle != IntPtr.Zero)
                {
                    NativeWin.pcap_close(ds.PcapHandle);
                    ds.PcapHandle = IntPtr.Zero;
                }
            }
            catch { }
            try
            {
                if (ds.RawSocket != null)
                {
                    ds.RawSocket.Close();
                    ds.RawSocket = null;
                }
            }
            catch { }
        }

        private void StartCaptureForDataset(NicDataset ds)
        {
            if (ds == null || IsPaused) return;
            StopCaptureForDataset(ds);
            if (!ds.Adapter.IsUp)
            {
                ds.CaptureEngineName = "🔌 网线未连接 (插入网线后将自动重置并开始识别)";
                return;
            }
            int gen = Interlocked.Increment(ref ds.CaptureGen);
            Task.Run(() => CaptureWorker(ds, gen));
        }

        public void RestartPacketCapture()
        {
            if (IsPaused) return;
            _crossBcastWindow.Clear();
            CrossWireSyncHits = 0;
            CrossWireSharedMacs = new List<string>();
            foreach (var ds in Datasets.Values)
            {
                StartCaptureForDataset(ds);
            }
        }

        private void InspectFrameForDualNic(NicDataset ds, byte[] buf, int capLen, int wireLen)
        {
            if (capLen < 14 || ds == null) return;
            Interlocked.Increment(ref ds.WinPkts);
            Interlocked.Add(ref ds.WinBytes, wireLen);

            string srcMac = FormatMac(buf, 6);
            bool isBcast = (buf[0] & 0x01) != 0;
            int offset = 12;
            ushort etherType = (ushort)((buf[offset] << 8) | buf[offset + 1]);
            offset += 2;
            if (etherType == 0x8100 && capLen >= 18)
            {
                etherType = (ushort)((buf[offset + 2] << 8) | buf[offset + 3]);
                offset += 4;
            }

            string srcIp = "";
            ulong bcastSig = 0;
            if (etherType == 0x0806 && capLen >= offset + 28) // ARP
            {
                srcIp = string.Format("{0}.{1}.{2}.{3}", buf[offset + 14], buf[offset + 15], buf[offset + 16], buf[offset + 17]);
                uint sU = ((uint)buf[offset + 14] << 24) | ((uint)buf[offset + 15] << 16) | ((uint)buf[offset + 16] << 8) | buf[offset + 17];
                uint tU = ((uint)buf[offset + 24] << 24) | ((uint)buf[offset + 25] << 16) | ((uint)buf[offset + 26] << 8) | buf[offset + 27];
                bcastSig = ((ulong)sU << 32) ^ tU ^ 0x08060000UL;
            }
            else if (etherType == 0x0800 && capLen >= offset + 20) // IPv4
            {
                srcIp = string.Format("{0}.{1}.{2}.{3}", buf[offset + 12], buf[offset + 13], buf[offset + 14], buf[offset + 15]);
                ushort ipId = (ushort)((buf[offset + 4] << 8) | buf[offset + 5]);
                uint sU = ((uint)buf[offset + 12] << 24) | ((uint)buf[offset + 13] << 16) | ((uint)buf[offset + 14] << 8) | buf[offset + 15];
                uint dU = ((uint)buf[offset + 16] << 24) | ((uint)buf[offset + 17] << 16) | ((uint)buf[offset + 18] << 8) | buf[offset + 19];
                if (isBcast) bcastSig = ((ulong)sU << 32) ^ dU ^ ((ulong)ipId << 16) ^ (ulong)wireLen;
            }

            if (IsValidUnicastMac(srcMac) && !LocalHostMacs.Contains(srcMac))
            {
                if (!string.IsNullOrEmpty(srcIp) && srcIp != "0.0.0.0" && IsPrivateOrLocalIp(srcIp))
                {
                    if (ds.SeenMacToIp.Count < 512 || ds.SeenMacToIp.ContainsKey(srcMac))
                    {
                        ds.SeenMacToIp[srcMac] = srcIp;
                        ds.SeenMacLastSeen[srcMac] = DateTime.Now;
                    }
                    string sub24 = srcIp.Substring(0, srcIp.LastIndexOf('.')) + ".0/24";
                    ds.ObservedSubnets.AddOrUpdate(sub24, 1, (k, v) => v + 1);
                }
                else if (ds.SeenMacToIp.Count < 512 && !ds.SeenMacToIp.ContainsKey(srcMac))
                {
                    ds.SeenMacToIp[srcMac] = "";
                    ds.SeenMacLastSeen[srcMac] = DateTime.Now;
                }
                else if (ds.SeenMacToIp.ContainsKey(srcMac))
                {
                    ds.SeenMacLastSeen[srcMac] = DateTime.Now;
                }
            }

            // Cross-wire broadcast frame collision detection (same broadcast/ARP frame seen on 2 physical NICs within 200ms)
            if (isBcast && bcastSig != 0 && IsValidUnicastMac(srcMac) && !LocalHostMacs.Contains(srcMac))
            {
                long now = Environment.TickCount & 0x7FFFFFFF;
                Tuple<string, long> prev;
                if (_crossBcastWindow.TryGetValue(bcastSig, out prev))
                {
                    if (!string.Equals(prev.Item1, ds.Id, StringComparison.OrdinalIgnoreCase))
                    {
                        long dt = (now - prev.Item2) & 0x7FFFFFFF;
                        if (dt < 200)
                        {
                            Interlocked.Increment(ref CrossWireSyncHits);
                        }
                    }
                }
                if (_crossBcastWindow.Count > 2048) _crossBcastWindow.Clear();
                _crossBcastWindow[bcastSig] = Tuple.Create(ds.Id, now);
            }
        }

        private void CaptureWorker(NicDataset ds, int gen)
        {
            if (ds == null || ds.Adapter == null) return;
            // 1. Try Npcap Layer-2 Promiscuous Mode first if available
            if (NpcapAvailable && !string.IsNullOrEmpty(ds.Adapter.PcapDeviceName))
            {
                try
                {
                    var err = new StringBuilder(256);
                    IntPtr handle = NativeWin.pcap_open_live(ds.Adapter.PcapDeviceName, 65536, 1, 100, err);
                    if (handle != IntPtr.Zero)
                    {
                        ds.PcapHandle = handle;
                        int dlt = NativeWin.pcap_datalink(handle);
                        ds.CaptureEngineName = "Npcap 二层混杂抓包引擎 (独立数据集 · 镜像流量支持)";
                        byte[] buf = new byte[65536];

                        while (_running && gen == ds.CaptureGen)
                        {
                            IntPtr hdrPtr = IntPtr.Zero;
                            IntPtr dataPtr = IntPtr.Zero;
                            int res = NativeWin.pcap_next_ex(handle, ref hdrPtr, ref dataPtr);
                            if (res == 1 && hdrPtr != IntPtr.Zero && dataPtr != IntPtr.Zero)
                            {
                                var hdr = Marshal.PtrToStructure<NativeWin.pcap_pkthdr>(hdrPtr);
                                int capLen = (int)Math.Min(hdr.caplen, 65536u);
                                if (capLen >= 14)
                                {
                                    Marshal.Copy(dataPtr, buf, 0, capLen);
                                    if (dlt == 1) // DLT_EN10MB (Ethernet)
                                    {
                                        ProcessEthernetFrame(ds, buf, capLen, (int)hdr.len);
                                    }
                                }
                            }
                        }
                        return;
                    }
                }
                catch { }
            }

            // 2. Fallback to Windows Native Raw Socket Promiscuous Mode (SIO_RCVALL)
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows) && !string.IsNullOrEmpty(ds.Adapter.Ip))
            {
                try
                {
                    var sock = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
                    sock.Bind(new IPEndPoint(IPAddress.Parse(ds.Adapter.Ip), 0));
                    sock.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.HeaderIncluded, true);
                    byte[] inValue = new byte[] { 1, 0, 0, 0 }; // RCVALL_ON
                    byte[] outValue = new byte[4];
                    sock.IOControl(IOControlCode.ReceiveAll, inValue, outValue);
                    ds.RawSocket = sock;
                    ds.CaptureEngineName = "Windows 原生 RawSocket 混杂抓包引擎 (SIO_RCVALL + ARP表监控)";

                    byte[] buf = new byte[65536];
                    while (_running && gen == ds.CaptureGen)
                    {
                        int n = sock.Receive(buf);
                        if (n >= 20)
                        {
                            Interlocked.Increment(ref ds.WinPkts);
                            Interlocked.Add(ref ds.WinBytes, n);
                            ProcessIpv4Packet(ds, buf, 0, n, n, "", "", false);
                        }
                    }
                    return;
                }
                catch (Exception ex)
                {
                    ds.CaptureEngineName = "主动探测 + 系统ARP/流量表模式 (提示: 以管理员身份运行或安装Npcap可启用底层抓包: " + ex.Message + ")";
                }
            }
            else
            {
                ds.CaptureEngineName = IsSinglePhysicalNic && string.IsNullOrEmpty(ds.Adapter.Ip)
                    ? "⚠️ 单网卡无 IP（仅本机可查看，请恢复 IPv4 地址）"
                    : "主动局域网探测 + 系统ARP表监控模式 (未检测到管理员RawSocket或Npcap)";
            }
        }

        private void ProcessEthernetFrame(NicDataset ds, byte[] buf, int capLen, int wireLen)
        {
            if (capLen < 14 || ds == null) return;
            InspectFrameForDualNic(ds, buf, capLen, wireLen);
            string dstMac = FormatMac(buf, 0);
            string srcMac = FormatMac(buf, 6);
            bool isBcast = (buf[0] & 0x01) != 0; // Broadcast or Multicast bit

            int offset = 12;
            ushort etherType = (ushort)((buf[offset] << 8) | buf[offset + 1]);
            offset += 2;

            // Handle 802.1Q VLAN tag
            if (etherType == 0x8100 && capLen >= offset + 4)
            {
                etherType = (ushort)((buf[offset + 2] << 8) | buf[offset + 3]);
                offset += 4;
            }

            if (etherType == 0x0806) // ARP
            {
                ProcessArpPacket(ds, buf, offset, capLen - offset, srcMac, dstMac, wireLen);
            }
            else if (etherType == 0x0800) // IPv4
            {
                ProcessIpv4Packet(ds, buf, offset, capLen - offset, wireLen, srcMac, dstMac, isBcast);
            }
        }

        private void ProcessArpPacket(NicDataset ds, byte[] buf, int offset, int len, string ethSrcMac, string ethDstMac, int wireLen)
        {
            if (len < 28 || ds == null) return;
            ushort op = (ushort)((buf[offset + 6] << 8) | buf[offset + 7]);
            string senderMac = FormatMac(buf, offset + 8);
            string senderIp = string.Format("{0}.{1}.{2}.{3}", buf[offset + 14], buf[offset + 15], buf[offset + 16], buf[offset + 17]);
            string targetIp = string.Format("{0}.{1}.{2}.{3}", buf[offset + 24], buf[offset + 25], buf[offset + 26], buf[offset + 27]);

            Interlocked.Increment(ref ds.TotalCapturedPackets);
            Interlocked.Add(ref ds.TotalCapturedBytes, wireLen);

            if (senderIp != "0.0.0.0")
            {
                var host = GetOrAddHost(ds, senderIp, senderMac);
                Interlocked.Increment(ref host.TotalTxPkts);
                Interlocked.Add(ref host.TotalTxBytes, wireLen);
                Interlocked.Increment(ref host.WinTxPkts);
                Interlocked.Add(ref host.WinTxBytes, wireLen);
                Interlocked.Increment(ref host.BroadcastPkts);
                Interlocked.Increment(ref host.WinBcastPkts);

                if (op == 1) // ARP Request
                {
                    Interlocked.Increment(ref host.ArpReqPkts);
                    Interlocked.Increment(ref host.WinArpReqPkts);
                    host.AddActivity("ARP请求 -> " + targetIp);
                }
                else if (op == 2) // ARP Reply
                {
                    Interlocked.Increment(ref host.ArpReplyPkts);
                }
            }
        }

        private void ProcessIpv4Packet(NicDataset ds, byte[] buf, int offset, int len, int wireLen, string srcMac, string dstMac, bool isL2Bcast)
        {
            if (len < 20 || ds == null) return;
            byte verIhl = buf[offset];
            if ((verIhl >> 4) != 4) return;
            int ihl = (verIhl & 0x0F) * 4;
            if (ihl < 20 || len < ihl) return;

            byte proto = buf[offset + 9];
            ushort ipId = (ushort)((buf[offset + 4] << 8) | buf[offset + 5]);
            int payloadOffset0 = offset + ihl;
            int payloadLen0 = len - ihl;
            if (ipId != 0 || proto == 6)
            {
                uint sIpU = ((uint)buf[offset + 12] << 24) | ((uint)buf[offset + 13] << 16) | ((uint)buf[offset + 14] << 8) | buf[offset + 15];
                uint dIpU = ((uint)buf[offset + 16] << 24) | ((uint)buf[offset + 17] << 16) | ((uint)buf[offset + 18] << 8) | buf[offset + 19];
                uint t4 = payloadLen0 >= 4 ? (((uint)buf[payloadOffset0] << 24) | ((uint)buf[payloadOffset0 + 1] << 16) | ((uint)buf[payloadOffset0 + 2] << 8) | buf[payloadOffset0 + 3]) : 0;
                uint t8 = payloadLen0 >= 8 ? (((uint)buf[payloadOffset0 + 4] << 24) | ((uint)buf[payloadOffset0 + 5] << 16) | ((uint)buf[payloadOffset0 + 6] << 8) | buf[payloadOffset0 + 7]) : 0;
                ulong sig = ((ulong)sIpU << 32) ^ dIpU ^ ((ulong)proto << 48) ^ ((ulong)ipId << 16) ^ ((ulong)wireLen << 4) ^ ((ulong)t4 << 20) ^ t8;
                if (ds.IsMirrorDuplicatePacket(sig)) return;
            }

            string srcIp = string.Format("{0}.{1}.{2}.{3}", buf[offset + 12], buf[offset + 13], buf[offset + 14], buf[offset + 15]);
            string dstIp = string.Format("{0}.{1}.{2}.{3}", buf[offset + 16], buf[offset + 17], buf[offset + 18], buf[offset + 19]);

            bool isIpBcast = isL2Bcast || buf[offset + 19] == 255 || (buf[offset + 16] >= 224 && buf[offset + 16] <= 239);

            Interlocked.Increment(ref ds.TotalCapturedPackets);
            Interlocked.Add(ref ds.TotalCapturedBytes, wireLen);

            HostStats srcHost = null;
            HostStats dstHost = null;

            bool srcInLan = ds.IsInSubnet(srcIp);
            bool dstInLan = ds.IsInSubnet(dstIp);

            // Only add a host to this NIC's LAN table if it is in this NIC's subnet, OR sending L2/IP broadcast on this physical LAN (and not belonging to another virtual/physical NIC on this machine)
            if (srcIp != "0.0.0.0" && (srcInLan || (isIpBcast && IsPrivateOrLocalIp(srcIp) && !IsInOtherLocalAdapterSubnet(ds, srcIp))))
            {
                srcHost = GetOrAddHost(ds, srcIp, srcMac);
                Interlocked.Increment(ref srcHost.TotalTxPkts);
                Interlocked.Add(ref srcHost.TotalTxBytes, wireLen);
                Interlocked.Increment(ref srcHost.WinTxPkts);
                Interlocked.Add(ref srcHost.WinTxBytes, wireLen);
                if (isIpBcast)
                {
                    Interlocked.Increment(ref srcHost.BroadcastPkts);
                    Interlocked.Increment(ref srcHost.WinBcastPkts);
                }
            }

            if (dstInLan && !isIpBcast)
            {
                dstHost = GetOrAddHost(ds, dstIp, dstMac, false);
                Interlocked.Increment(ref dstHost.TotalRxPkts);
                Interlocked.Add(ref dstHost.TotalRxBytes, wireLen);
                Interlocked.Increment(ref dstHost.WinRxPkts);
                Interlocked.Add(ref dstHost.WinRxBytes, wireLen);
            }

            int payloadOffset = offset + ihl;
            int payloadLen = len - ihl;

            // Record active topology link for LAN-to-LAN or LAN-to-WAN traffic (skip tiny NetBIOS 137 discovery probes)
            bool isNetBiosProbe = false;
            if (proto == 17 && payloadLen >= 4)
            {
                ushort sp = (ushort)((buf[payloadOffset] << 8) | buf[payloadOffset + 1]);
                ushort dp = (ushort)((buf[payloadOffset + 2] << 8) | buf[payloadOffset + 3]);
                if (sp == 137 || dp == 137) isNetBiosProbe = true;
            }

            if (!isIpBcast && !isNetBiosProbe && srcIp != "0.0.0.0" && dstIp != "0.0.0.0")
            {
                if (srcInLan && dstInLan && srcIp != dstIp)
                {
                    RecordLink(ds, srcIp, dstIp, proto == 6 ? "TCP内网互访" : (proto == 17 ? "UDP内网互访" : "ICMP"), wireLen);
                }
                else if (srcInLan && !dstInLan && !string.IsNullOrEmpty(ds.Adapter.Gateway))
                {
                    RecordLink(ds, srcIp, ds.Adapter.Gateway, "外网通信", wireLen);
                }
                else if (!srcInLan && dstInLan && !string.IsNullOrEmpty(ds.Adapter.Gateway))
                {
                    RecordLink(ds, ds.Adapter.Gateway, dstIp, "外网下行", wireLen);
                }
            }

            if (proto == 6 && payloadLen >= 20) // TCP
            {
                ProcessTcp(ds, buf, payloadOffset, payloadLen, srcIp, dstIp, srcHost, dstHost);
            }
            else if (proto == 17 && payloadLen >= 8) // UDP
            {
                ProcessUdp(ds, buf, payloadOffset, payloadLen, srcIp, dstIp, srcMac, srcHost, dstHost);
            }
        }

        private void ProcessTcp(NicDataset ds, byte[] buf, int offset, int len, string srcIp, string dstIp, HostStats srcHost, HostStats dstHost)
        {
            ushort srcPort = (ushort)((buf[offset] << 8) | buf[offset + 1]);
            ushort dstPort = (ushort)((buf[offset + 2] << 8) | buf[offset + 3]);
            uint seq = ((uint)buf[offset + 4] << 24) | ((uint)buf[offset + 5] << 16) | ((uint)buf[offset + 6] << 8) | buf[offset + 7];
            int dataOff = ((buf[offset + 12] >> 4) & 0x0F) * 4;
            byte flags = buf[offset + 13];
            ushort win = (ushort)((buf[offset + 14] << 8) | buf[offset + 15]);

            bool syn = (flags & 0x02) != 0;
            bool ack = (flags & 0x10) != 0;
            bool rst = (flags & 0x04) != 0;
            bool fin = (flags & 0x01) != 0;

            int tcpDataLen = len > dataOff ? len - dataOff : 0;

            if (srcHost != null)
            {
                bool dstIsLan = ds.IsInSubnet(dstIp);
                bool involvesProbeWeb = (srcPort == 8088 || dstPort == 8088);
                bool countForLanLink = dstIsLan && !involvesProbeWeb;

                Interlocked.Increment(ref srcHost.TcpTotalPkts);
                if (countForLanLink) Interlocked.Increment(ref srcHost.LanTcpTotalPkts);
                if (syn && !ack)
                {
                    Interlocked.Increment(ref srcHost.SynPkts);
                    Interlocked.Increment(ref srcHost.WinSynPkts);
                    if (dstIsLan && dstIp != ds.Adapter.Gateway)
                    {
                        srcHost.RecentSynTargets[dstIp + ":" + dstPort] = DateTime.Now;
                    }
                    srcHost.AddActivity("TCP -> " + dstIp + ":" + dstPort);
                }
                if (rst)
                {
                    Interlocked.Increment(ref srcHost.RstPkts);
                    Interlocked.Increment(ref srcHost.WinRstPkts);
                }
                if (win == 0 && !rst && !syn && !fin)
                {
                    Interlocked.Increment(ref srcHost.TcpZeroWinPkts);
                }

                // Reset flow sequence tracking on fresh TCP SYN so OS ephemeral port reuse never causes false retransmissions
                if (syn && !involvesProbeWeb)
                {
                    ulong synFlowKey = ComputeFlowKey(srcIp, dstIp, srcPort, dstPort);
                    Tuple<uint, long> _oldF;
                    srcHost.FlowMaxSeq.TryRemove(synFlowKey, out _oldF);
                }

                // Lightweight TCP Retransmission detection for data packets (separate LAN physical link vs WAN, 60s flow timeout)
                if (tcpDataLen > 0 && !involvesProbeWeb)
                {
                    ulong flowKey = ComputeFlowKey(srcIp, dstIp, srcPort, dstPort);
                    long nowTicks = DateTime.UtcNow.Ticks;
                    Tuple<uint, long> prevFlow;
                    if (srcHost.FlowMaxSeq.TryGetValue(flowKey, out prevFlow) &&
                        (nowTicks - prevFlow.Item2) < TimeSpan.TicksPerSecond * 60)
                    {
                        uint prevMax = prevFlow.Item1;
                        int diff = (int)(seq - prevMax);
                        if (diff < 0 && diff > -65536)
                        {
                            Interlocked.Increment(ref srcHost.TcpRetransPkts);
                            if (countForLanLink) Interlocked.Increment(ref srcHost.LanTcpRetransPkts);
                        }
                        else if (diff > 0)
                        {
                            srcHost.FlowMaxSeq[flowKey] = Tuple.Create(seq, nowTicks);
                        }
                    }
                    else
                    {
                        if (srcHost.FlowMaxSeq.Count > 512) srcHost.FlowMaxSeq.Clear();
                        srcHost.FlowMaxSeq[flowKey] = Tuple.Create(seq, nowTicks);
                    }

                    // Extract TLS ClientHello SNI or HTTP Host
                    if (dstPort == 443 || dstPort == 8443)
                    {
                        string sni = TryExtractTlsSni(buf, offset + dataOff, tcpDataLen);
                        if (!string.IsNullOrEmpty(sni))
                        {
                            srcHost.AddActivity("HTTPS: " + sni);
                        }
                    }
                    else if (dstPort == 80 || dstPort == 8080)
                    {
                        string httpHost = TryExtractHttpHost(buf, offset + dataOff, tcpDataLen);
                        if (!string.IsNullOrEmpty(httpHost))
                        {
                            srcHost.AddActivity("HTTP: " + httpHost);
                        }
                    }
                }
            }
        }

        private void ProcessUdp(NicDataset ds, byte[] buf, int offset, int len, string srcIp, string dstIp, string srcMac, HostStats srcHost, HostStats dstHost)
        {
            ushort srcPort = (ushort)((buf[offset] << 8) | buf[offset + 1]);
            ushort dstPort = (ushort)((buf[offset + 2] << 8) | buf[offset + 3]);
            int udpDataOffset = offset + 8;
            int udpDataLen = len - 8;

            // 1. DHCP Server response check (port 67 -> 68) & DHCP Client request hostname/OS fingerprinting (port 68 -> 67)
            if ((srcPort == 67 || dstPort == 67) && udpDataLen >= 240)
            {
                ProcessDhcpPacket(ds, buf, udpDataOffset, udpDataLen, srcIp, srcMac, srcHost);
            }

            // 2. DNS / mDNS / LLMNR query & announcement extraction (port 53, 5353, 5355)
            if ((dstPort == 53 || dstPort == 5353 || srcPort == 5353 || dstPort == 5355 || srcPort == 5355) && udpDataLen >= 12 && srcHost != null)
            {
                bool isDnsResponse = (buf[udpDataOffset + 2] & 0x80) != 0;
                if (dstPort == 5353 || srcPort == 5353)
                {
                    // In mDNS (RFC 6762), ONLY responses/announcements (QR=1, ANCOUNT>=1) identify the sender's own hostname!
                    // Queries (QR=0) are asking for SOMEONE ELSE's name and must NEVER be assigned as srcHost.Hostname.
                    if (isDnsResponse)
                    {
                        string ansName = TryExtractMdnsAnswerHost(buf, udpDataOffset, udpDataLen);
                        if (!string.IsNullOrEmpty(ansName))
                        {
                            if (string.IsNullOrEmpty(srcHost.Hostname)) srcHost.Hostname = ansName;
                            if (IsValidUnicastMac(srcHost.Mac)) MacToObservedHostname[srcHost.Mac] = ansName;
                        }
                    }
                    else
                    {
                        string qname = TryExtractDnsQName(buf, udpDataOffset, udpDataLen);
                        if (!string.IsNullOrEmpty(qname) && qname.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
                        {
                            string baseName = qname.Substring(0, qname.Length - 6);
                            if (!baseName.StartsWith("_") && !baseName.Contains("._tcp") && !baseName.Contains("._udp") && baseName.Length >= 2)
                            {
                                srcHost.AddActivity("mDNS查询: " + baseName);
                            }
                        }
                    }
                }
                else
                {
                    string qname = TryExtractDnsQName(buf, udpDataOffset, udpDataLen);
                    if (!string.IsNullOrEmpty(qname))
                    {
                        Interlocked.Increment(ref srcHost.DnsQueryPkts);
                        if (dstPort == 5355 || srcPort == 5355)
                        {
                            string clean = qname.Split('.')[0];
                            if (!string.IsNullOrEmpty(clean) && clean.Length >= 2 && clean.Length <= 32)
                            {
                                srcHost.AddActivity("LLMNR: " + clean);
                            }
                        }
                        else
                        {
                            srcHost.AddActivity("DNS: " + qname);
                        }
                    }
                }
            }

            // 3. SSDP / UPnP device fingerprint (port 1900)
            if ((dstPort == 1900 || srcPort == 1900) && udpDataLen >= 24 && srcHost != null)
            {
                ProcessSsdpPacket(buf, udpDataOffset, udpDataLen, srcHost);
            }
        }

        private void ProcessSsdpPacket(byte[] buf, int offset, int len, HostStats srcHost)
        {
            try
            {
                int checkLen = Math.Min(len, 512);
                string s = Encoding.ASCII.GetString(buf, offset, checkLen);
                if (!s.StartsWith("NOTIFY ") && !s.StartsWith("HTTP/1.1 200") && !s.StartsWith("M-SEARCH ")) return;
                var lines = s.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                foreach (var line in lines)
                {
                    if (line.StartsWith("SERVER:", StringComparison.OrdinalIgnoreCase))
                    {
                        string sv = line.Substring(7).Trim();
                        if (!string.IsNullOrEmpty(sv))
                        {
                            if (sv.Length > 64) sv = sv.Substring(0, 64);
                            srcHost.AddActivity("SSDP: " + sv);
                        }
                        break;
                    }
                }
            }
            catch { }
        }

        private void ProcessDhcpPacket(NicDataset ds, byte[] buf, int offset, int len, string srcIp, string srcMac, HostStats srcHost)
        {
            if (len < 240) return;
            byte op = buf[offset]; // 1 = BOOTREQUEST (Client), 2 = BOOTREPLY (Server Offer/ACK)
            if (op == 1)
            {
                // Parse DHCP Client Request: chaddr (client MAC) + Option 12 (Hostname) + Option 60 (Vendor Class)
                // NOTE: Never bind Option 50 (Requested IP) via GetOrAddHost — it is only an unapproved probe
                // and may belong to another active device (e.g., AP/camera), which would cause false ARP_CONFLICT.
                string chaddrMac = FormatMac(buf, offset + 28);
                if (!IsValidUnicastMac(chaddrMac)) chaddrMac = srcMac;
                string dhcpHost = "";
                string dhcpVendor = "";
                // Verify DHCP magic cookie 99.130.83.99 (0x63 0x82 0x53 0x63) at offset+236
                if (len > 240 && buf[offset + 236] == 0x63 && buf[offset + 237] == 0x82 && buf[offset + 238] == 0x53 && buf[offset + 239] == 0x63)
                {
                    int pos = offset + 240;
                    int end = offset + len;
                    while (pos < end)
                    {
                        byte optCode = buf[pos++];
                        if (optCode == 255) break; // End
                        if (optCode == 0) continue; // Pad
                        if (pos >= end) break;
                        int optLen = buf[pos++];
                        if (pos + optLen > end) break;
                        if (optCode == 12 && optLen > 0 && optLen <= 64) // Hostname
                        {
                            dhcpHost = Encoding.UTF8.GetString(buf, pos, optLen).Trim('\0', ' ');
                        }
                        else if (optCode == 60 && optLen > 0 && optLen <= 64) // Vendor Class ID
                        {
                            dhcpVendor = Encoding.ASCII.GetString(buf, pos, optLen).Trim('\0', ' ');
                        }
                        pos += optLen;
                    }
                }
                if (!string.IsNullOrEmpty(dhcpHost))
                {
                    if (IsValidUnicastMac(chaddrMac)) MacToObservedHostname[chaddrMac] = dhcpHost;
                    HostStats target = (srcHost != null && IsValidUnicastMac(chaddrMac) &&
                        string.Equals(srcHost.Mac, chaddrMac, StringComparison.OrdinalIgnoreCase)) ? srcHost : null;
                    if (target == null && IsValidUnicastMac(chaddrMac))
                    {
                        target = ds.Hosts.Values.FirstOrDefault(x => string.Equals(x.Mac, chaddrMac, StringComparison.OrdinalIgnoreCase));
                    }
                    if (target != null)
                    {
                        if (string.IsNullOrEmpty(target.Hostname) || target.Hostname.StartsWith("未知")) target.Hostname = dhcpHost;
                        target.AddActivity("DHCP设备名: " + dhcpHost + (string.IsNullOrEmpty(dhcpVendor) ? "" : (" [" + dhcpVendor + "]")));
                    }
                }
                return;
            }
            if (op != 2) return;

            string offeredIp = string.Format("{0}.{1}.{2}.{3}", buf[offset + 16], buf[offset + 17], buf[offset + 18], buf[offset + 19]);
            if (srcHost != null)
            {
                Interlocked.Increment(ref srcHost.DhcpServerPkts);
                srcHost.AddActivity("DHCP分配 -> " + offeredIp);
            }

            // Check if this DHCP reply came from a non-gateway device!
            if (!string.IsNullOrEmpty(ds.Adapter.Gateway) &&
                !string.Equals(srcIp, ds.Adapter.Gateway, StringComparison.OrdinalIgnoreCase) &&
                srcIp != "0.0.0.0")
            {
                RaiseAlert(
                    ds,
                    "ROGUE_DHCP_" + srcIp,
                    "ROGUE_DHCP",
                    "critical",
                    "检测到私接路由器 / 非法 DHCP 服务器抢答！",
                    srcIp,
                    srcMac,
                    OuiDb.Lookup(srcMac),
                    string.Format("非网关设备 {0} ({1}) 正在向局域网广播发送 DHCP Offer/ACK 响应，试图向终端分配 IP 地址 {2}（主网关应为 {3}）。", srcIp, srcMac, offeredIp, ds.Adapter.Gateway),
                    "内网有人将家用无线路由器的 LAN 口直接插进了局域网交换机，且未关闭其自带的 DHCP 服务。这会导致内网电脑拿到错误的网关和 DNS，出现间歇性断网或网速极慢。",
                    "1. 顺着该设备的 MAC 地址 (" + srcMac + ") 排查私接的小路由器；2. 拔掉插在它 LAN 口上的进线，改为插 WAN 口或将其设为 AP 模式（关闭 DHCP）。",
                    "进入维盟后台：【防御配置】->【防御二级路由】或【MAC地址过滤】临时封禁 " + srcMac + "；同时可在【网络配置】->【DHCP服务】中开启 DHCP 检测。",
                    "进入 TP-LINK 后台：【终端管理】找到 IP " + srcIp + " (" + srcMac + ") 点击【黑名单】一键拉黑，或在【安全管理】->【MAC地址过滤】中封禁该 MAC。"
                );
            }
        }

        private void TickerLoop()
        {
            while (_running)
            {
                Thread.Sleep(1000);
                if (IsPaused) continue;
                try
                {
                    var nowDt = DateTime.Now;
                    var linkCutoff = nowDt.AddSeconds(-45);

                    foreach (var ds in Datasets.Values)
                    {
                        double sumBps = 0;
                        double sumPps = 0;
                        double sumBcastPps = 0;

                        foreach (var kv in ds.Hosts)
                        {
                            var h = kv.Value;
                            long txB = Interlocked.Exchange(ref h.WinTxBytes, 0);
                            long rxB = Interlocked.Exchange(ref h.WinRxBytes, 0);
                            long txP = Interlocked.Exchange(ref h.WinTxPkts, 0);
                            long rxP = Interlocked.Exchange(ref h.WinRxPkts, 0);
                            long bcP = Interlocked.Exchange(ref h.WinBcastPkts, 0);
                            long arpP = Interlocked.Exchange(ref h.WinArpReqPkts, 0);
                            long synP = Interlocked.Exchange(ref h.WinSynPkts, 0);
                            long rstP = Interlocked.Exchange(ref h.WinRstPkts, 0);

                            h.TxBps = txB;
                            h.RxBps = rxB;
                            double totBps = txB + rxB;
                            h.EwmaTotalBps = h.EwmaTotalBps <= 0 ? totBps : (h.EwmaTotalBps * 0.85 + totBps * 0.15);
                            h.Pps = txP + rxP;
                            h.BcastPps = bcP;
                            h.ArpPps = arpP;
                            h.SynRate = synP;

                            if (h.LanTcpTotalPkts >= 50)
                            {
                                h.RetransRatePct = Math.Round((double)h.LanTcpRetransPkts * 100.0 / h.LanTcpTotalPkts, 2);
                            }
                            else
                            {
                                h.RetransRatePct = 0;
                            }

                            sumBps += totBps;
                            sumPps += h.Pps;
                            sumBcastPps += bcP;

                            EvaluateHostAnomalies(ds, h);
                        }

                        ds.CurrentTotalKBps = Math.Round(sumBps / 1024.0, 1);
                        ds.CurrentTotalPps = sumPps;
                        ds.CurrentBcastPps = sumBcastPps;

                        long wp = Interlocked.Exchange(ref ds.WinPkts, 0);
                        long wb = Interlocked.Exchange(ref ds.WinBytes, 0);
                        ds.LivePps = wp;
                        ds.LiveKBps = Math.Round(wb / 1024.0, 1);

                        // Real-time aging per NIC dataset: auto-expire stale alerts (60s for TRAFFIC_BURST, 180s for others) and offline hosts
                        foreach (var alKv in ds.Alerts.ToArray())
                        {
                            double expireSec = string.Equals(alKv.Value.Code, "TRAFFIC_BURST", StringComparison.OrdinalIgnoreCase) ? 60.0 : 180.0;
                            if ((nowDt - alKv.Value.LastTime).TotalSeconds > expireSec)
                            {
                                AnomalyAlert removedAl;
                                if (ds.Alerts.TryRemove(alKv.Key, out removedAl))
                                {
                                    WriteLog("RECOVER", string.Format("[{0}] 告警已自动消退(超过{1}秒未复发): [{2}] {3} | 节点: {4} | 历史累计: {5} 次",
                                        ds.Adapter.Name, (int)expireSec, removedAl.Code, removedAl.Title, removedAl.TargetIp, removedAl.Count));
                                }
                            }
                        }
                        foreach (var hKv in ds.Hosts.ToArray())
                        {
                            var hh = hKv.Value;
                            double idleSec = (nowDt - hh.LastSeen).TotalSeconds;
                            if (!hh.IsLocalSubnet && idleSec > 180)
                            {
                                RecordGhostSnapshot(ds, hh);
                                HostStats removedH;
                                if (ds.Hosts.TryRemove(hKv.Key, out removedH))
                                {
                                    WriteLog("RECOVER", string.Format("[{0}] 跨网段异常节点已静默超时移除(超过3分钟无新报文): {1} [{2} {3}]",
                                        ds.Adapter.Name, removedH.Ip, removedH.Mac, removedH.Vendor));
                                }
                            }
                            else if (hh.IsLocalSubnet && !hh.IsGateway && !LocalHostIps.Contains(hh.Ip) && idleSec > 300)
                            {
                                RecordGhostSnapshot(ds, hh);
                                HostStats removedH;
                                ds.Hosts.TryRemove(hKv.Key, out removedH);
                            }
                        }

                        // Sample 24h online host trend every 60 seconds (independent per NIC)
                        ds.TrendTick++;
                        if (ds.TrendTick >= 60)
                        {
                            ds.TrendTick = 0;
                            int cntPc = 0, cntMob = 0, cntNet = 0, cntCam = 0, cntRogue = 0;
                            foreach (var hh in ds.Hosts.Values)
                            {
                                RecordGhostSnapshot(ds, hh);
                                // Periodically prune stale >30s SYN targets to prevent slow buildup on long-lived hosts
                                if (hh.RecentSynTargets.Count > 0)
                                {
                                    var synCut = nowDt.AddSeconds(-30);
                                    foreach (var sk in hh.RecentSynTargets.Keys.ToList())
                                    {
                                        DateTime sdt;
                                        if (hh.RecentSynTargets.TryGetValue(sk, out sdt) && sdt < synCut)
                                        {
                                            DateTime _rmS;
                                            hh.RecentSynTargets.TryRemove(sk, out _rmS);
                                        }
                                    }
                                }
                                string r = InferRole(hh);
                                if (r == "rogue") cntRogue++;
                                else if (r == "mobile") cntMob++;
                                else if (r == "camera") cntCam++;
                                else if (r == "gateway" || r == "netdev" || r == "nas") cntNet++;
                                else cntPc++;
                            }
                            // Prune stale >5min MACs from SeenMacToIp so roaming laptops don't trigger false CROSS_WIRE_LEAK
                            var macCut = nowDt.AddMinutes(-5);
                            foreach (var mk in ds.SeenMacLastSeen.ToArray())
                            {
                                if (mk.Value < macCut)
                                {
                                    DateTime _rmMt;
                                    string _rmMi;
                                    ds.SeenMacLastSeen.TryRemove(mk.Key, out _rmMt);
                                    ds.SeenMacToIp.TryRemove(mk.Key, out _rmMi);
                                }
                            }
                            ds.HostTrendHistory.Enqueue(new HostTrendPoint
                            {
                                Time = nowDt.ToString("HH:mm"),
                                Total = ds.Hosts.Count,
                                Pc = cntPc,
                                Mobile = cntMob,
                                NetDev = cntNet,
                                Camera = cntCam,
                                Rogue = cntRogue
                            });
                            while (ds.HostTrendHistory.Count > 1440)
                            {
                                HostTrendPoint _tp;
                                ds.HostTrendHistory.TryDequeue(out _tp);
                            }
                            foreach (var gk in ds.Recent24hHosts.ToArray())
                            {
                                if ((nowDt - gk.Value.LastSeen).TotalHours > 24.0)
                                {
                                    GhostHostRecord _gr;
                                    ds.Recent24hHosts.TryRemove(gk.Key, out _gr);
                                }
                            }
                        }

                        // Periodic 5-minute health snapshot per NIC in daily log
                        ds.SummaryTick++;
                        if (ds.SummaryTick >= 300)
                        {
                            ds.SummaryTick = 0;
                            int critN = ds.Alerts.Values.Count(a => a.Severity == "critical");
                            int warnN = ds.Alerts.Values.Count(a => a.Severity == "warning");
                            int sc = Math.Max(20, 100 - critN * 22 - warnN * 8);
                            WriteLog("SUMMARY", string.Format("[{0} | {1}] 5分钟巡检 | 健康分: {2} | 活跃节点: {3} | 速率: {4:F1} KB/s ({5:F0} pps) | 网关: {6:F1}ms | 告警: {7}",
                                ds.Adapter.Name, ds.ActiveCidr, sc, ds.Hosts.Count, ds.CurrentTotalKBps, ds.CurrentTotalPps, ds.GatewayLatencyMs, ds.Alerts.Count));
                        }

                        // Update active flow link rates and prune stale links (>45s)
                        foreach (var lk in ds.ActiveLinks.ToArray())
                        {
                            long lwb = Interlocked.Exchange(ref lk.Value.WinBytes, 0);
                            lk.Value.KBps = Math.Round(lwb / 1024.0, 1);
                            if (lk.Value.LastSeen < linkCutoff)
                            {
                                FlowLink _;
                                ds.ActiveLinks.TryRemove(lk.Key, out _);
                            }
                        }

                        ds.History.Enqueue(new TrafficPoint
                        {
                            Time = nowDt.ToString("HH:mm:ss"),
                            TotalKBps = ds.CurrentTotalKBps,
                            TotalPps = ds.CurrentTotalPps,
                            BcastPps = ds.CurrentBcastPps
                        });
                        while (ds.History.Count > 60)
                        {
                            TrafficPoint _;
                            ds.History.TryDequeue(out _);
                        }
                    }

                    // Cross-dataset analysis: evaluate dual-NIC cross-wire leakage across independent datasets
                    EvaluateCrossWireLeak();
                }
                catch { }
            }
        }

        private void EvaluateHostAnomalies(NicDataset ds, HostStats h)
        {
            // 1. Cross-Subnet / Foreign IP node on local LAN
            if (!h.IsLocalSubnet && IsPrivateOrLocalIp(h.Ip) && !h.Ip.StartsWith("169.254."))
            {
                RaiseAlert(
                    ds,
                    "CROSS_SUBNET_" + h.Ip,
                    "CROSS_SUBNET",
                    "critical",
                    "发现跨网段异常节点 (" + h.Ip + ")",
                    h.Ip,
                    h.Mac,
                    h.Vendor,
                    string.Format("当前局域网网段为 {0}，但在二层网络中检测到异网段节点 IP: {1}，MAC: {2} ({3})。", ds.ActiveCidr, h.Ip, h.Mac, h.Vendor),
                    "通常是因为内网下级串联了未改为 AP 模式的小路由器（如默认 192.168.0.1 / 192.168.1.1），或某台设备手动配置了错误的静态 IP。这极易引发私接 DHCP 冲突或二层广播干扰。",
                    "1. 根据 MAC 地址 (" + h.Mac + ") 和厂商 (" + h.Vendor + ") 定位该设备；2. 若为下级家用路由器，关闭其 DHCP 并改为无线 AP 模式；若不用则可在主路由封禁其 MAC。",
                    "在维盟路由器：【防御配置】->【ARP管理】->【ARP列表】核对该 MAC，并在【MAC地址过滤】中添加 " + h.Mac + " 进行阻断。",
                    "在 TP-LINK 路由器：【终端管理】找到 " + h.Ip + " (" + h.Mac + ") 点击右侧【黑名单】，或在【安全管理】->【MAC地址过滤】中禁止该 MAC。"
                );
            }

            // 2. ARP Spoofing / IP Conflict (Sliding 120s window + flip-flop hysteresis to distinguish real conflict from normal DHCP lease rotation)
            if (h.SeenMacs.Count > 1)
            {
                var macWindowCutoff = DateTime.Now.AddSeconds(-120);
                foreach (var mkv in h.SeenMacs.ToArray())
                {
                    if (mkv.Value < macWindowCutoff && !string.Equals(mkv.Key, h.Mac, StringComparison.OrdinalIgnoreCase))
                    {
                        DateTime _oldMt;
                        h.SeenMacs.TryRemove(mkv.Key, out _oldMt);
                    }
                }
                DateTime ftPeek;
                while (h.MacFlipTimes.TryPeek(out ftPeek) && ftPeek < macWindowCutoff)
                {
                    DateTime _oldFt;
                    h.MacFlipTimes.TryDequeue(out _oldFt);
                }
            }
            if (h.SeenMacs.Count > 1 && h.MacFlipTimes.Count >= 2)
            {
                string macList = string.Join(", ", h.SeenMacs.Keys);
                RaiseAlert(
                    ds,
                    "ARP_CONFLICT_" + h.Ip,
                    "ARP_CONFLICT",
                    "critical",
                    "检测到 IP 地址冲突或 ARP 欺骗 (" + h.Ip + ")",
                    h.Ip,
                    h.Mac,
                    h.Vendor,
                    string.Format("IP 地址 {0} 在最近 2 分钟内被多个 MAC 地址交替争抢 ({1} 次切换): {2}。", h.Ip, h.MacFlipTimes.Count, macList),
                    "两台机器同时在线配置了相同的静态 IP，或内网存在私接 DHCP / ARP 欺骗攻击程序（已自动排除正常的 DHCP 租约单向轮换）。如果冲突的 IP 是网关 (" + ds.Adapter.Gateway + ")，会导致全网间歇性断网！",
                    "1. 检查上述 MAC 对应的终端，将静态 IP 改为自动获取 (DHCP)；2. 在主路由器上开启 IP-MAC 绑定与免费 ARP 广播防护。",
                    "进入维盟后台：【防御配置】->【ARP管理】->【ARP绑定】将正常设备的 IP 与 MAC 设为静态绑定，并在【ARP防御】开启自动发送免费 ARP。",
                    "进入 TP-LINK 后台：【安全管理】->【ARP防护】->【IP-MAC绑定】勾选正常设备一键导入绑定，并开启【ARP防护】。"
                );
            }
            else if (h.SeenMacs.Count <= 1)
            {
                AnomalyAlert _rmConf;
                if (ds.Alerts.TryRemove("ARP_CONFLICT_" + h.Ip, out _rmConf))
                {
                    WriteLog("RECOVER", string.Format("[{0}] IP 冲突已自动消退(旧 MAC 超过2分钟未再出现): {1} (当前唯一 MAC: {2})",
                        ds.Adapter.Name, h.Ip, h.Mac));
                }
            }

            // 3. Broadcast / ARP Scan Storm (skip probe's own physical IPs so self-discovery never self-alerts)
            if (!LocalHostIps.Contains(h.Ip) && (h.BcastPps >= 120 || h.ArpPps >= 60))
            {
                RaiseAlert(
                    ds,
                    "BCAST_STORM_" + h.Ip,
                    "BROADCAST_STORM",
                    "critical",
                    "检测到广播风暴 / 高频 ARP 扫描 (" + h.Ip + ")",
                    h.Ip,
                    h.Mac,
                    h.Vendor,
                    string.Format("节点 {0} ({1}) 当前每秒发送 {2:F0} 个广播包（其中 ARP 请求 {3:F0} 个/秒），远超正常局域网阈值。", h.Ip, h.Hostname, h.BcastPps, h.ArpPps),
                    "可能原因：① 下级交换机之间插错网线形成二层环路；② 该机器中了内网扫描木马或正在运行网段扫描工具；③ 网卡硬件故障持续发广播杂包，拖慢全网交换机转发。",
                    "1. 观察该主机近期活动: " + string.Join(" / ", h.RecentActivities) + "；2. 若为环路，逐一拔除下级交换机级联线测试；3. 若为单机异常，临时断开该主机网线并查杀进程。",
                    "进入维盟后台：【防御配置】->【DDOS防御】开启防扫描与广播抑制，或在【系统状态】->【主机监控】中将该主机临时设为禁止上网。",
                    "进入 TP-LINK 后台：【安全管理】->【攻击防护】开启防 Flood 与防扫描保护，或在【终端管理】将该设备临时拉入黑名单。"
                );
            }

            // 4. Sudden Traffic Burst (Bandwidth Hog) — differentiated threshold for infra vs endpoint, info severity
            double totalMBps = (h.TxBps + h.RxBps) / (1024.0 * 1024.0);
            string burstRole = InferRole(h);
            bool isInfraHub = h.IsGateway || burstRole == "netdev" || burstRole == "nas";
            double burstThresholdMBps = isInfraHub ? 60.0 : 15.0;
            if (totalMBps >= burstThresholdMBps && (h.TxBps + h.RxBps) > Math.Max(h.EwmaTotalBps * 2.5, burstThresholdMBps * 1024.0 * 1024.0))
            {
                string acts = string.Join(", ", h.RecentActivities);
                RaiseAlert(
                    ds,
                    "TRAFFIC_BURST_" + h.Ip,
                    "TRAFFIC_BURST",
                    "info",
                    string.Format("突发大流量尖峰: {0} ({1:F1} MB/s)", string.IsNullOrEmpty(h.Hostname) ? h.Ip : h.Hostname, totalMBps),
                    h.Ip,
                    h.Mac,
                    h.Vendor,
                    string.Format("节点 {0} 当前突发速率达 {1:F2} MB/s (上传 {2:F0} KB/s, 下载 {3:F0} KB/s)，近期通信目标: {4}。", h.Ip, totalMBps, h.TxBps / 1024.0, h.RxBps / 1024.0, string.IsNullOrEmpty(acts) ? "未捕获域名" : acts),
                    "单台主机进行多线程高速下载（如网盘、Steam、系统更新、视频缓存）或大文件传输。在千兆局域网下属于轻度提示，尖峰结束后 60 秒内评分将自动平滑恢复。",
                    "1. 检查该主机是否在进行大流量下载或 NAS 备份；2. 如影响他人上网，可在主路由器开启智能流控 / 带宽控制，限制单机最大可用带宽不超过总宽带的 50%~70%。",
                    "进入维盟后台：【智能流控】启用智能 QoS 流控，或对该 IP (" + h.Ip + ") 设置手动限速；若为迅雷等软件可在【P2P管理】中限制。",
                    "进入 TP-LINK 后台：【行为管控】->【带宽控制】启用带宽控制（如总带宽利用率达 80% 时生效），限制单 IP 最大上下行带宽。"
                );
            }

            // 5. Connection Flood / SYN Flood (P2P or Malware exhausting NAT sessions)
            if (h.SynRate >= 45)
            {
                RaiseAlert(
                    ds,
                    "CONN_FLOOD_" + h.Ip,
                    "CONN_FLOOD",
                    "warning",
                    string.Format("单机新建连接速率过高: {0} ({1:F0} 连接/秒)", h.Ip, h.SynRate),
                    h.Ip,
                    h.Mac,
                    h.Vendor,
                    string.Format("节点 {0} 每秒发起 {1:F0} 个新建 TCP SYN 连接（累计已捕获 {2} 个 SYN）。", h.Ip, h.SynRate, h.SynPkts),
                    "P2P 下载软件（迅雷、BT、PT、P2P 视频加速）或木马程序在短时间内发起数千个并发连接，极易把主路由器或上级光猫的 NAT 会话表打满，造成全网打不开网页（表现为能聊已连上的微信但打不开新网页）。",
                    "1. 关闭该电脑后台的 P2P 下载或加速进程；2. 强烈建议在路由器后台配置【单机最大连接数限制】（建议设为 1500~2000）。",
                    "进入维盟后台：【防御配置】->【连接限制】/【连接数设置】，将单机最大 TCP/UDP 联机数限制为 1500~2000。",
                    "进入 TP-LINK 后台：【行为管控】->【连接数限制】新增规则，限制内网地址组单机最大连接数为 1500~2000。"
                );
            }

            // 6. Internal LAN Port Scan
            if (h.RecentSynTargets.Count >= 20)
            {
                var cutoff = DateTime.Now.AddSeconds(-30);
                foreach (var tk in h.RecentSynTargets.Keys.ToList())
                {
                    DateTime dt;
                    if (h.RecentSynTargets.TryGetValue(tk, out dt) && dt < cutoff)
                    {
                        DateTime _;
                        h.RecentSynTargets.TryRemove(tk, out _);
                    }
                }
                if (h.RecentSynTargets.Count >= 20)
                {
                    RaiseAlert(
                        ds,
                        "PORT_SCAN_" + h.Ip,
                        "PORT_SCAN",
                        "critical",
                        "检测到内网横向端口扫描行为 (" + h.Ip + ")",
                        h.Ip,
                        h.Mac,
                        h.Vendor,
                        string.Format("节点 {0} 在 30 秒内向局域网内部发起了 {1} 个不同目标 IP:端口 的连接探测，且伴随 {2} 个 TCP RST 拒绝响应。", h.Ip, h.RecentSynTargets.Count, h.RstPkts),
                        "该主机可能正在运行端口扫描工具，或感染了蠕虫/勒索病毒正在尝试向局域网其他机器（如 445/3389/22 端口）横向扩散。",
                        "立即核实该主机 (" + h.Ip + ") 使用者是否在做正常运维扫描；若非本人操作，请立即拔掉网线隔离并全盘杀毒！",
                        "进入维盟后台：【系统状态】->【主机监控】找到 " + h.Ip + " 立即点击禁止上网，并在【防御配置】开启访问控制阻断高危端口（135~139, 445）。",
                        "进入 TP-LINK 后台：【终端管理】找到 " + h.Ip + " 立即加入【黑名单】隔离，并在【行为管控】->【访问控制】封锁内网高危端口。"
                    );
                }
            }

            // 7. High LAN TCP Retransmission Rate (Actual packet loss on physical LAN cable/switch; excludes WAN & probe 8088 traffic)
            if (h.LanTcpTotalPkts >= 150 && h.LanTcpRetransPkts >= 10 && h.RetransRatePct >= 4.5)
            {
                RaiseAlert(
                    ds,
                    "HIGH_RETRANS_" + h.Ip,
                    "HIGH_RETRANSMIT",
                    "warning",
                    string.Format("内网物理链路丢包重传偏高: {0} (内网重传率 {1:F1}%)", h.Ip, h.RetransRatePct),
                    h.Ip,
                    h.Mac,
                    h.Vendor,
                    string.Format("节点 {0} 的局域网内网 TCP 报文总数 {1}，其中检出重传报文 {2} 个（内网重传率 {3:F1}%；已排除外网链路与探针管理端口干扰）。", h.Ip, h.LanTcpTotalPkts, h.LanTcpRetransPkts, h.RetransRatePct),
                    "正常局域网内网 TCP 重传率应低于 0.5%。重传率高说明数据包在局域网物理链路途中被丢弃，常见原因：① 该机器或上级交换机网线水晶头接触不良/线序劣化；② 链路中间串接了老旧百兆（100Mbps）小路由器（如 TL-WR886N）或百兆交换机导致端口缓冲溢出丢包。",
                    "1. 检查该设备到交换机的网线，以及网卡协商速率是否为 1.0 Gbps 全双工；2. 若下级串了百兆小路由器，建议更换为千兆交换机或千兆 AP。",
                    "在维盟后台：【系统维护】->【ping检测】测试到该内网主机的丢包情况，并检查对应 LAN 口物理连接。",
                    "在 TP-LINK 后台：检查该终端是否挂在百兆下级路由（如 TL-WR886N）后面，建议将重度用网电脑直接接在千兆交换机上。"
                );
            }
            else if (h.RetransRatePct < 2.5)
            {
                AnomalyAlert removed;
                ds.Alerts.TryRemove("HIGH_RETRANS_" + h.Ip, out removed);
            }

            // 8. High TCP Zero Window Rate (Application receive buffer full / disk or CPU bottleneck on endpoint)
            double zeroWinPct = h.TcpTotalPkts >= 500 ? (h.TcpZeroWinPkts * 100.0 / h.TcpTotalPkts) : 0;
            if (h.TcpTotalPkts >= 500 && h.TcpZeroWinPkts >= 80 && zeroWinPct >= 3.0)
            {
                RaiseAlert(
                    ds,
                    "ZERO_WIN_" + h.Ip,
                    "TCP_ZERO_WINDOW",
                    "warning",
                    string.Format("主机接收缓冲区满 (TCP 零窗口占比 {1:F1}%): {0}", h.Ip, zeroWinPct),
                    h.Ip,
                    h.Mac,
                    h.Vendor,
                    string.Format("节点 {0} 在 {1} 个 TCP 报文中发出了 {2} 个 TCP Zero-Window（零窗口）通告（占比 {3:F1}%），并非网线丢包重传（重传率为 {4:F1}%）。", h.Ip, h.TcpTotalPkts, h.TcpZeroWinPkts, zeroWinPct, h.RetransRatePct),
                    "TCP 零窗口（Zero Window）不是网络丢包，而是指该主机的【应用程序或磁盘/CPU 处理不过来】，导致系统的 TCP 接收缓冲区被塞满，不得不通知对端暂停发包。",
                    "检查该主机 (" + h.Ip + ") 的 CPU 占用率、磁盘读写队列（如机械硬盘满载）或正在接收大量数据的服务进程状态。",
                    "网络层无需改动维盟路由器配置，重点排查该终端自身的 CPU 与磁盘 I/O 负载。",
                    "网络层无需改动 TP-LINK 路由器配置，重点排查该终端自身的 CPU 与磁盘 I/O 负载。"
                );
            }
        }

        private void PollPerNicLinkAndIpChanges()
        {
            try
            {
                var prevMap = new Dictionary<string, Tuple<bool, string>>(StringComparer.OrdinalIgnoreCase);
                foreach (var kv in Datasets)
                {
                    prevMap[kv.Key] = Tuple.Create(kv.Value.LastIsUp, kv.Value.LastIpSig);
                }

                RefreshAdapters();

                foreach (var ds in Datasets.Values)
                {
                    bool curUp = ds.Adapter.IsUp;
                    string curSig = (ds.Adapter.Ip ?? "") + "|" + (ds.Adapter.Cidr ?? "");
                    Tuple<bool, string> prev;
                    if (!prevMap.TryGetValue(ds.Id, out prev))
                    {
                        // Brand-new physical NIC just appeared
                        ds.LastIsUp = curUp;
                        ds.LastIpSig = curSig;
                        if (curUp && !IsPaused) StartCaptureForDataset(ds);
                        continue;
                    }

                    bool prevUp = prev.Item1;
                    string prevSig = prev.Item2;
                    ds.LastIsUp = curUp;
                    ds.LastIpSig = curSig;

                    if (!prevUp && curUp)
                    {
                        ResetDataset(ds, "检测到网线重新接入，从零开始识别", true);
                    }
                    else if (prevUp && !curUp)
                    {
                        WriteLog("INFO", string.Format("网卡 [{0}] 网线已断开，暂停该网卡抓包", ds.Adapter.Name));
                        StopCaptureForDataset(ds);
                        ds.CaptureEngineName = "🔌 网线未连接 (插入网线后将自动重置并开始识别)";
                    }
                    else if (curUp && !string.Equals(prevSig, curSig, StringComparison.OrdinalIgnoreCase))
                    {
                        // Ignore minor IP-less auto-calibration updates where both old and new IP are empty
                        string prevIp = prevSig.Split('|')[0];
                        string curIp = ds.Adapter.Ip ?? "";
                        if (!string.Equals(prevIp, curIp, StringComparison.OrdinalIgnoreCase) || (!string.IsNullOrEmpty(curIp) && !string.Equals(prevSig, curSig, StringComparison.OrdinalIgnoreCase)))
                        {
                            ResetDataset(ds, string.Format("检测到网卡 IP/网段变更 ({0} -> {1})", prevSig, curSig), true);
                        }
                    }
                }
            }
            catch { }
        }

        private void HealthAndDiscoveryLoop()
        {
            int cycle = 0;
            while (_running)
            {
                if (IsPaused)
                {
                    Thread.Sleep(1000);
                    continue;
                }
                try
                {
                    // 0. Initial discovery or per-NIC link/IP change detection (every 10s)
                    if (Adapters.Count == 0 || Datasets.Count == 0)
                    {
                        RefreshAdapters();
                        if (Adapters.Count > 0)
                        {
                            SelectBestAdapter(_preferredAdapterHint);
                            RestartPacketCapture();
                        }
                    }
                    else if (cycle > 0 && cycle % 2 == 0)
                    {
                        PollPerNicLinkAndIpChanges();
                    }

                    // 1. Per-NIC independent auto-calibration, gateway/WAN health, ARP enrichment & subnet sweep
                    foreach (var ds in Datasets.Values)
                    {
                        if (!ds.Adapter.IsUp) continue;

                        // Auto-calibrate IP-less L2 NIC's ActiveCidr to its own dominant observed subnet
                        if (!ds.ManualCidrOverride && string.IsNullOrEmpty(ds.Adapter.Ip) && ds.ObservedSubnets.Count > 0)
                        {
                            var topSub = ds.ObservedSubnets.OrderByDescending(kv => kv.Value).FirstOrDefault();
                            bool needCidrSwitch = !string.IsNullOrEmpty(topSub.Key) && topSub.Value >= 6 &&
                                !string.Equals(topSub.Key, ds.ActiveCidr, StringComparison.OrdinalIgnoreCase);
                            bool needGwRecover = !string.IsNullOrEmpty(ds.ActiveCidr) &&
                                (string.IsNullOrEmpty(ds.Adapter.Gateway) || string.IsNullOrEmpty(ds.GatewayMac));

                            if (needCidrSwitch || needGwRecover)
                            {
                                if (needCidrSwitch)
                                {
                                    WriteLog("INFO", string.Format("纯二层网卡 [{0}] 观测到独立物理网段 {1} (原 {2})，已自动校准监控网段",
                                        ds.Adapter.Name, topSub.Key, ds.ActiveCidr));
                                    ds.ApplyCidr(topSub.Key, false);
                                    ds.Adapter.Cidr = ds.ActiveCidr;
                                }
                                if (ds.SubnetNetUint != 0 && (string.IsNullOrEmpty(ds.Adapter.Gateway) || !ds.IsInSubnet(ds.Adapter.Gateway)))
                                {
                                    ds.Adapter.Gateway = UintToIp(ds.SubnetNetUint + 1);
                                }
                                ApplyKnownNetworkProfileIfMatched(ds, true);
                                foreach (var hh in ds.Hosts.Values.ToList())
                                {
                                    if (IsInOtherLocalAdapterSubnet(ds, hh.Ip))
                                    {
                                        HostStats _rmH;
                                        ds.Hosts.TryRemove(hh.Ip, out _rmH);
                                        GhostHostRecord _rmG;
                                        ds.Recent24hHosts.TryRemove(hh.Ip, out _rmG);
                                        AnomalyAlert _rmA;
                                        ds.Alerts.TryRemove("CROSS_SUBNET_" + hh.Ip, out _rmA);
                                        continue;
                                    }
                                    hh.IsLocalSubnet = ds.IsInSubnet(hh.Ip);
                                    if (!string.IsNullOrEmpty(ds.Adapter.Gateway) && string.Equals(hh.Ip, ds.Adapter.Gateway, StringComparison.OrdinalIgnoreCase))
                                    {
                                        hh.IsGateway = true;
                                        if (string.IsNullOrEmpty(hh.Hostname)) hh.Hostname = "默认网关 / 路由器";
                                        if (IsValidUnicastMac(hh.Mac))
                                        {
                                            ds.GatewayMac = hh.Mac;
                                        }
                                    }
                                    if (hh.IsLocalSubnet)
                                    {
                                        AnomalyAlert _rm;
                                        ds.Alerts.TryRemove("CROSS_SUBNET_" + hh.Ip, out _rm);
                                    }
                                }
                                if (!string.IsNullOrEmpty(ds.GatewayMac)) ScrubGatewayMacFromEndpoints(ds);
                            }
                        }

                        // Match & record known network profile + key infrastructure MACs
                        if (string.IsNullOrEmpty(ds.MatchedProfileId))
                        {
                            ApplyKnownNetworkProfileIfMatched(ds, true);
                        }
                        if (cycle % 6 == 0)
                        {
                            RecordNetworkProfileSnapshot(ds, false);
                        }

                        bool hasL3Route = !string.IsNullOrEmpty(ds.Adapter.Ip) ||
                            Adapters.Any(a => !string.IsNullOrEmpty(a.Ip) && string.Equals(a.Cidr, ds.ActiveCidr, StringComparison.OrdinalIgnoreCase));

                        // Only run active ICMP probes on the currently viewed dataset (or datasets with L3 gateway) to avoid redundant pings
                        bool isActiveView = string.Equals(ds.Id, ActiveAdapterId, StringComparison.OrdinalIgnoreCase);
                        if (isActiveView || hasL3Route)
                        {
                            if (!string.IsNullOrEmpty(ds.Adapter.Gateway) && hasL3Route)
                            {
                                ds.GatewayLatencyMs = PingHost(ds.Adapter.Gateway, 1000, out ds.GatewayLossPct);
                            }
                            else
                            {
                                ds.GatewayLatencyMs = 0;
                                ds.GatewayLossPct = 0;
                                AnomalyAlert _rmGw;
                                ds.Alerts.TryRemove("GW_DEGRADED", out _rmGw);
                            }

                            if (hasL3Route)
                            {
                                string dnsTarget = !string.IsNullOrEmpty(ds.Adapter.Dns) ? ds.Adapter.Dns : "223.5.5.5";
                                double dnsLoss;
                                ds.DnsLatencyMs = PingHost(dnsTarget, 1200, out dnsLoss);

                                double wanLoss;
                                ds.WanLatencyMs = PingHost("223.5.5.5", 1500, out wanLoss);
                                ds.WanLossPct = wanLoss;

                                if (cycle % 3 == 0) ProbeUpstreamHop(ds);
                                if (!string.IsNullOrEmpty(ds.UpstreamGatewayIp))
                                {
                                    double upLoss;
                                    ds.UpstreamLatencyMs = PingHost(ds.UpstreamGatewayIp, 1000, out upLoss);
                                }
                            }
                            else
                            {
                                ds.DnsLatencyMs = -1;
                                ds.WanLatencyMs = -1;
                                ds.WanLossPct = 0;
                                AnomalyAlert _rmWan;
                                ds.Alerts.TryRemove("WAN_DEGRADED", out _rmWan);
                            }

                            if (hasL3Route && (ds.GatewayLatencyMs > 30 || ds.GatewayLossPct >= 25))
                            {
                                RaiseAlert(
                                    ds,
                                    "GW_DEGRADED",
                                    "GATEWAY_DEGRADED",
                                    "critical",
                                    string.Format("内网到主路由器延迟/丢包异常 ({0:F0}ms, 丢包 {1:F0}%)", ds.GatewayLatencyMs, ds.GatewayLossPct),
                                    ds.Adapter.Gateway,
                                    "",
                                    "主路由器",
                                    string.Format("本机到内网网关 {0} 的 Ping 延迟为 {1:F1}ms，丢包率 {2:F0}%（正常局域网应 <2ms 且 0% 丢包）。", ds.Adapter.Gateway, ds.GatewayLatencyMs, ds.GatewayLossPct),
                                    "连到内网主路由器都已经开始高延迟或丢包，说明卡顿发生在【局域网内部】（如内网下级交换机环路、百兆级联口被占满、或路由器 CPU 100% 满载），而不是外网运营商故障。",
                                    "1. 查看下方活跃节点列表中是否有某台机器正在突发满速下载或狂发广播包；2. 检查下级交换机指示灯是否在全口高频狂闪。",
                                    "进入维盟后台：【系统状态】->【运行状态】查看路由器 CPU 负载，并在【主机监控】查看是谁占满了内网带宽或连接数。",
                                    "进入 TP-LINK 后台：【运行状态】查看 CPU/内存使用率，并在【高级功能】->【IP流量统计】按发送/接收速率排序找出占网元凶。"
                                );
                            }
                            else if (hasL3Route && (ds.WanLatencyMs > 180 || ds.WanLossPct >= 50))
                            {
                                RaiseAlert(
                                    ds,
                                    "WAN_DEGRADED",
                                    "WAN_DEGRADED",
                                    "warning",
                                    string.Format("内网正常，但外网宽带出口延迟高/丢包 ({0:F0}ms, 丢包 {1:F0}%)", ds.WanLatencyMs, ds.WanLossPct),
                                    "223.5.5.5",
                                    "",
                                    "外网出口",
                                    string.Format("内网网关 {0} 延迟仅 {1:F1}ms（内网畅通），但访问公网 223.5.5.5 延迟达 {2:F0}ms，丢包率 {3:F0}%。", ds.Adapter.Gateway, ds.GatewayLatencyMs, ds.WanLatencyMs, ds.WanLossPct),
                                    "内网交换机到主路由器之间非常顺畅，瓶颈出在【主路由器 WAN 口以外】（如外网宽带被跑满、上级光猫会话表过载、或运营商线路抖动）。",
                                    "1. 检查主路由器 WAN 口总上下行带宽是否已达宽带上限；2. 重启上级光猫或开启路由器带宽控制与连接数限制。",
                                    "进入维盟后台：【系统状态】->【流量分析】查看 WAN1 口实时带宽，并在【智能流控】开启限速保护。",
                                    "进入 TP-LINK 后台：【运行状态】查看 WAN1 实时上下行速度，并在【行为管控】开启带宽控制与连接数限制。"
                                );
                            }
                        }

                        // 2. ARP enrichment & active subnet sweep ONLY for NICs with a real L3 IP
                        if (!string.IsNullOrEmpty(ds.Adapter.Ip))
                        {
                            bool isL2Npcap = NpcapAvailable && !string.IsNullOrEmpty(ds.Adapter.PcapDeviceName);
                            if (isL2Npcap)
                            {
                                if (cycle % 6 == 0) ReadSystemArpTable(ds, true);
                            }
                            else
                            {
                                if (cycle == 0) ReadSystemArpTable(ds, false);
                            }

                            if (cycle == 0 || (!ds.Adapter.IsMirrorCandidate && cycle % 12 == 0))
                            {
                                var targetDs = ds;
                                Task.Run(() => SweepCurrentSubnet(targetDs));
                            }
                        }
                    }

                    if (_profilesDirty) SaveNetworkProfilesToDisk();
                    cycle++;
                }
                catch { }
                Thread.Sleep(5000);
            }
        }

        public void ReadSystemArpTable(NicDataset ds = null, bool enrichOnly = false)
        {
            if (ds == null) ds = ActiveDataset;
            if (ds == null || ds.Adapter == null) return;
            try
            {
                var matchedArpNic = Adapters.FirstOrDefault(a => !string.IsNullOrEmpty(a.Ip) && string.Equals(a.Cidr, ds.ActiveCidr, StringComparison.OrdinalIgnoreCase));
                string targetArpIfaceIp = !string.IsNullOrEmpty(ds.Adapter.Ip)
                    ? ds.Adapter.Ip
                    : (matchedArpNic != null ? matchedArpNic.Ip : "");
                if (string.IsNullOrEmpty(targetArpIfaceIp)) return;

                var psi = new ProcessStartInfo
                {
                    FileName = "arp",
                    Arguments = "-a",
                    RedirectStandardOutput = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                using (var p = Process.Start(psi))
                {
                    string output = p.StandardOutput.ReadToEnd();
                    p.WaitForExit(3000);
                    var lines = output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                    bool inActiveInterfaceSection = false;

                    foreach (var line in lines)
                    {
                        string trimmed = line.Trim();
                        if (trimmed.Contains("---") && (trimmed.Contains(":") || trimmed.StartsWith("Interface") || trimmed.StartsWith("接口")))
                        {
                            inActiveInterfaceSection = trimmed.Contains(targetArpIfaceIp + " ");
                            continue;
                        }
                        if (!inActiveInterfaceSection) continue;

                        var parts = trimmed.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                        if (parts.Length >= 2)
                        {
                            string ip = "";
                            string mac = "";
                            if (parts[0].StartsWith("(") || parts[0] == "?")
                            {
                                if (parts.Length >= 4 && parts[1].StartsWith("(") && parts[1].EndsWith(")"))
                                {
                                    ip = parts[1].Trim('(', ')');
                                    mac = parts[3];
                                }
                            }
                            else
                            {
                                ip = parts[0];
                                mac = parts[1];
                            }

                            IPAddress parsed;
                            if (IPAddress.TryParse(ip, out parsed) && IsValidUnicastMac(mac))
                            {
                                uint ipU = IpToUint(ip);
                                if (ipU == (ds.SubnetNetUint | ~ds.SubnetMaskUint)) continue;
                                if (ip.EndsWith(".255") || ip == "25.255.255.254") continue;
                                if (IsInOtherLocalAdapterSubnet(ds, ip)) continue;
                                if (enrichOnly)
                                {
                                    HostStats existing;
                                    if (ds.Hosts.TryGetValue(ip, out existing) && string.IsNullOrEmpty(existing.Mac))
                                    {
                                        GetOrAddHost(ds, ip, NormalizeMac(mac), false);
                                    }
                                }
                                else
                                {
                                    bool alreadyExists = ds.Hosts.ContainsKey(ip);
                                    GetOrAddHost(ds, ip, NormalizeMac(mac), !alreadyExists);
                                }
                            }
                        }
                    }
                }
            }
            catch { }
        }

        public bool IsInOtherLocalAdapterSubnet(NicDataset ds, string ip)
        {
            if (ds != null && ds.IsInSubnet(ip)) return false;
            uint u = IpToUint(ip);
            if (u == 0) return false;
            foreach (var cid in IgnoredLocalSubnets)
            {
                uint netU, maskU;
                ParseCidr(cid, out netU, out maskU);
                if (netU != 0 && maskU != 0 && (u & maskU) == netU) return true;
            }
            string selfId = ds != null ? ds.Id : ActiveAdapterId;
            foreach (var a in Adapters)
            {
                if (string.Equals(a.Id, selfId, StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(a.Cidr)) continue;
                uint netU, maskU;
                ParseCidr(a.Cidr, out netU, out maskU);
                if (netU != 0 && maskU != 0 && (u & maskU) == netU) return true;
            }
            return false;
        }

        public void SweepCurrentSubnet(NicDataset ds = null)
        {
            if (ds == null) ds = ActiveDataset;
            if (ds == null || string.IsNullOrEmpty(ds.Adapter.Ip)) return;
            if (ds.SubnetNetUint == 0 || ds.SubnetMaskUint == 0) return;
            uint hostCount = ~ds.SubnetMaskUint;
            if (hostCount > 512) hostCount = 254;

            uint baseIp = ds.SubnetNetUint;
            if (~ds.SubnetMaskUint > 255 && !string.IsNullOrEmpty(ds.Adapter.Ip))
            {
                baseIp = IpToUint(ds.Adapter.Ip) & 0xFFFFFF00u;
                hostCount = 254;
            }

            for (int i = 1; i < (int)hostCount; i++)
            {
                if (!_running || IsPaused) break;
                string targetIp = UintToIp(baseIp + (uint)i);
                try
                {
                    if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                    {
                        byte[] macBuf = new byte[6];
                        int len = macBuf.Length;
                        uint dest = BitConverter.ToUInt32(IPAddress.Parse(targetIp).GetAddressBytes(), 0);
                        int res = NativeWin.SendARP(dest, 0, macBuf, ref len);
                        if (res == 0 && len == 6)
                        {
                            string mac = FormatMac(macBuf);
                            if (IsValidUnicastMac(mac))
                            {
                                GetOrAddHost(ds, targetIp, mac);
                            }
                        }
                        Thread.Sleep(25);
                    }
                    else
                    {
                        using (var ping = new Ping())
                        {
                            var reply = ping.Send(targetIp, 350);
                            if (reply != null && reply.Status == IPStatus.Success)
                            {
                                var h = GetOrAddHost(ds, targetIp, "");
                                h.LastPingMs = reply.RoundtripTime;
                            }
                        }
                    }
                }
                catch { }
            }

            foreach (var h in ds.Hosts.Values)
            {
                if (string.IsNullOrEmpty(h.Hostname))
                {
                    string nbName = QueryNetBiosName(h.Ip);
                    if (!string.IsNullOrEmpty(nbName))
                    {
                        h.Hostname = nbName;
                        continue;
                    }
                    try
                    {
                        var entry = Dns.GetHostEntry(h.Ip);
                        if (entry != null && !string.IsNullOrEmpty(entry.HostName) && entry.HostName != h.Ip)
                        {
                            h.Hostname = entry.HostName.Split('.')[0];
                        }
                    }
                    catch { }
                }
            }
        }

        private void ProbeUpstreamHop(NicDataset ds)
        {
            if (ds == null) return;
            try
            {
                using (var p = new Ping())
                {
                    byte[] data = Encoding.ASCII.GetBytes("LanGuardianHopProbe");
                    var opts = new PingOptions(2, true);
                    var r = p.Send("223.5.5.5", 1200, data, opts);
                    if (r != null && (r.Status == IPStatus.TtlExpired || r.Status == IPStatus.Success) && r.Address != null)
                    {
                        string hopIp = r.Address.ToString();
                        if (!string.IsNullOrEmpty(hopIp) && hopIp != "0.0.0.0" && hopIp != ds.Adapter.Gateway && hopIp != "223.5.5.5")
                        {
                            ds.UpstreamGatewayIp = hopIp;
                        }
                    }
                }
            }
            catch { }
        }

        private static string QueryNetBiosName(string ip)
        {
            try
            {
                using (var udp = new UdpClient())
                {
                    udp.Client.ReceiveTimeout = 300;
                    udp.Client.SendTimeout = 300;
                    // Standard 50-byte NetBIOS Node Status Request (NBSTAT *)
                    byte[] req = new byte[] {
                        0x80, 0x94, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x20, 0x43, 0x4B, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
                        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
                        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00,
                        0x00, 0x21, 0x00, 0x01
                    };
                    var ep = new IPEndPoint(IPAddress.Parse(ip), 137);
                    udp.Send(req, req.Length, ep);
                    IPEndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                    byte[] resp = udp.Receive(ref remote);
                    if (resp != null && resp.Length > 57)
                    {
                        int numNames = resp[56];
                        int pos = 57;
                        for (int i = 0; i < numNames && pos + 18 <= resp.Length; i++)
                        {
                            string name = Encoding.ASCII.GetString(resp, pos, 15).Trim();
                            byte type = resp[pos + 15];
                            byte flags = resp[pos + 16];
                            bool isGroup = (flags & 0x80) != 0;
                            if (!isGroup && (type == 0x00 || type == 0x20) && !string.IsNullOrEmpty(name) && !name.StartsWith("__"))
                            {
                                return name;
                            }
                            pos += 18;
                        }
                    }
                }
            }
            catch { }
            return "";
        }

        public void RecordLink(NicDataset ds, string srcIp, string dstIp, string label, int bytes)
        {
            if (ds == null) return;
            string a = string.CompareOrdinal(srcIp, dstIp) <= 0 ? srcIp : dstIp;
            string b = string.CompareOrdinal(srcIp, dstIp) <= 0 ? dstIp : srcIp;
            string key = a + "<->" + b;
            var link = ds.ActiveLinks.GetOrAdd(key, k => new FlowLink
            {
                Key = k,
                SrcIp = a,
                DstIp = b,
                Label = label,
                LastSeen = DateTime.Now
            });
            link.LastSeen = DateTime.Now;
            if (!string.IsNullOrEmpty(label)) link.Label = label;
            Interlocked.Add(ref link.WinBytes, bytes);
            Interlocked.Add(ref link.TotalBytes, bytes);
        }

        private void EvaluateCrossWireLeak()
        {
            var nics = Datasets.Values.Where(d => d.Adapter != null && d.Adapter.IsUp).ToList();
            if (nics.Count < 2) return;
            var a = nics[0];
            var b = nics[1];

            // Determine primary observed /24 subnet on each NIC dataset
            string subA = a.ObservedSubnets.OrderByDescending(kv => kv.Value).Select(kv => kv.Key).FirstOrDefault() ?? a.ActiveCidr;
            string subB = b.ObservedSubnets.OrderByDescending(kv => kv.Value).Select(kv => kv.Key).FirstOrDefault() ?? b.ActiveCidr;
            DualNicSameSegment = !string.IsNullOrEmpty(subA) && string.Equals(subA, subB, StringComparison.OrdinalIgnoreCase);

            var shared = new List<string>();
            foreach (var mac in a.SeenMacToIp.Keys)
            {
                if (b.SeenMacToIp.ContainsKey(mac) && !LocalHostMacs.Contains(mac))
                {
                    string ipA = a.SeenMacToIp[mac];
                    string ipB = b.SeenMacToIp[mac];
                    string label = mac + (!string.IsNullOrEmpty(ipA) ? (" (" + ipA + ")") : (!string.IsNullOrEmpty(ipB) ? (" (" + ipB + ")") : ""));
                    shared.Add(label);
                }
            }
            CrossWireSharedMacs = shared;

            // Cross-dataset analysis result: raise CROSS_WIRE_LEAK on both involved NIC datasets without mixing their Hosts
            bool shouldAlert = (!DualNicSameSegment || IsolateCrossWireCheck) && (CrossWireSyncHits >= 3 || shared.Count >= 1);
            if (shouldAlert)
            {
                string sample = string.Join(", ", shared.Take(5));
                foreach (var targetDs in new[] { a, b })
                {
                    RaiseAlert(
                        targetDs,
                        "CROSS_WIRE_LEAK",
                        "CROSS_WIRE_LEAK",
                        "critical",
                        string.Format("检测到双物理网段串线 / 二层泄露！(同帧碰撞 {0} 次, 跨接设备 {1} 台)", CrossWireSyncHits, shared.Count),
                        a.Adapter.Name + " <-> " + b.Adapter.Name,
                        "",
                        "双网段串线",
                        string.Format("物理网卡 [{0}] (网段 {1}) 与 [{2}] (网段 {3}) 同时捕获到了相同的二层流量：200ms 内同步广播帧碰撞 {4} 次，双边同时现身的非本机 MAC 共 {5} 个：{6}。",
                            a.Adapter.Name, string.IsNullOrEmpty(subA) ? "未知" : subA,
                            b.Adapter.Name, string.IsNullOrEmpty(subB) ? "未知" : subB,
                            CrossWireSyncHits, shared.Count, string.IsNullOrEmpty(sample) ? "见同步广播帧" : sample),
                        "两个本应物理隔离的局域网之间存在二层串通，常见原因：① 有人误用网线将两套网络的交换机直接插在一起；② 某台无线 AP/路由器同时桥接了两个网段；③ 某台双网卡终端开启了 Windows 网桥。",
                        "1. 核对上述双边同时现身的 MAC 对应设备位置；2. 逐一拔除两套核心交换机上的可疑级联线，观察同帧碰撞次数是否停止增长；3. 若当前两网卡本就是接在同一台路由器的主口+镜像口，请关闭顶部【物理隔离串线检测】开关。",
                        "进入维盟后台：【防御配置】->【ARP列表】查对上述 MAC 所在接口并排查物理网线。",
                        "进入 TP-LINK 后台：【终端管理】查找上述 MAC 对应终端并核实交换机级联口。"
                    );
                }
            }
            else
            {
                foreach (var d in Datasets.Values)
                {
                    AnomalyAlert removed;
                    d.Alerts.TryRemove("CROSS_WIRE_LEAK", out removed);
                }
            }
        }

        public string InferRole(HostStats h)
        {
            if (!h.IsLocalSubnet) return "rogue";
            if (h.IsGateway || string.Equals(h.Ip, ActiveAdapter.Gateway, StringComparison.OrdinalIgnoreCase)) return "gateway";
            if (LocalHostIps.Contains(h.Ip) || string.Equals(h.Ip, ActiveAdapter.Ip, StringComparison.OrdinalIgnoreCase)) return "probe";

            string v = (h.Vendor ?? "").ToUpperInvariant();
            string n = (h.Hostname ?? "").ToUpperInvariant();

            if (v.Contains("QNAP") || v.Contains("SYNOLOGY") || v.Contains("NAS") || n.Contains("NAS")) return "nas";
            if (v.Contains("NETGEAR") || v.Contains("网件") || v.Contains("TP-LINK") || v.Contains("WAYOS") || v.Contains("H3C") || v.Contains("新华三") || n.Contains("WNDR") || n.Contains("TL-W")) return "netdev";
            if (v.Contains("创米") || v.Contains("领普") || v.Contains("海康") || n.Contains("CAMERA") || n.Contains("DOORBELL") || n.Contains("IPC")) return "camera";
            if (v.Contains("移动终端") || v.Contains("小米") || v.Contains("华为") || n.Contains("REDMI") || n.Contains("XIAOMI") || n.Contains("OPPO") || n.Contains("VIVO") || n.Contains("IPHONE") || n.Contains("IPAD") || n.Contains("ANDROID") || n.Contains("HUAWEI") || n.Contains("HONOR") || n.Contains("GALAXY") || n.Contains("PIXEL")) return "mobile";
            return "pc";
        }

        private double PingHost(string ip, int timeoutMs, out double lossPct)
        {
            lossPct = 0;
            int ok = 0;
            long totalMs = 0;
            int tries = 2;
            for (int i = 0; i < tries; i++)
            {
                try
                {
                    using (var p = new Ping())
                    {
                        var r = p.Send(ip, timeoutMs);
                        if (r != null && r.Status == IPStatus.Success)
                        {
                            ok++;
                            totalMs += r.RoundtripTime;
                        }
                    }
                }
                catch { }
            }
            lossPct = (tries - ok) * 100.0 / tries;
            return ok > 0 ? (double)totalMs / ok : -1;
        }

        public void RecordGhostSnapshot(NicDataset ds, HostStats h)
        {
            if (ds == null || h == null || string.IsNullOrEmpty(h.Ip)) return;
            ds.Recent24hHosts[h.Ip] = new GhostHostRecord
            {
                Ip = h.Ip,
                Mac = h.Mac,
                Vendor = h.Vendor,
                Hostname = h.Hostname,
                Role = InferRole(h),
                IsLocal = h.IsLocalSubnet,
                TotalMB = (h.TotalTxBytes + h.TotalRxBytes) / (1024.0 * 1024.0),
                LastSeen = h.LastSeen
            };
        }

        private void ScrubGatewayMacFromEndpoints(NicDataset ds)
        {
            if (ds == null || string.IsNullOrEmpty(ds.GatewayMac)) return;
            foreach (var h in ds.Hosts.Values)
            {
                bool isGw = h.IsGateway || string.Equals(h.Ip, ds.Adapter.Gateway, StringComparison.OrdinalIgnoreCase);
                if (isGw) continue;
                DateTime _dt;
                h.SeenMacs.TryRemove(ds.GatewayMac, out _dt);
                if (string.Equals(h.Mac, ds.GatewayMac, StringComparison.OrdinalIgnoreCase))
                {
                    string realMac = h.SeenMacs.Keys.FirstOrDefault(m => !string.Equals(m, ds.GatewayMac, StringComparison.OrdinalIgnoreCase)) ?? "";
                    h.Mac = realMac;
                    h.Vendor = !string.IsNullOrEmpty(realMac) ? OuiDb.Lookup(realMac) : "未知设备";
                }
                if (h.SeenMacs.Count <= 1)
                {
                    AnomalyAlert _rm;
                    ds.Alerts.TryRemove("ARP_CONFLICT_" + h.Ip, out _rm);
                }
            }
        }

        public HostStats GetOrAddHost(NicDataset ds, string ip, string mac, bool touchLastSeen = true)
        {
            if (ds == null) ds = ActiveDataset;
            string normMac = NormalizeMac(mac);
            var h = ds.Hosts.GetOrAdd(ip, k => new HostStats
            {
                Ip = k,
                FirstSeen = DateTime.Now,
                LastSeen = DateTime.Now,
                IsLocalSubnet = ds.IsInSubnet(k),
                IsGateway = string.Equals(k, ds.Adapter.Gateway, StringComparison.OrdinalIgnoreCase)
            });

            if (touchLastSeen) h.LastSeen = DateTime.Now;
            h.IsLocalSubnet = ds.IsInSubnet(ip);
            bool isGwHost = h.IsGateway || string.Equals(ip, ds.Adapter.Gateway, StringComparison.OrdinalIgnoreCase);
            if (IsValidUnicastMac(normMac))
            {
                if (isGwHost)
                {
                    bool gwMacChanged = !string.Equals(ds.GatewayMac, normMac, StringComparison.OrdinalIgnoreCase);
                    ds.GatewayMac = normMac;
                    if (gwMacChanged) ScrubGatewayMacFromEndpoints(ds);
                }
                // In port-mirroring mode, router-forwarded L3 packets carry the gateway MAC; do not attribute them to LAN hosts
                bool isForeignGwMac = !isGwHost && !string.IsNullOrEmpty(ds.GatewayMac) &&
                    string.Equals(normMac, ds.GatewayMac, StringComparison.OrdinalIgnoreCase);
                if (!isForeignGwMac)
                {
                    h.Mac = normMac;
                    h.Vendor = OuiDb.Lookup(normMac);
                    if (string.IsNullOrEmpty(h.Hostname))
                    {
                        string obsName;
                        if (MacToObservedHostname.TryGetValue(normMac, out obsName) && !string.IsNullOrEmpty(obsName))
                        {
                            h.Hostname = obsName;
                        }
                        else if (!string.IsNullOrEmpty(ds.MatchedProfileId))
                        {
                            NetworkProfile mp;
                            KeyDeviceRecord kd;
                            if (NetworkProfiles.TryGetValue(ds.MatchedProfileId, out mp) &&
                                mp.KeyDevices.TryGetValue(normMac, out kd) &&
                                !string.IsNullOrEmpty(kd.Hostname))
                            {
                                h.Hostname = kd.Hostname;
                            }
                        }
                    }
                    // Only record MAC for ARP conflict check if this IP is in our local subnet
                    if (h.IsLocalSubnet)
                    {
                        var nowMac = DateTime.Now;
                        if (!string.IsNullOrEmpty(h.LastSeenMac) && !string.Equals(h.LastSeenMac, normMac, StringComparison.OrdinalIgnoreCase))
                        {
                            h.MacFlipTimes.Enqueue(nowMac);
                            while (h.MacFlipTimes.Count > 32)
                            {
                                DateTime _dropFt;
                                h.MacFlipTimes.TryDequeue(out _dropFt);
                            }
                        }
                        h.LastSeenMac = normMac;
                        h.SeenMacs[normMac] = nowMac;
                    }
                }
            }
            return h;
        }

        private void RaiseAlert(NicDataset ds, string id, string code, string severity, string title, string ip, string mac, string vendor, string evidence, string cause, string fixGen, string fixWayos, string fixTplink)
        {
            if (ds == null) ds = ActiveDataset;
            bool isNew = !ds.Alerts.ContainsKey(id);
            var now = DateTime.Now;
            var alObj = ds.Alerts.AddOrUpdate(id,
                k => new AnomalyAlert
                {
                    Id = id,
                    Code = code,
                    Severity = severity,
                    Title = title,
                    TargetIp = ip,
                    TargetMac = mac,
                    TargetVendor = vendor,
                    Evidence = evidence,
                    Cause = cause,
                    FixGeneral = fixGen,
                    FixWayOS = fixWayos,
                    FixTpLink = fixTplink,
                    FirstTime = now,
                    LastTime = now,
                    Count = 1
                },
                (k, old) =>
                {
                    old.LastTime = now;
                    old.Count++;
                    old.Evidence = evidence;
                    if (!string.IsNullOrEmpty(mac)) old.TargetMac = mac;
                    if (!string.IsNullOrEmpty(vendor)) old.TargetVendor = vendor;
                    return old;
                });

            string logKey = ds.Id + ":" + id;
            DateTime lastLogged;
            if (isNew || !_lastAlertLogTime.TryGetValue(logKey, out lastLogged) || (now - lastLogged).TotalSeconds >= 300)
            {
                _lastAlertLogTime[logKey] = now;
                WriteLog(severity == "critical" ? "CRIT" : "WARN",
                    string.Format("[{0}][{1}] {2} | 节点: {3} [{4} {5}] | 累计: {6}次 | 证据: {7}",
                        ds.Adapter.Name, code, title, ip, mac, vendor, alObj.Count, evidence));
            }
        }

        // Helpers
        private static string TryExtractMdnsAnswerHost(byte[] buf, int offset, int len)
        {
            try
            {
                if (len < 16) return "";
                ushort qdcount = (ushort)((buf[offset + 4] << 8) | buf[offset + 5]);
                ushort ancount = (ushort)((buf[offset + 6] << 8) | buf[offset + 7]);
                if (ancount == 0 || qdcount > 10) return "";
                int pos = offset + 12;
                int end = offset + len;
                // Skip question section if present
                for (int q = 0; q < qdcount && pos < end; q++)
                {
                    while (pos < end)
                    {
                        byte l = buf[pos++];
                        if (l == 0) break;
                        if ((l & 0xC0) == 0xC0) { pos++; break; }
                        pos += l;
                    }
                    pos += 4; // QTYPE + QCLASS
                }
                if (pos >= end) return "";
                // Parse first answer record's owner name (follows pointer if compressed)
                var sb = new StringBuilder();
                int p = pos;
                int jumps = 0;
                while (p < end && jumps < 16)
                {
                    byte l = buf[p];
                    if (l == 0) break;
                    if ((l & 0xC0) == 0xC0)
                    {
                        if (p + 1 >= end) break;
                        int ptr = ((l & 0x3F) << 8) | buf[p + 1];
                        if (offset + ptr >= end) break;
                        p = offset + ptr;
                        jumps++;
                        continue;
                    }
                    p++;
                    if (p + l > end) break;
                    if (sb.Length > 0) sb.Append('.');
                    sb.Append(Encoding.UTF8.GetString(buf, p, l));
                    p += l;
                    jumps++;
                }
                string name = sb.ToString();
                if (name.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
                {
                    string baseName = name.Substring(0, name.Length - 6);
                    if (!baseName.StartsWith("_") && !baseName.Contains("._tcp") && !baseName.Contains("._udp") && baseName.Length >= 2 && baseName.Length <= 48)
                    {
                        return baseName;
                    }
                }
            }
            catch { }
            return "";
        }

        private static string TryExtractDnsQName(byte[] buf, int offset, int len)
        {
            try
            {
                if (len < 16) return "";
                ushort qdcount = (ushort)((buf[offset + 4] << 8) | buf[offset + 5]);
                if (qdcount == 0 || qdcount > 10) return "";
                int pos = offset + 12;
                int end = offset + len;
                var sb = new StringBuilder();
                int jumps = 0;
                while (pos < end && buf[pos] != 0 && jumps < 15)
                {
                    byte labelLen = buf[pos];
                    if ((labelLen & 0xC0) == 0xC0) break;
                    if (labelLen > 63 || pos + 1 + labelLen >= end) return "";
                    if (sb.Length > 0) sb.Append('.');
                    sb.Append(Encoding.ASCII.GetString(buf, pos + 1, labelLen));
                    pos += 1 + labelLen;
                    jumps++;
                }
                string d = sb.ToString();
                if (d.Length >= 4 && d.IndexOf('.') > 0 && !d.EndsWith(".arpa", StringComparison.OrdinalIgnoreCase))
                {
                    return d;
                }
            }
            catch { }
            return "";
        }

        private static string TryExtractTlsSni(byte[] buf, int offset, int len)
        {
            try
            {
                // TLS Handshake record: 0x16, version 0x0301..0x0303, Handshake type 0x01 (ClientHello)
                if (len < 45 || buf[offset] != 0x16 || buf[offset + 5] != 0x01) return "";
                int pos = offset + 43; // Skip fixed ClientHello header
                int end = offset + len;
                if (pos >= end) return "";
                int sessionIdLen = buf[pos];
                pos += 1 + sessionIdLen;
                if (pos + 2 >= end) return "";
                int cipherLen = (buf[pos] << 8) | buf[pos + 1];
                pos += 2 + cipherLen;
                if (pos + 1 >= end) return "";
                int compLen = buf[pos];
                pos += 1 + compLen;
                if (pos + 2 >= end) return "";
                int extTotalLen = (buf[pos] << 8) | buf[pos + 1];
                pos += 2;
                int extEnd = Math.Min(end, pos + extTotalLen);
                while (pos + 4 < extEnd)
                {
                    int extType = (buf[pos] << 8) | buf[pos + 1];
                    int extLen = (buf[pos + 2] << 8) | buf[pos + 3];
                    pos += 4;
                    if (extType == 0 && pos + 5 < extEnd) // server_name extension
                    {
                        int nameType = buf[pos + 2];
                        int nameLen = (buf[pos + 3] << 8) | buf[pos + 4];
                        if (nameType == 0 && nameLen > 3 && nameLen < 120 && pos + 5 + nameLen <= extEnd)
                        {
                            return Encoding.ASCII.GetString(buf, pos + 5, nameLen);
                        }
                    }
                    pos += extLen;
                }
            }
            catch { }
            return "";
        }

        private static string TryExtractHttpHost(byte[] buf, int offset, int len)
        {
            try
            {
                int checkLen = Math.Min(len, 512);
                if (checkLen < 16) return "";
                string s = Encoding.ASCII.GetString(buf, offset, checkLen);
                if (!s.StartsWith("GET ") && !s.StartsWith("POST ") && !s.StartsWith("HEAD ")) return "";
                int idx = s.IndexOf("Host:", StringComparison.OrdinalIgnoreCase);
                if (idx >= 0)
                {
                    int lineEnd = s.IndexOf('\r', idx);
                    if (lineEnd > idx + 5)
                    {
                        return s.Substring(idx + 5, lineEnd - (idx + 5)).Trim();
                    }
                }
            }
            catch { }
            return "";
        }

        private static ulong ComputeFlowKey(string srcIp, string dstIp, ushort srcPort, ushort dstPort)
        {
            ulong h1 = IpToUint(srcIp);
            ulong h2 = IpToUint(dstIp);
            return (h1 << 32) ^ (h2 << 16) ^ ((ulong)srcPort << 8) ^ dstPort;
        }

        public bool IsInCurrentSubnet(string ip)
        {
            if (SubnetNetUint == 0 || SubnetMaskUint == 0) return true;
            uint u = IpToUint(ip);
            return (u & SubnetMaskUint) == SubnetNetUint;
        }

        public static bool IsPrivateOrLocalIp(string ip)
        {
            uint u = IpToUint(ip);
            if (u == 0) return false;
            byte b1 = (byte)(u >> 24);
            byte b2 = (byte)((u >> 16) & 0xFF);
            if (b1 == 10) return true;
            if (b1 == 172 && b2 >= 16 && b2 <= 31) return true;
            if (b1 == 192 && b2 == 168) return true;
            if (b1 == 169 && b2 == 254) return true;
            return false;
        }

        public static uint IpToUint(string ip)
        {
            IPAddress addr;
            if (!IPAddress.TryParse(ip, out addr) || addr.AddressFamily != AddressFamily.InterNetwork) return 0;
            byte[] b = addr.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        public static string UintToIp(uint u)
        {
            return string.Format("{0}.{1}.{2}.{3}", (u >> 24) & 0xFF, (u >> 16) & 0xFF, (u >> 8) & 0xFF, u & 0xFF);
        }

        public static string ComputeCidr(string ip, string mask)
        {
            if (string.IsNullOrEmpty(ip)) return "10.0.0.0/24";
            uint ipU = IpToUint(ip);
            uint maskU = IpToUint(mask);
            if (maskU == 0) maskU = 0xFFFFFF00u;
            uint netU = ipU & maskU;
            int bits = 0;
            uint m = maskU;
            while ((m & 0x80000000u) != 0)
            {
                bits++;
                m <<= 1;
            }
            return UintToIp(netU) + "/" + bits;
        }

        public static void ParseCidr(string cidr, out uint netU, out uint maskU)
        {
            netU = 0;
            maskU = 0xFFFFFF00u;
            try
            {
                var parts = cidr.Split('/');
                uint ip = IpToUint(parts[0]);
                int bits = parts.Length > 1 ? int.Parse(parts[1]) : 24;
                maskU = bits <= 0 ? 0 : (0xFFFFFFFFu << (32 - bits));
                netU = ip & maskU;
            }
            catch { }
        }

        public static string FormatMac(byte[] b, int offset = 0)
        {
            if (b == null || b.Length < offset + 6) return "";
            return string.Format("{0:X2}:{1:X2}:{2:X2}:{3:X2}:{4:X2}:{5:X2}",
                b[offset], b[offset + 1], b[offset + 2], b[offset + 3], b[offset + 4], b[offset + 5]);
        }

        public static string NormalizeMac(string mac)
        {
            if (string.IsNullOrEmpty(mac)) return "";
            string s = mac.Trim().Replace("-", ":").ToUpperInvariant();
            var parts = s.Split(':');
            if (parts.Length == 6)
            {
                for (int i = 0; i < 6; i++)
                {
                    if (parts[i].Length == 1) parts[i] = "0" + parts[i];
                }
                return string.Join(":", parts);
            }
            return s;
        }

        public static bool IsValidUnicastMac(string mac)
        {
            if (string.IsNullOrEmpty(mac) || mac.Length < 11) return false;
            string n = NormalizeMac(mac);
            if (n == "00:00:00:00:00:00" || n == "FF:FF:FF:FF:FF:FF") return false;
            if (n.StartsWith("01:00:5E") || n.StartsWith("33:33:")) return false;
            return n.Length == 17;
        }

        public bool SendPopupMessage(string targetIp, string message, string user, string pass, out string detail, out string hint)
        {
            detail = "";
            hint = "";
            IPAddress parsed;
            if (string.IsNullOrWhiteSpace(targetIp) || !IPAddress.TryParse(targetIp.Trim(), out parsed) || parsed.AddressFamily != AddressFamily.InterNetwork)
            {
                detail = "无效的目标 IPv4 地址";
                return false;
            }
            string ip = parsed.ToString();
            string cleanMsg = (message ?? "").Replace("\r", " ").Replace("\n", " ").Replace("\"", "'").Trim();
            if (string.IsNullOrEmpty(cleanMsg))
            {
                detail = "消息内容不能为空";
                return false;
            }
            if (cleanMsg.Length > 220) cleanMsg = cleanMsg.Substring(0, 220);

            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                detail = "仅 Windows 探针支持远程桌面弹窗推送";
                return false;
            }

            bool mountedIpc = false;
            IntPtr hServer = IntPtr.Zero;
            IntPtr pSessions = IntPtr.Zero;
            try
            {
                if (!string.IsNullOrWhiteSpace(user))
                {
                    string safeUser = user.Replace("\"", "").Trim();
                    string safePass = (pass ?? "").Replace("\"", "");
                    var netPsi = new ProcessStartInfo
                    {
                        FileName = "net.exe",
                        Arguments = string.Format("use \\\\{0}\\IPC$ \"{1}\" /user:\"{2}\"", ip, safePass, safeUser),
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    };
                    using (var np = Process.Start(netPsi))
                    {
                        np.WaitForExit(4000);
                        mountedIpc = (np.ExitCode == 0);
                    }
                }

                bool isSelf = (ip == "127.0.0.1" || LocalHostIps.Contains(ip));
                hServer = isSelf ? IntPtr.Zero : NativeWin.WTSOpenServer(ip);
                if (!isSelf && hServer == IntPtr.Zero)
                {
                    int err = Marshal.GetLastWin32Error();
                    detail = "无法打开目标主机服务 (Win32 Error " + err + ")";
                    hint = "请检查目标主机是否在线，或改用【深度侦察】识别设备。";
                    return false;
                }

                int sessCount = 0;
                bool enumOk = false;
                int enumErr = 0;
                var enumTask = Task.Run(() =>
                {
                    IntPtr ptr;
                    int cnt;
                    bool ok = NativeWin.WTSEnumerateSessions(hServer, 0, 1, out ptr, out cnt);
                    int e = ok ? 0 : Marshal.GetLastWin32Error();
                    return Tuple.Create(ok, ptr, cnt, e);
                });

                if (!enumTask.Wait(5000))
                {
                    detail = "连接目标设备 RPC 超时 (5秒无响应)";
                    hint = "对方可能是手机/路由器/已关机，或开启了 Windows 防火墙拦截 RPC。建议点击【深度侦察】查看主机名与 Web 管理页。";
                    WriteLog("INFO", string.Format("向 {0} 发送弹窗消息失败(超时): {1}", ip, cleanMsg));
                    return false;
                }

                enumOk = enumTask.Result.Item1;
                pSessions = enumTask.Result.Item2;
                sessCount = enumTask.Result.Item3;
                enumErr = enumTask.Result.Item4;

                if (!enumOk)
                {
                    detail = "远程弹窗被目标拒绝或不可达 (Win32 Error " + enumErr + ")";
                    if (enumErr == 5)
                    {
                        hint = "权限不足 (Error 5)：目标 Windows 拒绝了匿名/当前账户的远程消息请求。请展开下方填写目标机的管理员账号密码重试（或目标机需开启 AllowRemoteRPC）。";
                    }
                    else if (enumErr == 1722 || enumErr == 1753 || enumErr == 53)
                    {
                        hint = "目标未开放 Windows RPC 弹窗服务 (Error " + enumErr + ")：对方可能是手机、路由器、Mac、或防火墙拦截了 135/445 端口。建议点击【深度侦察】识别设备。";
                    }
                    else
                    {
                        hint = "目标设备不支持或拦截了 Windows 远程弹窗 (Error " + enumErr + ")，建议改用【深度侦察】查主机名与开放端口。";
                    }
                    WriteLog("INFO", string.Format("向 {0} 发送弹窗消息未成功 (Error {1}): {2}", ip, enumErr, cleanMsg));
                    return false;
                }

                string title = "LanGuardian 网管通知";
                int titleBytes = title.Length * 2;
                int msgBytes = cleanMsg.Length * 2;
                int structSize = Marshal.SizeOf(typeof(NativeWin.WTS_SESSION_INFO));
                int sentCount = 0;
                int lastSendErr = 0;

                for (int i = 0; i < sessCount; i++)
                {
                    IntPtr cur = IntPtr.Add(pSessions, i * structSize);
                    var si = Marshal.PtrToStructure<NativeWin.WTS_SESSION_INFO>(cur);
                    // Send to active (0) or connected (1) user desktop sessions (skip Session 0 services)
                    if (si.SessionId > 0 && (si.State == 0 || si.State == 1))
                    {
                        int resp;
                        bool sent = NativeWin.WTSSendMessage(hServer, si.SessionId, title, titleBytes, cleanMsg, msgBytes, 0x00000040, 60, out resp, false);
                        if (sent) sentCount++;
                        else lastSendErr = Marshal.GetLastWin32Error();
                    }
                }

                if (sentCount > 0)
                {
                    detail = string.Format("弹窗消息已成功送达 {0}（已推送至 {1} 个活跃桌面会话）！", ip, sentCount);
                    hint = "对方屏幕上会立即弹出「LanGuardian 网管通知」系统窗口（60 秒或点击确定关闭）。";
                    WriteLog("INFO", string.Format("已通过 WTS API 向 {0} 发送弹窗消息({1}个会话): {2}", ip, sentCount, cleanMsg));
                    return true;
                }
                else
                {
                    detail = "已连上目标主机，但未找到可弹窗的活跃桌面会话" + (lastSendErr != 0 ? (" (Error " + lastSendErr + ")") : "");
                    hint = "目标电脑可能处于未登录/锁屏休眠状态，或拒绝了消息显示。";
                    WriteLog("INFO", string.Format("向 {0} 发送弹窗消息无活跃会话 (Error {1}): {2}", ip, lastSendErr, cleanMsg));
                    return false;
                }
            }
            catch (Exception ex)
            {
                detail = "调用 Windows 弹窗接口异常: " + ex.Message;
                hint = "请检查目标主机网络连通性或改用【深度侦察】。";
                return false;
            }
            finally
            {
                if (pSessions != IntPtr.Zero)
                {
                    try { NativeWin.WTSFreeMemory(pSessions); } catch { }
                }
                if (hServer != IntPtr.Zero)
                {
                    try { NativeWin.WTSCloseServer(hServer); } catch { }
                }
                if (mountedIpc)
                {
                    try
                    {
                        var delPsi = new ProcessStartInfo("net.exe", "use \\\\" + ip + "\\IPC$ /delete /y")
                        {
                            UseShellExecute = false,
                            CreateNoWindow = true
                        };
                        using (var dp = Process.Start(delPsi)) { dp.WaitForExit(2000); }
                    }
                    catch { }
                }
            }
        }

        public string ProbeHostDeep(string targetIp)
        {
            IPAddress parsed;
            if (string.IsNullOrWhiteSpace(targetIp) || !IPAddress.TryParse(targetIp.Trim(), out parsed) || parsed.AddressFamily != AddressFamily.InterNetwork)
            {
                return "{\"ok\":false,\"error\":\"无效的 IPv4 地址\"}";
            }
            string ip = parsed.ToString();
            string nbName = QueryNetBiosName(ip);
            string dnsName = "";
            try
            {
                var t = Dns.GetHostEntryAsync(ip);
                if (t.Wait(800) && t.Result != null && !string.IsNullOrEmpty(t.Result.HostName) && t.Result.HostName != ip)
                {
                    dnsName = t.Result.HostName;
                }
            }
            catch { }

            int[] ports = new[] { 80, 443, 8080, 8443, 445, 3389, 22, 554, 9100 };
            var openPorts = new ConcurrentBag<int>();
            Parallel.ForEach(ports, port =>
            {
                try
                {
                    using (var tcp = new TcpClient())
                    {
                        var ar = tcp.BeginConnect(ip, port, null, null);
                        if (ar.AsyncWaitHandle.WaitOne(450) && tcp.Connected)
                        {
                            openPorts.Add(port);
                            tcp.EndConnect(ar);
                        }
                    }
                }
                catch { }
            });
            var sortedPorts = openPorts.OrderBy(x => x).ToList();

            string httpTitle = "";
            foreach (int hp in new[] { 80, 8080 })
            {
                if (!sortedPorts.Contains(hp)) continue;
                try
                {
                    using (var tcp = new TcpClient())
                    {
                        tcp.ReceiveTimeout = 900;
                        tcp.SendTimeout = 900;
                        tcp.Connect(ip, hp);
                        using (var ns = tcp.GetStream())
                        {
                            byte[] req = Encoding.ASCII.GetBytes("GET / HTTP/1.0\r\nHost: " + ip + "\r\nUser-Agent: LanGuardian\r\nConnection: close\r\n\r\n");
                            ns.Write(req, 0, req.Length);
                            byte[] buf = new byte[4096];
                            int total = 0;
                            int n;
                            while (total < buf.Length && (n = ns.Read(buf, total, buf.Length - total)) > 0)
                            {
                                total += n;
                            }
                            string resp = Encoding.UTF8.GetString(buf, 0, total);
                            int t1 = resp.IndexOf("<title>", StringComparison.OrdinalIgnoreCase);
                            int t2 = t1 >= 0 ? resp.IndexOf("</title>", t1 + 7, StringComparison.OrdinalIgnoreCase) : -1;
                            if (t1 >= 0 && t2 > t1 + 7)
                            {
                                httpTitle = resp.Substring(t1 + 7, t2 - t1 - 7).Replace("\r", "").Replace("\n", " ").Trim();
                                if (httpTitle.Length > 80) httpTitle = httpTitle.Substring(0, 80);
                                break;
                            }
                        }
                    }
                }
                catch { }
            }

            string guess = "未知类型终端";
            if (sortedPorts.Contains(3389) || sortedPorts.Contains(445)) guess = "Windows 电脑 / 服务器 (支持 SMB/远程桌面)";
            else if (sortedPorts.Contains(9100)) guess = "网络打印机";
            else if (sortedPorts.Contains(554)) guess = "网络摄像头 / NVR 监控录像机";
            else if (!string.IsNullOrEmpty(httpTitle)) guess = "带 Web 管理界面的网络设备 (" + httpTitle + ")";
            else if (sortedPorts.Contains(22)) guess = "Linux / 嵌入式设备 / NAS";
            else if (sortedPorts.Count == 0) guess = "移动终端 / 开启防火墙的主机 (未开放常见端口)";

            HostStats hs;
            if (Hosts.TryGetValue(ip, out hs))
            {
                if (string.IsNullOrEmpty(hs.Hostname))
                {
                    if (!string.IsNullOrEmpty(nbName)) hs.Hostname = nbName;
                    else if (!string.IsNullOrEmpty(dnsName)) hs.Hostname = dnsName.Split('.')[0];
                    else if (!string.IsNullOrEmpty(httpTitle)) hs.Hostname = httpTitle;
                }
                if (sortedPorts.Count > 0) hs.AddActivity("开放端口: " + string.Join(",", sortedPorts));
                if (!string.IsNullOrEmpty(httpTitle)) hs.AddActivity("Web标题: " + httpTitle);
            }

            Func<string, string> esc = s => string.IsNullOrEmpty(s) ? "" : s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", " ").Replace("\n", " ");
            return string.Format(
                "{{\"ok\":true,\"ip\":\"{0}\",\"netbios\":\"{1}\",\"dns\":\"{2}\",\"httpTitle\":\"{3}\",\"ports\":[{4}],\"guess\":\"{5}\"}}",
                esc(ip), esc(nbName), esc(dnsName), esc(httpTitle), string.Join(",", sortedPorts), esc(guess));
        }

        private static string GetNotesPath()
        {
            try { return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "LanGuardian_Notes.json"); }
            catch { return "LanGuardian_Notes.json"; }
        }

        private static string JsonEsc(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", " ").Replace("\n", " ");
        }

        public string BuildNotesJson()
        {
            var sb = new StringBuilder();
            sb.Append("{\n");
            sb.Append("  \"schemaVersion\": 1,\n");
            sb.Append("  \"appVersion\": \"" + JsonEsc(AppVersion) + "\",\n");
            sb.Append("  \"updatedAt\": \"" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\",\n");
            sb.Append("  \"notes\": [\n");
            var list = DeviceNotes.Values.OrderBy(n => n.Alias).ThenBy(n => n.Mac).ToList();
            for (int i = 0; i < list.Count; i++)
            {
                var n = list[i];
                sb.AppendFormat("    {{\"mac\":\"{0}\",\"alias\":\"{1}\",\"owner\":\"{2}\",\"location\":\"{3}\",\"note\":\"{4}\",\"lastIp\":\"{5}\",\"updatedAt\":\"{6}\"}}{7}\n",
                    JsonEsc(n.Mac), JsonEsc(n.Alias), JsonEsc(n.Owner), JsonEsc(n.Location), JsonEsc(n.Note), JsonEsc(n.LastIp), JsonEsc(n.UpdatedAt),
                    i < list.Count - 1 ? "," : "");
            }
            sb.Append("  ]\n}");
            return sb.ToString();
        }

        public void SaveDeviceNotesToDisk()
        {
            try
            {
                string json = BuildNotesJson();
                lock (_notesLock)
                {
                    File.WriteAllText(GetNotesPath(), json, new UTF8Encoding(false));
                }
            }
            catch { }
        }

        public void LoadDeviceNotes()
        {
            try
            {
                string p = GetNotesPath();
                if (!File.Exists(p)) return;
                string json;
                lock (_notesLock) { json = File.ReadAllText(p, Encoding.UTF8); }
                ImportDeviceNotesJson(json, false, false);
            }
            catch { }
        }

        private string GetNetworkProfilesPath()
        {
            return Path.Combine(LogDirectory, "network_profiles.json");
        }

        private bool IsKeyInfrastructureDevice(HostStats h, string role)
        {
            if (h == null || !h.IsLocalSubnet || !IsValidUnicastMac(h.Mac)) return false;
            if (IsLocallyAdministeredMac(h.Mac)) return false;
            if (h.IsGateway) return true;
            if (role == "gateway" || role == "netdev" || role == "nas" || role == "camera" || role == "printer") return true;
            if (LookupNote(h.Mac, h.Ip) != null) return true;
            return false;
        }

        private static bool IsLocallyAdministeredMac(string mac)
        {
            if (string.IsNullOrEmpty(mac) || mac.Length < 2) return false;
            try
            {
                int b0 = Convert.ToInt32(mac.Substring(0, 2), 16);
                return (b0 & 0x02) != 0;
            }
            catch { return false; }
        }

        public string BuildNetworkProfilesJson()
        {
            var profs = NetworkProfiles.Values
                .OrderByDescending(p => p.LastSeen)
                .ToList();
            string curId = ActiveDataset != null ? (ActiveDataset.MatchedProfileId ?? "") : "";
            var sb = new StringBuilder();
            sb.Append("{\n");
            sb.Append("  \"appVersion\": \"" + JsonEsc(AppVersion) + "\",\n");
            sb.Append("  \"updatedAt\": \"" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\",\n");
            sb.Append("  \"currentProfileId\": \"" + JsonEsc(curId) + "\",\n");
            sb.Append("  \"profiles\": [\n");
            for (int i = 0; i < profs.Count; i++)
            {
                var p = profs[i];
                sb.Append("    {");
                sb.Append("\"id\":\"" + JsonEsc(p.Id) + "\",");
                sb.Append("\"cidr\":\"" + JsonEsc(p.Cidr) + "\",");
                sb.Append("\"gatewayIp\":\"" + JsonEsc(p.GatewayIp) + "\",");
                sb.Append("\"gatewayMac\":\"" + JsonEsc(p.GatewayMac) + "\",");
                sb.Append("\"gatewayVendor\":\"" + JsonEsc(p.GatewayVendor) + "\",");
                sb.Append("\"adapterName\":\"" + JsonEsc(p.AdapterName) + "\",");
                sb.Append("\"firstSeen\":\"" + JsonEsc(p.FirstSeen) + "\",");
                sb.Append("\"lastSeen\":\"" + JsonEsc(p.LastSeen) + "\",");
                sb.Append("\"visitCount\":\"" + p.VisitCount + "\",");
                sb.Append("\"keyDeviceCount\":\"" + p.KeyDevices.Count + "\"");
                sb.Append("}" + (i < profs.Count - 1 ? "," : "") + "\n");
            }
            sb.Append("  ],\n");
            sb.Append("  \"devices\": [\n");
            var allDevs = new List<Tuple<string, KeyDeviceRecord>>();
            foreach (var p in profs)
            {
                foreach (var d in p.KeyDevices.Values.OrderByDescending(x => x.LastSeen).Take(256))
                {
                    allDevs.Add(Tuple.Create(p.Id, d));
                }
            }
            for (int i = 0; i < allDevs.Count; i++)
            {
                string pid = allDevs[i].Item1;
                var d = allDevs[i].Item2;
                sb.Append("    {");
                sb.Append("\"profileId\":\"" + JsonEsc(pid) + "\",");
                sb.Append("\"mac\":\"" + JsonEsc(d.Mac) + "\",");
                sb.Append("\"ip\":\"" + JsonEsc(d.Ip) + "\",");
                sb.Append("\"vendor\":\"" + JsonEsc(d.Vendor) + "\",");
                sb.Append("\"role\":\"" + JsonEsc(d.Role) + "\",");
                sb.Append("\"hostname\":\"" + JsonEsc(d.Hostname) + "\",");
                sb.Append("\"firstSeen\":\"" + JsonEsc(d.FirstSeen) + "\",");
                sb.Append("\"lastSeen\":\"" + JsonEsc(d.LastSeen) + "\"");
                sb.Append("}" + (i < allDevs.Count - 1 ? "," : "") + "\n");
            }
            sb.Append("  ]\n}");
            return sb.ToString();
        }

        public void SaveNetworkProfilesToDisk()
        {
            try
            {
                string json = BuildNetworkProfilesJson();
                lock (_profilesLock)
                {
                    File.WriteAllText(GetNetworkProfilesPath(), json, new UTF8Encoding(false));
                }
                _profilesDirty = false;
            }
            catch { }
        }

        private List<Dictionary<string, string>> ParseJsonArrayObjects(string json, string arrayKey)
        {
            var res = new List<Dictionary<string, string>>();
            if (string.IsNullOrWhiteSpace(json)) return res;
            int idx = json.IndexOf("\"" + arrayKey + "\"", StringComparison.OrdinalIgnoreCase);
            if (idx < 0) return res;
            int arrStart = json.IndexOf('[', idx);
            if (arrStart < 0) return res;
            int pos = arrStart + 1;
            int len = json.Length;
            while (pos < len)
            {
                while (pos < len && (json[pos] == ' ' || json[pos] == '\r' || json[pos] == '\n' || json[pos] == '\t' || json[pos] == ',')) pos++;
                if (pos >= len || json[pos] == ']') break;
                if (json[pos] != '{') { pos++; continue; }
                int objStart = pos;
                bool inStr = false;
                bool escNext = false;
                int objEnd = -1;
                for (int i = objStart + 1; i < len; i++)
                {
                    char c = json[i];
                    if (escNext) { escNext = false; continue; }
                    if (c == '\\' && inStr) { escNext = true; continue; }
                    if (c == '"') { inStr = !inStr; continue; }
                    if (!inStr && c == '}') { objEnd = i; break; }
                }
                if (objEnd < 0) break;
                res.Add(ParseFlatJsonObject(json.Substring(objStart + 1, objEnd - objStart - 1)));
                pos = objEnd + 1;
            }
            return res;
        }

        public void LoadNetworkProfiles()
        {
            try
            {
                string p = GetNetworkProfilesPath();
                if (!File.Exists(p)) return;
                string json;
                lock (_profilesLock) { json = File.ReadAllText(p, Encoding.UTF8); }
                var profObjs = ParseJsonArrayObjects(json, "profiles");
                foreach (var kv in profObjs)
                {
                    string id = kv.ContainsKey("id") ? kv["id"].Trim() : "";
                    if (string.IsNullOrEmpty(id)) continue;
                    int vc = 1;
                    if (kv.ContainsKey("visitCount")) int.TryParse(kv["visitCount"], out vc);
                    if (vc < 1) vc = 1;
                    NetworkProfiles[id] = new NetworkProfile
                    {
                        Id = id,
                        Cidr = kv.ContainsKey("cidr") ? kv["cidr"].Trim() : "",
                        GatewayIp = kv.ContainsKey("gatewayIp") ? kv["gatewayIp"].Trim() : "",
                        GatewayMac = kv.ContainsKey("gatewayMac") ? NormalizeMac(kv["gatewayMac"].Trim()) : "",
                        GatewayVendor = kv.ContainsKey("gatewayVendor") ? kv["gatewayVendor"].Trim() : "",
                        AdapterName = kv.ContainsKey("adapterName") ? kv["adapterName"].Trim() : "",
                        FirstSeen = kv.ContainsKey("firstSeen") ? kv["firstSeen"].Trim() : "",
                        LastSeen = kv.ContainsKey("lastSeen") ? kv["lastSeen"].Trim() : "",
                        VisitCount = vc
                    };
                }
                var devObjs = ParseJsonArrayObjects(json, "devices");
                foreach (var kv in devObjs)
                {
                    string pid = kv.ContainsKey("profileId") ? kv["profileId"].Trim() : "";
                    string mac = kv.ContainsKey("mac") ? NormalizeMac(kv["mac"].Trim()) : "";
                    NetworkProfile prof;
                    if (string.IsNullOrEmpty(pid) || string.IsNullOrEmpty(mac) || !NetworkProfiles.TryGetValue(pid, out prof)) continue;
                    prof.KeyDevices[mac] = new KeyDeviceRecord
                    {
                        Mac = mac,
                        Ip = kv.ContainsKey("ip") ? kv["ip"].Trim() : "",
                        Vendor = kv.ContainsKey("vendor") ? kv["vendor"].Trim() : "",
                        Role = kv.ContainsKey("role") ? kv["role"].Trim() : "netdev",
                        Hostname = kv.ContainsKey("hostname") ? kv["hostname"].Trim() : "",
                        FirstSeen = kv.ContainsKey("firstSeen") ? kv["firstSeen"].Trim() : "",
                        LastSeen = kv.ContainsKey("lastSeen") ? kv["lastSeen"].Trim() : ""
                    };
                }
                if (NetworkProfiles.Count > 0)
                {
                    WriteLog("INFO", string.Format("已加载历史网络档案: {0} 个网络，累计 {1} 台核心设备 MAC 记录",
                        NetworkProfiles.Count, NetworkProfiles.Values.Sum(x => x.KeyDevices.Count)));
                }
            }
            catch { }
        }

        private void ApplyKnownNetworkProfileIfMatched(NicDataset ds, bool incrementVisit)
        {
            if (ds == null || NetworkProfiles.Count == 0) return;
            NetworkProfile matched = null;
            if (!string.IsNullOrEmpty(ds.GatewayMac))
            {
                matched = NetworkProfiles.Values
                    .Where(p => string.Equals(p.GatewayMac, ds.GatewayMac, StringComparison.OrdinalIgnoreCase) &&
                                (string.IsNullOrEmpty(ds.ActiveCidr) || string.Equals(p.Cidr, ds.ActiveCidr, StringComparison.OrdinalIgnoreCase)))
                    .OrderByDescending(p => p.LastSeen)
                    .FirstOrDefault();
            }
            if (matched == null && !string.IsNullOrEmpty(ds.ActiveCidr))
            {
                matched = NetworkProfiles.Values
                    .Where(p => string.Equals(p.Cidr, ds.ActiveCidr, StringComparison.OrdinalIgnoreCase))
                    .OrderByDescending(p => p.LastSeen)
                    .FirstOrDefault();
            }
            if (matched == null && ds.SeenMacToIp.Count > 0)
            {
                matched = NetworkProfiles.Values
                    .Where(p => !string.IsNullOrEmpty(p.GatewayMac) && ds.SeenMacToIp.ContainsKey(p.GatewayMac))
                    .OrderByDescending(p => p.LastSeen)
                    .FirstOrDefault();
            }
            if (matched == null) return;

            bool firstMatchInSession = !string.Equals(ds.MatchedProfileId, matched.Id, StringComparison.OrdinalIgnoreCase);
            ds.MatchedProfileId = matched.Id;

            if (string.IsNullOrEmpty(ds.ActiveCidr) && !string.IsNullOrEmpty(matched.Cidr))
            {
                ds.ApplyCidr(matched.Cidr, false);
                ds.Adapter.Cidr = matched.Cidr;
            }
            if (string.IsNullOrEmpty(ds.Adapter.Gateway) && !string.IsNullOrEmpty(matched.GatewayIp))
            {
                ds.Adapter.Gateway = matched.GatewayIp;
            }
            if (string.IsNullOrEmpty(ds.GatewayMac) && !string.IsNullOrEmpty(matched.GatewayMac))
            {
                ds.GatewayMac = matched.GatewayMac;
                ScrubGatewayMacFromEndpoints(ds);
            }

            // Enrich currently seen hosts with memorized key-device hostnames
            foreach (var h in ds.Hosts.Values)
            {
                KeyDeviceRecord kd;
                if (IsValidUnicastMac(h.Mac) && matched.KeyDevices.TryGetValue(h.Mac, out kd))
                {
                    if (string.IsNullOrEmpty(h.Hostname) && !string.IsNullOrEmpty(kd.Hostname))
                    {
                        h.Hostname = kd.Hostname;
                    }
                }
            }

            if (firstMatchInSession && incrementVisit)
            {
                matched.VisitCount++;
                matched.LastSeen = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                if (!string.IsNullOrEmpty(ds.Adapter.Name)) matched.AdapterName = ds.Adapter.Name;
                _profilesDirty = true;
                WriteLog("INFO", string.Format("网卡 [{0}] 匹配历史网络档案: {1} (网关 {2} / {3}，已记忆 {4} 台核心设备，第 {5} 次接入)",
                    ds.Adapter.Name, matched.Cidr, matched.GatewayIp, matched.GatewayMac, matched.KeyDevices.Count, matched.VisitCount));
            }
        }

        private void RecordNetworkProfileSnapshot(NicDataset ds, bool flushImmediately)
        {
            if (ds == null || string.IsNullOrEmpty(ds.ActiveCidr) || !IsValidUnicastMac(ds.GatewayMac)) return;
            string now = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            string gwIp = !string.IsNullOrEmpty(ds.Adapter.Gateway) ? ds.Adapter.Gateway : (ds.SubnetNetUint != 0 ? UintToIp(ds.SubnetNetUint + 1) : "");
            string pid = ds.ActiveCidr + "@" + ds.GatewayMac;
            bool isNewProfile = !NetworkProfiles.ContainsKey(pid);
            var prof = NetworkProfiles.GetOrAdd(pid, k => new NetworkProfile
            {
                Id = k,
                Cidr = ds.ActiveCidr,
                GatewayIp = gwIp,
                GatewayMac = ds.GatewayMac,
                GatewayVendor = OuiDb.Lookup(ds.GatewayMac),
                AdapterName = ds.Adapter.Name ?? "",
                FirstSeen = now,
                LastSeen = now,
                VisitCount = 1
            });
            ds.MatchedProfileId = pid;
            bool changed = isNewProfile;
            if (prof.GatewayIp != gwIp && !string.IsNullOrEmpty(gwIp)) { prof.GatewayIp = gwIp; changed = true; }
            string gwVendor = OuiDb.Lookup(ds.GatewayMac);
            if (prof.GatewayVendor != gwVendor && !string.IsNullOrEmpty(gwVendor)) { prof.GatewayVendor = gwVendor; changed = true; }
            if (prof.AdapterName != (ds.Adapter.Name ?? "")) { prof.AdapterName = ds.Adapter.Name ?? ""; changed = true; }

            foreach (var h in ds.Hosts.Values)
            {
                string role = InferRole(h);
                if (!IsKeyInfrastructureDevice(h, role)) continue;
                KeyDeviceRecord existing;
                if (prof.KeyDevices.TryGetValue(h.Mac, out existing))
                {
                    if (existing.Ip != h.Ip || existing.Role != role ||
                        (!string.IsNullOrEmpty(h.Hostname) && existing.Hostname != h.Hostname))
                    {
                        existing.Ip = h.Ip;
                        existing.Role = role;
                        existing.Vendor = h.Vendor;
                        if (!string.IsNullOrEmpty(h.Hostname)) existing.Hostname = h.Hostname;
                        existing.LastSeen = now;
                        changed = true;
                    }
                    else
                    {
                        existing.LastSeen = now;
                    }
                }
                else
                {
                    prof.KeyDevices[h.Mac] = new KeyDeviceRecord
                    {
                        Mac = h.Mac,
                        Ip = h.Ip,
                        Vendor = h.Vendor,
                        Role = role,
                        Hostname = h.Hostname ?? "",
                        FirstSeen = now,
                        LastSeen = now
                    };
                    changed = true;
                }
            }

            if (changed)
            {
                prof.LastSeen = now;
                _profilesDirty = true;
            }
            if (flushImmediately && _profilesDirty)
            {
                SaveNetworkProfilesToDisk();
            }
        }

        public DeviceNote LookupNote(string mac, string ip)
        {
            DeviceNote dn;
            string nm = NormalizeMac(mac);
            if (!string.IsNullOrEmpty(nm) && DeviceNotes.TryGetValue(nm, out dn)) return dn;
            if (!string.IsNullOrEmpty(ip) && DeviceNotes.TryGetValue("IP:" + ip, out dn)) return dn;
            return null;
        }

        public void UpsertDeviceNote(string mac, string ip, string alias, string owner, string location, string note)
        {
            string key = IsValidUnicastMac(mac) ? NormalizeMac(mac) : (!string.IsNullOrEmpty(ip) ? ("IP:" + ip.Trim()) : "");
            if (string.IsNullOrEmpty(key)) return;
            alias = (alias ?? "").Trim();
            owner = (owner ?? "").Trim();
            location = (location ?? "").Trim();
            note = (note ?? "").Trim();

            if (string.IsNullOrEmpty(alias) && string.IsNullOrEmpty(owner) && string.IsNullOrEmpty(location) && string.IsNullOrEmpty(note))
            {
                DeviceNote removed;
                DeviceNotes.TryRemove(key, out removed);
                WriteLog("INFO", "已清除设备备注: " + key + (string.IsNullOrEmpty(ip) ? "" : (" (" + ip + ")")));
            }
            else
            {
                DeviceNotes[key] = new DeviceNote
                {
                    Mac = key,
                    Alias = alias,
                    Owner = owner,
                    Location = location,
                    Note = note,
                    LastIp = ip ?? "",
                    UpdatedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
                };
                WriteLog("INFO", string.Format("已保存设备备注: {0} ({1}) -> 别名:{2} 使用人:{3} 位置:{4}", key, ip, alias, owner, location));
            }
            SaveDeviceNotesToDisk();
        }

        public int ImportDeviceNotesJson(string json, bool replaceAll, bool persist = true)
        {
            if (string.IsNullOrWhiteSpace(json)) return 0;
            var parsed = new List<DeviceNote>();
            // Lightweight zero-dependency JSON array object parser for {"mac":...,"alias":...}
            int idx = json.IndexOf("\"notes\"", StringComparison.OrdinalIgnoreCase);
            int arrStart = idx >= 0 ? json.IndexOf('[', idx) : json.IndexOf('[');
            if (arrStart < 0) return 0;

            int pos = arrStart + 1;
            int len = json.Length;
            while (pos < len)
            {
                int objStart = json.IndexOf('{', pos);
                if (objStart < 0) break;
                // Find matching '}' respecting quotes
                bool inStr = false;
                bool escNext = false;
                int objEnd = -1;
                for (int i = objStart + 1; i < len; i++)
                {
                    char c = json[i];
                    if (escNext) { escNext = false; continue; }
                    if (c == '\\' && inStr) { escNext = true; continue; }
                    if (c == '"') { inStr = !inStr; continue; }
                    if (!inStr && c == '}') { objEnd = i; break; }
                }
                if (objEnd < 0) break;
                string objStr = json.Substring(objStart + 1, objEnd - objStart - 1);
                var kv = ParseFlatJsonObject(objStr);
                string mac = kv.ContainsKey("mac") ? kv["mac"].Trim() : "";
                string lastIp = kv.ContainsKey("lastIp") ? kv["lastIp"].Trim() : "";
                string key = IsValidUnicastMac(mac) ? NormalizeMac(mac) : (mac.StartsWith("IP:", StringComparison.OrdinalIgnoreCase) ? mac : (!string.IsNullOrEmpty(lastIp) ? ("IP:" + lastIp) : ""));
                if (!string.IsNullOrEmpty(key))
                {
                    parsed.Add(new DeviceNote
                    {
                        Mac = key,
                        Alias = kv.ContainsKey("alias") ? kv["alias"].Trim() : "",
                        Owner = kv.ContainsKey("owner") ? kv["owner"].Trim() : "",
                        Location = kv.ContainsKey("location") ? kv["location"].Trim() : "",
                        Note = kv.ContainsKey("note") ? kv["note"].Trim() : "",
                        LastIp = lastIp,
                        UpdatedAt = kv.ContainsKey("updatedAt") && !string.IsNullOrEmpty(kv["updatedAt"]) ? kv["updatedAt"] : DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
                    });
                }
                pos = objEnd + 1;
            }

            if (replaceAll) DeviceNotes.Clear();
            foreach (var item in parsed)
            {
                DeviceNotes[item.Mac] = item;
            }
            if (persist && parsed.Count > 0)
            {
                SaveDeviceNotesToDisk();
                WriteLog("INFO", string.Format("已导入设备备注数据: {0} 条 (模式: {1}, 当前总计: {2} 条)", parsed.Count, replaceAll ? "覆盖" : "合并", DeviceNotes.Count));
            }
            return parsed.Count;
        }

        private static Dictionary<string, string> ParseFlatJsonObject(string body)
        {
            var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            int i = 0, n = body.Length;
            Func<string> readStr = () =>
            {
                var sb = new StringBuilder();
                i++; // skip opening "
                while (i < n)
                {
                    char c = body[i++];
                    if (c == '\\' && i < n)
                    {
                        char nx = body[i++];
                        if (nx == 'n') sb.Append('\n');
                        else if (nx == 'r') sb.Append('\r');
                        else if (nx == 't') sb.Append('\t');
                        else sb.Append(nx);
                    }
                    else if (c == '"') break;
                    else sb.Append(c);
                }
                return sb.ToString();
            };

            while (i < n)
            {
                while (i < n && body[i] != '"') i++;
                if (i >= n) break;
                string key = readStr();
                while (i < n && body[i] != ':') i++;
                if (i >= n) break;
                i++; // skip :
                while (i < n && char.IsWhiteSpace(body[i])) i++;
                if (i < n && body[i] == '"')
                {
                    dict[key] = readStr();
                }
                else
                {
                    int s = i;
                    while (i < n && body[i] != ',') i++;
                    dict[key] = body.Substring(s, i - s).Trim();
                }
            }
            return dict;
        }
    }

    public class WebDashboardServer
    {
        private readonly MonitorEngine _engine;
        private readonly int _port;
        private TcpListener _listener;

        public WebDashboardServer(MonitorEngine engine, int port)
        {
            _engine = engine;
            _port = port;
        }

        public void Start()
        {
            _listener = new TcpListener(IPAddress.Any, _port);
            _listener.Start();
            Task.Run(() => AcceptLoop());
        }

        private async Task AcceptLoop()
        {
            while (true)
            {
                try
                {
                    var client = await _listener.AcceptTcpClientAsync();
                    var _ = Task.Run(() => HandleClient(client));
                }
                catch { }
            }
        }

        private void HandleClient(TcpClient client)
        {
            using (client)
            {
                try
                {
                    client.ReceiveTimeout = 5000;
                    client.SendTimeout = 5000;
                    using (var stream = client.GetStream())
                    {
                        byte[] reqBuf = new byte[16384];
                        int r = stream.Read(reqBuf, 0, reqBuf.Length);
                        if (r <= 0) return;
                        string req = Encoding.UTF8.GetString(reqBuf, 0, r);
                        string reqBody = "";
                        int hdrEndIdx = req.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                        if (hdrEndIdx >= 0)
                        {
                            string hdrPart = req.Substring(0, hdrEndIdx);
                            int contentLen = 0;
                            foreach (var hl in hdrPart.Split(new[] { "\r\n" }, StringSplitOptions.RemoveEmptyEntries))
                            {
                                if (hl.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                                {
                                    int.TryParse(hl.Substring(15).Trim(), out contentLen);
                                }
                            }
                            if (contentLen > 0 && contentLen <= 2 * 1024 * 1024)
                            {
                                int headerByteLen = Encoding.UTF8.GetByteCount(req.Substring(0, hdrEndIdx + 4));
                                int haveBody = Math.Max(0, r - headerByteLen);
                                using (var ms = new MemoryStream())
                                {
                                    if (haveBody > 0) ms.Write(reqBuf, headerByteLen, haveBody);
                                    while (ms.Length < contentLen)
                                    {
                                        int more = stream.Read(reqBuf, 0, reqBuf.Length);
                                        if (more <= 0) break;
                                        ms.Write(reqBuf, 0, more);
                                    }
                                    reqBody = Encoding.UTF8.GetString(ms.ToArray());
                                }
                            }
                        }
                        string firstLine = req.Split('\r', '\n')[0];
                        var tokens = firstLine.Split(' ');
                        if (tokens.Length < 2) return;
                        string method = tokens[0];
                        string rawPath = tokens[1];
                        string path = rawPath.Split('?')[0];
                        string query = rawPath.Contains("?") ? rawPath.Substring(rawPath.IndexOf('?') + 1) : "";

                        if (path == "/api/status")
                        {
                            SendJson(stream, BuildStatusJson());
                        }
                        else if (path == "/api/scan")
                        {
                            var curDs = _engine.ActiveDataset;
                            if (curDs != null && string.IsNullOrEmpty(curDs.Adapter.Ip))
                            {
                                SendJson(stream, "{\"ok\":true,\"msg\":\"当前为纯二层无IP镜像口，已在实时监听二层流量，无需主动ARP扫盘\"}");
                            }
                            else
                            {
                                Task.Run(() =>
                                {
                                    _engine.ReadSystemArpTable(curDs, false);
                                    _engine.SweepCurrentSubnet(curDs);
                                });
                                SendJson(stream, "{\"ok\":true,\"msg\":\"已触发当前网卡网段主动扫描\"}");
                            }
                        }
                        else if (path == "/api/switch")
                        {
                            var q = ParseQuery(query);
                            string ifaceId = q.ContainsKey("id") ? q["id"] : "";
                            string cidr = q.ContainsKey("cidr") ? q["cidr"] : "";
                            var found = _engine.Adapters.FirstOrDefault(a => a.Id == ifaceId || a.Ip == ifaceId);
                            if (found != null)
                            {
                                MonitorEngine.SaveAdapterPreference(found.Id);
                                _engine.SetActiveAdapter(found, cidr, !string.IsNullOrEmpty(cidr));
                            }
                            else if (!string.IsNullOrEmpty(cidr))
                            {
                                _engine.SetActiveAdapter(_engine.ActiveAdapter, cidr, true);
                            }
                            SendJson(stream, "{\"ok\":true}");
                        }
                        else if (path == "/api/clear-alerts")
                        {
                            _engine.Alerts.Clear();
                            SendJson(stream, "{\"ok\":true}");
                        }
                        else if (path == "/api/toggle-pause")
                        {
                            _engine.TogglePause();
                            SendJson(stream, "{\"ok\":true,\"paused\":" + (_engine.IsPaused ? "true" : "false") + "}");
                        }
                        else if (path == "/api/toggle-crosswire")
                        {
                            _engine.IsolateCrossWireCheck = !_engine.IsolateCrossWireCheck;
                            SendJson(stream, "{\"ok\":true,\"isolate\":" + (_engine.IsolateCrossWireCheck ? "true" : "false") + "}");
                        }
                        else if (path == "/api/logs")
                        {
                            var dates = _engine.ListLogDates();
                            var lsb = new StringBuilder();
                            lsb.Append("{\"logDir\":\"");
                            lsb.Append(Esc(_engine.LogDirectory));
                            lsb.Append("\",\"dates\":[");
                            for (int i = 0; i < dates.Count; i++)
                            {
                                if (i > 0) lsb.Append(",");
                                lsb.Append("\"" + Esc(dates[i]) + "\"");
                            }
                            lsb.Append("]}");
                            SendJson(stream, lsb.ToString());
                        }
                        else if (path == "/api/log-file")
                        {
                            var q = ParseQuery(query);
                            string dateStr = q.ContainsKey("date") ? q["date"] : DateTime.Now.ToString("yyyy-MM-dd");
                            bool dl = q.ContainsKey("download") && q["download"] == "1";
                            string content = _engine.ReadLogByDate(dateStr, dl ? 0 : 400);
                            byte[] body = Encoding.UTF8.GetBytes(content);
                            string disp = dl ? ("Content-Disposition: attachment; filename=\"LanGuardian_" + dateStr + ".log\"\r\n") : "";
                            string hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n" + disp + "Cache-Control: no-cache\r\nContent-Length: " + body.Length + "\r\nConnection: close\r\n\r\n";
                            byte[] hdrBytes = Encoding.ASCII.GetBytes(hdr);
                            stream.Write(hdrBytes, 0, hdrBytes.Length);
                            stream.Write(body, 0, body.Length);
                        }
                        else if (path == "/api/reset-all")
                        {
                            var q = ParseQuery(query);
                            bool allNics = q.ContainsKey("scope") && string.Equals(q["scope"], "all", StringComparison.OrdinalIgnoreCase);
                            _engine.ResetAllStats(allNics);
                            SendJson(stream, "{\"ok\":true,\"scope\":\"" + (allNics ? "all" : "current") + "\"}");
                        }
                        else if (path == "/api/send-msg")
                        {
                            var q = ParseQuery(query);
                            string ip = q.ContainsKey("ip") ? q["ip"] : "";
                            string msg = q.ContainsKey("msg") ? q["msg"] : "";
                            string user = q.ContainsKey("user") ? q["user"] : "";
                            string pass = q.ContainsKey("pass") ? q["pass"] : "";
                            string detail, hint;
                            bool ok = _engine.SendPopupMessage(ip, msg, user, pass, out detail, out hint);
                            SendJson(stream, string.Format("{{\"ok\":{0},\"detail\":\"{1}\",\"hint\":\"{2}\"}}",
                                ok ? "true" : "false", Esc(detail), Esc(hint)));
                        }
                        else if (path == "/api/probe-host")
                        {
                            var q = ParseQuery(query);
                            string ip = q.ContainsKey("ip") ? q["ip"] : "";
                            SendJson(stream, _engine.ProbeHostDeep(ip));
                        }
                        else if (path == "/api/network-profiles")
                        {
                            var q = ParseQuery(query);
                            bool dl = q.ContainsKey("download") && q["download"] == "1";
                            string json = _engine.BuildNetworkProfilesJson();
                            if (dl)
                            {
                                byte[] body = Encoding.UTF8.GetBytes(json);
                                string fname = "LanGuardian_NetworkProfiles_" + DateTime.Now.ToString("yyyy-MM-dd") + ".json";
                                string hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Disposition: attachment; filename=\"" + fname + "\"\r\nCache-Control: no-cache\r\nContent-Length: " + body.Length + "\r\nConnection: close\r\n\r\n";
                                byte[] hdrBytes = Encoding.ASCII.GetBytes(hdr);
                                stream.Write(hdrBytes, 0, hdrBytes.Length);
                                stream.Write(body, 0, body.Length);
                            }
                            else
                            {
                                SendJson(stream, json);
                            }
                        }
                        else if (path == "/api/notes")
                        {
                            var q = ParseQuery(query);
                            bool dl = q.ContainsKey("download") && q["download"] == "1";
                            string json = _engine.BuildNotesJson();
                            if (dl)
                            {
                                byte[] body = Encoding.UTF8.GetBytes(json);
                                string fname = "LanGuardian_Notes_" + DateTime.Now.ToString("yyyy-MM-dd") + ".json";
                                string hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Disposition: attachment; filename=\"" + fname + "\"\r\nCache-Control: no-cache\r\nContent-Length: " + body.Length + "\r\nConnection: close\r\n\r\n";
                                byte[] hdrBytes = Encoding.ASCII.GetBytes(hdr);
                                stream.Write(hdrBytes, 0, hdrBytes.Length);
                                stream.Write(body, 0, body.Length);
                            }
                            else
                            {
                                SendJson(stream, json);
                            }
                        }
                        else if (path == "/api/note-save")
                        {
                            var q = ParseQuery(query);
                            string mac = q.ContainsKey("mac") ? q["mac"] : "";
                            string ip = q.ContainsKey("ip") ? q["ip"] : "";
                            string alias = q.ContainsKey("alias") ? q["alias"] : "";
                            string owner = q.ContainsKey("owner") ? q["owner"] : "";
                            string location = q.ContainsKey("location") ? q["location"] : "";
                            string note = q.ContainsKey("note") ? q["note"] : "";
                            _engine.UpsertDeviceNote(mac, ip, alias, owner, location, note);
                            SendJson(stream, "{\"ok\":true,\"total\":" + _engine.DeviceNotes.Count + "}");
                        }
                        else if (path == "/api/notes/import")
                        {
                            var q = ParseQuery(query);
                            bool replace = q.ContainsKey("mode") && string.Equals(q["mode"], "replace", StringComparison.OrdinalIgnoreCase);
                            int imported = _engine.ImportDeviceNotesJson(reqBody, replace, true);
                            SendJson(stream, string.Format("{{\"ok\":true,\"imported\":{0},\"total\":{1}}}", imported, _engine.DeviceNotes.Count));
                        }
                        else if (path == "/download/LanGuardian.exe")
                        {
                            string exePath = Process.GetCurrentProcess().MainModule.FileName;
                            byte[] exeBytes = File.ReadAllBytes(exePath);
                            string hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"LanGuardian.exe\"\r\nContent-Length: " + exeBytes.Length + "\r\nConnection: close\r\n\r\n";
                            byte[] hdrBytes = Encoding.ASCII.GetBytes(hdr);
                            stream.Write(hdrBytes, 0, hdrBytes.Length);
                            stream.Write(exeBytes, 0, exeBytes.Length);
                        }
                        else
                        {
                            SendHtml(stream, GetDashboardHtml());
                        }
                    }
                }
                catch { }
            }
        }

        private static Dictionary<string, string> ParseQuery(string q)
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(q)) return d;
            foreach (var part in q.Split('&'))
            {
                var kv = part.Split('=');
                if (kv.Length == 2)
                {
                    d[Uri.UnescapeDataString(kv[0])] = Uri.UnescapeDataString(kv[1]);
                }
            }
            return d;
        }

        private string BuildStatusJson()
        {
            var sb = new StringBuilder(16384);
            var nowScoreDt = DateTime.Now;
            double penalty = 0.0;
            foreach (var al in _engine.Alerts.Values)
            {
                double quietSec = Math.Max(0.0, (nowScoreDt - al.LastTime).TotalSeconds);
                if (al.Severity == "critical")
                {
                    penalty += 22.0;
                }
                else if (al.Severity == "warning")
                {
                    double decay = Math.Max(0.15, 1.0 - quietSec / 180.0);
                    penalty += 8.0 * decay;
                }
                else
                {
                    // info-level alerts (e.g. TRAFFIC_BURST): light penalty that recovers smoothly to 0 over 60s
                    double decay = Math.Max(0.0, 1.0 - quietSec / 60.0);
                    penalty += 3.0 * decay;
                }
            }
            int score = Math.Max(20, (int)Math.Round(100.0 - penalty));

            sb.Append("{");
            sb.AppendFormat("\"version\":\"{0}\",", Esc(MonitorEngine.AppVersion));
            sb.AppendFormat("\"networkProfileCount\":{0},\"currentProfileId\":\"{1}\",",
                _engine.NetworkProfiles.Count,
                Esc(_engine.ActiveDataset != null ? (_engine.ActiveDataset.MatchedProfileId ?? "") : ""));
            sb.AppendFormat("\"time\":\"{0}\",", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            sb.AppendFormat("\"healthScore\":{0},", score);
            sb.AppendFormat("\"paused\":{0},", _engine.IsPaused ? "true" : "false");
            sb.AppendFormat("\"captureEngine\":\"{0}\",", Esc(_engine.CaptureEngineName));
            sb.AppendFormat("\"npcap\":{0},", _engine.NpcapAvailable ? "true" : "false");
            sb.AppendFormat("\"isSinglePhysicalNic\":{0},", _engine.IsSinglePhysicalNic ? "true" : "false");
            sb.AppendFormat("\"activeCidr\":\"{0}\",", Esc(_engine.ActiveCidr));
            sb.AppendFormat("\"gatewayLatencyMs\":{0:F1},", _engine.GatewayLatencyMs);
            sb.AppendFormat("\"gatewayLossPct\":{0:F0},", _engine.GatewayLossPct);
            sb.AppendFormat("\"upstreamGwIp\":\"{0}\",", Esc(_engine.UpstreamGatewayIp));
            sb.AppendFormat("\"upstreamLatencyMs\":{0:F1},", _engine.UpstreamLatencyMs);
            sb.AppendFormat("\"isDoubleNat\":{0},", (!string.IsNullOrEmpty(_engine.UpstreamGatewayIp) && MonitorEngine.IsPrivateOrLocalIp(_engine.UpstreamGatewayIp)) ? "true" : "false");
            sb.AppendFormat("\"dnsLatencyMs\":{0:F1},", _engine.DnsLatencyMs);
            sb.AppendFormat("\"wanLatencyMs\":{0:F1},", _engine.WanLatencyMs);
            sb.AppendFormat("\"wanLossPct\":{0:F0},", _engine.WanLossPct);
            sb.AppendFormat("\"totalPackets\":{0},", _engine.TotalCapturedPackets);
            sb.AppendFormat("\"totalBytes\":{0},", _engine.TotalCapturedBytes);
            sb.AppendFormat("\"currentKBps\":{0:F1},", _engine.CurrentTotalKBps);
            sb.AppendFormat("\"currentPps\":{0:F0},", _engine.CurrentTotalPps);
            sb.AppendFormat("\"currentBcastPps\":{0:F0},", _engine.CurrentBcastPps);

            // Active adapter
            var aa = _engine.ActiveAdapter;
            sb.Append("\"activeAdapter\":{");
            sb.AppendFormat("\"id\":\"{0}\",\"name\":\"{1}\",\"desc\":\"{2}\",\"ip\":\"{3}\",\"mask\":\"{4}\",\"cidr\":\"{5}\",\"gw\":\"{6}\",\"dns\":\"{7}\",\"mac\":\"{8}\",\"speedMbps\":{9}",
                Esc(aa.Id), Esc(aa.Name), Esc(aa.Description), Esc(aa.Ip), Esc(aa.Mask), Esc(aa.Cidr), Esc(aa.Gateway), Esc(aa.Dns), Esc(aa.Mac), aa.SpeedMbps);
            sb.Append("},");

            // All adapters
            sb.Append("\"adapters\":[");
            for (int i = 0; i < _engine.Adapters.Count; i++)
            {
                var a = _engine.Adapters[i];
                if (i > 0) sb.Append(",");
                sb.AppendFormat("{{\"id\":\"{0}\",\"name\":\"{1}\",\"desc\":\"{2}\",\"ip\":\"{3}\",\"cidr\":\"{4}\",\"gw\":\"{5}\",\"mac\":\"{6}\",\"isUp\":{7},\"isMirror\":{8}}}",
                    Esc(a.Id), Esc(a.Name), Esc(a.Description), Esc(a.Ip), Esc(a.Cidr), Esc(a.Gateway), Esc(a.Mac), a.IsUp ? "true" : "false", a.IsMirrorCandidate ? "true" : "false");
            }
            sb.Append("],");

            // History
            sb.Append("\"history\":[");
            var hist = _engine.History.ToArray();
            for (int i = 0; i < hist.Length; i++)
            {
                if (i > 0) sb.Append(",");
                sb.AppendFormat("{{\"t\":\"{0}\",\"kbps\":{1:F1},\"pps\":{2:F0},\"bcast\":{3:F0} }}",
                    Esc(hist[i].Time), hist[i].TotalKBps, hist[i].TotalPps, hist[i].BcastPps);
            }
            sb.Append("],");

            // Alerts
            sb.Append("\"alerts\":[");
            var alerts = _engine.Alerts.Values
                .OrderBy(a => a.Severity == "critical" ? 0 : 1)
                .ThenByDescending(a => a.LastTime)
                .ToList();
            for (int i = 0; i < alerts.Count; i++)
            {
                var al = alerts[i];
                if (i > 0) sb.Append(",");
                sb.Append("{");
                sb.AppendFormat("\"id\":\"{0}\",\"code\":\"{1}\",\"severity\":\"{2}\",\"title\":\"{3}\",",
                    Esc(al.Id), Esc(al.Code), Esc(al.Severity), Esc(al.Title));
                sb.AppendFormat("\"ip\":\"{0}\",\"mac\":\"{1}\",\"vendor\":\"{2}\",",
                    Esc(al.TargetIp), Esc(al.TargetMac), Esc(al.TargetVendor));
                sb.AppendFormat("\"evidence\":\"{0}\",\"cause\":\"{1}\",\"fixGen\":\"{2}\",\"fixWayos\":\"{3}\",\"fixTplink\":\"{4}\",",
                    Esc(al.Evidence), Esc(al.Cause), Esc(al.FixGeneral), Esc(al.FixWayOS), Esc(al.FixTpLink));
                sb.AppendFormat("\"lastTime\":\"{0}\",\"count\":{1}",
                    al.LastTime.ToString("HH:mm:ss"), al.Count);
                sb.Append("}");
            }
            sb.Append("],");

            // Hosts
            sb.Append("\"hosts\":[");
            var hosts = _engine.Hosts.Values
                .OrderByDescending(h => !h.IsLocalSubnet)
                .ThenByDescending(h => h.TxBps + h.RxBps)
                .ThenByDescending(h => h.TotalTxBytes + h.TotalRxBytes)
                .ToList();
            for (int i = 0; i < hosts.Count; i++)
            {
                var h = hosts[i];
                if (i > 0) sb.Append(",");
                string acts = string.Join(" | ", h.RecentActivities);
                string role = _engine.InferRole(h);
                var dn = _engine.LookupNote(h.Mac, h.Ip);
                sb.Append("{");
                sb.AppendFormat("\"ip\":\"{0}\",\"mac\":\"{1}\",\"vendor\":\"{2}\",\"hostname\":\"{3}\",\"role\":\"{4}\",",
                    Esc(h.Ip), Esc(h.Mac), Esc(h.Vendor), Esc(h.Hostname), Esc(role));
                sb.AppendFormat("\"alias\":\"{0}\",\"owner\":\"{1}\",\"location\":\"{2}\",\"userNote\":\"{3}\",",
                    Esc(dn != null ? dn.Alias : ""), Esc(dn != null ? dn.Owner : ""), Esc(dn != null ? dn.Location : ""), Esc(dn != null ? dn.Note : ""));
                sb.AppendFormat("\"isLocal\":{0},\"isGw\":{1},",
                    h.IsLocalSubnet ? "true" : "false", h.IsGateway ? "true" : "false");
                sb.AppendFormat("\"txKBps\":{0:F1},\"rxKBps\":{1:F1},\"totalMB\":{2:F2},",
                    h.TxBps / 1024.0, h.RxBps / 1024.0, (h.TotalTxBytes + h.TotalRxBytes) / (1024.0 * 1024.0));
                sb.AppendFormat("\"pps\":{0:F0},\"bcastPps\":{1:F0},\"synRate\":{2:F0},\"retransPct\":{3:F1},",
                    h.Pps, h.BcastPps, h.SynRate, h.RetransRatePct);
                sb.AppendFormat("\"totalPkts\":{0},\"bcastPkts\":{1},\"synPkts\":{2},\"macCount\":{3},",
                    h.TotalTxPkts + h.TotalRxPkts, h.BroadcastPkts, h.SynPkts, h.SeenMacs.Count);
                sb.AppendFormat("\"activities\":\"{0}\",\"lastSeen\":\"{1}\"",
                    Esc(acts), h.LastSeen.ToString("HH:mm:ss"));
                sb.Append("}");
            }
            sb.Append("],");

            // Dual-NIC concurrent monitoring & cross-wire detection summary (backed by independent NicDatasets)
            sb.Append("\"dualNic\":{");
            sb.AppendFormat("\"isolateCheck\":{0},\"sameSegment\":{1},\"syncHits\":{2},\"sharedCount\":{3},\"ignoredVirtual\":{4},\"nics\":[",
                _engine.IsolateCrossWireCheck ? "true" : "false",
                _engine.DualNicSameSegment ? "true" : "false",
                _engine.CrossWireSyncHits,
                _engine.CrossWireSharedMacs.Count,
                _engine.IgnoredLocalSubnets.Count);
            var dsList = _engine.Datasets.Values.ToList();
            for (int i = 0; i < dsList.Count; i++)
            {
                var ds = dsList[i];
                if (i > 0) sb.Append(",");
                string topSub = !string.IsNullOrEmpty(ds.ActiveCidr)
                    ? ds.ActiveCidr
                    : (ds.ObservedSubnets.OrderByDescending(kv => kv.Value).Select(kv => kv.Key).FirstOrDefault() ?? ds.Adapter.Cidr);
                sb.AppendFormat("{{\"id\":\"{0}\",\"name\":\"{1}\",\"ip\":\"{2}\",\"subnet\":\"{3}\",\"kbps\":{4:F1},\"pps\":{5:F0},\"macs\":{6},\"hosts\":{7},\"isUp\":{8},\"isMirror\":{9},\"active\":{10} }}",
                    Esc(ds.Id), Esc(ds.Adapter.Name), Esc(ds.Adapter.Ip), Esc(topSub), ds.LiveKBps, ds.LivePps, ds.SeenMacToIp.Count, ds.Hosts.Count,
                    ds.Adapter.IsUp ? "true" : "false",
                    ds.Adapter.IsMirrorCandidate ? "true" : "false",
                    string.Equals(ds.Id, _engine.ActiveAdapter.Id, StringComparison.OrdinalIgnoreCase) ? "true" : "false");
            }
            sb.Append("]},");

            // 24h Offline Ghost Hosts (seen in last 24h but currently aged out)
            sb.Append("\"ghostHosts\":[");
            var ghosts = _engine.Recent24hHosts.Values
                .Where(g => !_engine.Hosts.ContainsKey(g.Ip) && (DateTime.Now - g.LastSeen).TotalHours <= 24.0)
                .OrderByDescending(g => g.LastSeen)
                .Take(200)
                .ToList();
            for (int i = 0; i < ghosts.Count; i++)
            {
                var g = ghosts[i];
                if (i > 0) sb.Append(",");
                var gdn = _engine.LookupNote(g.Mac, g.Ip);
                sb.AppendFormat("{{\"ip\":\"{0}\",\"mac\":\"{1}\",\"vendor\":\"{2}\",\"hostname\":\"{3}\",\"role\":\"{4}\",\"isLocal\":{5},\"totalMB\":{6:F2},\"lastSeen\":\"{7}\",\"alias\":\"{8}\",\"owner\":\"{9}\",\"location\":\"{10}\",\"userNote\":\"{11}\"}}",
                    Esc(g.Ip), Esc(g.Mac), Esc(g.Vendor), Esc(g.Hostname), Esc(g.Role),
                    g.IsLocal ? "true" : "false", g.TotalMB, g.LastSeen.ToString("HH:mm:ss"),
                    Esc(gdn != null ? gdn.Alias : ""), Esc(gdn != null ? gdn.Owner : ""), Esc(gdn != null ? gdn.Location : ""), Esc(gdn != null ? gdn.Note : ""));
            }
            sb.Append("],");

            // 24h Online Host Count Trend (by role)
            sb.Append("\"hostTrend\":[");
            var trendArr = _engine.HostTrendHistory.ToArray();
            for (int i = 0; i < trendArr.Length; i++)
            {
                var tp = trendArr[i];
                if (i > 0) sb.Append(",");
                sb.AppendFormat("{{\"t\":\"{0}\",\"tot\":{1},\"pc\":{2},\"mob\":{3},\"net\":{4},\"cam\":{5},\"rog\":{6}}}",
                    Esc(tp.Time), tp.Total, tp.Pc, tp.Mobile, tp.NetDev, tp.Camera, tp.Rogue);
            }
            sb.Append("],");

            // Active Topology Links
            sb.Append("\"links\":[");
            var links = _engine.ActiveLinks.Values
                .OrderByDescending(l => l.KBps)
                .ThenByDescending(l => l.TotalBytes)
                .Take(60)
                .ToList();
            for (int i = 0; i < links.Count; i++)
            {
                var lk = links[i];
                if (i > 0) sb.Append(",");
                sb.AppendFormat("{{\"src\":\"{0}\",\"dst\":\"{1}\",\"label\":\"{2}\",\"kbps\":{3:F1},\"totalKB\":{4:F1} }}",
                    Esc(lk.SrcIp), Esc(lk.DstIp), Esc(lk.Label), lk.KBps, lk.TotalBytes / 1024.0);
            }
            sb.Append("]}");
            return sb.ToString();
        }

        private static string Esc(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", " ").Replace("\n", " ");
        }

        private static void SendJson(NetworkStream stream, string json)
        {
            byte[] body = Encoding.UTF8.GetBytes(json);
            string hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nAccess-Control-Allow-Origin: *\r\nCache-Control: no-cache\r\nContent-Length: " + body.Length + "\r\nConnection: close\r\n\r\n";
            byte[] hdrBytes = Encoding.ASCII.GetBytes(hdr);
            stream.Write(hdrBytes, 0, hdrBytes.Length);
            stream.Write(body, 0, body.Length);
        }

        private static void SendHtml(NetworkStream stream, string html)
        {
            byte[] body = Encoding.UTF8.GetBytes(html);
            string hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-cache\r\nContent-Length: " + body.Length + "\r\nConnection: close\r\n\r\n";
            byte[] hdrBytes = Encoding.ASCII.GetBytes(hdr);
            stream.Write(hdrBytes, 0, hdrBytes.Length);
            stream.Write(body, 0, body.Length);
        }

        private static string GetDashboardHtml()
        {
            return @"<!DOCTYPE html>
<html lang='zh-CN'>
<head>
<meta charset='UTF-8'>
<meta name='viewport' content='width=device-width, initial-scale=1.0'>
<title>LanGuardian 局域网实时检测与故障诊断中心</title>
<style>
:root {
  --bg: #14161a;
  --card: #1c1f26;
  --card2: #181a20;
  --border: #2a2f3a;
  --text: #e8eaed;
  --muted: #9aa0a6;
  --accent: #6c6cf5;
  --accent2: #8e8eff;
  --purple: #a855f7;
  --ok: #10b981;
  --warn: #f59e0b;
  --crit: #ef4444;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Microsoft YaHei', sans-serif; background: var(--bg); color: var(--text); padding: 16px 22px; line-height: 1.5; }
.header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; padding-bottom: 12px; border-bottom: 1px solid var(--border); margin-bottom: 12px; }
.title-box h1 { font-size: 19px; font-weight: 700; color: #fff; display: flex; align-items: center; gap: 9px; flex-wrap: wrap; }
.badge-version { font-size: 12px; background: #6c6cf5; color: #fff; padding: 2px 9px; border-radius: 999px; font-weight: 600; letter-spacing: 0.3px; }
.badge-engine { font-size: 11.5px; background: rgba(108,108,245,0.16); color: #a5a5ff; border: 1px solid rgba(108,108,245,0.4); padding: 2px 9px; border-radius: 999px; font-weight: 500; }
.controls { display: flex; flex-wrap: wrap; align-items: center; gap: 7px; }
.nic-pill { display: inline-flex; align-items: center; gap: 7px; background: rgba(108,108,245,0.14); border: 1px solid rgba(108,108,245,0.45); color: #e0e7ff; padding: 6px 12px; border-radius: 8px; font-size: 12.5px; cursor: pointer; transition: 0.15s; }
.nic-pill:hover { background: rgba(108,108,245,0.25); }
.nic-pill.alert { border-color: var(--crit); background: rgba(239,68,68,0.18); color: #fecaca; }
.nic-drawer { background: var(--card); border: 1px solid rgba(108,108,245,0.45); border-radius: 10px; padding: 14px 16px; margin-bottom: 14px; display: flex; flex-direction: column; gap: 12px; }
.nic-cards { display: flex; gap: 10px; flex-wrap: wrap; }
.nic-card { cursor: pointer; padding: 10px 13px; border-radius: 8px; border: 1px solid var(--border); background: #14161a; min-width: 240px; flex: 1; transition: 0.15s; }
.nic-card:hover { border-color: #6c6cf5; }
.nic-card.active { border-color: #6c6cf5; background: rgba(108,108,245,0.16); }
.quick-msg-btn { padding: 4px 8px; font-size: 11.5px; background: #20242c; border: 1px solid var(--border); color: #cbd5e1; border-radius: 5px; cursor: pointer; }
.quick-msg-btn:hover { border-color: #6c6cf5; color: #fff; background: rgba(108,108,245,0.2); }
select, input, button { background: #20242c; color: var(--text); border: 1px solid var(--border); padding: 6px 12px; border-radius: 6px; font-size: 13px; }
button { cursor: pointer; background: #6c6cf5; border-color: #5b5be0; color: #fff; font-weight: 500; transition: 0.15s; }
button:hover { background: #5a5ae2; }
button.secondary { background: #20242c; border-color: var(--border); color: var(--text); }
button.secondary:hover { background: #2b303b; border-color: #3d4454; }
button.secondary.active { background: rgba(108,108,245,0.22); border-color: #6c6cf5; color: #fff; }

/* Clean Modern Dark-Theme Folder Tabs (Zero sub-pixel seams or overlap) */
.nav-shell { position: relative; margin-bottom: 16px; }
.nav-header-row { display: flex; align-items: flex-end; justify-content: space-between; flex-wrap: wrap; gap: 10px; background: #1c1f26; border: 1px solid var(--border); border-bottom: none; border-radius: 10px 10px 0 0; padding: 8px 14px 0 12px; }
.radio-inputs { position: relative; display: flex; align-items: flex-end; gap: 6px; font-size: 13.5px; flex-wrap: wrap; }
.radio-inputs .radio input { display: none; }
.radio-inputs .radio .name {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 9px 16px;
  cursor: pointer;
  color: var(--muted);
  font-weight: 500;
  border-radius: 8px 8px 0 0;
  border: 1px solid transparent;
  border-bottom: none;
  background: transparent;
  transition: color 0.15s, background 0.15s, border-color 0.15s;
  position: relative;
  bottom: -1px;
  user-select: none;
}
.radio-inputs .radio .name:hover { color: #fff; background: rgba(108,108,245,0.1); }
.radio-inputs .radio input:checked + .name {
  background: var(--bg);
  color: #fff;
  font-weight: 600;
  border-color: var(--border);
  box-shadow: inset 0 2.5px 0 0 #6c6cf5;
  z-index: 2;
}
@keyframes content-activated { from { opacity: 0; } to { opacity: 1; } }
.tab-badge { font-size: 11px; padding: 1px 7px; border-radius: 99px; background: rgba(148,163,184,0.18); color: #cbd5e1; font-weight: 600; }
.radio-inputs .radio input:checked + .name .tab-badge { background: #6c6cf5; color: #fff; }
.tab-badge.crit { background: var(--crit) !important; color: #fff !important; }
.nav-tip { font-size: 12px; color: var(--muted); padding-bottom: 10px; }
.nav-panel-frame { border: 1px solid var(--border); border-radius: 0 0 10px 10px; background: var(--bg); padding: 14px; }
.tab-pane-anim { animation: content-activated 0.25s ease-out forwards; }
.ghost-toggle { display: inline-flex; align-items: center; gap: 5px; background: #20242c; border: 1px solid var(--border); padding: 5px 10px; border-radius: 6px; font-size: 12.5px; color: #cbd5e1; cursor: pointer; user-select: none; }
.ghost-toggle:hover { border-color: #6c6cf5; color: #fff; }
.ghost-toggle.active { background: rgba(148,163,184,0.18); border-color: #94a3b8; color: #fff; }
.trend-legend { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
.trend-leg-btn { display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 6px; background: #20242c; border: 1px solid var(--border); font-size: 12px; color: #e2e8f0; cursor: pointer; user-select: none; }
.trend-leg-btn.off { opacity: 0.38; text-decoration: line-through; }
.trend-swatch { width: 12px; height: 3px; border-radius: 2px; display: inline-block; }

/* Quick Topology Chain Bar */
.chain-bar { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 10px 16px; margin-bottom: 16px; font-size: 12.5px; }
.chain-node { display: flex; align-items: center; gap: 7px; background: rgba(15,23,42,0.8); border: 1px solid var(--border); padding: 5px 11px; border-radius: 8px; cursor: pointer; transition: 0.15s; }
.chain-node:hover { border-color: var(--accent); transform: translateY(-1px); }
.chain-arrow { color: var(--accent); font-family: monospace; font-size: 12px; display: flex; flex-direction: column; align-items: center; line-height: 1.1; }
.dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
.dot.ok { background: var(--ok); box-shadow: 0 0 6px var(--ok); }
.dot.warn { background: var(--warn); box-shadow: 0 0 6px var(--warn); }
.dot.crit { background: var(--crit); box-shadow: 0 0 8px var(--crit); }

.grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-bottom: 16px; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
.card-label { font-size: 12px; color: var(--muted); margin-bottom: 4px; }
.card-val { font-size: 23px; font-weight: 700; }
.card-sub { font-size: 12px; color: var(--muted); margin-top: 4px; }

.section-title { font-size: 15.5px; font-weight: 600; margin-bottom: 12px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }
.alert-list { display: flex; flex-direction: column; gap: 12px; margin-bottom: 20px; }
.alert-item { background: var(--card); border-left: 5px solid var(--warn); border-top: 1px solid var(--border); border-right: 1px solid var(--border); border-bottom: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; }
.alert-item.critical { border-left-color: var(--crit); background: linear-gradient(90deg, rgba(239,68,68,0.1) 0%, var(--card) 35%); }
.alert-item.info { border-left-color: var(--accent); background: linear-gradient(90deg, rgba(56,189,248,0.08) 0%, var(--card) 35%); }
.alert-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; flex-wrap: wrap; gap: 6px; }
.alert-title { font-size: 15px; font-weight: 700; display: flex; align-items: center; gap: 8px; }
.tag { font-size: 11px; padding: 2px 8px; border-radius: 4px; font-weight: 600; }
.tag.critical { background: rgba(239,68,68,0.2); color: #fca5a5; }
.tag.warning { background: rgba(245,158,11,0.2); color: #fcd34d; }
.tag.info { background: rgba(56,189,248,0.2); color: #7dd3fc; }
.tag.ok { background: rgba(16,185,129,0.2); color: #6ee7b7; }
.alert-body { font-size: 13px; color: #cbd5e1; display: grid; gap: 6px; }
.fix-box { background: rgba(15,23,42,0.75); border: 1px solid var(--border); border-radius: 6px; padding: 10px 12px; margin-top: 6px; display: grid; gap: 5px; font-size: 12.5px; }
.fix-row b { color: var(--accent); }

.chart-box { height: 145px; width: 100%; position: relative; }
canvas#trafficCanvas { width: 100%; height: 140px; display: block; }

/* Topology Tab Layout */
.topo-wrapper { display: grid; grid-template-columns: 1fr 330px; gap: 14px; align-items: stretch; }
@media (max-width: 1024px) { .topo-wrapper { grid-template-columns: 1fr; } }
.topo-wrapper:fullscreen, .topo-wrapper:-webkit-full-screen, .topo-wrapper.topo-fs-fallback {
  position: fixed !important; inset: 0 !important; width: 100vw !important; height: 100vh !important;
  z-index: 9999 !important; background: #14161a !important; padding: 12px !important; margin: 0 !important;
  grid-template-columns: 1fr 340px !important;
}
.topo-wrapper:fullscreen .topo-stage, .topo-wrapper:-webkit-full-screen .topo-stage, .topo-wrapper.topo-fs-fallback .topo-stage {
  min-height: 0 !important; height: 100% !important;
}
.topo-wrapper:fullscreen canvas#topoCanvas, .topo-wrapper:-webkit-full-screen canvas#topoCanvas, .topo-wrapper.topo-fs-fallback canvas#topoCanvas {
  height: 100% !important;
}
.topo-wrapper:fullscreen .inspector-card, .topo-wrapper:-webkit-full-screen .inspector-card, .topo-wrapper.topo-fs-fallback .inspector-card {
  height: 100% !important; overflow-y: auto !important;
}
.topo-stage { background: radial-gradient(circle at 50% 35%, #1d2033 0%, #14161a 85%); border: 1px solid var(--border); border-radius: 12px; position: relative; overflow: hidden; min-height: 620px; display: flex; flex-direction: column; }
.topo-toolbar { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; padding: 10px 14px; background: rgba(20,22,26,0.88); border-bottom: 1px solid var(--border); z-index: 2; }
.topo-legend { display: flex; flex-wrap: wrap; gap: 12px; padding: 8px 14px; background: rgba(20,22,26,0.82); border-top: 1px solid var(--border); font-size: 12px; color: var(--muted); z-index: 2; }
.legend-item { display: flex; align-items: center; gap: 5px; }
canvas#topoCanvas { width: 100%; height: 540px; display: block; cursor: grab; flex: 1; }
canvas#topoCanvas:active { cursor: grabbing; }
.inspector-card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; display: flex; flex-direction: column; gap: 12px; }
.kv-grid { display: grid; grid-template-columns: 92px 1fr; gap: 6px 8px; font-size: 12.5px; }
.kv-grid .k { color: var(--muted); }
.kv-grid .v { color: #fff; font-weight: 500; word-break: break-all; }

table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); }
th { color: var(--muted); font-weight: 600; background: rgba(15,23,42,0.5); user-select: none; }
th.sortable { cursor: pointer; transition: 0.15s; white-space: nowrap; }
th.sortable:hover { color: #fff; background: rgba(56,189,248,0.12); }
th.sortable.active-sort { color: var(--accent); background: rgba(56,189,248,0.16); }
.sort-arrow { font-size: 10px; margin-left: 4px; opacity: 0.85; }
tr { cursor: pointer; }
tr:hover { background: rgba(56,189,248,0.08); }
.foreign-row { background: rgba(239,68,68,0.12) !important; }
.mono { font-family: Consolas, Monaco, monospace; font-size: 12.5px; }
.hidden { display: none !important; }
</style>
</head>
<body>
<div class='header'>
  <div class='title-box'>
    <h1>LanGuardian 局域网实时检测与故障诊断中心 <span id='versionBadge' class='badge-version'>v1.6.0</span> <span id='engineBadge' class='badge-engine'>加载中...</span></h1>
  </div>
  <div class='controls'>
    <button id='nicSummaryBtn' class='nic-pill' onclick='toggleNicDrawer()' title='点击展开/收起统一网卡切换、网段与双网卡串线检测设置'>
      <span class='dot ok' id='nicPillDot'></span>
      <span id='nicPillText'>📡 网卡与网段</span>
      <span id='nicPillArrow'>▾</span>
    </button>
    <button id='btnNetProfiles' class='secondary' onclick='openNetworkProfilesModal()' title='查看本机运行过的所有网络记录与核心设备 MAC 档案'>🗂️ 网络档案 <span id='netProfileCountBadge' style='font-size:11px;opacity:0.85;'>(0)</span></button>
    <button id='btnPauseToggle' class='secondary' onclick='togglePause()' style='border-color:#f59e0b;color:#fcd34d;' title='全局暂停或恢复所有物理网卡抓包'>⏸️ 暂停</button>
    <button class='secondary' onclick='triggerScan()' title='主动扫描当前选中网卡的局域网设备（纯二层无IP口无需扫盘）'>🔎 扫描</button>
    <button class='secondary' onclick='resetAllStats()' title='仅重置当前选中网卡的实时数据集（不影响其他网卡与按天日志）'>🔄 重置</button>
    <button class='secondary' onclick='exportReport()' title='导出当前选中网卡的 JSON 诊断快照'>📥 导出</button>
  </div>
</div>

<!-- 统一网卡与抓包设置抽屉（明确区分：全局探针/双网串线 vs 当前网卡局部设置） -->
<div id='nicDrawer' class='nic-drawer hidden'>
  <div style='display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;'>
    <div style='display:flex;align-items:center;gap:10px;flex-wrap:wrap;'>
      <b style='font-size:13.5px;color:#fff;'>🌐 全局探针与多网卡总览</b>
      <span id='nicDrawerStatus'></span>
      <span id='nicDrawerVirtual' style='font-size:12px;color:var(--muted);'></span>
    </div>
    <div style='display:flex;align-items:center;gap:8px;flex-wrap:wrap;'>
      <button id='btnCrossWireToggle' class='secondary hidden' style='padding:4px 10px;font-size:12px;' onclick='toggleCrossWire()' title='全局跨网卡串线比对开关'>🔓 串线检测: 自动</button>
      <button id='btnResetAllNics' class='secondary' style='padding:4px 10px;font-size:12px;border-color:rgba(248,113,113,0.45);color:#fca5a5;' onclick='resetAllNicsStats()' title='全局清空所有物理网卡的实时数据集（按天日志保留）'>🧹 全部重置</button>
      <button class='secondary' style='padding:4px 9px;font-size:12px;' onclick='toggleNicDrawer()'>收起 ▴</button>
    </div>
  </div>
  <div id='singleNicWarn' class='hidden' style='font-size:12px;color:#fcd34d;background:rgba(245,158,11,0.12);border:1px solid rgba(245,158,11,0.35);border-radius:8px;padding:6px 10px;'></div>
  <div id='nicCardsBox' class='nic-cards'></div>
  <div style='border-top:1px solid rgba(255,255,255,0.08);padding-top:10px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;'>
    <div style='font-size:12px;color:var(--muted);display:flex;align-items:center;gap:8px;flex-wrap:wrap;'>
      <b style='color:#e8eaed;'>🎯 当前网卡设置:</b>
      <span id='curNicLabel' style='color:#a5a5ff;font-weight:600;'>-</span>
      <span>| 网关: <b id='curGw' style='color:#e8eaed;'>-</b></span>
      <span>| 识别网段: <b id='curCidr' style='color:#a5a5ff;'>-</b></span>
    </div>
    <div style='display:flex;align-items:center;gap:8px;flex-wrap:wrap;'>
      <span style='font-size:12px;color:var(--muted);'>当前卡 CIDR:</span>
      <input id='cidrInput' type='text' placeholder='如 192.168.100.0/24' style='width:140px;padding:4px 8px;font-size:12.5px;'>
      <button style='padding:4px 10px;font-size:12px;' onclick='applyCidrOnly()' title='仅修改当前选中网卡的目标网段'>应用到当前卡</button>
    </div>
  </div>
</div>

<!-- 实时拓扑链路速览条 -->
<div id='chainBar' class='chain-bar'></div>

<!-- 顶部平滑标签页切换栏 + 内容框架 -->
<div class='nav-shell'>
  <div class='nav-header-row'>
    <div class='radio-inputs'>
      <label class='radio'>
        <input type='radio' name='lg-tab-group' id='tabBtnOverview' checked onchange='switchTab(""overview"")' />
        <span class='name'>📊 实时监控与故障诊断</span>
      </label>
      <label class='radio'>
        <input type='radio' name='lg-tab-group' id='tabBtnTopo' onchange='switchTab(""topology"")' />
        <span class='name'>🕸️ 网络拓扑与实时态势图 <span id='topoNodeBadge' class='tab-badge'>0</span></span>
      </label>
      <label class='radio'>
        <input type='radio' name='lg-tab-group' id='tabBtnTrend' onchange='switchTab(""trend"")' />
        <span class='name'>📈 上线趋势</span>
      </label>
      <label class='radio'>
        <input type='radio' name='lg-tab-group' id='tabBtnAlerts' onchange='switchTab(""alerts"")' />
        <span class='name'>🚨 异常诊断与修正方案 <span id='alertTabBadge' class='tab-badge'>0</span></span>
      </label>
    </div>
    <div class='nav-tip'>💡 点击任意主机或拓扑节点可查看单机深度透视、打备注与修正建议</div>
  </div>
  <div class='nav-panel-frame'>

<!-- ==================== TAB 1: 综合监控视图 ==================== -->
<div id='viewOverview' class='tab-pane-anim'>
  <div class='grid-4'>
    <div class='card'>
      <div class='card-label'>局域网健康评分</div>
      <div id='healthScore' class='card-val' style='color:var(--ok)'>100</div>
      <div id='healthSummary' class='card-sub'>正在实时分析网络包...</div>
    </div>
    <div class='card'>
      <div class='card-label'>内网网关 / 外网连通性</div>
      <div id='pingVal' class='card-val'>- ms</div>
      <div id='pingSub' class='card-sub'>DNS延迟: - | 外网丢包: -</div>
    </div>
    <div class='card'>
      <div class='card-label'>实时吞吐率 & 包速率</div>
      <div id='rateVal' class='card-val'>0 KB/s</div>
      <div id='rateSub' class='card-sub'>0 Pkt/s | 广播: 0 Pkt/s</div>
    </div>
    <div class='card' onclick='switchTab(""topology"")' style='cursor:pointer;border-color:rgba(56,189,248,0.4)'>
      <div class='card-label'>发现节点 & 拓扑态势 (点击展开拓扑图 ↗)</div>
      <div id='hostVal' class='card-val'>0 台</div>
      <div id='hostSub' class='card-sub'>累计捕获报文: 0</div>
    </div>
  </div>

  <div class='card' style='margin-bottom:16px;'>
    <div class='section-title'>
      <span>实时流量突发与广播包趋势图 (最近 60 秒)</span>
      <span style='font-size:12px;color:var(--muted)'>青色: 带宽 (KB/s) | 橙色: 广播风暴速率 (Pkt/s)</span>
    </div>
    <div class='chart-box'>
      <canvas id='trafficCanvas' width='1100' height='140'></canvas>
    </div>
  </div>

  <div id='tab1AlertBanner' class='hidden' onclick='switchTab(""alerts"")' style='cursor:pointer;margin-bottom:12px;padding:9px 14px;border-radius:8px;background:rgba(245,158,11,0.12);border:1px solid rgba(245,158,11,0.35);display:flex;justify-content:space-between;align-items:center;gap:10px;font-size:13px;'>
    <span id='tab1AlertBannerText' style='color:#fcd34d;'></span>
    <span style='color:var(--accent);font-weight:600;white-space:nowrap;'>前往「🚨 异常诊断与修正方案」查看 ↗</span>
  </div>

  <div class='card'>
    <div class='section-title'>
      <span>局域网活跃节点与流量监控清单 (点击任意行可在拓扑图中定位、备注与透视)</span>
      <div style='display:flex;align-items:center;gap:6px;flex-wrap:wrap;'>
        <button class='secondary' style='padding:4px 10px;font-size:12px;' onclick='exportDeviceNotes()' title='导出所有按 MAC 绑定的设备备注 JSON，可用于跨门店/服务器互通'>📤 导出备注库</button>
        <button class='secondary' style='padding:4px 10px;font-size:12px;' onclick='triggerImportNotes()' title='导入设备备注 JSON 文件（自动合并到当前备注库）'>📥 导入备注库</button>
        <input id='notesFileInput' type='file' accept='.json,application/json' class='hidden' onchange='handleImportNotesFile(event)'>
      </div>
    </div>
    <div style='overflow-x:auto;'>
      <table>
        <thead>
          <tr id='hostTableHead'>
            <th class='sortable' data-col='status' onclick='sortHosts(""status"")'>状态<span class='sort-arrow'></span></th>
            <th class='sortable' data-col='role' onclick='sortHosts(""role"")'>类型<span class='sort-arrow'></span></th>
            <th class='sortable' data-col='ip' onclick='sortHosts(""ip"")'>IP 地址<span class='sort-arrow'></span></th>
            <th class='sortable' data-col='hostname' onclick='sortHosts(""hostname"")'>主机名<span class='sort-arrow'></span></th>
            <th class='sortable' data-col='mac' onclick='sortHosts(""mac"")'>MAC 地址<span class='sort-arrow'></span></th>
            <th class='sortable' data-col='vendor' onclick='sortHosts(""vendor"")'>设备厂商 (OUI)<span class='sort-arrow'></span></th>
            <th class='sortable' data-col='rxKBps' onclick='sortHosts(""rxKBps"")'>实时下载<span class='sort-arrow'></span></th>
            <th class='sortable' data-col='txKBps' onclick='sortHosts(""txKBps"")'>实时上传<span class='sort-arrow'></span></th>
            <th class='sortable' data-col='pps' onclick='sortHosts(""pps"")'>包速率<span class='sort-arrow'></span></th>
            <th class='sortable' data-col='bcastPps' onclick='sortHosts(""bcastPps"")'>广播/秒<span class='sort-arrow'></span></th>
            <th class='sortable' data-col='synRate' onclick='sortHosts(""synRate"")'>新建连接/秒<span class='sort-arrow'></span></th>
            <th class='sortable' data-col='retransPct' onclick='sortHosts(""retransPct"")'>TCP重传率<span class='sort-arrow'></span></th>
            <th class='sortable' data-col='totalMB' onclick='sortHosts(""totalMB"")'>累计流量<span class='sort-arrow'></span></th>
            <th class='sortable' data-col='activities' onclick='sortHosts(""activities"")'>近期访问域名 / 协议活动<span class='sort-arrow'></span></th>
          </tr>
        </thead>
        <tbody id='hostTable'></tbody>
      </table>
    </div>
  </div>
</div>

<!-- ==================== TAB 2: 网络拓扑与实时态势图 ==================== -->
<div id='viewTopology' class='hidden'>
  <div class='topo-wrapper'>
    <div class='topo-stage'>
      <div class='topo-toolbar'>
        <div style='display:flex;align-items:center;gap:6px;flex-wrap:wrap;'>
          <button id='btnLayoutTree' class='secondary active' onclick='setTopoLayout(""tree"")' title='经典分层架构拓扑'>🏛️ 分层</button>
          <button id='btnLayoutGroup' class='secondary' onclick='setTopoLayout(""group"")' title='大网段推荐：按疑点/类型/品牌/IP段分组且支持折叠'>📦 智能分组</button>
          <button id='btnLayoutRadial' class='secondary' onclick='setTopoLayout(""radial"")' title='星型放射态势'>🎯 星型</button>
          <select id='topoGroupBy' class='hidden' onchange='onTopoGroupByChange()' title='选择分组维度' style='border-color:#6c6cf5;'>
            <option value='status'>🚨 按疑点与健康分组</option>
            <option value='subnet'>🌐 按网段 / IP段分组</option>
            <option value='vendor'>🏭 按品牌 / 厂商分组</option>
            <option value='role'>🏷️ 按设备类型分组</option>
          </select>
          <select id='topoFilter' onchange='autoArrangeTopology()' title='快速筛选节点'>
            <option value='all'>全部节点</option>
            <option value='active'>仅看有流量</option>
            <option value='anomaly'>仅看异常/疑点</option>
            <option value='pc_nas'>电脑 / NAS</option>
            <option value='net_iot'>网络 / 监控 / 异网段</option>
          </select>
          <input id='topoSearch' type='text' placeholder='🔍 搜索 IP/网段/品牌/主机名...' style='width:175px;padding:5px 9px;font-size:12.5px;' oninput='onTopoSearchInput()' onkeydown='onTopoSearchKey(event)'>
        </div>
        <div style='display:flex;align-items:center;gap:5px;flex-wrap:wrap;'>
          <label id='lblGhost24h' class='ghost-toggle' title='勾选后在拓扑图中以单色半透明显示 24 小时内出现过但当前已离线的设备'>
            <input type='checkbox' id='chkGhost24h' onchange='toggleGhost24h()' style='padding:0;margin:0;width:14px;height:14px;'>
            <span>👻 24h留影 <span id='ghostCountBadge' style='color:#94a3b8;'>(0)</span></span>
          </label>
          <button class='secondary' onclick='autoArrangeTopology()' title='立即消除重叠并整齐排列所有节点'>🧹 自动整理</button>
          <button id='btnAutoArrange' class='secondary active' onclick='toggleAutoArrange()' title='新设备加入或出现重叠时自动整理防重叠'>🔄 自动避让: 开</button>
          <button class='secondary' onclick='zoomTopo(1.18)' title='放大'>＋</button>
          <button class='secondary' onclick='zoomTopo(0.85)' title='缩小'>－</button>
          <button id='btnTopoFs' class='secondary' onclick='toggleTopoFullscreen()' title='进入/退出全屏视图' style='border-color:#6c6cf5;color:#c7c7ff;'>⛶ 全屏</button>
        </div>
      </div>

      <canvas id='topoCanvas' width='1100' height='560'></canvas>

      <div class='topo-legend'>
        <div class='legend-item'><span class='dot ok'></span> 链路/节点正常</div>
        <div class='legend-item'><span class='dot warn'></span> 突发流量 / 发包偏高</div>
        <div class='legend-item'><span class='dot crit'></span> 异网段窜入 / IP冲突 / 丢包重传告警</div>
        <div class='legend-item'><span style='color:#38bdf8;font-weight:700;'>•••➤</span> 实时上下行流量粒子 (速度随带宽动态变化)</div>
        <div class='legend-item'><span style='color:#a855f7;font-weight:700;'>---</span> 内网机器间直接互访会话连线</div>
        <div class='legend-item' style='margin-left:auto;'>🖱️ 支持滚轮缩放、拖拽画布、拖拽任意节点位置、点击节点透视</div>
      </div>
    </div>

    <!-- 右侧节点深度透视侧边栏 -->
    <div class='inspector-card'>
      <div style='display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--border);padding-bottom:10px;'>
        <h3 style='font-size:15px;color:#fff;'>🔍 节点深度透视与诊断</h3>
        <span id='inspBadge' class='tag ok'>未选择</span>
      </div>
      <div id='inspectorBody' style='font-size:13px;color:var(--muted);display:flex;flex-direction:column;gap:12px;'>
        请在左侧拓扑图中点击任意设备节点（如路由器、NAS、办公电脑或告警节点），即可查看该节点的实时链路指标、近期通信域名及针对性修正意见。
      </div>
    </div>
  </div>
</div>

<!-- ==================== TAB 3: 上线节点趋势分析视图 ==================== -->
<div id='viewTrend' class='hidden'>
  <div class='grid-4'>
    <div class='card'>
      <div class='card-label'>当前实时在线节点</div>
      <div id='trNowTotal' class='card-val' style='color:#fff;'>0 台</div>
      <div id='trNowSub' class='card-sub'>每分钟自动采样记录</div>
    </div>
    <div class='card'>
      <div class='card-label'>24 小时在线峰值</div>
      <div id='trPeakTotal' class='card-val' style='color:#60a5fa;'>0 台</div>
      <div id='trPeakTime' class='card-sub'>峰值出现时刻: -</div>
    </div>
    <div class='card'>
      <div class='card-label'>24 小时累计出现设备</div>
      <div id='tr24hSeen' class='card-val' style='color:#a855f7;'>0 台</div>
      <div id='tr24hGhost' class='card-sub'>含当前已离线留影设备: 0 台</div>
    </div>
    <div class='card'>
      <div class='card-label'>当前活跃设备构成</div>
      <div id='trBreakdown' class='card-val' style='font-size:15px;line-height:1.5;margin-top:4px;'>-</div>
      <div class='card-sub'>电脑 / 手机 / 网络与NAS / 监控 / 异网段</div>
    </div>
  </div>

  <div class='card'>
    <div class='section-title'>
      <span>📈 局域网在线节点数量变化趋势 (按设备类型分色折线)</span>
      <div style='display:flex;align-items:center;gap:8px;flex-wrap:wrap;'>
        <select id='trendRangeSel' onchange='renderHostTrend()' style='padding:4px 10px;font-size:12px;'>
          <option value='60'>最近 1 小时</option>
          <option value='360'>最近 6 小时</option>
          <option value='1440' selected>最近 24 小时 (全部)</option>
        </select>
      </div>
    </div>
    <div id='trendLegendBar' class='trend-legend' style='margin-bottom:12px;'></div>
    <div style='position:relative;width:100%;height:360px;'>
      <canvas id='trendCanvas' style='width:100%;height:360px;display:block;'></canvas>
      <div id='trendTooltip' class='hidden' style='position:absolute;pointer-events:none;background:rgba(15,23,42,0.95);border:1px solid #6c6cf5;border-radius:8px;padding:8px 11px;font-size:12px;color:#e2e8f0;box-shadow:0 6px 18px rgba(0,0,0,0.45);z-index:5;min-width:165px;'></div>
    </div>
    <div style='font-size:12px;color:var(--muted);margin-top:8px;'>
      💡 提示：点击上方图例可单独隐藏/显示某类折线；鼠标移到折线图上可查看任意时刻各类型设备的精确在线数。
    </div>
  </div>
</div>

<!-- ==================== TAB 4: 异常诊断与修正方案专项视图 ==================== -->
<div id='viewAlerts' class='hidden'>
  <div class='card' style='margin-bottom:16px;'>
    <div class='section-title'>
      <span>🚨 实时抓包异常诊断与修正意见列表 (超过 3 分钟未复发将自动消退并记入每日日志)</span>
      <button class='secondary' style='padding:4px 10px;font-size:12px;' onclick='clearAlerts()'>清空当前告警</button>
    </div>
    <div id='alertContainerFull' class='alert-list' style='margin-bottom:0;'></div>
  </div>

  <div class='card' style='margin-bottom:16px;'>
    <div class='section-title'>
      <span>📜 每日持久化流水日志 <span id='logDirHint' style='font-size:12px;font-weight:400;color:var(--muted);'></span></span>
      <div style='display:flex;align-items:center;gap:8px;flex-wrap:wrap;'>
        <select id='logDateSel' onchange='loadLogContent()' style='padding:4px 10px;font-size:12px;'></select>
        <button class='secondary' style='padding:4px 10px;font-size:12px;' onclick='loadLogDates(true)'>刷新日志</button>
        <button style='padding:4px 10px;font-size:12px;' onclick='downloadSelectedLog()'>⬇ 下载当天完整 Log</button>
      </div>
    </div>
    <pre id='logViewer' class='mono' style='background:#14161a;border:1px solid var(--border);border-radius:8px;padding:12px;max-height:300px;overflow:auto;font-size:12px;color:#cbd5e1;white-space:pre-wrap;line-height:1.55;'>正在加载日志...</pre>
  </div>

  <div class='card'>
    <div class='section-title'><span>🛠️ 局域网常见变慢/卡顿主动加固清单 (适用于维盟 WayOS & TP-LINK 企业路由)</span></div>
    <div style='display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px;font-size:13px;color:#cbd5e1;'>
      <div class='fix-box'>
        <div><b>1. 防止单机 P2P/迅雷打满连接表导致全网假死</b></div>
        <div>• <b>维盟 WayOS</b>：【防御配置】→【连接数设置】，限制单 IP 最大联机数为 1500~2000。</div>
        <div>• <b>TP-LINK</b>：【行为管控】→【连接数限制】，为内网地址组设置单机最大连接数 1500~2000。</div>
      </div>
      <div class='fix-box'>
        <div><b>2. 防止单机高速下载吃光整条宽带</b></div>
        <div>• <b>维盟 WayOS</b>：【智能流控】开启智能 QoS，限制单机最大上下行不超过总宽带的 60%。</div>
        <div>• <b>TP-LINK</b>：【行为管控】→【带宽控制】，设置总带宽达 80% 时启用单机限速。</div>
      </div>
      <div class='fix-box'>
        <div><b>3. 防止私接小路由器 DHCP 抢答与 ARP 欺骗</b></div>
        <div>• <b>维盟 WayOS</b>：【防御配置】→【ARP管理】开启静态绑定与免费 ARP；开启【防御二级路由】。</div>
        <div>• <b>TP-LINK</b>：【安全管理】→【ARP防护】开启 IP-MAC 绑定；排查拓扑图中标红的异网段节点。</div>
      </div>
    </div>
  </div>
</div>

  </div><!-- /nav-panel-frame -->
</div><!-- /nav-shell -->

<script>
let lastStatus = null;
let cidrInitialized = false;
let currentTab = 'overview';
let topoLayout = 'tree'; // 'tree' | 'group' | 'radial'
let topoGroupBy = 'status'; // 'status' | 'subnet' | 'vendor' | 'role'
let autoArrangeEnabled = true;
let topoSearchQuery = '';
let lastTopoNodeSig = '';
let collapsedGroups = {};
let topoGroupBoxes = [];
let showGhost24h = false;
let selectedNodeId = null;
let nicDrawerOpen = false;
let trendHiddenSeries = {};
let trendHoverIdx = -1;
let trendLastSlice = [];

// Table Sorting State
let sortCol = '';
let sortAsc = false;

// Topology Canvas Interaction & Logical Coordinate State
let topoZoom = 1.0;
let topoPanX = 0;
let topoPanY = 0;
let topoLogicW = 1000;
let topoLogicH = 560;
let topoDpr = 1;
let isDraggingCanvas = false;
let draggedNode = null;
let dragStartX = 0;
let dragStartY = 0;
let nodePositions = {}; // id -> {x, y, pinned}
let topoGraphNodes = [];
let topoGraphEdges = [];
let animTick = 0;

function ipToNum(ip) {
  if (!ip) return 0;
  const p = ip.split('.').map(x => parseInt(x, 10) || 0);
  if (p.length !== 4) return 0;
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}

function hostStatusRank(h) {
  if (!h.isLocal) return 5;
  if (h.macCount > 1) return 4;
  if (h.bcastPps >= 80 || h.synRate >= 40) return 3;
  if (h.retransPct >= 4.5) return 2;
  if (h.isGw) return 1;
  return 0;
}

function sortHosts(col) {
  if (sortCol === col) {
    sortAsc = !sortAsc;
  } else {
    sortCol = col;
    // String columns default to ascending (A-Z / small IP first); numeric rate columns default to descending (highest first)
    sortAsc = ['ip', 'hostname', 'mac', 'vendor', 'role', 'activities'].includes(col);
  }
  if (lastStatus) renderStatus(lastStatus);
}

function updateSortHeaders() {
  const ths = document.querySelectorAll('#hostTableHead th.sortable');
  ths.forEach(th => {
    const col = th.getAttribute('data-col');
    const arrow = th.querySelector('.sort-arrow');
    if (col === sortCol) {
      th.classList.add('active-sort');
      if (arrow) arrow.textContent = sortAsc ? '▲' : '▼';
    } else {
      th.classList.remove('active-sort');
      if (arrow) arrow.textContent = '⇅';
    }
  });
}

const ROLE_META = {
  internet: { icon: '☁️', label: '互联网公网', color: '#38bdf8' },
  upstream: { icon: '🌐', label: '上级光猫/路由', color: '#a855f7' },
  gateway:  { icon: '🛡️', label: '主路由网关', color: '#10b981' },
  switch:   { icon: '🔀', label: '局域网交换汇聚层', color: '#0ea5e9' },
  probe:    { icon: '📡', label: '本机监控探针', color: '#38bdf8' },
  nas:      { icon: '🗄️', label: 'NAS / 存储服务器', color: '#f59e0b' },
  netdev:   { icon: '📶', label: '下级路由 / AP / 交换', color: '#8b5cf6' },
  camera:   { icon: '📷', label: '安防监控 / 智能IoT', color: '#14b8a6' },
  mobile:   { icon: '📱', label: '移动终端', color: '#ec4899' },
  pc:       { icon: '💻', label: '电脑 / 工作站', color: '#60a5fa' },
  rogue:    { icon: '⚠️', label: '异网段异常节点', color: '#ef4444' }
};

function switchTab(tab) {
  currentTab = tab;
  document.getElementById('tabBtnOverview').checked = (tab === 'overview');
  document.getElementById('tabBtnTopo').checked = (tab === 'topology');
  const trBtn = document.getElementById('tabBtnTrend');
  if (trBtn) trBtn.checked = (tab === 'trend');
  document.getElementById('tabBtnAlerts').checked = (tab === 'alerts');

  const views = {
    overview: document.getElementById('viewOverview'),
    topology: document.getElementById('viewTopology'),
    trend: document.getElementById('viewTrend'),
    alerts: document.getElementById('viewAlerts')
  };
  Object.keys(views).forEach(k => {
    const el = views[k];
    if (!el) return;
    el.classList.toggle('hidden', k !== tab);
    if (k === tab) {
      el.classList.remove('tab-pane-anim');
      void el.offsetWidth;
      el.classList.add('tab-pane-anim');
    }
  });

  if (tab === 'topology' && lastStatus) {
    requestAnimationFrame(() => {
      const sizeChanged = resizeTopoCanvas();
      if (sizeChanged) {
        Object.keys(nodePositions).forEach(k => {
          if (!nodePositions[k].pinned) delete nodePositions[k];
        });
      }
      rebuildTopologyGraph(lastStatus);
      fitTopologyToView();
    });
  }
  if (tab === 'trend') {
    requestAnimationFrame(() => renderHostTrend());
  }
  if (tab === 'alerts') {
    loadLogDates(true);
  }
}

function toggleGhost24h() {
  const chk = document.getElementById('chkGhost24h');
  const lbl = document.getElementById('lblGhost24h');
  showGhost24h = !!(chk && chk.checked);
  if (lbl) lbl.classList.toggle('active', showGhost24h);
  autoArrangeTopology();
}

async function loadLogDates(alsoLoadContent) {
  try {
    const r = await fetch('/api/logs');
    const d = await r.json();
    const hint = document.getElementById('logDirHint');
    if (hint && d.logDir) hint.textContent = '(保存路径: ' + d.logDir + '，重置数据不影响日志)';
    const sel = document.getElementById('logDateSel');
    if (sel && d.dates) {
      const prev = sel.value;
      sel.innerHTML = d.dates.map(dt => `<option value='${dt}'>${dt} 日志</option>`).join('');
      if (prev && d.dates.includes(prev)) sel.value = prev;
      if (alsoLoadContent) loadLogContent();
    }
  } catch (e) {}
}

async function loadLogContent() {
  const sel = document.getElementById('logDateSel');
  const pre = document.getElementById('logViewer');
  if (!sel || !pre || !sel.value) return;
  try {
    const r = await fetch('/api/log-file?date=' + encodeURIComponent(sel.value));
    const txt = await r.text();
    pre.textContent = txt || '(当天暂无日志记录)';
    pre.scrollTop = pre.scrollHeight;
  } catch (e) {}
}

function downloadSelectedLog() {
  const sel = document.getElementById('logDateSel');
  if (!sel || !sel.value) return;
  window.open('/api/log-file?date=' + encodeURIComponent(sel.value) + '&download=1', '_blank');
}

function fitTopologyToView() {
  if (!topoGraphNodes || topoGraphNodes.length === 0) return;
  const W = topoLogicW, H = topoLogicH;
  if (W < 100 || H < 100) return;
  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  topoGraphNodes.forEach(n => {
    const padX = Math.max(n.radius + 48, 66);
    const padTop = n.radius + 26;
    const padBot = n.radius + 46;
    if (n.x - padX < minX) minX = n.x - padX;
    if (n.x + padX > maxX) maxX = n.x + padX;
    if (n.y - padTop < minY) minY = n.y - padTop;
    if (n.y + padBot > maxY) maxY = n.y + padBot;
  });
  (topoGroupBoxes || []).forEach(g => {
    if (g.x - 16 < minX) minX = g.x - 16;
    if (g.x + g.w + 16 > maxX) maxX = g.x + g.w + 16;
    if (g.y - 16 < minY) minY = g.y - 16;
    if (g.y + g.h + 16 > maxY) maxY = g.y + g.h + 16;
  });
  const bw = Math.max(100, maxX - minX);
  const bh = Math.max(100, maxY - minY);
  const scale = Math.min((W - 24) / bw, (H - 24) / bh);
  topoZoom = Math.max(0.35, Math.min(1.45, scale));
  const midX = (minX + maxX) / 2;
  const midY = (minY + maxY) / 2;
  topoPanX = (W / 2 - midX) * topoZoom;
  topoPanY = (H / 2 - midY) * topoZoom;
}

function syncTopoFsLayout() {
  const wrap = document.querySelector('#viewTopology .topo-wrapper');
  const btn = document.getElementById('btnTopoFs');
  const isFs = !!(document.fullscreenElement === wrap || (wrap && wrap.classList.contains('topo-fs-fallback')));
  if (btn) btn.textContent = isFs ? '✕ 退出全屏' : '⛶ 全屏模式';
  setTimeout(() => {
    resizeTopoCanvas();
    nodePositions = {};
    if (lastStatus) {
      rebuildTopologyGraph(lastStatus);
      fitTopologyToView();
    }
  }, 80);
}

function toggleTopoFullscreen() {
  const wrap = document.querySelector('#viewTopology .topo-wrapper');
  if (!wrap) return;
  const isNativeFs = document.fullscreenElement === wrap;
  const isFallbackFs = wrap.classList.contains('topo-fs-fallback');
  if (isNativeFs) {
    if (document.exitFullscreen) document.exitFullscreen().catch(() => {});
  } else if (isFallbackFs) {
    wrap.classList.remove('topo-fs-fallback');
    syncTopoFsLayout();
  } else {
    if (wrap.requestFullscreen) {
      wrap.requestFullscreen().catch(() => {
        wrap.classList.add('topo-fs-fallback');
        syncTopoFsLayout();
      });
    } else {
      wrap.classList.add('topo-fs-fallback');
      syncTopoFsLayout();
    }
  }
}

document.addEventListener('fullscreenchange', syncTopoFsLayout);
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    const wrap = document.querySelector('#viewTopology .topo-wrapper');
    if (wrap && wrap.classList.contains('topo-fs-fallback')) {
      wrap.classList.remove('topo-fs-fallback');
      syncTopoFsLayout();
    }
  }
});

function setTopoLayout(mode) {
  topoLayout = mode;
  document.getElementById('btnLayoutTree').classList.toggle('active', mode === 'tree');
  document.getElementById('btnLayoutGroup').classList.toggle('active', mode === 'group');
  document.getElementById('btnLayoutRadial').classList.toggle('active', mode === 'radial');
  const gb = document.getElementById('topoGroupBy');
  if (gb) gb.classList.toggle('hidden', mode !== 'group');
  autoArrangeTopology();
}

function onTopoGroupByChange() {
  const gb = document.getElementById('topoGroupBy');
  topoGroupBy = gb ? gb.value : 'status';
  collapsedGroups = {};
  autoArrangeTopology();
}

function toggleAutoArrange() {
  autoArrangeEnabled = !autoArrangeEnabled;
  const btn = document.getElementById('btnAutoArrange');
  if (btn) {
    btn.classList.toggle('active', autoArrangeEnabled);
    btn.textContent = autoArrangeEnabled ? '🔄 自动避让: 开' : '🔄 自动避让: 关';
  }
  if (autoArrangeEnabled) autoArrangeTopology();
}

function autoArrangeTopology() {
  nodePositions = {};
  lastTopoNodeSig = '';
  if (lastStatus) {
    rebuildTopologyGraph(lastStatus);
    fitTopologyToView();
  }
}

function onTopoSearchInput() {
  const el = document.getElementById('topoSearch');
  topoSearchQuery = el ? el.value.trim().toLowerCase() : '';
}

function onTopoSearchKey(e) {
  if (e.key === 'Enter' && topoSearchQuery) {
    const match = topoGraphNodes.find(n => nodeMatchesSearch(n, topoSearchQuery));
    if (match) {
      selectedNodeId = match.id;
      renderInspector(match.id);
      topoZoom = Math.max(topoZoom, 1.15);
      topoPanX = (topoLogicW / 2 - match.x) * topoZoom;
      topoPanY = (topoLogicH / 2 - match.y) * topoZoom;
    }
  }
}

function nodeMatchesSearch(n, q) {
  if (!q) return true;
  const r = n.raw || {};
  const hay = [n.id, n.label, n.sub, r.ip, r.alias, r.owner, r.location, r.userNote, r.hostname, r.mac, r.vendor, r.role, r.activities]
    .filter(Boolean).join(' ').toLowerCase();
  return hay.includes(q);
}

function resetNodePositions() {
  autoArrangeTopology();
}

function resetTopoView() {
  topoZoom = 1.0;
  topoPanX = 0;
  topoPanY = 0;
  autoArrangeTopology();
}

function zoomTopo(factor) {
  topoZoom = Math.min(2.4, Math.max(0.35, topoZoom * factor));
}

function toggleNicDrawer() {
  nicDrawerOpen = !nicDrawerOpen;
  const dr = document.getElementById('nicDrawer');
  const arr = document.getElementById('nicPillArrow');
  if (dr) dr.classList.toggle('hidden', !nicDrawerOpen);
  if (arr) arr.textContent = nicDrawerOpen ? '▴' : '▾';
}

async function toggleCrossWire() {
  await fetch('/api/toggle-crosswire');
  fetchStatus();
}

async function quickSwitchNic(id) {
  await fetch('/api/switch?id=' + encodeURIComponent(id));
  cidrInitialized = false;
  selectedNodeId = null;
  autoArrangeTopology();
  fetchStatus();
}

async function applyCidrOnly() {
  const cidr = document.getElementById('cidrInput').value.trim();
  if (!lastStatus || !lastStatus.activeAdapter) return;
  await fetch('/api/switch?id=' + encodeURIComponent(lastStatus.activeAdapter.id) + '&cidr=' + encodeURIComponent(cidr));
  autoArrangeTopology();
  fetchStatus();
}

function renderNicPanel(d) {
  const dn = d.dualNic || {};
  const nics = dn.nics || [];
  const hasDual = nics.length >= 2;
  const leak = hasDual && (!dn.sameSegment || dn.isolateCheck) && (dn.syncHits >= 3 || dn.sharedCount >= 1);

  // 1. Update single unified header pill
  const pillBtn = document.getElementById('nicSummaryBtn');
  const pillDot = document.getElementById('nicPillDot');
  const pillTxt = document.getElementById('nicPillText');
  if (pillBtn && pillDot && pillTxt) {
    pillBtn.classList.toggle('alert', leak);
    pillDot.className = 'dot ' + (leak ? 'crit' : 'ok');
    let shortNic = (d.activeAdapter.name || '未选网卡');
    if (shortNic.length > 18) shortNic = shortNic.slice(0, 18) + '…';
    pillTxt.textContent = (leak ? '🚨 双网串线 · ' : '📡 ') + shortNic + ' · ' + (d.activeCidr || '-');
  }

  // 2. Update unified drawer content
  const stEl = document.getElementById('nicDrawerStatus');
  if (stEl) {
    if (leak) stEl.innerHTML = `<span class='tag critical'>🚨 检测到双网段串线 (碰撞 ${dn.syncHits} / 跨接MAC ${dn.sharedCount})</span>`;
    else if (hasDual && dn.sameSegment && !dn.isolateCheck) stEl.innerHTML = `<span class='tag ok'>🔗 同网段双线模式 (主口+镜像口)</span>`;
    else if (hasDual) stEl.innerHTML = `<span class='tag ok'>🛡️ 双物理网段完全隔离</span>`;
    else stEl.innerHTML = `<span class='tag ok'>单物理网卡模式</span>`;
  }
  const vtEl = document.getElementById('nicDrawerVirtual');
  if (vtEl) {
    vtEl.textContent = dn.ignoredVirtual > 0 ? `已自动屏蔽 ${dn.ignoredVirtual} 个虚拟网卡(ZeroTier/VPN)` : '';
  }
  const cwBtn = document.getElementById('btnCrossWireToggle');
  if (cwBtn) {
    cwBtn.classList.toggle('hidden', !hasDual);
    cwBtn.textContent = dn.isolateCheck ? '🔒 串线检测: 强制开启' : '🔓 串线检测: 自动识别';
    cwBtn.style.borderColor = dn.isolateCheck ? '#6c6cf5' : '';
    cwBtn.style.color = dn.isolateCheck ? '#a5a5ff' : '';
  }

  const curNicEl = document.getElementById('curNicLabel');
  if (curNicEl) curNicEl.textContent = (d.activeAdapter && d.activeAdapter.name) ? d.activeAdapter.name : '-';

  const singleWarn = document.getElementById('singleNicWarn');
  if (singleWarn) {
    if (d.isSinglePhysicalNic && d.activeAdapter && !d.activeAdapter.ip) {
      singleWarn.classList.remove('hidden');
      singleWarn.textContent = '⚠️ 当前机器仅有 1 张物理网卡且未配置 IPv4，只能在本机 127.0.0.1:8088 查看；请为该网卡恢复 IPv4 以便远程访问。';
    } else if (d.isSinglePhysicalNic) {
      singleWarn.classList.remove('hidden');
      singleWarn.textContent = 'ℹ️ 单物理网卡保护模式：请勿禁用此网卡的 IPv4 地址（仅双网卡及以上主机支持“管理口 + 纯二层无IP镜像口”模式）。';
    } else {
      singleWarn.classList.add('hidden');
    }
  }

  const cardsBox = document.getElementById('nicCardsBox');
  if (cardsBox) {
    const srcList = (d.adapters || []).map(a => {
      const live = nics.find(x => x.id === a.id) || {};
      return {
        id: a.id,
        name: a.name,
        desc: a.desc,
        ip: a.ip,
        subnet: live.subnet || a.cidr || '侦听中',
        kbps: live.kbps || 0,
        pps: live.pps || 0,
        macs: live.macs || 0,
        hosts: live.hosts || 0,
        isUp: live.isUp !== undefined ? live.isUp : a.isUp,
        isMirror: a.isMirror,
        active: a.id === d.activeAdapter.id
      };
    });
    cardsBox.innerHTML = srcList.map(n => `
      <div class='nic-card ${n.active ? ""active"" : """"}' onclick='quickSwitchNic(""${n.id}"")'>
        <div style='display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:12.5px;'>
          <b style='color:#fff;'>${n.active ? '▶ [当前] ' : ''}${n.isMirror ? '🪞 ' : '🌐 '}${n.name}${n.isUp ? '' : ' (未插线)'}</b>
          <span style='font-size:11px;color:#a5a5ff;'>${n.subnet}</span>
        </div>
        <div style='font-size:11.5px;color:#9aa0a6;margin-top:4px;'>
          节点: <b style='color:#6ee7b7;'>${n.hosts}</b> | 速率: <b style='color:#e8eaed;'>${n.kbps} KB/s</b> (${n.pps} pps) | MAC: <b style='color:#e8eaed;'>${n.macs}</b> | ${n.ip ? n.ip : '纯二层无IP'}
        </div>
      </div>
    `).join('');
  }
}

async function fetchStatus() {
  try {
    const r = await fetch('/api/status');
    const d = await r.json();
    lastStatus = d;
    renderStatus(d);
  } catch (e) {}
}

function renderStatus(d) {
  const verEl = document.getElementById('versionBadge');
  if (verEl && d.version) verEl.textContent = d.version;
  const npBadge = document.getElementById('netProfileCountBadge');
  if (npBadge && typeof d.networkProfileCount === 'number') npBadge.textContent = '(' + d.networkProfileCount + ')';
  renderNicPanel(d);
  const badgeEl = document.getElementById('engineBadge');
  badgeEl.textContent = d.captureEngine;
  badgeEl.style.background = d.paused ? 'rgba(245,158,11,0.2)' : 'rgba(108,108,245,0.16)';
  badgeEl.style.color = d.paused ? '#fcd34d' : '#a5a5ff';

  const pauseBtn = document.getElementById('btnPauseToggle');
  if (pauseBtn) {
    if (d.paused) {
      pauseBtn.innerHTML = '▶️ 恢复';
      pauseBtn.style.background = '#059669';
      pauseBtn.style.borderColor = '#10b981';
      pauseBtn.style.color = '#fff';
    } else {
      pauseBtn.innerHTML = '⏸️ 暂停';
      pauseBtn.style.background = '#20242c';
      pauseBtn.style.borderColor = '#f59e0b';
      pauseBtn.style.color = '#fcd34d';
    }
  }

  const curCidrEl = document.getElementById('curCidr');
  if (curCidrEl) curCidrEl.textContent = d.activeCidr;
  const curGwEl = document.getElementById('curGw');
  if (curGwEl) curGwEl.textContent = d.activeAdapter.gw || '未检测到';

  document.getElementById('topoNodeBadge').textContent = d.hosts.length + ' 节点';
  const alertBadge = document.getElementById('alertTabBadge');
  alertBadge.textContent = d.alerts.length;
  alertBadge.classList.toggle('crit', d.alerts.length > 0);

  if (!cidrInitialized && d.activeCidr) {
    const ci = document.getElementById('cidrInput');
    if (ci) ci.value = d.activeCidr;
    cidrInitialized = true;
  }

  renderChainBar(d);

  const sc = document.getElementById('healthScore');
  sc.textContent = d.healthScore + ' 分';
  sc.style.color = d.healthScore >= 85 ? 'var(--ok)' : (d.healthScore >= 60 ? 'var(--warn)' : 'var(--crit)');
  document.getElementById('healthSummary').textContent =
    d.alerts.length === 0 ? '当前局域网运行健康，未检出异常节点' : ('检出 ' + d.alerts.length + ' 项异常，请查看下方修正意见');

  const gwStr = d.gatewayLatencyMs >= 0 ? (d.gatewayLatencyMs.toFixed(1) + ' ms') : '超时';
  const wanStr = d.wanLatencyMs >= 0 ? (d.wanLatencyMs.toFixed(0) + ' ms') : '超时';
  document.getElementById('pingVal').textContent = '网关 ' + gwStr + ' / 外网 ' + wanStr;
  document.getElementById('pingSub').textContent =
    '网关丢包: ' + d.gatewayLossPct + '% | DNS延迟: ' + (d.dnsLatencyMs >= 0 ? d.dnsLatencyMs.toFixed(0) + 'ms' : '超时') + ' | 外网丢包: ' + d.wanLossPct + '%';

  document.getElementById('rateVal').textContent =
    d.currentKBps >= 1024 ? ((d.currentKBps / 1024).toFixed(2) + ' MB/s') : (d.currentKBps.toFixed(1) + ' KB/s');
  document.getElementById('rateSub').textContent =
    d.currentPps + ' Pkt/s | 广播速率: ' + d.currentBcastPps + ' Pkt/s';

  const foreignCount = d.hosts.filter(h => !h.isLocal).length;
  document.getElementById('hostVal').textContent = d.hosts.length + ' 台' + (foreignCount > 0 ? (' (含 ' + foreignCount + ' 台异网段!)') : '');
  document.getElementById('hostSub').textContent = '累计分析报文: ' + d.totalPackets.toLocaleString() + ' 个';

  // Alerts (rendered exclusively in Tab 4; Tab 1 only shows a compact jump banner when active)
  const alertCountEl = document.getElementById('alertCount');
  if (alertCountEl) alertCountEl.textContent = d.alerts.length;
  const tab1Banner = document.getElementById('tab1AlertBanner');
  const tab1BannerText = document.getElementById('tab1AlertBannerText');
  if (tab1Banner && tab1BannerText) {
    if (d.alerts.length > 0) {
      const critN = d.alerts.filter(a => a.severity === 'critical').length;
      const warnN = d.alerts.filter(a => a.severity === 'warning').length;
      const infoN = d.alerts.length - critN - warnN;
      const parts = [];
      if (critN > 0) parts.push(critN + ' 项严重');
      if (warnN > 0) parts.push(warnN + ' 项警告');
      if (infoN > 0) parts.push(infoN + ' 项提示');
      tab1BannerText.textContent = '🚨 当前存在 ' + d.alerts.length + ' 项诊断记录（' + parts.join(' / ') + '）';
      tab1Banner.style.borderColor = critN > 0 ? 'rgba(239,68,68,0.45)' : (warnN > 0 ? 'rgba(245,158,11,0.4)' : 'rgba(56,189,248,0.4)');
      tab1Banner.style.background = critN > 0 ? 'rgba(239,68,68,0.12)' : (warnN > 0 ? 'rgba(245,158,11,0.12)' : 'rgba(56,189,248,0.1)');
      tab1BannerText.style.color = critN > 0 ? '#fca5a5' : (warnN > 0 ? '#fcd34d' : '#7dd3fc');
      tab1Banner.classList.remove('hidden');
    } else {
      tab1Banner.classList.add('hidden');
    }
  }
  const alertsHtml = d.alerts.length === 0
    ? `<div class='card' style='color:var(--ok);font-size:13.5px;'>✓ 当前未发现私接 DHCP、跨网段异常设备、ARP 冲突、广播风暴或异常突发流量。</div>`
    : d.alerts.map(a => `
      <div class='alert-item ${a.severity}'>
        <div class='alert-head'>
          <div class='alert-title'>
            <span class='tag ${a.severity}'>${a.severity === 'critical' ? '严重异常' : (a.severity === 'warning' ? '警告' : '提示')}</span>
            <span>${a.title}</span>
          </div>
          <span style='font-size:12px;color:var(--muted)'>最近触发: ${a.lastTime} (累计 ${a.count} 次) | 节点: <a href='javascript:void(0)' onclick='focusNodeInTopo(""${a.ip}"")' style='color:var(--accent)'>${a.ip}</a> ${a.mac ? ('[' + a.mac + ' ' + a.vendor + ']') : ''}</span>
        </div>
        <div class='alert-body'>
          <div><b>【抓包证据】</b> ${a.evidence}</div>
          <div><b>【原因分析】</b> ${a.cause}</div>
          <div class='fix-box'>
            <div class='fix-row'><b>通用排查意见：</b>${a.fixGen}</div>
            <div class='fix-row'><b>维盟 (WayOS) 路由器修正操作：</b>${a.fixWayos}</div>
            <div class='fix-row'><b>TP-LINK 商用路由器修正操作：</b>${a.fixTplink}</div>
          </div>
        </div>
      </div>
    `).join('');
  const fullBox = document.getElementById('alertContainerFull');
  if (fullBox) fullBox.innerHTML = alertsHtml;

  // Hosts table (apply active user sort if selected)
  updateSortHeaders();
  const sortedHosts = (d.hosts || []).slice();
  if (sortCol) {
    sortedHosts.sort((a, b) => {
      let va, vb;
      if (sortCol === 'ip') { va = ipToNum(a.ip); vb = ipToNum(b.ip); }
      else if (sortCol === 'status') { va = hostStatusRank(a); vb = hostStatusRank(b); }
      else if (['rxKBps', 'txKBps', 'pps', 'bcastPps', 'synRate', 'retransPct', 'totalMB'].includes(sortCol)) {
        va = Number(a[sortCol] || 0); vb = Number(b[sortCol] || 0);
      } else {
        va = String(a[sortCol] || '').toLowerCase();
        vb = String(b[sortCol] || '').toLowerCase();
        return sortAsc ? va.localeCompare(vb, 'zh-CN') : vb.localeCompare(va, 'zh-CN');
      }
      return sortAsc ? (va - vb) : (vb - va);
    });
  }

  const tb = document.getElementById('hostTable');
  tb.innerHTML = sortedHosts.map(h => {
    let badge = `<span class='tag ok'>正常</span>`;
    if (!h.isLocal) badge = `<span class='tag critical'>异网段异常</span>`;
    else if (h.macCount > 1) badge = `<span class='tag critical'>IP冲突</span>`;
    else if (h.bcastPps >= 80 || h.synRate >= 40) badge = `<span class='tag warning'>发包异常</span>`;
    else if (h.retransPct >= 4.5) badge = `<span class='tag warning'>高重传丢包</span>`;
    else if (h.isGw) badge = `<span class='tag ok'>主网关</span>`;

    const rm = ROLE_META[h.role] || ROLE_META.pc;

    const dispName = h.alias
      ? `<b style='color:#c7c7ff;'>🏷️ ${h.alias}</b>${h.location ? (' <span style=\'font-size:11px;color:#9aa0a6;\'>[' + h.location + ']</span>') : ''}${h.hostname ? ('<div style=\'font-size:11px;color:#9aa0a6;\'>' + h.hostname + '</div>') : ''}`
      : (h.hostname || '-');

    return `<tr class='${!h.isLocal ? 'foreign-row' : ''}' onclick='focusNodeInTopo(""${h.ip}"")' title='点击在网络拓扑图中定位、备注并查看该节点详情'>
      <td>${badge}</td>
      <td>${rm.icon} <span style='font-size:12px;color:var(--muted)'>${rm.label}</span></td>
      <td class='mono'><b>${h.ip}</b></td>
      <td>${dispName}</td>
      <td class='mono'>${h.mac || '-'}</td>
      <td>${h.vendor}</td>
      <td class='mono' style='color:${h.rxKBps > 1024 ? 'var(--warn)' : 'inherit'}'>${h.rxKBps.toFixed(1)} KB/s</td>
      <td class='mono' style='color:${h.txKBps > 1024 ? 'var(--warn)' : 'inherit'}'>${h.txKBps.toFixed(1)} KB/s</td>
      <td class='mono'>${h.pps} /s</td>
      <td class='mono' style='color:${h.bcastPps > 50 ? 'var(--crit)' : 'inherit'}'>${h.bcastPps} /s</td>
      <td class='mono' style='color:${h.synRate > 30 ? 'var(--warn)' : 'inherit'}'>${h.synRate} /s</td>
      <td class='mono' style='color:${h.retransPct >= 4 ? 'var(--crit)' : 'inherit'}'>${h.retransPct}%</td>
      <td class='mono'>${h.totalMB.toFixed(2)} MB</td>
      <td style='max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--muted)' title='${h.activities}'>${h.activities || '-'}</td>
    </tr>`;
  }).join('');

  drawChart(d.history || []);
  rebuildTopologyGraph(d);
  if (currentTab === 'trend') renderHostTrend();
  if (selectedNodeId) renderInspector(selectedNodeId);
}

function renderChainBar(d) {
  const wanOk = d.wanLatencyMs >= 0 && d.wanLossPct < 50;
  const gwOk = d.gatewayLatencyMs >= 0 && d.gatewayLossPct < 25;
  const gwHost = d.hosts.find(h => h.isGw || h.ip === d.activeAdapter.gw);
  const gwVendor = gwHost ? gwHost.vendor : '主路由器';

  const roleCounts = {};
  d.hosts.forEach(h => {
    roleCounts[h.role] = (roleCounts[h.role] || 0) + 1;
  });

  let html = `
    <span style='color:var(--muted);font-weight:600;margin-right:4px;'>🗺️ 拓扑链路速览:</span>
    <div class='chain-node' onclick='focusNodeInTopo(""WAN_INTERNET"")'>
      <span class='dot ${wanOk ? ""ok"" : ""crit""}'></span>
      <span>☁️ 互联网公网 (223.5.5.5)</span>
    </div>
    <div class='chain-arrow'>
      <span>${d.wanLatencyMs >= 0 ? d.wanLatencyMs.toFixed(0) + 'ms' : '超时'}</span>
      <span>⇄</span>
    </div>
  `;

  if (d.upstreamGwIp) {
    html += `
      <div class='chain-node' onclick='focusNodeInTopo(""UPSTREAM_GW"")' title='自动探测到双层路由结构 (上级光猫/一级路由)'>
        <span class='dot ok'></span>
        <span>🌐 上级路由/光猫 (${d.upstreamGwIp})</span>
      </div>
      <div class='chain-arrow'>
        <span>${d.upstreamLatencyMs >= 0 ? d.upstreamLatencyMs.toFixed(1) + 'ms' : '<1ms'}</span>
        <span>⇄</span>
      </div>
    `;
  }

  html += `
    <div class='chain-node' onclick='focusNodeInTopo(""${d.activeAdapter.gw || ""GATEWAY""}"")'>
      <span class='dot ${gwOk ? ""ok"" : ""crit""}'></span>
      <span>🛡️ 主网关 (${d.activeAdapter.gw || '未检出'} · ${gwVendor})</span>
    </div>
    <div class='chain-arrow'>
      <span>${d.gatewayLatencyMs >= 0 ? d.gatewayLatencyMs.toFixed(1) + 'ms' : '-'}</span>
      <span>⇄</span>
    </div>
    <div class='chain-node' onclick='switchTab(""topology"")'>
      <span class='dot ok'></span>
      <span>🔀 ${d.activeCidr} 交换网络 (${d.hosts.length} 节点: 💻${(roleCounts.pc||0)+(roleCounts.probe||0)} 🗄️${roleCounts.nas||0} 📶${roleCounts.netdev||0} 📷${roleCounts.camera||0} 📱${roleCounts.mobile||0})</span>
    </div>
  `;

  if (roleCounts.rogue > 0) {
    html += `
      <div class='chain-node' style='border-color:var(--crit);background:rgba(239,68,68,0.15)' onclick='switchTab(""topology"")'>
        <span class='dot crit'></span>
        <span style='color:#fca5a5;font-weight:700;'>⚠️ 发现 ${roleCounts.rogue} 台跨网段异常节点!</span>
      </div>
    `;
  }

  document.getElementById('chainBar').innerHTML = html;
}

function focusNodeInTopo(nodeId) {
  selectedNodeId = nodeId;
  switchTab('topology');
  renderInspector(nodeId);
}

function rebuildTopologyGraph(d) {
  const c = document.getElementById('topoCanvas');
  if (!c) return;
  if (currentTab === 'topology') resizeTopoCanvas();
  const W = topoLogicW;
  const H = topoLogicH;

  const filter = document.getElementById('topoFilter') ? document.getElementById('topoFilter').value : 'all';
  const alertMap = {};
  (d.alerts || []).forEach(a => {
    if (a.ip) alertMap[a.ip] = a;
  });

  const nodes = [];
  const edges = [];

  // 1. Internet Node
  const wanNode = {
    id: 'WAN_INTERNET',
    label: '互联网公网',
    sub: '223.5.5.5 (' + (d.wanLatencyMs >= 0 ? d.wanLatencyMs.toFixed(0) + 'ms' : '超时') + ')',
    role: 'internet',
    status: (d.wanLatencyMs < 150 && d.wanLossPct < 30) ? 'ok' : 'warn',
    kbps: d.currentKBps,
    radius: 26,
    raw: { ip: '223.5.5.5', hostname: '互联网公网出口 (阿里DNS测试点)', vendor: '运营商公网', role: 'internet' }
  };
  nodes.push(wanNode);

  // 2. Optional Upstream Gateway (Double NAT)
  let upNode = null;
  if (d.upstreamGwIp) {
    upNode = {
      id: 'UPSTREAM_GW',
      label: '上级光猫/路由',
      sub: d.upstreamGwIp + (d.isDoubleNat ? ' (双层NAT)' : ''),
      role: 'upstream',
      status: 'ok',
      kbps: d.currentKBps,
      radius: 24,
      raw: { ip: d.upstreamGwIp, hostname: '上级光猫 / 一级路由器', vendor: d.isDoubleNat ? '双层路由上级网关' : 'ISP汇聚网关', role: 'upstream' }
    };
    nodes.push(upNode);
  }

  // 3. Main Gateway Node
  const gwIp = d.activeAdapter.gw || '10.0.0.1';
  const gwHost = d.hosts.find(h => h.ip === gwIp || h.isGw) || {
    ip: gwIp, mac: '', vendor: '主路由网关', hostname: '默认网关', role: 'gateway', txKBps: 0, rxKBps: 0, totalMB: 0, pps: 0, bcastPps: 0, synRate: 0, retransPct: 0
  };
  const gwNode = {
    id: gwIp,
    label: (gwHost.vendor && gwHost.vendor !== '未知设备') ? gwHost.vendor : '主路由网关',
    sub: gwIp,
    role: 'gateway',
    status: (d.gatewayLatencyMs < 30 && d.gatewayLossPct < 25) ? 'ok' : 'crit',
    kbps: d.currentKBps,
    radius: 28,
    raw: gwHost
  };
  nodes.push(gwNode);

  // 4. Core LAN Switch Hub Node (Logical L2 Switch fabric)
  const swNode = {
    id: 'LAN_SWITCH_CORE',
    label: '局域网千兆交换层',
    sub: d.activeCidr,
    role: 'switch',
    status: d.currentBcastPps > 200 ? 'crit' : 'ok',
    kbps: d.currentKBps,
    radius: 23,
    raw: { ip: d.activeCidr, hostname: '局域网二层交换汇聚核心', vendor: '二层以太网交换层 (广播速率 ' + d.currentBcastPps + ' Pkt/s)', role: 'switch' }
  };
  nodes.push(swNode);

  // Connect WAN -> Upstream -> Gateway -> Switch
  if (upNode) {
    edges.push({ from: wanNode.id, to: upNode.id, kbps: d.currentKBps, label: d.wanLatencyMs >= 0 ? d.wanLatencyMs.toFixed(0) + 'ms' : '', type: 'wan' });
    edges.push({ from: upNode.id, to: gwNode.id, kbps: d.currentKBps, label: d.upstreamLatencyMs >= 0 ? d.upstreamLatencyMs.toFixed(1) + 'ms' : 'WAN1', type: 'wan' });
  } else {
    edges.push({ from: wanNode.id, to: gwNode.id, kbps: d.currentKBps, label: d.wanLatencyMs >= 0 ? d.wanLatencyMs.toFixed(0) + 'ms' : '', type: 'wan' });
  }
  edges.push({ from: gwNode.id, to: swNode.id, kbps: d.currentKBps, label: d.gatewayLatencyMs >= 0 ? d.gatewayLatencyMs.toFixed(1) + 'ms' : 'LAN', type: 'backbone' });

  // 5. Filter & add LAN Endpoint Hosts (plus optional 24h offline ghost hosts when 24h留影 is enabled)
  const ghostList = d.ghostHosts || [];
  const gcBadge = document.getElementById('ghostCountBadge');
  if (gcBadge) gcBadge.textContent = '(' + ghostList.length + ')';

  const combinedHosts = (d.hosts || []).map(h => Object.assign({}, h, { isGhost: false }));
  if (showGhost24h && ghostList.length > 0) {
    ghostList.forEach(g => {
      combinedHosts.push(Object.assign({}, g, {
        isGhost: true, isGw: false, txKBps: 0, rxKBps: 0, pps: 0, bcastPps: 0, synRate: 0, retransPct: 0, totalPkts: 0, macCount: 1, activities: ''
      }));
    });
  }

  const endpointHosts = combinedHosts.filter(h => {
    if (h.ip === gwIp || h.isGw) return false;
    const isAnomaly = !h.isGhost && (!h.isLocal || h.macCount > 1 || h.bcastPps >= 80 || h.retransPct >= 4.5 || alertMap[h.ip]);
    const isActive = !h.isGhost && ((h.txKBps + h.rxKBps) > 0.1 || h.pps > 0 || h.ip === d.activeAdapter.ip);
    if (filter === 'active') return isActive;
    if (filter === 'anomaly') return isAnomaly || h.ip === d.activeAdapter.ip;
    if (filter === 'pc_nas') return h.role === 'pc' || h.role === 'nas' || h.role === 'probe';
    if (filter === 'net_iot') return h.role === 'netdev' || h.role === 'camera' || h.role === 'rogue';
    return true;
  });

  // Sort endpoints deterministically by online-first + role + numeric IP so nodes never jump around on refresh
  const roleOrder = { rogue: 0, netdev: 1, nas: 2, probe: 3, pc: 4, camera: 5, mobile: 6 };
  endpointHosts.sort((a, b) => {
    if (a.isGhost !== b.isGhost) return a.isGhost ? 1 : -1;
    const rd = (roleOrder[a.role] ?? 9) - (roleOrder[b.role] ?? 9);
    if (rd !== 0) return rd;
    return ipToNum(a.ip) - ipToNum(b.ip);
  });

  // Find if there is a subordinate router / AP node to visually group or attach to switch
  endpointHosts.forEach(h => {
    let st = h.isGhost ? 'ghost' : 'ok';
    if (!h.isGhost) {
      if (!h.isLocal || h.macCount > 1 || alertMap[h.ip]?.severity === 'critical') st = 'crit';
      else if (h.bcastPps >= 50 || h.retransPct >= 4.0 || (h.txKBps + h.rxKBps) > 2048 || alertMap[h.ip]) st = 'warn';
    }

    let shortName = h.alias || (h.hostname ? h.hostname.replace(' (本机)', '') : '');
    let rawVendor = (h.vendor || '').trim();
    let shortBrand = '';
    if (rawVendor && !rawVendor.startsWith('未知') && !rawVendor.startsWith('通用网卡') && !rawVendor.includes('随机隐私MAC') && rawVendor !== '主路由网关') {
      shortBrand = rawVendor.split('(')[0].split('/')[0].trim();
      if (shortBrand.length > 10) shortBrand = shortBrand.slice(0, 10) + '…';
    }
    if (!shortName || shortName === '-') {
      shortName = shortBrand || (rawVendor || '设备').split(' ')[0];
    }
    if (shortName.length > 14) shortName = shortName.slice(0, 14) + '…';
    const brandTag = (shortBrand && shortBrand.toLowerCase() !== shortName.toLowerCase() && !shortName.toLowerCase().includes(shortBrand.toLowerCase())) ? shortBrand : '';

    const nd = {
      id: h.ip,
      label: shortName,
      sub: h.isGhost ? (h.ip + ' · 离线') : h.ip,
      brand: brandTag,
      role: h.role || 'pc',
      status: st,
      isGhost: !!h.isGhost,
      kbps: (h.txKBps || 0) + (h.rxKBps || 0),
      radius: h.isGhost ? 17 : (h.role === 'probe' || h.role === 'nas' || h.role === 'netdev' ? 21 : 18),
      raw: h
    };
    nodes.push(nd);

    edges.push({
      from: swNode.id,
      to: nd.id,
      kbps: h.isGhost ? 0 : nd.kbps,
      label: (!h.isGhost && nd.kbps >= 1) ? (nd.kbps >= 1024 ? (nd.kbps / 1024).toFixed(1) + 'MB/s' : nd.kbps.toFixed(0) + 'KB/s') : '',
      type: h.isGhost ? 'ghost' : (st === 'crit' ? 'alert' : 'lan')
    });
  });

  // 6. Add Peer-to-Peer Internal Traffic Arcs (from d.links, filtering out tiny <1KB noise unless active)
  const nodeIdSet = new Set(nodes.map(n => n.id));
  (d.links || []).forEach(lk => {
    if (lk.src !== gwIp && lk.dst !== gwIp && nodeIdSet.has(lk.src) && nodeIdSet.has(lk.dst)) {
      if (lk.kbps >= 0.2 || lk.totalKB >= 1.5) {
        const showLbl = (lk.kbps >= 1.0 || lk.src === selectedNodeId || lk.dst === selectedNodeId)
          ? (lk.label + (lk.kbps >= 0.5 ? (' ' + lk.kbps.toFixed(0) + 'KB/s') : ''))
          : '';
        edges.push({
          from: lk.src,
          to: lk.dst,
          kbps: Math.max(0.5, lk.kbps),
          label: showLbl,
          type: 'p2p'
        });
      }
    }
  });

  // 7. Auto-arrange check: if auto-arrange is ON and device set changed (e.g. new morning device joined), re-pack non-pinned nodes cleanly
  const nodeSig = topoLayout + '|' + topoGroupBy + '|' + (showGhost24h ? '1' : '0') + '|' + endpointHosts.map(h => h.ip + (h.isGhost ? 'g' : '')).join(',');
  const membershipChanged = (lastTopoNodeSig !== '' && nodeSig !== lastTopoNodeSig);
  lastTopoNodeSig = nodeSig;
  if (autoArrangeEnabled && membershipChanged) {
    Object.keys(nodePositions).forEach(k => {
      if (!nodePositions[k].pinned) delete nodePositions[k];
    });
  }

  topoGroupBoxes = [];
  if (topoLayout === 'group') {
    layoutGrouped(nodes, edges, W, H, upNode != null);
  } else if (topoLayout === 'tree') {
    layoutHierarchical(nodes, endpointHosts.length, W, H, upNode != null);
  } else {
    layoutRadial(nodes, endpointHosts.length, W, H, upNode != null);
  }

  // Final overlap safety check when auto-arrange is enabled
  if (autoArrangeEnabled && topoLayout !== 'group') {
    resolveAnyNodeOverlap(nodes, 78);
  }

  topoGraphNodes = nodes;
  topoGraphEdges = edges;

  if (autoArrangeEnabled && membershipChanged && currentTab === 'topology') {
    fitTopologyToView();
  }

  if (!selectedNodeId && d.activeAdapter.ip) {
    selectedNodeId = d.activeAdapter.ip;
    renderInspector(selectedNodeId);
  }
}

function findNonOverlappingPos(x, y, placed, minDist) {
  const isFree = (cx, cy) => {
    for (let i = 0; i < placed.length; i++) {
      const dx = cx - placed[i].x, dy = cy - placed[i].y;
      if (dx * dx + dy * dy < minDist * minDist) return false;
    }
    return true;
  };
  if (isFree(x, y)) return { x, y };
  for (let ring = 1; ring <= 14; ring++) {
    const step = minDist * 0.95;
    for (let a = 0; a < 12; a++) {
      const ang = (a / 12) * Math.PI * 2;
      const nx = x + Math.cos(ang) * step * ring;
      const ny = y + Math.sin(ang) * step * ring;
      if (isFree(nx, ny)) return { x: nx, y: ny };
    }
  }
  return { x: x + minDist, y: y + minDist };
}

function resolveAnyNodeOverlap(nodes, minDist) {
  const eps = nodes.filter(n => !['WAN_INTERNET', 'UPSTREAM_GW', 'LAN_SWITCH_CORE'].includes(n.id) && n.role !== 'gateway');
  for (let i = 0; i < eps.length; i++) {
    for (let j = i + 1; j < eps.length; j++) {
      const a = eps[i], b = eps[j];
      const dx = b.x - a.x, dy = b.y - a.y;
      const dist = Math.sqrt(dx * dx + dy * dy);
      if (dist < minDist) {
        if (nodePositions[b.id] && nodePositions[b.id].pinned) continue;
        const placed = nodes.filter(n => n.id !== b.id && typeof n.x === 'number');
        const p = findNonOverlappingPos(b.x, b.y, placed, minDist + 10);
        b.x = p.x; b.y = p.y;
        nodePositions[b.id] = { x: p.x, y: p.y, pinned: false };
      }
    }
  }
}

function classifyEndpointGroup(nd, mode) {
  const h = nd.raw || {};
  if (nd.isGhost && mode === 'status') {
    return { key: 'st_ghost', title: '👻 24小时内离线留影设备', order: 8, crit: false };
  }
  if (mode === 'status') {
    if (nd.status === 'crit' || nd.status === 'warn') return { key: 'st_anom', title: '🚨 异常与疑点设备', order: 0, crit: true };
    if (nd.role === 'netdev' || nd.role === 'nas' || nd.role === 'probe') return { key: 'st_infra', title: '📶 网络设施与存储', order: 1, crit: false };
    if (nd.role === 'pc') return { key: 'st_pc', title: '💻 办公电脑与工作站', order: 2, crit: false };
    if (nd.role === 'mobile') return { key: 'st_mob', title: '📱 移动终端', order: 3, crit: false };
    return { key: 'st_iot', title: '📷 监控与智能 IoT', order: 4, crit: false };
  }
  if (mode === 'role') {
    const rm = ROLE_META[nd.role] || ROLE_META.pc;
    const ord = { rogue: 0, netdev: 1, nas: 2, probe: 3, pc: 4, mobile: 5, camera: 6 };
    return { key: 'role_' + nd.role, title: rm.icon + ' ' + rm.label, order: ord[nd.role] ?? 9, crit: nd.role === 'rogue' };
  }
  if (mode === 'vendor') {
    let v = (h.vendor || '未知厂商').split('(')[0].split('/')[0].trim();
    if (!v || v.startsWith('通用网卡')) v = '通用/未识别网卡';
    return { key: 'ven_' + v, title: '🏭 ' + v, order: nd.status === 'crit' ? 0 : 5, crit: nd.status === 'crit' };
  }
  // mode === 'subnet'
  const ip = nd.id || '';
  const parts = ip.split('.');
  if (h.isLocal === false && parts.length === 4) {
    const sub = parts[0] + '.' + parts[1] + '.' + parts[2] + '.x';
    return { key: 'sub_for_' + sub, title: '⚠️ 异网段窜入 (' + sub + ')', order: 0, crit: true };
  }
  if (parts.length === 4) {
    const last = parseInt(parts[3], 10) || 0;
    const bucket = Math.floor((Math.max(1, last) - 1) / 50);
    const lo = bucket * 50 + 1, hi = Math.min(254, (bucket + 1) * 50);
    const prefix = parts[0] + '.' + parts[1] + '.' + parts[2];
    return { key: 'sub_loc_' + bucket, title: `🌐 ${prefix}.${lo} ~ .${hi}`, order: 1 + bucket, crit: false };
  }
  return { key: 'sub_other', title: '🌐 其他设备', order: 9, crit: false };
}

function layoutGrouped(nodes, edges, W, H, hasUpstream) {
  const cx = W / 2;
  const wan = nodes.find(n => n.id === 'WAN_INTERNET');
  const up = nodes.find(n => n.id === 'UPSTREAM_GW');
  const gw = nodes.find(n => n.role === 'gateway');
  const sw = nodes.find(n => n.id === 'LAN_SWITCH_CORE');

  if (hasUpstream && up) {
    if (wan) { wan.x = cx - 220; wan.y = 46; }
    up.x = cx - 40; up.y = 46;
    if (gw) { gw.x = cx + 140; gw.y = 46; }
    if (sw) { sw.x = cx + 310; sw.y = 46; }
  } else {
    if (wan) { wan.x = cx - 180; wan.y = 46; }
    if (gw) { gw.x = cx; gw.y = 46; }
    if (sw) { sw.x = cx + 180; sw.y = 46; }
  }

  const eps = nodes.filter(n => !['WAN_INTERNET', 'UPSTREAM_GW', 'LAN_SWITCH_CORE'].includes(n.id) && n.role !== 'gateway');
  const map = {};
  eps.forEach(nd => {
    const g = classifyEndpointGroup(nd, topoGroupBy);
    if (!map[g.key]) map[g.key] = { key: g.key, title: g.title, order: g.order, crit: g.crit, nodes: [], critCount: 0, warnCount: 0 };
    map[g.key].nodes.push(nd);
    if (nd.status === 'crit') { map[g.key].critCount++; map[g.key].crit = true; map[g.key].order = Math.min(map[g.key].order, 0); }
    if (nd.status === 'warn') map[g.key].warnCount++;
  });

  const groups = Object.values(map).sort((a, b) => (a.order - b.order) || (b.critCount - a.critCount) || (b.nodes.length - a.nodes.length));
  const cellW = 112, cellH = 92, padX = 20, headerH = 36, padBot = 14, gapX = 22, gapY = 22;
  const maxRowW = Math.max(920, W - 40);

  // Compute each group box size
  groups.forEach(g => {
    const isCol = !!collapsedGroups[g.key];
    g.collapsed = isCol;
    if (isCol) {
      g.w = 240;
      g.h = 52;
      g.cols = 1;
    } else {
      const cols = Math.max(2, Math.min(6, Math.ceil(Math.sqrt(g.nodes.length * 1.4))));
      const rows = Math.ceil(g.nodes.length / cols);
      g.cols = cols;
      g.w = Math.max(230, cols * cellW + padX * 2);
      g.h = headerH + rows * cellH + padBot;
    }
  });

  // Pack group boxes into clean rows
  let curX = 24, curY = 115, rowMaxH = 0;
  const rowItems = [];
  const flushRow = () => {
    if (rowItems.length === 0) return;
    const totalW = rowItems.reduce((s, it) => s + it.w, 0) + (rowItems.length - 1) * gapX;
    let startX = cx - totalW / 2;
    rowItems.forEach(it => {
      it.x = startX;
      it.y = curY;
      startX += it.w + gapX;
    });
    curY += rowMaxH + gapY;
    rowItems.length = 0;
    rowMaxH = 0;
    curX = 24;
  };

  groups.forEach(g => {
    if (rowItems.length > 0 && (curX + g.w > maxRowW)) {
      flushRow();
    }
    rowItems.push(g);
    curX += g.w + gapX;
    if (g.h > rowMaxH) rowMaxH = g.h;
  });
  flushRow();

  // Position nodes inside each group (or hide when collapsed)
  const hiddenIds = new Set();
  groups.forEach(g => {
    topoGroupBoxes.push({
      key: g.key, title: g.title, x: g.x, y: g.y, w: g.w, h: g.h, headerH,
      count: g.nodes.length, critCount: g.critCount, warnCount: g.warnCount,
      crit: g.crit, collapsed: g.collapsed
    });
    if (g.collapsed) {
      g.nodes.forEach(nd => hiddenIds.add(nd.id));
    } else {
      g.nodes.forEach((nd, idx) => {
        const r = Math.floor(idx / g.cols);
        const c = idx % g.cols;
        const rowCnt = Math.min(g.cols, g.nodes.length - r * g.cols);
        const innerW = rowCnt * cellW;
        const startX = g.x + (g.w - innerW) / 2 + cellW / 2;
        nd.x = startX + c * cellW;
        nd.y = g.y + headerH + r * cellH + 34;
        nodePositions[nd.id] = { x: nd.x, y: nd.y, pinned: false };
      });
    }
  });

  if (hiddenIds.size > 0) {
    for (let i = nodes.length - 1; i >= 0; i--) {
      if (hiddenIds.has(nodes[i].id)) nodes.splice(i, 1);
    }
  }
  // In grouped mode, hide noisy switch->endpoint spokes unless node is anomalous/active/selected so groups stay ultra-clean
  for (let i = edges.length - 1; i >= 0; i--) {
    const e = edges[i];
    if (hiddenIds.has(e.from) || hiddenIds.has(e.to)) {
      edges.splice(i, 1);
    } else if (e.from === 'LAN_SWITCH_CORE' && e.type === 'lan' && e.kbps < 2 && e.to !== selectedNodeId) {
      edges.splice(i, 1);
    }
  }
}

function layoutHierarchical(nodes, epCount, W, H, hasUpstream) {
  const cx = W / 2;
  const placed = [];
  const setPos = (nd, x, y, avoidOverlap) => {
    if (nodePositions[nd.id]) {
      nd.x = nodePositions[nd.id].x;
      nd.y = nodePositions[nd.id].y;
    } else {
      const pos = avoidOverlap ? findNonOverlappingPos(x, y, placed, 90) : { x, y };
      nd.x = pos.x;
      nd.y = pos.y;
      nodePositions[nd.id] = { x: pos.x, y: pos.y, pinned: false };
    }
    placed.push({ x: nd.x, y: nd.y });
  };

  const wan = nodes.find(n => n.id === 'WAN_INTERNET');
  const up = nodes.find(n => n.id === 'UPSTREAM_GW');
  const gw = nodes.find(n => n.role === 'gateway');
  const sw = nodes.find(n => n.id === 'LAN_SWITCH_CORE');

  if (hasUpstream && up) {
    if (wan) setPos(wan, cx - 190, 52);
    setPos(up, cx + 10, 52);
    if (gw) setPos(gw, cx + 210, 52);
  } else {
    if (wan) setPos(wan, cx - 120, 52);
    if (gw) setPos(gw, cx + 120, 52);
  }

  if (sw) setPos(sw, cx, 145);

  const eps = nodes.filter(n => !['WAN_INTERNET', 'UPSTREAM_GW', 'LAN_SWITCH_CORE'].includes(n.id) && n.role !== 'gateway');
  if (eps.length === 0) return;

  // Arrange endpoints in 2 or 3 clean horizontal tiers below the switch
  const maxPerRow = Math.max(6, Math.min(9, Math.ceil(eps.length / 2)));
  const rows = [];
  for (let i = 0; i < eps.length; i += maxPerRow) {
    rows.push(eps.slice(i, i + maxPerRow));
  }

  const startY = 275;
  const rowGap = rows.length > 2 ? 115 : 145;

  rows.forEach((row, rIdx) => {
    const y = startY + rIdx * rowGap;
    const usableW = Math.min(W - 110, row.length * 135);
    const leftX = cx - usableW / 2;
    row.forEach((nd, cIdx) => {
      const x = row.length === 1 ? cx : (leftX + (cIdx / (row.length - 1)) * usableW);
      // Slight vertical stagger on dense rows so labels never collide
      const stagger = (row.length >= 7 && cIdx % 2 === 1) ? 22 : 0;
      setPos(nd, x, y + stagger, true);
    });
  });
}

function layoutRadial(nodes, epCount, W, H, hasUpstream) {
  const cx = W / 2;
  const cy = H / 2 + 25;
  const placed = [];
  const setPos = (nd, x, y, avoidOverlap) => {
    if (nodePositions[nd.id]) {
      nd.x = nodePositions[nd.id].x;
      nd.y = nodePositions[nd.id].y;
    } else {
      const pos = avoidOverlap ? findNonOverlappingPos(x, y, placed, 86) : { x, y };
      nd.x = pos.x;
      nd.y = pos.y;
      nodePositions[nd.id] = { x: pos.x, y: pos.y, pinned: false };
    }
    placed.push({ x: nd.x, y: nd.y });
  };

  const wan = nodes.find(n => n.id === 'WAN_INTERNET');
  const up = nodes.find(n => n.id === 'UPSTREAM_GW');
  const gw = nodes.find(n => n.role === 'gateway');
  const sw = nodes.find(n => n.id === 'LAN_SWITCH_CORE');

  if (sw) setPos(sw, cx, cy);
  if (gw) setPos(gw, cx, cy - 95);
  if (up) {
    setPos(up, cx - 125, cy - 175);
    if (wan) setPos(wan, cx + 125, cy - 175);
  } else if (wan) {
    setPos(wan, cx, cy - 185);
  }

  const eps = nodes.filter(n => !['WAN_INTERNET', 'UPSTREAM_GW', 'LAN_SWITCH_CORE'].includes(n.id) && n.role !== 'gateway');
  const count = eps.length;
  if (count === 0) return;

  const rx = Math.min(W * 0.41, 410);
  const ry = Math.min(H * 0.36, 205);
  eps.forEach((nd, idx) => {
    // Spread in an arc avoiding top-center where Gateway sits
    const angle = (Math.PI * -0.35) + (idx / Math.max(1, count - 1)) * (Math.PI * 1.7);
    const ringScale = (count > 12 && idx % 2 === 1) ? 0.72 : 1.0;
    const x = cx + Math.cos(angle) * rx * ringScale;
    const y = cy + Math.sin(angle) * ry * ringScale + 20;
    setPos(nd, x, y, true);
  });
}

function drawTopologyFrame() {
  animTick = (animTick + 1) % 100000;
  const c = document.getElementById('topoCanvas');
  if (c && currentTab === 'topology' && topoGraphNodes.length > 0) {
    const ctx = c.getContext('2d');
    const W = topoLogicW, H = topoLogicH;
    ctx.setTransform(topoDpr, 0, 0, topoDpr, 0, 0);
    ctx.clearRect(0, 0, W, H);

    ctx.save();
    ctx.translate(W / 2 + topoPanX, H / 2 + topoPanY);
    ctx.scale(topoZoom, topoZoom);
    ctx.translate(-W / 2, -H / 2);

    // Draw subtle background grid
    ctx.strokeStyle = 'rgba(35, 50, 82, 0.35)';
    ctx.lineWidth = 1;
    for (let x = 0; x < W; x += 60) {
      ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke();
    }
    for (let y = 0; y < H; y += 60) {
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke();
    }

    const nodeMap = {};
    topoGraphNodes.forEach(n => nodeMap[n.id] = n);

    // 0. Draw Smart Group Swimlane Boxes (when in 'group' layout)
    if (topoGroupBoxes && topoGroupBoxes.length > 0) {
      topoGroupBoxes.forEach(g => {
        ctx.save();
        const r = 10;
        ctx.beginPath();
        ctx.moveTo(g.x + r, g.y);
        ctx.lineTo(g.x + g.w - r, g.y);
        ctx.quadraticCurveTo(g.x + g.w, g.y, g.x + g.w, g.y + r);
        ctx.lineTo(g.x + g.w, g.y + g.h - r);
        ctx.quadraticCurveTo(g.x + g.w, g.y + g.h, g.x + g.w - r, g.y + g.h);
        ctx.lineTo(g.x + r, g.y + g.h);
        ctx.quadraticCurveTo(g.x, g.y + g.h, g.x, g.y + g.h - r);
        ctx.lineTo(g.x, g.y + r);
        ctx.quadraticCurveTo(g.x, g.y, g.x + r, g.y);
        ctx.closePath();
        ctx.fillStyle = g.crit ? 'rgba(239, 68, 68, 0.08)' : 'rgba(28, 31, 38, 0.72)';
        ctx.fill();
        ctx.lineWidth = g.crit ? 1.8 : 1.2;
        ctx.strokeStyle = g.crit ? 'rgba(239, 68, 68, 0.65)' : 'rgba(108, 108, 245, 0.35)';
        ctx.stroke();

        // Header bar background
        ctx.fillStyle = g.crit ? 'rgba(239, 68, 68, 0.16)' : 'rgba(108, 108, 245, 0.14)';
        ctx.fillRect(g.x + 1, g.y + 1, g.w - 2, g.headerH - 2);

        // Title & count
        ctx.font = 'bold 12.5px -apple-system, Microsoft YaHei, sans-serif';
        ctx.fillStyle = g.crit ? '#fca5a5' : '#e0e7ff';
        ctx.textAlign = 'left';
        ctx.textBaseline = 'middle';
        const arrow = g.collapsed ? '▸' : '▾';
        ctx.fillText(`${arrow} ${g.title}`, g.x + 12, g.y + g.headerH / 2);

        const badgeTxt = g.critCount > 0 ? `${g.count}台 (异常${g.critCount})` : `${g.count}台`;
        ctx.font = '11.5px -apple-system, Microsoft YaHei, sans-serif';
        ctx.fillStyle = g.crit ? '#fca5a5' : '#9aa0a6';
        ctx.textAlign = 'right';
        ctx.fillText(badgeTxt, g.x + g.w - 12, g.y + g.headerH / 2);
        ctx.restore();
      });
    }

    // 1. Draw Edges & Animated Particles
    topoGraphEdges.forEach((e, eIdx) => {
      const n1 = nodeMap[e.from];
      const n2 = nodeMap[e.to];
      if (!n1 || !n2) return;
      const edgeDim = topoSearchQuery && !(nodeMatchesSearch(n1, topoSearchQuery) || nodeMatchesSearch(n2, topoSearchQuery));
      ctx.save();
      if (edgeDim) ctx.globalAlpha = 0.14;

      ctx.beginPath();
      if (e.type === 'p2p') {
        // Curved dashed arc for internal peer-to-peer session
        const mx = (n1.x + n2.x) / 2;
        const my = (n1.y + n2.y) / 2 - 38;
        ctx.setLineDash([5, 4]);
        ctx.strokeStyle = 'rgba(168, 85, 247, 0.75)';
        ctx.lineWidth = 1.8;
        ctx.moveTo(n1.x, n1.y);
        ctx.quadraticCurveTo(mx, my, n2.x, n2.y);
        ctx.stroke();
        ctx.setLineDash([]);
      } else {
        ctx.moveTo(n1.x, n1.y);
        ctx.lineTo(n2.x, n2.y);
        if (e.type === 'ghost') {
          ctx.setLineDash([3, 5]);
          ctx.strokeStyle = 'rgba(148, 163, 184, 0.22)';
          ctx.lineWidth = 1.1;
        } else if (e.type === 'alert') {
          ctx.setLineDash([6, 4]);
          ctx.strokeStyle = 'rgba(239, 68, 68, 0.85)';
          ctx.lineWidth = 2.2;
        } else if (e.type === 'wan' || e.type === 'backbone') {
          ctx.strokeStyle = 'rgba(56, 189, 248, 0.65)';
          ctx.lineWidth = 2.8;
        } else {
          ctx.strokeStyle = e.kbps > 0.5 ? 'rgba(56, 189, 248, 0.45)' : 'rgba(148, 163, 184, 0.22)';
          ctx.lineWidth = e.kbps > 50 ? 2.4 : 1.4;
        }
        ctx.stroke();
        ctx.setLineDash([]);

        // Animated traffic particles along active links
        if (e.kbps > 0.1 || e.type === 'wan' || e.type === 'backbone') {
          const speed = Math.min(0.035, 0.006 + Math.log10(1 + (e.kbps || 1)) * 0.008);
          const numDots = e.kbps > 500 ? 3 : (e.kbps > 10 ? 2 : 1);
          for (let d = 0; d < numDots; d++) {
            const t = ((animTick * speed) + (d / numDots) + (eIdx * 0.17)) % 1.0;
            const px = n1.x + (n2.x - n1.x) * t;
            const py = n1.y + (n2.y - n1.y) * t;
            ctx.beginPath();
            ctx.arc(px, py, e.kbps > 200 ? 3.8 : 2.8, 0, Math.PI * 2);
            ctx.fillStyle = e.type === 'alert' ? '#ef4444' : (e.kbps > 500 ? '#f59e0b' : '#38bdf8');
            ctx.fill();
          }
        }
      }

      // Edge label
      if (e.label) {
        const lx = (n1.x + n2.x) / 2;
        const ly = (n1.y + n2.y) / 2 - (e.type === 'p2p' ? 22 : 6);
        ctx.font = '11px -apple-system, Microsoft YaHei, sans-serif';
        ctx.fillStyle = e.type === 'p2p' ? '#d8b4fe' : '#7dd3fc';
        ctx.textAlign = 'center';
        ctx.fillText(e.label, lx, ly);
      }
      ctx.restore();
    });

    // 2. Draw Nodes
    topoGraphNodes.forEach(n => {
      const rm = ROLE_META[n.role] || ROLE_META.pc;
      const isSelected = n.id === selectedNodeId;
      const isSearchMatch = !topoSearchQuery || nodeMatchesSearch(n, topoSearchQuery);
      ctx.save();
      if (!isSearchMatch) ctx.globalAlpha = 0.16;
      else if (n.isGhost) ctx.globalAlpha = isSelected ? 0.78 : 0.42;

      if (topoSearchQuery && isSearchMatch) {
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius + 9, 0, Math.PI * 2);
        ctx.strokeStyle = 'rgba(56, 189, 248, 0.9)';
        ctx.lineWidth = 2.6;
        ctx.stroke();
      }

      // Radiating sonar / soundwave rings for anomalous (crit / warn) nodes
      if (!n.isGhost && (n.status === 'crit' || n.status === 'warn')) {
        const isCrit = n.status === 'crit';
        const waveCount = isCrit ? 3 : 2;
        const maxSpread = isCrit ? 36 : 24;
        const rgb = isCrit ? '239,68,68' : '245,158,11';
        for (let w = 0; w < waveCount; w++) {
          const prog = ((animTick * (isCrit ? 0.016 : 0.012)) + (w / waveCount)) % 1.0;
          const rWave = n.radius + prog * maxSpread;
          const alpha = Math.pow(1 - prog, 1.5) * (isCrit ? 0.85 : 0.55);
          ctx.beginPath();
          ctx.arc(n.x, n.y, rWave, 0, Math.PI * 2);
          ctx.strokeStyle = `rgba(${rgb},${alpha.toFixed(3)})`;
          ctx.lineWidth = (1 - prog) * 2.2 + 0.8;
          ctx.stroke();
        }
      } else if (n.role === 'probe' || isSelected) {
        const pulse = 4 + Math.sin(animTick * 0.08) * 2.5;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius + pulse, 0, Math.PI * 2);
        ctx.strokeStyle = isSelected ? 'rgba(108,108,245,0.8)' : 'rgba(56,189,248,0.35)';
        ctx.lineWidth = 2;
        ctx.stroke();
      }

      // Node Circle (monochrome dashed ring for 24h offline ghost nodes)
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2);
      ctx.fillStyle = n.isGhost ? '#1e222b' : '#0f172a';
      ctx.fill();
      ctx.lineWidth = isSelected ? 3.2 : (n.isGhost ? 1.8 : 2.2);
      if (n.isGhost) ctx.setLineDash([4, 3]);
      ctx.strokeStyle = n.isGhost ? '#94a3b8' : (n.status === 'crit' ? '#ef4444' : (n.status === 'warn' ? '#f59e0b' : rm.color));
      ctx.stroke();
      ctx.setLineDash([]);

      // Icon inside node (monochrome grayscale for 24h ghost nodes)
      ctx.save();
      if (n.isGhost) { try { ctx.filter = 'grayscale(100%)'; } catch (e) {} }
      ctx.font = (n.radius >= 24 ? '18px' : '15px') + ' sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(rm.icon, n.x, n.y);
      ctx.restore();

      // Node Title & IP Label Pill below node
      ctx.textBaseline = 'alphabetic';
      ctx.font = 'bold 12px -apple-system, Microsoft YaHei, sans-serif';
      ctx.fillStyle = n.isGhost ? '#cbd5e1' : (isSelected ? '#38bdf8' : '#f8fafc');
      ctx.fillText(n.label, n.x, n.y + n.radius + 15);

      ctx.font = '11px Consolas, Monaco, monospace';
      ctx.fillStyle = n.isGhost ? '#94a3b8' : (n.status === 'crit' ? '#fca5a5' : '#94a3b8');
      ctx.fillText(n.sub, n.x, n.y + n.radius + 29);

      if (n.brand) {
        ctx.font = '10px -apple-system, Microsoft YaHei, sans-serif';
        ctx.fillStyle = n.isGhost ? '#64748b' : '#7dd3fc';
        ctx.fillText(n.brand, n.x, n.y + n.radius + 42);
      }
      ctx.restore();
    });

    ctx.restore();
  }
  requestAnimationFrame(drawTopologyFrame);
}

let lastInspectorNodeId = null;

function renderInspector(nodeId, forceRebuild) {
  if (!lastStatus) return;
  const nd = topoGraphNodes.find(n => n.id === nodeId);
  const h = (lastStatus.hosts || []).find(x => x.ip === nodeId)
    || (lastStatus.ghostHosts || []).find(x => x.ip === nodeId)
    || (nd ? nd.raw : null);
  const body = document.getElementById('inspectorBody');
  const badge = document.getElementById('inspBadge');
  if (!h) {
    body.innerHTML = '未找到该节点详情，请点击拓扑图中的其他节点。';
    lastInspectorNodeId = null;
    return;
  }

  const rm = ROLE_META[h.role] || ROLE_META.pc;
  const isGhost = !!h.isGhost || !(lastStatus.hosts || []).some(x => x.ip === h.ip) && (lastStatus.ghostHosts || []).some(x => x.ip === h.ip);
  const nodeAlerts = (lastStatus.alerts || []).filter(a => a.ip === h.ip);
  badge.textContent = isGhost ? '👻 24h离线留影' : rm.label;
  badge.className = 'tag ' + (isGhost ? 'warning' : (nodeAlerts.length > 0 || h.isLocal === false ? 'critical' : 'ok'));

  const peerLinks = (lastStatus.links || []).filter(l => l.src === h.ip || l.dst === h.ip);
  const isRealIp = /^\d+\.\d+\.\d+\.\d+$/.test(h.ip || '') && h.role !== 'internet' && h.role !== 'switch';

  // Build dynamic metrics HTML
  let metricsHtml = `
    <div style='display:flex;align-items:center;gap:10px;background:rgba(15,23,42,0.7);padding:10px 12px;border-radius:8px;border:1px solid var(--border);'>
      <div style='font-size:26px;'>${rm.icon}</div>
      <div>
        <div style='font-size:15px;font-weight:700;color:#fff;'>${h.alias ? ('🏷️ ' + h.alias) : (h.hostname || h.vendor || h.ip)}</div>
        <div class='mono' style='color:var(--accent);font-size:12.5px;'>${h.ip}${h.owner || h.location ? (' · ' + [h.owner, h.location].filter(Boolean).join(' / ')) : ''}</div>
      </div>
    </div>

    <div class='kv-grid'>
      <div class='k'>MAC 地址</div><div class='v mono'>${h.mac || '系统虚拟/远端节点'}</div>
      <div class='k'>设备厂商</div><div class='v'>${h.vendor || '-'}</div>
      <div class='k'>网段归属</div><div class='v'>${h.isLocal === false ? '<span style=""color:var(--crit)"">⚠️ 跨网段异常节点</span>' : '当前监控网段正常节点'}</div>
      <div class='k'>实时下载/上传</div><div class='v mono'>↓ ${(h.rxKBps||0).toFixed(1)} KB/s | ↑ ${(h.txKBps||0).toFixed(1)} KB/s</div>
      <div class='k'>累计总流量</div><div class='v mono'>${(h.totalMB||0).toFixed(2)} MB (${(h.totalPkts||0).toLocaleString()} 包)</div>
      <div class='k'>实时包速率</div><div class='v mono'>${h.pps||0} Pkt/s (广播: ${h.bcastPps||0} /s)</div>
      <div class='k'>新建连接速率</div><div class='v mono'>${h.synRate||0} SYN/s (累计 ${h.synPkts||0})</div>
      <div class='k'>TCP 重传率</div><div class='v mono' style='color:${(h.retransPct||0)>=4 ? ""var(--crit)"" : ""var(--ok)""}'>${h.retransPct||0}%</div>
      <div class='k'>最后活跃</div><div class='v mono'>${h.lastSeen || '刚刚'}</div>
    </div>
  `;

  if (h.activities) {
    metricsHtml += `
      <div class='fix-box'>
        <div style='color:var(--accent);font-weight:600;margin-bottom:2px;'>🌐 近期访问域名 / 协议活动</div>
        <div class='mono' style='font-size:12px;color:#e2e8f0;word-break:break-all;'>${h.activities.split(' | ').join('<br>')}</div>
      </div>
    `;
  }

  if (peerLinks.length > 0) {
    metricsHtml += `
      <div class='fix-box'>
        <div style='color:#d8b4fe;font-weight:600;margin-bottom:2px;'>🔗 活跃拓扑通信链路 (${peerLinks.length})</div>
        ${peerLinks.slice(0, 6).map(l => {
          const peer = l.src === h.ip ? l.dst : l.src;
          return `<div class='mono' style='font-size:12px;'>⇄ <b>${peer}</b> (${l.label}, ${l.kbps} KB/s, 累计 ${l.totalKB} KB)</div>`;
        }).join('')}
      </div>
    `;
  }

  if (nodeAlerts.length > 0) {
    metricsHtml += nodeAlerts.map(a => `
      <div class='fix-box' style='border-color:var(--crit);background:rgba(239,68,68,0.1)'>
        <div style='color:#fca5a5;font-weight:700;'>🚨 ${a.title}</div>
        <div style='font-size:12px;color:#cbd5e1;'>${a.evidence}</div>
        <div style='font-size:12px;color:#fcd34d;margin-top:4px;'><b>修正建议：</b>${a.fixGen}</div>
      </div>
    `).join('');
  } else {
    metricsHtml += `<div style='font-size:12.5px;color:var(--ok);background:rgba(16,185,129,0.1);padding:8px 10px;border-radius:6px;'>✓ 该节点当前各项网络包指标正常，未发现冲突、风暴或丢包异常。</div>`;
  }

  // Only rebuild the interactive messaging/probe box when switching to a different node so user typing is never wiped on 1s refresh
  const existingMetrics = document.getElementById('inspMetricsBox');
  if (!forceRebuild && lastInspectorNodeId === h.ip && existingMetrics) {
    existingMetrics.innerHTML = metricsHtml;
    return;
  }
  lastInspectorNodeId = h.ip;

  let actionHtml = '';
  if (isRealIp) {
    const escAttr = s => String(s || '').replace(/&/g, '&amp;').replace(/""/g, '&quot;').replace(/'/g, '&#39;');
    actionHtml = `
      <div class='fix-box' style='border-color:rgba(16,185,129,0.45);background:rgba(16,185,129,0.06);gap:7px;'>
        <div style='display:flex;justify-content:space-between;align-items:center;'>
          <span style='color:#6ee7b7;font-weight:700;font-size:13px;'>🏷️ 设备备注 / 资产花名册 (按MAC永久绑定)</span>
        </div>
        <div style='display:grid;grid-template-columns:1fr 1fr;gap:6px;'>
          <input id='noteAlias' type='text' value='${escAttr(h.alias)}' placeholder='备注名(如: 财务-张三)' style='padding:4px 7px;font-size:12px;'>
          <input id='noteOwner' type='text' value='${escAttr(h.owner)}' placeholder='使用人(如: 张三)' style='padding:4px 7px;font-size:12px;'>
          <input id='noteLoc' type='text' value='${escAttr(h.location)}' placeholder='位置(如: 二楼3号位)' style='padding:4px 7px;font-size:12px;'>
          <input id='noteText' type='text' value='${escAttr(h.userNote)}' placeholder='补充说明(可选)' style='padding:4px 7px;font-size:12px;'>
        </div>
        <div style='display:flex;gap:6px;align-items:center;'>
          <button style='padding:4px 10px;font-size:12px;background:#059669;border-color:#10b981;' onclick='saveNodeNote(""${escAttr(h.mac)}"", ""${escAttr(h.ip)}"")'>💾 保存备注</button>
          <button class='quick-msg-btn' onclick='clearNodeNote(""${escAttr(h.mac)}"", ""${escAttr(h.ip)}"")'>🗑️ 清除</button>
          <span id='noteSaveMsg' style='font-size:11.5px;color:#6ee7b7;'></span>
        </div>
      </div>

      <div class='fix-box' style='border-color:rgba(108,108,245,0.45);background:rgba(108,108,245,0.08);gap:8px;'>
        <div style='display:flex;justify-content:space-between;align-items:center;'>
          <span style='color:#c7c7ff;font-weight:700;font-size:13px;'>💬 定位找人 / 快捷发消息</span>
          <div style='display:flex;gap:5px;'>
            <button class='quick-msg-btn' onclick='probeHostDeep(""${h.ip}"")' title='主动探测 NetBIOS 主机名、开放端口与 Web 管理页标题'>🔎 深度侦察</button>
            <a href='http://${h.ip}' target='_blank' class='quick-msg-btn' style='text-decoration:none;'>🌐 打开Web</a>
          </div>
        </div>
        <div id='probeResultBox' class='hidden' style='font-size:12px;background:#14161a;border:1px solid var(--border);border-radius:6px;padding:7px 9px;color:#e2e8f0;'></div>
        <div style='display:flex;flex-wrap:wrap;gap:5px;'>
          <button class='quick-msg-btn' onclick='fillAndSendMsg(""${h.ip}"", ""【网管通知】请确认您正在使用的电脑(IP:${h.ip})，方便联系IT核对网络归属，谢谢！"")'>📢 核对归属</button>
          <button class='quick-msg-btn' onclick='fillAndSendMsg(""${h.ip}"", ""【网管提醒】您的电脑(${h.ip})当前带宽或连接数较高，请检查是否有后台下载工具。"")'>⚠️ 流量提醒</button>
          <button class='quick-msg-btn' onclick='fillAndSendMsg(""${h.ip}"", ""【网管通知】正在排查局域网线路故障，请暂时不要插拔网线，如有疑问联系IT。"")'>🔌 线路排查</button>
        </div>
        <div style='display:flex;gap:6px;'>
          <input id='msgInput' type='text' placeholder='输入要弹窗发送给对方屏幕的消息...' style='flex:1;padding:5px 8px;font-size:12px;'>
          <button style='padding:5px 10px;font-size:12px;white-space:nowrap;' onclick='sendNodeMsg(""${h.ip}"")'>📤 发送</button>
        </div>
        <details style='font-size:11.5px;color:var(--muted);'>
          <summary style='cursor:pointer;'>🔑 可选：填写目标 Windows 管理员凭据 (解决权限拒绝)</summary>
          <div style='display:flex;gap:6px;margin-top:6px;'>
            <input id='msgUser' type='text' placeholder='用户名(如 Administrator)' style='flex:1;padding:4px 7px;font-size:12px;'>
            <input id='msgPass' type='password' placeholder='密码' style='flex:1;padding:4px 7px;font-size:12px;'>
          </div>
        </details>
        <div id='msgResultBox' class='hidden' style='font-size:12px;padding:6px 8px;border-radius:6px;'></div>
      </div>
    `;
  }

  body.innerHTML = `<div id='inspMetricsBox' style='display:flex;flex-direction:column;gap:12px;'>${metricsHtml}</div>${actionHtml}`;
}

async function saveNodeNote(mac, ip) {
  const alias = (document.getElementById('noteAlias') || {}).value || '';
  const owner = (document.getElementById('noteOwner') || {}).value || '';
  const loc = (document.getElementById('noteLoc') || {}).value || '';
  const note = (document.getElementById('noteText') || {}).value || '';
  const qs = `mac=${encodeURIComponent(mac)}&ip=${encodeURIComponent(ip)}&alias=${encodeURIComponent(alias)}&owner=${encodeURIComponent(owner)}&location=${encodeURIComponent(loc)}&note=${encodeURIComponent(note)}`;
  const r = await fetch('/api/note-save?' + qs);
  const d = await r.json();
  const msg = document.getElementById('noteSaveMsg');
  if (msg) msg.textContent = d.ok ? '✓ 已保存 (共 ' + d.total + ' 条)' : '保存失败';
  fetchStatus();
}

async function clearNodeNote(mac, ip) {
  ['noteAlias', 'noteOwner', 'noteLoc', 'noteText'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.value = '';
  });
  await saveNodeNote(mac, ip);
}

function exportDeviceNotes() {
  window.open('/api/notes?download=1', '_blank');
}

function triggerImportNotes() {
  const inp = document.getElementById('notesFileInput');
  if (inp) { inp.value = ''; inp.click(); }
}

async function handleImportNotesFile(ev) {
  const f = ev.target && ev.target.files ? ev.target.files[0] : null;
  if (!f) return;
  try {
    const txt = await f.text();
    const r = await fetch('/api/notes/import?mode=merge', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: txt
    });
    const d = await r.json();
    alert(`导入完成！本次合并导入 ${d.imported || 0} 条备注，当前备注库总计 ${d.total || 0} 条。`);
    lastInspectorNodeId = null;
    fetchStatus();
  } catch (e) {
    alert('导入备注失败: ' + e);
  }
}

function fillAndSendMsg(ip, text) {
  const inp = document.getElementById('msgInput');
  if (inp) inp.value = text;
  sendNodeMsg(ip);
}

async function sendNodeMsg(ip) {
  const inp = document.getElementById('msgInput');
  const resBox = document.getElementById('msgResultBox');
  const msg = inp ? inp.value.trim() : '';
  if (!msg) {
    if (resBox) {
      resBox.classList.remove('hidden');
      resBox.style.background = 'rgba(245,158,11,0.15)';
      resBox.style.color = '#fcd34d';
      resBox.textContent = '请先输入消息内容，或点击上方快捷模板按钮。';
    }
    return;
  }
  const user = (document.getElementById('msgUser') || {}).value || '';
  const pass = (document.getElementById('msgPass') || {}).value || '';
  if (resBox) {
    resBox.classList.remove('hidden');
    resBox.style.background = 'rgba(108,108,245,0.15)';
    resBox.style.color = '#c7c7ff';
    resBox.textContent = '⏳ 正在向 ' + ip + ' 推送 Windows 桌面弹窗消息...';
  }
  try {
    const qs = `ip=${encodeURIComponent(ip)}&msg=${encodeURIComponent(msg)}&user=${encodeURIComponent(user)}&pass=${encodeURIComponent(pass)}`;
    const r = await fetch('/api/send-msg?' + qs);
    const d = await r.json();
    if (resBox) {
      resBox.style.background = d.ok ? 'rgba(16,185,129,0.16)' : 'rgba(239,68,68,0.14)';
      resBox.style.color = d.ok ? '#6ee7b7' : '#fca5a5';
      resBox.innerHTML = `<b>${d.ok ? '✓ ' : '✗ '}${d.detail || ''}</b>${d.hint ? ('<div style=""color:#cbd5e1;margin-top:3px;font-size:11.5px;"">' + d.hint + '</div>') : ''}`;
    }
  } catch (e) {
    if (resBox) {
      resBox.style.background = 'rgba(239,68,68,0.14)';
      resBox.style.color = '#fca5a5';
      resBox.textContent = '✗ 请求发送失败: ' + e;
    }
  }
}

async function probeHostDeep(ip) {
  const box = document.getElementById('probeResultBox');
  if (box) {
    box.classList.remove('hidden');
    box.innerHTML = '⏳ 正在主动探测 NetBIOS 主机名、开放端口与 Web 页面标题...';
  }
  try {
    const r = await fetch('/api/probe-host?ip=' + encodeURIComponent(ip));
    const d = await r.json();
    if (box) {
      if (!d.ok) {
        box.textContent = '探测失败: ' + (d.error || '未知错误');
      } else {
        const portsStr = (d.ports && d.ports.length > 0) ? d.ports.join(', ') : '未检出常见开放端口';
        box.innerHTML = `
          <div><b>身份推断：</b><span style='color:#6ee7b7;'>${d.guess}</span></div>
          <div><b>NetBIOS / DNS：</b>${d.netbios || '-'} / ${d.dns || '-'}</div>
          <div><b>Web 标题：</b>${d.httpTitle || '无'}</div>
          <div><b>开放端口：</b><span class='mono'>${portsStr}</span></div>
        `;
      }
    }
    fetchStatus();
  } catch (e) {
    if (box) box.textContent = '探测异常: ' + e;
  }
}

function initTopoEvents() {
  const c = document.getElementById('topoCanvas');
  if (!c) return;

  const toWorld = (clientX, clientY) => {
    const rect = c.getBoundingClientRect();
    const sx = (clientX - rect.left) * (topoLogicW / Math.max(1, rect.width));
    const sy = (clientY - rect.top) * (topoLogicH / Math.max(1, rect.height));
    const wx = (sx - topoLogicW / 2 - topoPanX) / topoZoom + topoLogicW / 2;
    const wy = (sy - topoLogicH / 2 - topoPanY) / topoZoom + topoLogicH / 2;
    return { wx, wy, sx, sy };
  };

  c.addEventListener('mousedown', e => {
    const { wx, wy } = toWorld(e.clientX, e.clientY);
    // Check if user clicked a smart group header to collapse/expand
    if (topoLayout === 'group' && topoGroupBoxes && topoGroupBoxes.length > 0) {
      for (let i = 0; i < topoGroupBoxes.length; i++) {
        const g = topoGroupBoxes[i];
        if (wx >= g.x && wx <= g.x + g.w && wy >= g.y && wy <= g.y + g.headerH) {
          collapsedGroups[g.key] = !collapsedGroups[g.key];
          if (lastStatus) {
            rebuildTopologyGraph(lastStatus);
            fitTopologyToView();
          }
          return;
        }
      }
    }
    let hit = null;
    for (let i = topoGraphNodes.length - 1; i >= 0; i--) {
      const n = topoGraphNodes[i];
      const dx = wx - n.x, dy = wy - n.y;
      if (Math.sqrt(dx * dx + dy * dy) <= n.radius + 8) {
        hit = n;
        break;
      }
    }
    if (hit) {
      draggedNode = hit;
      selectedNodeId = hit.id;
      renderInspector(hit.id);
    } else {
      isDraggingCanvas = true;
      dragStartX = e.clientX - topoPanX;
      dragStartY = e.clientY - topoPanY;
    }
  });

  window.addEventListener('mousemove', e => {
    if (draggedNode) {
      const { wx, wy } = toWorld(e.clientX, e.clientY);
      draggedNode.x = wx;
      draggedNode.y = wy;
      nodePositions[draggedNode.id] = { x: wx, y: wy, pinned: true };
    } else if (isDraggingCanvas) {
      topoPanX = e.clientX - dragStartX;
      topoPanY = e.clientY - dragStartY;
    }
  });

  window.addEventListener('mouseup', () => {
    draggedNode = null;
    isDraggingCanvas = false;
  });

  c.addEventListener('wheel', e => {
    e.preventDefault();
    zoomTopo(e.deltaY < 0 ? 1.12 : 0.89);
  }, { passive: false });
}

function resizeTopoCanvas() {
  const c = document.getElementById('topoCanvas');
  if (!c) return false;
  const rect = c.getBoundingClientRect();
  if (rect.width > 200 && rect.height > 200) {
    const dpr = window.devicePixelRatio || 1;
    const newW = Math.floor(rect.width);
    const newH = Math.floor(rect.height);
    const changed = (newW !== topoLogicW || newH !== topoLogicH || dpr !== topoDpr);
    if (changed) {
      topoLogicW = newW;
      topoLogicH = newH;
      topoDpr = dpr;
      c.width = Math.floor(newW * dpr);
      c.height = Math.floor(newH * dpr);
    }
    return changed;
  }
  return false;
}

function drawChart(hist) {
  const c = document.getElementById('trafficCanvas');
  if (!c) return;
  const ctx = c.getContext('2d');
  const w = c.width, h = c.height;
  ctx.clearRect(0, 0, w, h);
  if (hist.length < 2) return;

  const maxKbps = Math.max(100, ...hist.map(p => p.kbps));
  const maxBcast = Math.max(50, ...hist.map(p => p.bcast));

  ctx.strokeStyle = '#1e293b';
  ctx.lineWidth = 1;
  for (let i = 1; i <= 3; i++) {
    let y = (h / 4) * i;
    ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
  }

  ctx.strokeStyle = '#38bdf8';
  ctx.lineWidth = 2.2;
  ctx.beginPath();
  hist.forEach((p, idx) => {
    let x = (idx / (hist.length - 1)) * (w - 20) + 10;
    let y = h - 14 - (p.kbps / maxKbps) * (h - 28);
    if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
  });
  ctx.stroke();

  ctx.strokeStyle = '#f59e0b';
  ctx.lineWidth = 1.8;
  ctx.beginPath();
  hist.forEach((p, idx) => {
    let x = (idx / (hist.length - 1)) * (w - 20) + 10;
    let y = h - 14 - (p.bcast / maxBcast) * (h - 28);
    if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
  });
  ctx.stroke();
}

async function triggerScan() {
  await fetch('/api/scan');
  setTimeout(fetchStatus, 1500);
}

async function clearAlerts() {
  await fetch('/api/clear-alerts');
  fetchStatus();
}

async function togglePause() {
  await fetch('/api/toggle-pause');
  fetchStatus();
}

async function resetAllStats() {
  const nicName = (lastStatus && lastStatus.activeAdapter && lastStatus.activeAdapter.name) ? lastStatus.activeAdapter.name : '当前网卡';
  if (!confirm(`确定仅重置【${nicName}】的实时数据集吗？\n（其他物理网卡数据与按天日志文件均不受影响）`)) return;
  await fetch('/api/reset-all');
  cidrInitialized = false;
  selectedNodeId = null;
  autoArrangeTopology();
  fetchStatus();
}

async function resetAllNicsStats() {
  if (!confirm('确定执行【全部重置】，清空所有物理网卡的实时数据集吗？\n（按天日志文件仍会完整保留）')) return;
  await fetch('/api/reset-all?scope=all');
  cidrInitialized = false;
  selectedNodeId = null;
  autoArrangeTopology();
  fetchStatus();
}

function exportReport() {
  if (!lastStatus) return;
  const blob = new Blob([JSON.stringify(lastStatus, null, 2)], {type: 'application/json'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'LanGuardian-诊断报告-' + new Date().toISOString().slice(0,19).replace(/:/g,'-') + '.json';
  a.click();
}

const TREND_SERIES = [
  { key: 'tot', label: '上线节点总数', color: '#f8fafc', width: 2.8, dash: [] },
  { key: 'pc',  label: '电脑 / 服务器', color: '#60a5fa', width: 2.1, dash: [] },
  { key: 'mob', label: '移动终端 (手机/手表)', color: '#ec4899', width: 2.1, dash: [] },
  { key: 'net', label: '网络设备 / NAS', color: '#a855f7', width: 2.0, dash: [] },
  { key: 'cam', label: '安防监控 / IoT', color: '#14b8a6', width: 2.0, dash: [] },
  { key: 'rog', label: '异网段异常节点', color: '#ef4444', width: 2.0, dash: [5, 3] }
];

function toggleTrendSeries(key) {
  trendHiddenSeries[key] = !trendHiddenSeries[key];
  renderHostTrend();
}

function renderHostTrend() {
  if (!lastStatus) return;
  const d = lastStatus;
  const allPts = (d.hostTrend || []).slice();
  const hosts = d.hosts || [];
  const ghosts = d.ghostHosts || [];

  // Always append live current snapshot as the rightmost point so the chart is never empty right after startup
  let cPc = 0, cMob = 0, cNet = 0, cCam = 0, cRog = 0;
  hosts.forEach(h => {
    if (h.role === 'rogue') cRog++;
    else if (h.role === 'mobile') cMob++;
    else if (h.role === 'camera') cCam++;
    else if (h.role === 'gateway' || h.role === 'netdev' || h.role === 'nas') cNet++;
    else cPc++;
  });
  const nowTime = (d.time || '').slice(11, 16) || '当前';
  if (allPts.length === 0 || allPts[allPts.length - 1].t !== nowTime) {
    allPts.push({ t: nowTime, tot: hosts.length, pc: cPc, mob: cMob, net: cNet, cam: cCam, rog: cRog });
  }

  // Update summary cards
  const elNow = document.getElementById('trNowTotal');
  if (elNow) elNow.textContent = hosts.length + ' 台';
  let peak = 0, peakT = '-';
  allPts.forEach(p => { if (p.tot >= peak) { peak = p.tot; peakT = p.t; } });
  const elPeak = document.getElementById('trPeakTotal');
  if (elPeak) elPeak.textContent = peak + ' 台';
  const elPeakT = document.getElementById('trPeakTime');
  if (elPeakT) elPeakT.textContent = '峰值出现时刻: ' + peakT + ' (共 ' + allPts.length + ' 个分钟采样点)';
  const el24 = document.getElementById('tr24hSeen');
  if (el24) el24.textContent = (hosts.length + ghosts.length) + ' 台';
  const el24G = document.getElementById('tr24hGhost');
  if (el24G) el24G.textContent = '含当前已离线 24h 留影设备: ' + ghosts.length + ' 台';
  const elBr = document.getElementById('trBreakdown');
  if (elBr) elBr.innerHTML = `<span style='color:#60a5fa'>💻${cPc}</span> · <span style='color:#ec4899'>📱${cMob}</span> · <span style='color:#a855f7'>📶${cNet}</span> · <span style='color:#14b8a6'>📷${cCam}</span> · <span style='color:#ef4444'>⚠️${cRog}</span>`;

  // Render clickable legend
  const leg = document.getElementById('trendLegendBar');
  if (leg) {
    leg.innerHTML = TREND_SERIES.map(s => {
      const off = !!trendHiddenSeries[s.key];
      const curVal = allPts.length ? allPts[allPts.length - 1][s.key] : 0;
      return `<div class='trend-leg-btn ${off ? 'off' : ''}' onclick='toggleTrendSeries(""${s.key}"")'>
        <span class='trend-swatch' style='background:${s.color};'></span>
        <span>${s.label}</span>
        <b style='color:${s.color};'>${curVal}</b>
      </div>`;
    }).join('');
  }

  // Slice by selected range
  const rangeVal = parseInt((document.getElementById('trendRangeSel') || {}).value || '1440', 10);
  const pts = allPts.length > rangeVal ? allPts.slice(allPts.length - rangeVal) : allPts;
  trendLastSlice = pts;

  const canvas = document.getElementById('trendCanvas');
  if (!canvas) return;
  const rect = canvas.getBoundingClientRect();
  if (rect.width < 100) return;
  const dpr = window.devicePixelRatio || 1;
  const W = Math.floor(rect.width), H = Math.floor(rect.height || 360);
  if (canvas.width !== Math.floor(W * dpr) || canvas.height !== Math.floor(H * dpr)) {
    canvas.width = Math.floor(W * dpr);
    canvas.height = Math.floor(H * dpr);
  }
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, W, H);

  const padL = 44, padR = 20, padT = 18, padB = 34;
  const plotW = Math.max(40, W - padL - padR);
  const plotH = Math.max(40, H - padT - padB);

  let maxY = 5;
  pts.forEach(p => {
    TREND_SERIES.forEach(s => {
      if (!trendHiddenSeries[s.key] && p[s.key] > maxY) maxY = p[s.key];
    });
  });
  maxY = Math.ceil(maxY * 1.15);

  // Grid & Y-axis labels
  const yTicks = 5;
  ctx.font = '11px Consolas, Monaco, monospace';
  ctx.textAlign = 'right';
  ctx.textBaseline = 'middle';
  for (let i = 0; i <= yTicks; i++) {
    const val = Math.round((maxY / yTicks) * i);
    const y = padT + plotH - (val / maxY) * plotH;
    ctx.strokeStyle = 'rgba(148,163,184,0.14)';
    ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(padL + plotW, y); ctx.stroke();
    ctx.fillStyle = '#9aa0a6';
    ctx.fillText(val, padL - 8, y);
  }

  // X-axis labels
  const xStep = Math.max(1, Math.ceil(pts.length / 10));
  ctx.textAlign = 'center';
  ctx.textBaseline = 'top';
  for (let i = 0; i < pts.length; i += xStep) {
    const x = pts.length === 1 ? (padL + plotW / 2) : (padL + (i / (pts.length - 1)) * plotW);
    ctx.fillStyle = '#9aa0a6';
    ctx.fillText(pts[i].t, x, padT + plotH + 10);
  }
  if (pts.length > 1) {
    ctx.fillText(pts[pts.length - 1].t, padL + plotW, padT + plotH + 10);
  }

  // Draw each series line
  TREND_SERIES.forEach(s => {
    if (trendHiddenSeries[s.key]) return;
    ctx.save();
    ctx.strokeStyle = s.color;
    ctx.lineWidth = s.width;
    ctx.setLineDash(s.dash);
    ctx.beginPath();
    pts.forEach((p, idx) => {
      const x = pts.length === 1 ? (padL + plotW / 2) : (padL + (idx / (pts.length - 1)) * plotW);
      const y = padT + plotH - ((p[s.key] || 0) / maxY) * plotH;
      if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.stroke();
    ctx.setLineDash([]);
    // Draw dots if few points
    if (pts.length <= 30) {
      pts.forEach((p, idx) => {
        const x = pts.length === 1 ? (padL + plotW / 2) : (padL + (idx / (pts.length - 1)) * plotW);
        const y = padT + plotH - ((p[s.key] || 0) / maxY) * plotH;
        ctx.beginPath(); ctx.arc(x, y, 3, 0, Math.PI * 2); ctx.fillStyle = s.color; ctx.fill();
      });
    }
    ctx.restore();
  });

  // Hover crosshair
  if (trendHoverIdx >= 0 && trendHoverIdx < pts.length) {
    const hx = pts.length === 1 ? (padL + plotW / 2) : (padL + (trendHoverIdx / (pts.length - 1)) * plotW);
    ctx.save();
    ctx.strokeStyle = 'rgba(108,108,245,0.65)';
    ctx.setLineDash([4, 4]);
    ctx.lineWidth = 1.2;
    ctx.beginPath(); ctx.moveTo(hx, padT); ctx.lineTo(hx, padT + plotH); ctx.stroke();
    ctx.restore();
  }
}

function initTrendEvents() {
  const canvas = document.getElementById('trendCanvas');
  const tip = document.getElementById('trendTooltip');
  if (!canvas || !tip) return;
  canvas.addEventListener('mousemove', e => {
    const pts = trendLastSlice || [];
    if (pts.length === 0) return;
    const rect = canvas.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const padL = 44, padR = 20;
    const plotW = Math.max(40, rect.width - padL - padR);
    const ratio = Math.max(0, Math.min(1, (mx - padL) / plotW));
    const idx = pts.length === 1 ? 0 : Math.round(ratio * (pts.length - 1));
    trendHoverIdx = idx;
    const p = pts[idx];
    tip.classList.remove('hidden');
    tip.innerHTML = `<div style='font-weight:700;color:#fff;margin-bottom:4px;'>🕒 ${p.t}</div>` +
      TREND_SERIES.map(s => `<div style='display:flex;justify-content:space-between;gap:12px;'><span><span style='color:${s.color};'>●</span> ${s.label}</span><b>${p[s.key]}</b></div>`).join('');
    const leftPos = (mx + 190 > rect.width) ? Math.max(8, mx - 185) : (mx + 14);
    tip.style.left = leftPos + 'px';
    tip.style.top = '18px';
    renderHostTrend();
  });
  canvas.addEventListener('mouseleave', () => {
    trendHoverIdx = -1;
    tip.classList.add('hidden');
    renderHostTrend();
  });
}

window.addEventListener('resize', () => { resizeTopoCanvas(); if (currentTab === 'trend') renderHostTrend(); });
initTopoEvents();
let _netProfileCache = null;
let _selectedProfileId = '';

async function openNetworkProfilesModal() {
  const modal = document.getElementById('netProfilesModal');
  if (!modal) return;
  modal.classList.remove('hidden');
  document.getElementById('npListBox').innerHTML = '<div style=\'color:var(--muted);padding:12px;\'>正在加载历史网络档案...</div>';
  try {
    const r = await fetch('/api/network-profiles');
    _netProfileCache = await r.json();
    const profs = (_netProfileCache && _netProfileCache.profiles) || [];
    if (!_selectedProfileId || !profs.some(p => p.id === _selectedProfileId)) {
      _selectedProfileId = (_netProfileCache && _netProfileCache.currentProfileId) || (profs[0] ? profs[0].id : '');
    }
    renderNetworkProfilesModal();
  } catch (e) {
    document.getElementById('npListBox').innerHTML = '<div style=\'color:#f87171;padding:12px;\'>加载失败: ' + e + '</div>';
  }
}

function closeNetworkProfilesModal() {
  const modal = document.getElementById('netProfilesModal');
  if (modal) modal.classList.add('hidden');
}

function selectNetProfile(pid) {
  _selectedProfileId = pid;
  renderNetworkProfilesModal();
}

function _npEsc(s) {
  return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/""/g, '&quot;').replace(/'/g, '&#39;');
}

function renderNetworkProfilesModal() {
  const data = _netProfileCache || { profiles: [], devices: [], currentProfileId: '' };
  const profs = data.profiles || [];
  const devs = data.devices || [];
  const curId = data.currentProfileId || '';
  const listBox = document.getElementById('npListBox');
  const devBody = document.getElementById('npDevTbody');
  const devTitle = document.getElementById('npDevTitle');
  if (!profs.length) {
    listBox.innerHTML = '<div style=\'color:var(--muted);padding:12px;\'>暂无历史网络记录（探针识别到网关与核心设备后约 30 秒自动归档）。</div>';
    devTitle.textContent = '核心设备 MAC 清单';
    devBody.innerHTML = '<tr><td colspan=\'6\' style=\'text-align:center;color:var(--muted);padding:16px;\'>暂无数据</td></tr>';
    return;
  }
  listBox.innerHTML = profs.map((p, idx) => {
    const isSel = p.id === _selectedProfileId;
    const isCur = p.id === curId;
    const border = isSel ? '1px solid #38bdf8' : '1px solid rgba(255,255,255,0.1)';
    const bg = isSel ? 'rgba(56,189,248,0.14)' : 'rgba(15,23,42,0.55)';
    return `<div onclick='selectNetProfile(_netProfileCache.profiles[${idx}].id)' style='cursor:pointer;border:${border};background:${bg};border-radius:10px;padding:10px 12px;min-width:250px;flex:1 1 260px;'>`
      + `<div style='display:flex;justify-content:space-between;align-items:center;gap:6px;'>`
      + `<b style='color:#fff;font-size:13.5px;'>${_npEsc(p.cidr || p.id)}</b>`
      + (isCur ? `<span style='font-size:11px;padding:2px 7px;border-radius:999px;background:rgba(34,197,94,0.2);color:#4ade80;border:1px solid rgba(34,197,94,0.4);'>当前所在</span>` : `<span style='font-size:11px;color:var(--muted);'>第 ${_npEsc(p.visitCount)} 次接入</span>`)
      + `</div>`
      + `<div style='font-size:12px;color:#cbd5e1;margin-top:4px;'>网关: <span class='mono'>${_npEsc(p.gatewayIp)}</span> (<span class='mono'>${_npEsc(p.gatewayMac)}</span>)</div>`
      + `<div style='font-size:11.5px;color:var(--muted);margin-top:2px;'>厂商: ${_npEsc(p.gatewayVendor || '-')} | 网卡: ${_npEsc(p.adapterName || '-')}</div>`
      + `<div style='font-size:11px;color:var(--muted);margin-top:4px;'>核心设备: <b style='color:#38bdf8;'>${_npEsc(p.keyDeviceCount)}</b> 台 | 最近: ${_npEsc(p.lastSeen)}</div>`
      + `</div>`;
  }).join('');

  const selProf = profs.find(p => p.id === _selectedProfileId) || profs[0];
  const selDevs = devs.filter(d => d.profileId === selProf.id);
  devTitle.textContent = `核心设备 MAC 清单 — ${selProf.cidr} (${selDevs.length} 台 | 首次记录: ${selProf.firstSeen})`;
  if (!selDevs.length) {
    devBody.innerHTML = '<tr><td colspan=\'6\' style=\'text-align:center;color:var(--muted);padding:16px;\'>该网络暂未记录核心设备</td></tr>';
    return;
  }
  const roleMap = { gateway: '网关', netdev: '网络设备/AP', nas: 'NAS/存储', camera: '监控', printer: '打印机', pc: '终端', mobile: '移动' };
  devBody.innerHTML = selDevs.map(d => `<tr>`
    + `<td class='mono'>${_npEsc(d.ip)}</td>`
    + `<td class='mono'>${_npEsc(d.mac)}</td>`
    + `<td>${_npEsc(roleMap[d.role] || d.role)}</td>`
    + `<td>${_npEsc(d.vendor || '-')}</td>`
    + `<td>${_npEsc(d.hostname || '-')}</td>`
    + `<td style='font-size:12px;color:var(--muted);'>${_npEsc(d.lastSeen)}</td>`
    + `</tr>`).join('');
}

initTrendEvents();
requestAnimationFrame(drawTopologyFrame);
fetchStatus();
setInterval(fetchStatus, 1000);
</script>

<div id='netProfilesModal' class='hidden' onclick='if(event.target===this)closeNetworkProfilesModal()' style='position:fixed;inset:0;background:rgba(2,6,23,0.75);backdrop-filter:blur(4px);z-index:9999;display:flex;align-items:center;justify-content:center;padding:18px;'>
  <div style='background:#0f172a;border:1px solid rgba(148,163,184,0.25);border-radius:14px;width:min(980px,95vw);max-height:86vh;display:flex;flex-direction:column;overflow:hidden;box-shadow:0 20px 50px rgba(0,0,0,0.6);'>
    <div style='padding:14px 18px;border-bottom:1px solid rgba(255,255,255,0.08);display:flex;justify-content:space-between;align-items:center;gap:10px;'>
      <div>
        <b style='font-size:15px;color:#fff;'>🗂️ 历史运行网络与核心设备 MAC 档案</b>
        <div style='font-size:12px;color:var(--muted);margin-top:2px;'>自动持久化保存在 network_profiles.json；再次接入已知网络时自动热恢复网关与核心设备身份</div>
      </div>
      <div style='display:flex;gap:8px;'>
        <button class='secondary' style='padding:5px 10px;font-size:12px;' onclick='window.open(""/api/network-profiles?download=1"",""_blank"")'>📥 导出 JSON</button>
        <button class='secondary' style='padding:5px 10px;font-size:12px;' onclick='closeNetworkProfilesModal()'>✕ 关闭</button>
      </div>
    </div>
    <div style='padding:14px 18px;overflow-y:auto;display:flex;flex-direction:column;gap:14px;'>
      <div id='npListBox' style='display:flex;flex-wrap:wrap;gap:10px;'></div>
      <div>
        <div id='npDevTitle' style='font-size:13px;font-weight:600;color:#e2e8f0;margin-bottom:8px;'>核心设备 MAC 清单</div>
        <div style='overflow-x:auto;border:1px solid rgba(255,255,255,0.08);border-radius:8px;'>
          <table style='width:100%;border-collapse:collapse;font-size:12.5px;'>
            <thead>
              <tr style='background:rgba(30,41,59,0.8);text-align:left;'>
                <th style='padding:8px 10px;'>最近 IP</th>
                <th style='padding:8px 10px;'>MAC 地址</th>
                <th style='padding:8px 10px;'>角色</th>
                <th style='padding:8px 10px;'>厂商</th>
                <th style='padding:8px 10px;'>主机名</th>
                <th style='padding:8px 10px;'>最近记录</th>
              </tr>
            </thead>
            <tbody id='npDevTbody'></tbody>
          </table>
        </div>
      </div>
    </div>
  </div>
</div>
</body>
</html>";
        }
    }

    class Program
    {
        static void Main(string[] args)
        {
            int port = 8088;
            string preferredIface = "";
            bool openBrowser = true;

            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--port" && i + 1 < args.Length) int.TryParse(args[++i], out port);
                else if (args[i] == "--iface" && i + 1 < args.Length) preferredIface = args[++i];
                else if (args[i] == "--no-browser") openBrowser = false;
            }

            Console.OutputEncoding = Encoding.UTF8;
            Console.WriteLine("================================================================");
            Console.WriteLine("  LanGuardian - 局域网实时状况检测、异常节点定位与修正诊断工具");
            Console.WriteLine("  开源免费 | 单文件免安装 | 自动识别任意网段 | 支持端口镜像");
            Console.WriteLine("================================================================");

            var engine = new MonitorEngine();
            engine.Start(preferredIface);

            Console.WriteLine("[+] 当前监控网卡 : {0} ({1})", engine.ActiveAdapter.Name, engine.ActiveAdapter.Description);
            Console.WriteLine("[+] 自动识别网段 : {0} (网关: {1}, DNS: {2})", engine.ActiveCidr, engine.ActiveAdapter.Gateway, engine.ActiveAdapter.Dns);
            Console.WriteLine("[+] 抓包分析引擎 : {0}", engine.CaptureEngineName);

            var server = new WebDashboardServer(engine, port);
            server.Start();

            string url = "http://127.0.0.1:" + port;
            string lanUrl = !string.IsNullOrEmpty(engine.ActiveAdapter.Ip) ? ("http://" + engine.ActiveAdapter.Ip + ":" + port) : url;
            Console.WriteLine("[+] 本地监控面板 : {0}", url);
            Console.WriteLine("[+] 局域网访问   : {0}", lanUrl);
            Console.WriteLine("================================================================");
            Console.WriteLine("正在持续抓包并分析局域网异常节点与突发流量 (按 Ctrl+C 退出)...");

            if (openBrowser && RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                try
                {
                    Process.Start(new ProcessStartInfo("cmd", "/c start " + url) { CreateNoWindow = true, UseShellExecute = false });
                }
                catch { }
            }

            Thread.Sleep(Timeout.Infinite);
        }
    }
}
