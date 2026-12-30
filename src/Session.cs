using System;
using System.IO;
using System.Net;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Diagnostics.Eventing.Reader;

namespace RdpDesk
{
    // Destinations are validated by the relay against the account permissions.
    internal sealed class DesktopProfile : IDisposable
    {
        internal readonly string Arguments;
        internal readonly string FileName;

        // Windows account hints belong to MSTSC, never to AccessRequest or SavedLogin.
        internal static string Account(string input)
        {
            if(input==null)return "";
            foreach(char ch in input)if(char.IsControl(ch) || ch=='\u2028' || ch=='\u2029')
                throw new FormatException(Ui.T("Windows 账号不能包含换行或控制字符。"));
            var name=input.Trim();
            if(name=="")return "";
            if(name.Length>256 || name.IndexOfAny(new[]{':','/','"','<','>','|','*','?'})>=0)
                throw new FormatException(Ui.T("请检查目标 Windows 账号格式。"));
            var parts=name.Split('\\');
            if(parts.Length==2 && parts[0].Length>0 && parts[0]!="." && parts[0].Trim()==parts[0] &&
               parts[1].Length>0 && parts[1].Trim()==parts[1] && !parts[0].Equals("localhost",StringComparison.OrdinalIgnoreCase)
               && parts[0]!="127.0.0.1")return name;
            var upn=name.Split('@');
            if(parts.Length==1 && upn.Length==2 && upn.All(part=>part.Length>0 && !part.Any(char.IsWhiteSpace)))return name;
            throw new FormatException(Ui.T(@"请填写目标计算机名\用户名、域名\用户名或用户@域名。也可留空，在 Windows 窗口选择账号。"));
        }
        internal static DesktopProfile Direct(string address,string input,bool saved)
        {
            return new DesktopProfile(3389,input,Site.LanTarget(address),null,saved,true);
        }
        internal DesktopProfile(int port,string input,string destination=null,LocalGateway gateway=null,bool useSavedDesktop=false)
            :this(port,input,destination,gateway,useSavedDesktop,false) {}
        private DesktopProfile(int port,string input,string destination,LocalGateway gateway,bool useSavedDesktop,bool direct)
        {
            string user=Account(input);
            // Compatibility mode shares a loopback destination across unrelated hosts.
            // Only MSTSC with the verified, stable target may use a saved Windows login.
            bool prompt=(!direct && gateway==null) || !useSavedDesktop;
            string normal=Site.Arguments(port);
            if(!direct && user=="" && gateway==null){Arguments=normal;return;}
            if(gateway!=null && gateway.Target!=AccessRequest.ParseIp(destination))
                throw new GatewayException(Ui.T("网关配置和本次目标不一致。"));
            string dir=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"RdpDesk","Sessions");
            Directory.CreateDirectory(dir);
            string path=Path.Combine(dir,Guid.NewGuid().ToString("N")+".rdp");
            string config="full address:s:"+(direct || gateway!=null?destination:"127.0.0.1:"+port)+"\r\n"+
                (user==""?"":"username:s:"+user+"\r\n")+
                "prompt for credentials:i:"+(prompt?"1":"0")+"\r\npromptcredentialonce:i:0\r\nautoreconnection enabled:i:0\r\n"+
                "enablecredsspsupport:i:1\r\nauthentication level:i:2\r\n";
            config+=gateway==null?"gatewayprofileusagemethod:i:1\r\ngatewayusagemethod:i:0\r\n":
                "gatewayhostname:s:127.0.0.1:"+port+"\r\ngatewayprofileusagemethod:i:1\r\n"+
                "gatewayusagemethod:i:1\r\ngatewaycredentialssource:i:5\r\ngatewayaccesstoken:s:"+gateway.Ticket+"\r\n";
            try
            {
                using(var stream=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                {
                    FileName=path;
                    using(var writer=new StreamWriter(stream,Encoding.Unicode))writer.Write(config);
                }
                Arguments="\""+path+"\""+(prompt?" /prompt":"");
            }
            catch{Dispose();throw;}
        }
        public void Dispose()
        {
            if(FileName==null)return;
            try {File.Delete(FileName);}
            catch(IOException) {}
            catch(UnauthorizedAccessException) {}
        }
    }

    internal static class Site
    {
        // Sample /24 prefixes for the public build. Keep the trailing dot.
        // Build the controller and relay with the same values.
        internal const string RelayPrefix = "192.168.1.";
        internal const string VpnPrefix = "10.8.0.";
        internal static IPAddress Broadcast { get { return IPAddress.Parse(RelayPrefix+"255"); } }
        internal const int Port = 45883;
        // Relay account targets may be on any RFC1918 network reachable by the relay.
        internal static bool IsPrivateTarget(IPAddress address)
        {
            if(address==null || address.AddressFamily!=AddressFamily.InterNetwork) return false;
            byte[] b=address.GetAddressBytes();
            return b[0]==10 || (b[0]==172 && b[1]>=16 && b[1]<=31) || (b[0]==192 && b[1]==168);
        }

        internal static bool IsHost(IPAddress address)
        {
            if(address == null || address.AddressFamily != AddressFamily.InterNetwork) return false;
            byte[] b = address.GetAddressBytes();
            return address.ToString().StartsWith(RelayPrefix,StringComparison.Ordinal) && b[3]>1 && b[3]<255;
        }
        // Native MSTSC can reach a private destination over a local or routed LAN.
        // Relay targets use the same private ranges. Only the listener uses the configured LAN.
        internal static string LanTarget(string input)
        {
            string value=(input??"").Trim();
            IPAddress ip;
            if(IPAddress.TryParse(value,out ip) && IsPrivateTarget(ip) && ip.ToString()==value)
                return value;
            throw new FormatException(Ui.T("请填写目标电脑的内网 IPv4 地址，例如 192.168.X.X、10.X.X.X 或 172.16 至 172.31 网段的地址。"));
        }
        internal static bool IsRelayItself(string target,IPAddress listener)
        {
            if(target==listener.ToString())return true;
            // A multihomed relay may own other addresses in the allowed ranges.
            try
            {
                foreach(var adapter in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if(adapter.OperationalStatus!=OperationalStatus.Up)continue;
                    foreach(var address in adapter.GetIPProperties().UnicastAddresses)
                        if(address.Address.ToString()==target)return true;
                }
                return false;
            }
            catch(NetworkInformationException){return true;}
        }
        internal static bool IsRelaySource(IPAddress ip)
        {
            return IsSource(ip) || IsHost(ip);
        }
        internal static bool IsSource(IPAddress address)
        {
            if(address == null || address.AddressFamily != AddressFamily.InterNetwork) return false;
            byte[] b=address.GetAddressBytes();
            return address.ToString().StartsWith(VpnPrefix,StringComparison.Ordinal) && b[3]>0 && b[3]<255;
        }
        internal static IPAddress Local(bool relay)
        {
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (adapter.OperationalStatus != OperationalStatus.Up) continue;
                foreach (var nic in adapter.GetIPProperties().UnicastAddresses)
                    if(relay ? IsHost(nic.Address) : IsSource(nic.Address)) return nic.Address;
            }
            return null;
        }
        internal static string Arguments(int port)
        {
            if(port<=0 || port>65535) throw new ArgumentException(Ui.T("本机连接端口无效。"));
            return "/v:127.0.0.1:" + port + " /prompt";
        }
        internal static IPEndPoint Public(string host,string port)
        {
            IPAddress ip;
            int value;
            if(!IPAddress.TryParse(host.Trim(),out ip) || ip.AddressFamily!=AddressFamily.InterNetwork ||
               ip.ToString()!=host.Trim() || IPAddress.IsLoopback(ip) || ip.GetAddressBytes()[0]==0 ||
               ip.GetAddressBytes()[0]>=224) throw new FormatException(Ui.T("请填写网关的 IPv4 地址，端口请单独填写。"));
            if(!int.TryParse(port.Trim(),System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out value)
                || value<1 || value>65535) throw new FormatException(Ui.T("外部端口必须是 1 到 65535 之间的整数。"));
            return new IPEndPoint(ip,value);
        }
    }


    internal sealed class Pairing
    {
        internal readonly IPAddress Host;
        private readonly byte[] key,pin;
        internal readonly X509Certificate2 Identity;

        private Pairing(IPAddress host,byte[] secret,byte[] fingerprint,X509Certificate2 certificate)
        {
            if(!Site.IsHost(host) || secret.Length!=32 || fingerprint.Length!=32)
                throw new FormatException(Ui.T("配对信息无效。"));
            Host=host;
            key=secret;
            pin=fingerprint;
            Identity=certificate;
        }
        internal static Pairing Create(IPAddress host)
        {
            using(var rsa=new RSACng(2048))
            {
                var req=new CertificateRequest("CN=RdpDesk",rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
                req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,true));
                req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") },false));
                using(var cert=req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1),DateTimeOffset.UtcNow.AddYears(3)))
                {
                    var stored=Import(cert.Export(X509ContentType.Pfx,""));
                    return new Pairing(host,Nonce(),Digest(stored),stored);
                }
            }
        }
        private static X509Certificate2 Import(byte[] pfx)
        {
            return new X509Certificate2(pfx,"",X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable);
        }
        private static byte[] Digest(X509Certificate cert)
        {
            using(var sha=SHA256.Create()) return sha.ComputeHash(cert.GetRawCertData());
        }
        private bool Verify(object sender,X509Certificate cert,X509Chain chain,SslPolicyErrors errors)
        {
            if(cert==null || !Matches(Digest(cert),pin)) return false;
            var c=cert as X509Certificate2;
            return c!=null && DateTime.Now>=c.NotBefore && DateTime.Now<c.NotAfter;
        }
        private static byte[] Nonce()
        {
            byte[] n=new byte[32];
            using(var gen=RandomNumberGenerator.Create()) gen.GetBytes(n);
            return n;
        }
        internal string CertificateId { get { return Convert.ToBase64String(pin); } }
        internal string Code { get { return "RDP2|"+Host+"|"+Convert.ToBase64String(key)+"|"+CertificateId; } }
        internal static Pairing Parse(string code)
        {
            var fields=code.Trim().Split('|');
            IPAddress address;
            if(fields.Length==4 && fields[0]=="RDP2" && IPAddress.TryParse(fields[1],out address) && Site.IsHost(address)
                && fields[1]==address.ToString() && fields[2].Length==44 && fields[3].Length==44)
            {
                try {return new Pairing(address,Convert.FromBase64String(fields[2]),Convert.FromBase64String(fields[3]),null);}
                catch(FormatException) {}
            }
            throw new FormatException(Ui.T("请从新版远程桌面中继端复制完整配对码。"));
        }
        internal static Pairing Load(string file,DataProtectionScope scope=DataProtectionScope.CurrentUser)
        {
            try
            {
                var data=ProtectedData.Unprotect(File.ReadAllBytes(file),null,scope);
                string[] parts=Encoding.UTF8.GetString(data).Split('\n');
                var pair=Parse(parts[0]);
                if(parts.Length==1) return pair;
                var cert=Import(Convert.FromBase64String(parts[1]));
                if(!cert.HasPrivateKey || !Matches(Digest(cert),pair.pin)) {cert.Dispose();return null;}
                return new Pairing(pair.Host,pair.key,pair.pin,cert);
            }
            catch(IOException) { }
            catch(UnauthorizedAccessException) { }
            catch(CryptographicException) { }
            catch(FormatException) { }
            return null;
        }
        internal void Save(string file)
        {
            string text=Code;
            if(Identity!=null) text+="\n"+Convert.ToBase64String(Identity.Export(X509ContentType.Pfx,""));
            var bytes=ProtectedData.Protect(Encoding.UTF8.GetBytes(text),null,DataProtectionScope.CurrentUser);
            Directory.CreateDirectory(Path.GetDirectoryName(file));
            var temp=file+"."+Guid.NewGuid().ToString("N")+".tmp";
            try
            {
                File.WriteAllBytes(temp,bytes);
                if(File.Exists(file)) File.Replace(temp,file,null);
                else File.Move(temp,file);
            }
            finally {if(File.Exists(temp)) File.Delete(temp);}
        }
        private static bool Matches(byte[] a,byte[] b)
        {
            if(a.Length!=b.Length) return false;
            int diff=0;
            for(int i=0;i<a.Length;i++) diff|=a[i]^b[i];
            return diff==0;
        }
        internal static byte[] Read(Stream stream,int size)
        {
            byte[] data=new byte[size];
            int pos=0;
            while(pos<size)
            {
                int n=stream.Read(data,pos,size-pos);
                if(n==0) throw new EndOfStreamException(Ui.T("连接已断开，请检查配对和中继状态。"));
                pos+=n;
            }
            return data;
        }
        private byte[] Proof(byte[] nonce)
        {
            using(var mac=new HMACSHA256(key))
            {
                var challenge=new byte[nonce.Length+1];
                challenge[0]=3;
                Buffer.BlockCopy(nonce,0,challenge,1,nonce.Length);
                return mac.ComputeHash(challenge);
            }
        }
        internal bool Accept(SslStream stream)
        {
            stream.AuthenticateAsServer(Identity,false,SslProtocols.Tls12,false);
            byte[] nonce=Nonce();
            stream.Write(nonce,0,32);
            return Matches(Read(stream,32),Proof(nonce));
        }
        internal void CheckRelay(IPEndPoint entry,IPAddress bind)
        {
            using(var client=RdpSession.Connect(entry,bind))
            using(var stream=new SslStream(client.GetStream(),false,Verify))
            {
                client.ReceiveTimeout=5500;
                stream.AuthenticateAsClient("RdpDesk",null,SslProtocols.Tls12,false);
                Read(stream,32);
            }
        }
        internal SslStream Login(TcpClient connection,Action<Phase> report,CancellationToken cancel,AccessRequest request)
        {
            var stream=new SslStream(connection.GetStream(),false,Verify);
            try
            {
                connection.ReceiveTimeout=30000;
                stream.AuthenticateAsClient("RdpDesk",null,SslProtocols.Tls12,false);
                var proof=Proof(Read(stream,32));
                stream.Write(proof,0,proof.Length);
                var challenge=(Phase)Read(stream,1)[0];
                if(challenge!=Phase.Credentials4 && (challenge!=Phase.Credentials || request.WakeOnly))
                    throw new PreparationException(Phase.UpdateRequired);
                request.Send(stream);
                var timer=System.Diagnostics.Stopwatch.StartNew();
                while(timer.ElapsedMilliseconds<575000)
                {
                    cancel.ThrowIfCancellationRequested();
                    Phase phase=(Phase)Read(stream,1)[0];
                    if(!request.WakeOnly && phase==Phase.Ready) return stream;
                    if(request.WakeOnly && (phase==Phase.Powered || phase==Phase.HostReady || phase==Phase.WakeSent))
                    {
                        if(report!=null)report(phase);
                        return stream;
                    }
                    if(phase!=Phase.Checking && phase!=Phase.Waking && phase!=Phase.Waiting && phase!=Phase.Authorized &&
                       phase!=Phase.HostChecking && phase!=Phase.HostWaiting && phase!=Phase.VmStarting && phase!=Phase.VmWaiting)
                        throw new PreparationException(phase);
                    if(report!=null) report(phase);
                }
                throw new PreparationException(Phase.TimedOut);
            }
            catch {stream.Dispose();throw;}
        }
    }

    internal sealed class PreparationException : IOException
    {
        internal readonly Phase Result;
        internal PreparationException(Phase phase):base(WakePlan.Status(phase)) { Result=phase; }
    }

    // A single MSTSC launch may discard its initial transport and request
    // another one (client event 1026, reason 263). Scope that exception to
    // the newly launched process, the selected destination and its startup.
    internal static class DesktopEvents
    {
        internal const int Unknown=-1, Connected=-2, HandshakeSwitch=263;
        internal const int LoginRejected=2055, Locked=3335;
        private const string Channel="Microsoft-Windows-TerminalServices-RDPClient/Operational";
        internal static int Reason(int pid,DateTime sinceUtc,string target,DateTime? channelUtc=null)
        {
            if(pid<=0)return Unknown;
            try
            {
                string query="*[System[(EventID=1024 or EventID=1025 or EventID=1026 or EventID=1027) and Execution[@ProcessID="+
                    pid.ToString(System.Globalization.CultureInfo.InvariantCulture)+"]]]";
                var filter=new EventLogQuery(Channel,PathType.LogName,query){ReverseDirection=true};
                using(var reader=new EventLogReader(filter))
                {
                    int latest=Unknown;
                    bool entered=false;
                    for(int i=0;i<20;i++)
                    using(var record=reader.ReadEvent())
                    {
                        if(record==null || !record.TimeCreated.HasValue || record.TimeCreated.Value.ToUniversalTime()<sinceUtc)break;
                        // A later channel may share the original 1024 target record.
                        // Discard disconnect reasons from earlier channels of this launch.
                        if(record.Id!=1024 && channelUtc.HasValue && record.TimeCreated.Value.ToUniversalTime()<channelUtc.Value)continue;
                        if(record.Id==1025 || record.Id==1027){entered=true;continue;}
                        var fields=record.Properties;
                        if(fields.Count<2)return Unknown;
                        if(record.Id==1024)
                        {
                            if(!string.Equals(fields[1].Value as string,target,StringComparison.Ordinal))return Unknown;
                            if(latest==LoginRejected || latest==Locked)return latest;
                            return entered?Connected:latest;
                        }
                        if(record.Id==1026 && fields[1].Value is uint)
                        {
                            int code=unchecked((int)(uint)fields[1].Value);
                            if(latest==Unknown || (IsBlocked(code) && latest!=Locked))latest=code;
                        }
                    }
                }
            }
            catch(EventLogException){}
            catch(UnauthorizedAccessException){}
            catch(System.Security.SecurityException){}
            catch(InvalidOperationException){}
            return Unknown;
        }
        internal static bool IsBlocked(int reason){return reason==LoginRejected || reason==Locked;}
    }

    internal sealed class RdpSession : IDisposable
    {
        private readonly IPAddress source;
        private readonly Pairing pairing;
        private readonly Users users;
        private readonly Devices devices;
        private readonly Func<Device,Func<bool>,Phase> power;
        private readonly Func<string,string,WakePlan> planFor;
        private readonly TcpListener listener;
        private readonly Action<string> report;
        private readonly object gate=new object();
        private readonly HashSet<TcpClient> peers=new HashSet<TcpClient>();
        internal const int MaxTargets=5;
        private readonly HashSet<string> activeTargets=new HashSet<string>(StringComparer.Ordinal);
        private readonly HashSet<TcpClient> outgoing=new HashSet<TcpClient>();
        internal int ActiveCount { get { lock(gate)return activeTargets.Count; } }
        private volatile bool stopped;
        internal IPEndPoint Endpoint { get {return (IPEndPoint)listener.LocalEndpoint;} }
        internal RdpSession(Pairing pair,IPAddress source,Action<string> report,Users users,Devices devices)
            :this(pair,source,report,new IPEndPoint(pair.Host,Site.Port),users,
                (ip,mac)=>new WakePlan(pair.Host,new IPEndPoint(IPAddress.Parse(ip),3389),mac),devices) {}
        internal RdpSession(Pairing pair,IPAddress source,Action<string> report,IPEndPoint local,Users users,Func<string,string,WakePlan> planFor,
            Devices devices=null,Func<Device,Func<bool>,Phase> power=null)
        {
            if(pair.Identity==null) throw new InvalidOperationException(Ui.T("中继缺少本机证书，请重置配对。"));
            this.source=source;
            this.pairing=pair;
            this.report=report;
            this.users=users;
            this.devices=devices;
            this.power=power;
            this.planFor=planFor;
            listener=new TcpListener(local);
            listener.ExclusiveAddressUse=true;
            listener.Start(MaxTargets+5);
            Task.Factory.StartNew(Listen,CancellationToken.None,TaskCreationOptions.LongRunning,TaskScheduler.Default);
        }
        internal static TcpClient Connect(IPEndPoint dest,IPAddress bind)
        {
            var client=new TcpClient(new IPEndPoint(bind,0));
            try
            {
                var operation=client.BeginConnect(dest.Address,dest.Port,null,null);
                using(var ready=operation.AsyncWaitHandle)
                {
                    if(!ready.WaitOne(6500)) throw new SocketException((int)SocketError.TimedOut);
                    client.EndConnect(operation);
                }
                client.NoDelay=true;
                client.ReceiveTimeout=client.SendTimeout=9000;
                return client;
            }
            catch {client.Close();throw;}
        }
        private void Listen()
        {
            while(!stopped)
            {
                try
                {
                    var peer=listener.AcceptTcpClient();
                    lock(gate)
                    {
                        if(stopped || peers.Count-activeTargets.Count>=5 ||
                            (source!=null && !source.Equals(((IPEndPoint)peer.Client.RemoteEndPoint).Address)))
                        {
                            peer.Close();
                            continue;
                        }
                        peers.Add(peer);
                    }
                    Task.Factory.StartNew(()=>Handle(peer),CancellationToken.None,TaskCreationOptions.LongRunning,TaskScheduler.Default);
                }
                catch(SocketException) {if(!stopped) Thread.Sleep(150);}
                catch(ObjectDisposedException) {break;}
                catch(InvalidOperationException) {break;}
            }
        }

        internal static void Pump(Stream a,Stream b,TcpClient first,TcpClient second)
        {
            var forward=a.CopyToAsync(b,32768);
            var reverse=b.CopyToAsync(a,32768);
            try {Task.WaitAny(forward,reverse);}
            finally
            {
                first.Close();
                second.Close();
                try {Task.WaitAll(new[]{forward,reverse},3000);}
                catch(AggregateException) {}
            }
        }

        // A credentials dialog can outlive the first connection. Preserve the
        // loopback address while MSTSC is open, without reserving the relay slot.
        private const int LoginRetryWindowMs=120000;
        private const int MaxDesktopConnections=6;
        internal static void Control(Pairing pair,AccessRequest request,IPEndPoint gateway,IPAddress bind,
            Action<Phase> report,CancellationToken token,Action<int> launch,Action started,
            Action reconnecting=null,Func<bool> desktopOpen=null,bool allowReconnect=false,LocalGateway rdGateway=null,
            Func<int> disconnectReason=null,Action switching=null)
        {
            token.ThrowIfCancellationRequested();
            if(request.WakeOnly)
            {
                using(var upstream=Connect(gateway,bind))
                using(token.Register(upstream.Close))
                using(var secure=pair.Login(upstream,report,token,request))
                    token.ThrowIfCancellationRequested();
                return;
            }
            if(rdGateway!=null && rdGateway.Target!=request.Ip)throw new GatewayException(Ui.T("网关授权目标不一致。"));
            var local=new TcpListener(IPAddress.Loopback,0);
            local.ExclusiveAddressUse=true;
            local.Start(2);
            try
            {
                bool startupSwitch=rdGateway!=null && desktopOpen!=null && disconnectReason!=null;
                int limit=allowReconnect?MaxDesktopConnections:(startupSwitch?2:1);
                int reason=DesktopEvents.Unknown;
                for(int attempt=0;attempt<limit;attempt++)
                {
                    if(attempt!=0)
                    {
                        if(desktopOpen!=null && !desktopOpen())return;
                        bool handshake=startupSwitch && attempt==1 && reason==DesktopEvents.HandshakeSwitch;
                        if(!handshake && !allowReconnect)return;
                        if(handshake)
                        {
                            if(switching!=null)switching();
                        }
                        else if(reconnecting!=null)reconnecting();
                        if(!Pending(local,token,handshake?12000:LoginRetryWindowMs,null,desktopOpen))return;
                        if(disconnectReason!=null)
                        {
                            reason=disconnectReason();
                            if(DesktopEvents.IsBlocked(reason) || (handshake && !allowReconnect && reason!=DesktopEvents.HandshakeSwitch))return;
                        }
                    }
                    // The previous channel may still be releasing this destination.
                    // Do not consume the queued client until the new TLS login is ready.
                    for(int busy=0;;busy++)
                    {
                        token.ThrowIfCancellationRequested();
                        try
                        {
                            using(var upstream=Connect(gateway,bind))
                            using(token.Register(upstream.Close))
                            using(var secure=pair.Login(upstream,report,token,request))
                            {
                                token.ThrowIfCancellationRequested();
                                if(attempt==0)
                                {
                                    launch(((IPEndPoint)local.LocalEndpoint).Port);
                                    if(!Pending(local,token,120000,upstream,desktopOpen))
                                    {
                                        if(desktopOpen!=null && !desktopOpen())return;
                                        throw new TimeoutException(Ui.T("等待 Windows 远程桌面超时，请重新连接。"));
                                    }
                                }
                                if(desktopOpen!=null && !desktopOpen())return;
                                using(var rdp=local.AcceptTcpClient())
                                {
                                    token.ThrowIfCancellationRequested();
                                    rdp.NoDelay=true;
                                    upstream.ReceiveTimeout=upstream.SendTimeout=0;
                                    if(rdGateway!=null)rdGateway.Forward(local,rdp,upstream,secure,token,started,attempt+1<limit);
                                    else
                                    {
                                        if(!allowReconnect)local.Stop();
                                        started();
                                        Pump(rdp.GetStream(),secure,rdp,upstream);
                                    }
                                }
                            }
                            break;
                        }
                        catch(PreparationException ex)
                        {
                            if(attempt==0 || ex.Result!=Phase.Busy || busy>=4) throw;
                            if(token.WaitHandle.WaitOne(150<<busy)) token.ThrowIfCancellationRequested();
                        }
                    }
                    if(disconnectReason==null)continue;
                    // The RDP event may arrive just after socket closure. Keep the
                    // listener open for a queued request while the event is pending.
                    for(int sample=0;sample<16;sample++)
                    {
                        token.ThrowIfCancellationRequested();
                        reason=disconnectReason();
                        if(DesktopEvents.IsBlocked(reason))return;
                        if(reason!=DesktopEvents.Unknown || sample==15)break;
                        if(desktopOpen!=null && !desktopOpen())return;
                        if(token.WaitHandle.WaitOne(100))token.ThrowIfCancellationRequested();
                    }
                }
            }
            finally {local.Stop();}
        }

        private static bool Pending(TcpListener local,CancellationToken token,int maximum,TcpClient upstream,Func<bool> desktopOpen)
        {
            var clock=System.Diagnostics.Stopwatch.StartNew();
            while(!local.Pending())
            {
                if(token.WaitHandle.WaitOne(50)) token.ThrowIfCancellationRequested();
                if(clock.ElapsedMilliseconds>=maximum || (desktopOpen!=null && !desktopOpen()))return false;
                if(upstream==null) continue;
                Socket active=upstream.Client;
                if(active==null || (active.Poll(0,SelectMode.SelectRead) && active.Available==0))
                    throw new EndOfStreamException();
            }
            return true;
        }

        // Only forward an X.224 connection request offering RDP TLS or NLA.
        // After the negotiation the RDP peers implement their own end-to-end security.
        internal static byte[] Negotiation(Stream stream, bool request)
        {
            if(stream.ReadByte()!=3) throw new InvalidDataException();
            byte[] header=Pairing.Read(stream,3);
            int length=header[1]*256+header[2];
            if(header[0]!=0 || length<19 || length>260) throw new InvalidDataException();
            byte[] data=new byte[length];
            data[0]=3;
            Buffer.BlockCopy(header,0,data,1,3);
            Buffer.BlockCopy(Pairing.Read(stream,length-4),0,data,4,length-4);
            if(data[4]!=length-5 || data[5]!=(request ? 0xE0 : 0xD0)) throw new InvalidDataException();
            if(!request && data[11]==3 && length==19) return data; // RDP_NEG_FAILURE
            int pos=length-8;
            if(request && length>=55 && data[length-36]==6 && data[length-34]==36 &&
                data[length-33]==0 && data[length-44]==1 && (data[length-43]&8)!=0) pos-=36;
            if(pos<11 || data[pos]!=(request?1:2) || data[pos+2]!=8 || data[pos+3]!=0 ||
                (data[pos+4]&0x0B)==0) throw new InvalidDataException();
            return data;
        }
        private void Handle(TcpClient peer)
        {
            string claimed=null,label=null;
            Timer revocation=null;
            int revoked=0;
            TcpClient target=null;
            string result=Ui.T("远程桌面连接已结束。");
            try
            {
                peer.NoDelay=true;
                peer.SendTimeout=peer.ReceiveTimeout=8000;
                Socket raw=peer.Client;
                using(var secure=new SslStream(peer.GetStream(),false))
                {
                    AccessRequest login;
                    using(var deadline=new Timer(_=>peer.Close(),null,12500,Timeout.Infinite))
                    {
                        if(!pairing.Accept(secure)) return;
                        secure.WriteByte((byte)Phase.Credentials4);
                        login=AccessRequest.ReadFrom(secure);
                    }
                    Account user;
                    Phase granted=users.Permit(login,pairing.Host,out user);
                    if(granted!=Phase.Ready){secure.WriteByte((byte)granted);return;}
                    Device device=devices==null?null:devices.Lookup(login.Ip);
                    WakePlan wake=planFor(login.Ip,user.Allowed[login.Ip]);
                    IPEndPoint desktop=wake.Desktop;
                    label=user.Name+"  ·  "+login.Ip;
                    lock(gate)
                    {
                        if(stopped) return;
                        // Different authorized destinations can run independently. Reserve
                        // each IP once, including during wake-up and RDP negotiation.
                        if(activeTargets.Count<MaxTargets && activeTargets.Add(login.Ip))claimed=login.Ip;
                    }
                    if(claimed==null) {secure.WriteByte((byte)Phase.Busy);return;}
                    DateTime started=users.UtcNow;
                    if(!users.Active(user,started)){secure.WriteByte((byte)Phase.Expired);return;}
                    Func<bool> active=()=>users.Active(user,started) && (devices==null || device==devices.Lookup(login.Ip));
                    revocation=new Timer(_=>{
                        if(active())return;
                        Interlocked.Exchange(ref revoked,1);
                        try {peer.Close();} catch(SocketException) {}
                    },null,500,500);
                    Func<bool> cancelled=()=>stopped || !active() || raw.Poll(0,SelectMode.SelectRead);
                    if(login.WakeOnly && user.Allowed[login.Ip]=="")
                    {
                        secure.WriteByte((byte)Phase.NoPermission);
                        result=WakePlan.Status(Phase.NoPermission);
                        return;
                    }
                    secure.WriteByte((byte)Phase.Authorized);
                    Phase status=wake.Run(device,login.WakeOnly,phase=>{
                        secure.WriteByte((byte)phase);
                        if(device!=null && device.Kind==DeviceKind.HyperV && user.Allowed[login.Ip]==Account.Managed)
                        {
                            string detail=phase==Phase.HostWaiting?Ui.T("已向 ")+device.Mac+Ui.T(" 发送唤醒包，等待 ")+device.Host+Ui.T(" 的 TCP 135 响应。"):
                                phase==Phase.VmStarting?Ui.T("正在通过 WMI 查询 Hyper-V 并按需启动虚拟机。"):WakePlan.Status(phase);
                            report(label+"  ·  "+detail);
                        }
                        else report(label+"  ·  "+WakePlan.Status(phase));
                    },cancelled,power);
                    if(cancelled()) {result=Ui.T("控制端已断开。");return;}
                    secure.WriteByte((byte)status);
                    if(status!=Phase.Ready || login.WakeOnly) {result=WakePlan.Status(status);return;}
                    report(label+"  ·  "+WakePlan.Status(status));
                    peer.ReceiveTimeout=130000;
                    byte[] request=Negotiation(secure,true);
                    if(!active())return;
                    // Let Windows choose the outbound interface, including a routed LAN or VPN.
                    target=Connect(desktop,IPAddress.Any);
                    lock(gate)
                    {
                        if(stopped) return;
                        outgoing.Add(target);
                    }
                    var to=target.GetStream();
                    to.Write(request,0,request.Length);
                    byte[] answer=Negotiation(to,false);
                    secure.Write(answer,0,answer.Length);
                    if(answer[11]==3) { result=Ui.T("目标电脑拒绝远程桌面安全协商。");return; }
                    peer.ReceiveTimeout=peer.SendTimeout=target.ReceiveTimeout=target.SendTimeout=0;
                    report(label+Ui.T("  ·  正在转发远程桌面，登录结果请查看 Windows 窗口。"));
                    Pump(secure,to,peer,target);
                }
            }
            catch(FormatException) {}
            catch(AuthenticationException) {}
            catch(CryptographicException) {}
            catch(InvalidDataException) { result=Ui.T("远程桌面安全协商未完成。"); }
            catch(SocketException) {result=Ui.T("连接中断，请检查网络和目标电脑的远程桌面服务。");}
            catch(IOException) {result=Ui.T("远程桌面连接已断开。");}
            catch(InvalidOperationException) {}
            finally
            {
                if(revocation!=null)revocation.Dispose();
                if(Volatile.Read(ref revoked)!=0)result=Ui.T("账号权限或时限发生变化，已断开连接。");
                peer.Close();
                if(target!=null) target.Close();
                lock(gate)
                {
                    peers.Remove(peer);
                    if(target!=null)outgoing.Remove(target);
                    if(claimed!=null)
                    {
                        activeTargets.Remove(claimed);
                        if(!stopped)report(label+"  ·  "+result);
                    }
                }
            }
        }

        public void Dispose()
        {
            lock(gate)
            {
                stopped=true;
                listener.Stop();
                foreach(var peer in peers) peer.Close();
                foreach(var target in outgoing)target.Close();
            }
        }
    }
}
