using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using System.Globalization;

namespace RdpDesk
{
    internal sealed class GatewayException : IOException
    {
        internal GatewayException(string reason):base(reason){}
    }

    // The only accepted identity is a dedicated, non-CA loopback server
    // certificate created by this application.
    internal static class GatewayIdentity
    {
        internal static string Settings {get{return Path.Combine(Environment.GetFolderPath(
            Environment.SpecialFolder.LocalApplicationData),"RdpDesk","gateway.thumbprint");}}
        private static string Id()
        {
            if(!File.Exists(Settings))return "";
            string value=File.ReadAllText(Settings).Trim();
            if(!System.Text.RegularExpressions.Regex.IsMatch(value,@"\A[0-9A-Fa-f]{40}\z"))throw new GatewayException(Ui.T("本机网关证书记录无效。"));
            return value;
        }
        private static X509Certificate2 Find(StoreName name,string id)
        {
            if(id=="")return null;
            using(var store=new X509Store(name,StoreLocation.CurrentUser))
            {
                store.Open(OpenFlags.ReadOnly);
                var found=store.Certificates.Find(X509FindType.FindByThumbprint,id,false);
                if(found.Count!=1)return null;
                return found[0];
            }
        }
        internal static bool Registered {get{return File.Exists(Settings);}}
        internal static X509Certificate2 Load()
        {
            var c=Find(StoreName.My,Id());
            if(c==null || !c.HasPrivateKey || !c.Verify() || !Matches(c))
            {
                if(c!=null)c.Dispose();
                throw new GatewayException(Ui.T("请先点击「网关证书」完成本机 HTTPS 配置，或检查证书有效期。"));
            }
            return c;
        }
        private static bool Matches(X509Certificate2 c)
        {
            var usage=c.Extensions["2.5.29.19"] as X509BasicConstraintsExtension;
            var names=c.Extensions["2.5.29.17"];
            var san=new SubjectAlternativeNameBuilder();
            san.AddIpAddress(IPAddress.Loopback);
            san.AddDnsName("localhost");
            return c.Subject=="CN=RdpDesk Local Gateway" && c.Subject==c.Issuer && usage!=null && !usage.CertificateAuthority &&
                names!=null && Convert.ToBase64String(san.Build().RawData)==Convert.ToBase64String(names.RawData);
        }
        internal static X509Certificate2 Create()
        {
            using(var rsa=new RSACng(2048))
            {
                var req=new CertificateRequest("CN=RdpDesk Local Gateway",rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
                var san=new SubjectAlternativeNameBuilder();
                san.AddIpAddress(IPAddress.Loopback);
                san.AddDnsName("localhost");
                req.CertificateExtensions.Add(san.Build());
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false,false,0,true));
                req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature|X509KeyUsageFlags.KeyEncipherment,true));
                req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection{new Oid("1.3.6.1.5.5.7.3.1")},true));
                using(var cert=req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),DateTimeOffset.UtcNow.AddYears(1)))
                {
                    var copy=new X509Certificate2(cert.Export(X509ContentType.Pfx,""),"",X509KeyStorageFlags.UserKeySet|X509KeyStorageFlags.Exportable);
                    if(!Matches(copy))throw new GatewayException(Ui.T("网关证书创建失败。"));
                    return copy;
                }
            }
        }
        internal static void Install()
        {
            if(Registered)throw new GatewayException(Ui.T("已登记本机网关证书。"));
            using(var temp=Create())
            using(var registered=new X509Certificate2(temp.Export(X509ContentType.Pfx,""),"",
                X509KeyStorageFlags.UserKeySet|X509KeyStorageFlags.PersistKeySet))
            using(var pub=new X509Certificate2(registered.RawData))
            using(var mine=new X509Store(StoreName.My,StoreLocation.CurrentUser))
            using(var root=new X509Store(StoreName.Root,StoreLocation.CurrentUser))
            {
                mine.Open(OpenFlags.ReadWrite);root.Open(OpenFlags.ReadWrite);
                Directory.CreateDirectory(Path.GetDirectoryName(Settings));
                using(var output=new StreamWriter(new FileStream(Settings,FileMode.CreateNew,FileAccess.Write,FileShare.None)))
                    output.Write(registered.Thumbprint);
                try {mine.Add(registered);root.Add(pub);}
                catch {Remove();throw;}
            }
        }
        internal static void Remove()
        {
            var id=Id();
            foreach(var name in new[]{StoreName.Root,StoreName.My})
            using(var c=Find(name,id))
            {
                if(c==null)continue;
                if(!Matches(c))throw new GatewayException(Ui.T("证书与本程序的网关记录不匹配，未移除。"));
                using(var store=new X509Store(name,StoreLocation.CurrentUser))
                {
                    store.Open(OpenFlags.ReadWrite);
                    store.Remove(c);
                }
            }
            File.Delete(Settings);
        }
    }

    // MS-TSGU, HTTP transport with PAA authentication, one TCP channel per tunnel.
    // The relay is already authorized for the exact destination. No dialing here.
    internal sealed class LocalGateway
    {
        private readonly X509Certificate2 identity;
        internal readonly string Target;
        internal readonly string Ticket;
        internal LocalGateway(X509Certificate2 identity,string address)
        {
            this.identity=identity;
            Target=AccessRequest.ParseIp(address);
            var random=new byte[32];
            using(var rng=RandomNumberGenerator.Create())rng.GetBytes(random);
            Ticket=BitConverter.ToString(random).Replace("-","");
        }
        private static void Require(bool ok)
        {
            if(!ok)throw new GatewayException(Ui.T("本机 RD 网关协商未通过。请检查网关证书、令牌和目标地址。"));
        }
        private static string Line(Stream s,int limit)
        {
            var b=new StringBuilder();
            while(b.Length<limit)
            {
                int c=s.ReadByte();
                if(c<0)throw new EndOfStreamException();
                if(c==13){Require(s.ReadByte()==10);return b.ToString();}
                Require(c==9 || (c>=32 && c<127));
                b.Append((char)c);
            }
            throw new GatewayException(Ui.T("本机网关请求太长。"));
        }
        private static string Field(Dictionary<string,string> headers,string key)
        {
            string value;
            return headers.TryGetValue(key,out value)?value:"";
        }
        private static Dictionary<string,string> Headers(Stream s,string method)
        {
            var start=Line(s,2048).Split(' ');
            Require(start.Length==3 && start[0]==method && start[2]=="HTTP/1.1" &&
                start[1].TrimEnd('/').Equals("/remoteDesktopGateway",StringComparison.OrdinalIgnoreCase));
            var h=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
            for(int remaining=16384;remaining>0;)
            {
                string line=Line(s,remaining);
                if(line=="")return h;
                int colon=line.IndexOf(':');
                Require(colon>0);
                string name=line.Substring(0,colon).Trim();
                Require(!h.ContainsKey(name));
                h[name]=line.Substring(colon+1).Trim();
                remaining-=line.Length+2;
            }
            throw new GatewayException(Ui.T("本机网关请求头太长。"));
        }
        private static void Send(Stream s,string message)
        {
            var bytes=Encoding.ASCII.GetBytes(message);
            s.Write(bytes,0,bytes.Length);
        }
        private SslStream Secure(TcpClient peer)
        {
            peer.NoDelay=true;
            peer.ReceiveTimeout=peer.SendTimeout=15000;
            var s=new SslStream(peer.GetStream(),false);
            try {s.AuthenticateAsServer(identity,false,SslProtocols.Tls12,false);return s;}
            catch(AuthenticationException){s.Dispose();throw new GatewayException(Ui.T("Windows 未接受本机网关证书。请检查当前用户的证书信任和有效期。"));}
            catch {s.Dispose();throw;}
        }
        private static void Upgrade(Stream s,Dictionary<string,string> h)
        {
            string key=Field(h,"Sec-WebSocket-Key");
            Require(key.Length==24 && Field(h,"Sec-WebSocket-Version")=="13");
            string accept;
            // RFC 6455 section 4.2.2, required WebSocket upgrade response.
            using(var sha=SHA1.Create())
                accept=Convert.ToBase64String(sha.ComputeHash(Encoding.ASCII.GetBytes(key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
            var protocol=Field(h,"Sec-WebSocket-Protocol");
            string selected="";
            foreach(var p in protocol.Split(','))if(p.Trim()=="binary")selected="Sec-WebSocket-Protocol: binary\r\n";
            Send(s,"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: "+accept+"\r\n"+selected+"\r\n");
        }
        private sealed class Wire
        {
            internal Stream In,Out;
            internal bool WebSocket;
            private byte[] data=new byte[0];
            private int pos;
            private bool fragmented;
            private readonly object gate=new object();
            private void Write(byte[] bytes,int opcode)
            {
                lock(gate)
                {
                    if(WebSocket)
                    {
                        Require(bytes.Length<=65535);
                        var h=bytes.Length<126?new byte[]{(byte)(128|opcode),(byte)bytes.Length}:
                            new byte[]{(byte)(128|opcode),126,(byte)(bytes.Length>>8),(byte)bytes.Length};
                        Out.Write(h,0,h.Length);
                    }
                    Out.Write(bytes,0,bytes.Length);
                }
            }
            private byte[] Next()
            {
                if(!WebSocket)
                {
                    int size;
                    Require(int.TryParse(Line(In,80).Split(';')[0],NumberStyles.HexNumber,CultureInfo.InvariantCulture,out size)
                        && size>=0 && size<=1048576);
                    if(size==0)throw new EndOfStreamException();
                    var chunk=Pairing.Read(In,size);
                    Require(Line(In,2)=="");
                    return chunk;
                }
                while(true)
                {
                    var h=Pairing.Read(In,2);
                    Require((h[1]&128)!=0 && (h[0]&112)==0);
                    int op=h[0]&15;
                    bool fin=(h[0]&128)!=0;
                    int n=h[1]&127;
                    if(n>=126)
                    {
                        var size=Pairing.Read(In,n==126?2:8);
                        n=0;
                        foreach(byte part in size){n=n*256+part;Require(n<=1048576);}
                    }
                    if(op>=8)Require(n<=125 && fin);
                    var mask=Pairing.Read(In,4);
                    var body=Pairing.Read(In,n);
                    for(int i=0;i<n;i++)body[i]^=mask[i%4];
                    if(op==8)throw new EndOfStreamException();
                    if(op==9){Write(body,10);continue;}
                    if(op==10)continue;
                    Require(op==(fragmented?0:2));
                    fragmented=!fin;
                    return body;
                }
            }
            private byte[] Read(int n)
            {
                byte[] b=new byte[n];
                int offset=0;
                while(offset<n)
                {
                    if(pos==data.Length){data=Next();pos=0;continue;}
                    int count=Math.Min(n-offset,data.Length-pos);
                    Buffer.BlockCopy(data,pos,b,offset,count);
                    pos+=count;offset+=count;
                }
                return b;
            }
            internal byte[] Packet(out ushort kind)
            {
                byte[] header=Read(8);
                kind=BitConverter.ToUInt16(header,0);
                int len=BitConverter.ToInt32(header,4);
                Require(len>=8 && len<=65545);
                return Read(len-8);
            }
            internal byte[] Expect(int expected)
            {
                ushort kind;
                var body=Packet(out kind);
                Require(kind==expected);
                return body;
            }
            internal void Reply(ushort type,Action<BinaryWriter> fields)
            {
                using(var b=new MemoryStream())
                using(var w=new BinaryWriter(b))
                {
                    w.Write(type);w.Write((ushort)0);w.Write(0);
                    fields(w);
                    b.Position=4;w.Write((int)b.Length);
                    Write(b.ToArray(),2);
                }
            }
        }
        private static string Wide(byte[] data,int pos)
        {
            Require(pos+2<=data.Length);
            int size=BitConverter.ToUInt16(data,pos);
            Require(size>0 && size%2==0 && pos+2+size==data.Length);
            string text=Encoding.Unicode.GetString(data,pos+2,size);
            if(text.EndsWith("\0",StringComparison.Ordinal))text=text.Substring(0,text.Length-1);
            Require(text.IndexOf('\0')<0);
            return text;
        }
        private void Authorize(Wire wire)
        {
            var hello=wire.Expect(1);
            Require(hello.Length>=6 && (BitConverter.ToUInt16(hello,4)&2)!=0);
            wire.Reply(2,w=>{w.Write(0);w.Write(hello,0,2);w.Write((ushort)0);w.Write((ushort)2);});
            var tunnel=wire.Expect(4);
            Require(tunnel.Length>=10 && BitConverter.ToUInt16(tunnel,4)==1 && Wide(tunnel,8)==Ticket);
            wire.Reply(5,w=>{w.Write((ushort)0);w.Write(0);w.Write((ushort)3);w.Write((ushort)0);w.Write(1);w.Write(2);});
            var machine=wire.Expect(6);
            // MS-TSGU HTTP_TUNNEL_AUTH_PACKET: the 16-bit field mask must
            // precede the counted UTF-16 client name. No SoH was negotiated.
            Require(machine.Length>=6 && BitConverter.ToUInt16(machine,0)==0 && Wide(machine,2).Length>0);
            wire.Reply(7,w=>{w.Write(0);w.Write((ushort)3);w.Write((ushort)0);w.Write(0x80000000U);w.Write(0);});
            var channel=wire.Expect(8);
            Require(channel.Length>=8 && channel[0]==1 && channel[1]==0 && BitConverter.ToUInt16(channel,2)==3389 &&
                BitConverter.ToUInt16(channel,4)==3 && Wide(channel,6)==Target);
            wire.Reply(9,w=>{w.Write(0);w.Write((ushort)1);w.Write((ushort)0);w.Write(1);});
        }
        private static void Receive(Wire wire,Stream relay)
        {
            while(true)
            {
                ushort op;
                var payload=wire.Packet(out op);
                if(op==13)continue;
                if(op==16){wire.Reply(17,w=>w.Write(0));return;}
                Require(op==10 && payload.Length>=2 && BitConverter.ToUInt16(payload,0)==payload.Length-2);
                relay.Write(payload,2,payload.Length-2);
            }
        }
        private static void Transmit(Wire wire,Stream relay)
        {
            var buffer=new byte[4086];
            int n;
            while((n=relay.Read(buffer,0,buffer.Length))>0)
                wire.Reply(10,w=>{w.Write((ushort)n);w.Write(buffer,0,n);});
        }
        internal void Forward(TcpListener listener,TcpClient client,TcpClient upstream,Stream relay,
            CancellationToken token,Action started,bool reconnect)
        {
            TcpClient other=null;
            SslStream incoming=null;
            using(token.Register(client.Close))
            using(var outgoing=Secure(client))
            {
                try
                {
                    var header=Headers(outgoing,"RDG_OUT_DATA");
                    var wire=new Wire{In=outgoing,Out=outgoing};
                    if(Field(header,"Upgrade").Equals("websocket",StringComparison.OrdinalIgnoreCase))
                    {
                        Upgrade(outgoing,header);
                        wire.WebSocket=true;
                    }
                    else
                    {
                        Guid id;
                        Require(Guid.TryParse(Field(header,"RDG-Connection-Id"),out id) && id!=Guid.Empty);
                        Send(outgoing,"HTTP/1.1 200 OK\r\n\r\n");
                        var seed=new byte[10];
                        using(var rng=RandomNumberGenerator.Create())rng.GetBytes(seed);
                        outgoing.Write(seed,0,seed.Length);
                        var timer=System.Diagnostics.Stopwatch.StartNew();
                        while(!listener.Pending())
                        {
                            token.ThrowIfCancellationRequested();
                            if(timer.ElapsedMilliseconds>=15000)throw new GatewayException(Ui.T("本机 RD 网关等待第二条 HTTPS 通道超时。"));
                            Thread.Sleep(30);
                        }
                        other=listener.AcceptTcpClient();
                        using(token.Register(other.Close))
                        {
                            incoming=Secure(other);
                            Guid second;
                            var first=Headers(incoming,"RDG_IN_DATA");
                            Require(Guid.TryParse(Field(first,"RDG-Connection-Id"),out second) && id==second);
                            if(!Field(first,"Transfer-Encoding").Equals("chunked",StringComparison.OrdinalIgnoreCase))
                            {
                                Require(Field(first,"Content-Length")=="0" || Field(first,"Content-Length")=="");
                                Send(incoming,"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                                var next=Headers(incoming,"RDG_IN_DATA");
                                Require(Field(next,"Transfer-Encoding").Equals("chunked",StringComparison.OrdinalIgnoreCase) &&
                                    Guid.TryParse(Field(next,"RDG-Connection-Id"),out second) && id==second);
                            }
                            wire.In=incoming;
                        }
                    }
                    if(!reconnect)listener.Stop();
                    using(token.Register(()=>{if(other!=null)other.Close();}))
                    {
                        Authorize(wire);
                        token.ThrowIfCancellationRequested();
                        client.ReceiveTimeout=client.SendTimeout=0;
                        if(other!=null)other.ReceiveTimeout=other.SendTimeout=0;
                        started();
                        // Blocking gateway reads last for the lifetime of a desktop.
                        var a=Task.Factory.StartNew(()=>Receive(wire,relay),CancellationToken.None,TaskCreationOptions.LongRunning,TaskScheduler.Default);
                        var b=Task.Factory.StartNew(()=>Transmit(wire,relay),CancellationToken.None,TaskCreationOptions.LongRunning,TaskScheduler.Default);
                        var first=Task.WaitAny(a,b);
                        client.Close();
                        if(other!=null)other.Close();
                        upstream.Close();
                        try {Task.WaitAll(new[]{a,b},2500);}catch(AggregateException){}
                        if(first==0 && a.IsFaulted && a.Exception.GetBaseException() is GatewayException)
                            throw a.Exception.GetBaseException();
                    }
                }
                finally
                {
                    if(other!=null)other.Close();
                    if(incoming!=null)incoming.Dispose();
                }
            }
        }
    }
}
