using System.Collections.Generic;
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using RdpDesk;
using System.Text;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Xml.Linq;
using System.Linq;

class Checks
{
    static Users users;
    static DateTime now=DateTime.UtcNow;
    static readonly string secret=Guid.NewGuid().ToString("N");
    static AccessRequest Request() { return new AccessRequest("operator",secret,"192.168.1.56"); }
    static void Assert(bool test,string label) { if(!test) throw new Exception(label); }
    static void Preview(Window w,string file,bool close=true)
    {
        w.WindowStartupLocation=WindowStartupLocation.Manual;
        w.Left=-15000;
        w.Top=-15000;
        w.ShowActivated=false;
        w.ShowInTaskbar=false;
        w.Show();
        w.UpdateLayout();
        var element=(FrameworkElement)w.Content;
        var bmp=new RenderTargetBitmap((int)Math.Ceiling(element.ActualWidth),(int)Math.Ceiling(element.ActualHeight),96,96,PixelFormats.Pbgra32);
        bmp.Render(element);
        var encoder=new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bmp));
        using(var f=File.Create("..\\"+file+".png")) encoder.Save(f);
        if(close)w.Close();
    }
    static bool Same(byte[] a,byte[] b)
    {
        return System.Collections.StructuralComparisons.StructuralEqualityComparer.Equals(a,b);
    }
    static readonly byte[] Client={3,0,0,19,14,224,0,0,0,0,0,1,0,8,0,11,0,0,0};
    static readonly byte[] Server={3,0,0,19,14,208,0,0,18,52,0,2,0,8,0,2,0,0,0};
    static Task SimulateMap(TcpListener gateway,IPEndPoint destination)
    {
        return Task.Run(()=>{
            using(var outside=gateway.AcceptTcpClient())
            using(var inside=RdpSession.Connect(destination,IPAddress.Loopback))
                RdpSession.Pump(outside.GetStream(),inside.GetStream(),outside,inside);
        });
    }
    static void EndToEnd(Pairing serverPair,Pairing pair,bool cold,int ext)
    {
        var ip=IPAddress.Loopback;
        var dest=new TcpListener(ip,0);
        dest.Start();
        var desktop=(IPEndPoint)dest.LocalEndpoint;
        if(cold) dest.Stop();
        var gateway=new TcpListener(ip,ext);
        gateway.Start();
        var ports=(IPEndPoint)gateway.LocalEndpoint;
        bool awakened=false;
        try
        {
            using(var udp=new UdpClient(new IPEndPoint(ip,0)))
            using(var server=new RdpSession(serverPair,null,s=>{},new IPEndPoint(ip,0),users,(targetIp,registeredMac)=>
                 new WakePlan(ip,desktop,(IPEndPoint)udp.Client.LocalEndPoint,8000,110,240,registeredMac)))
            using(var ready=new ManualResetEventSlim())
            using(var finished=new ManualResetEventSlim())
            {
                var bridge=SimulateMap(gateway,server.Endpoint);
                int port=0;
                var task=Task.Run(()=>RdpSession.Control(pair,Request(),ports,IPAddress.Any,phase=>{
                    if(phase==Phase.Waking) awakened=true;
                },CancellationToken.None,p=>{port=p;ready.Set();},()=>{},null,()=>!finished.IsSet));
                if(cold)
                {
                    IPEndPoint from=null;
                    udp.Client.ReceiveTimeout=25000;
                    var expected="FF-FF-FF-FF-FF-FF";
                    for(int i=0;i<16;i++) expected+="-02-11-22-33-44-56";
                    Assert(BitConverter.ToString(udp.Receive(ref from))==expected,"invalid wake");
                    Assert(!ready.IsSet,"early launch");
                    dest=new TcpListener(desktop);
                    dest.Start();
                }
                if(!ready.Wait(25000))
                {
                    if(task.IsCompleted) task.GetAwaiter().GetResult();
                    throw new Exception("no MSTSC callback");
                }
                Assert(awakened==cold && udp.Available==0,"incorrect wake status");
                Assert(dest.Pending(),"readiness probe missing");
                using(var probe=dest.AcceptTcpClient()) {}
                using(var rdp=RdpSession.Connect(new IPEndPoint(ip,port),ip))
                {
                    var left=rdp.GetStream();
                    left.Write(Client,0,Client.Length);
                    Assert(dest.Server.Poll(4000000,SelectMode.SelectRead),"target missing");
                    using(var target=dest.AcceptTcpClient())
                    {
                        target.ReceiveTimeout=6000;
                        var right=target.GetStream();
                        Assert(Same(Pairing.Read(right,Client.Length),Client),"RDP request");
                        right.Write(Server,0,Server.Length);
                        Assert(Same(Pairing.Read(left,Server.Length),Server),"RDP response");
                        var payload=new byte[163839];
                        new Random(20).NextBytes(payload);
                        var a=Task.Run(()=>Pairing.Read(left,payload.Length));
                        var b=Task.Run(()=>Pairing.Read(right,payload.Length));
                        left.Write(payload,0,payload.Length);
                        right.Write(payload,0,payload.Length);
                        Assert(Same(a.Result,payload) && Same(b.Result,payload),"data mismatch");
                        if(cold)
                        {
                            now=now.AddMinutes(31);
                            Assert(target.Client.Poll(4000000,SelectMode.SelectRead),"expired connection still active");
                            try {Assert(right.ReadByte()==-1,"data forwarded after expiration");}
                            catch(IOException) {}
                            now=now.AddMinutes(-31);
                            Console.WriteLine("PASS: session limit closes active RDP stream");
                        }
                    }
                }
                finished.Set();
                Assert(Task.WaitAll(new[]{bridge,task},8500),"relay shutdown");
                Console.WriteLine("PASS: TLS + paired controller through simulated TCP "+ports.Port+" -> "+server.Endpoint.Port+", wake="+cold+", RDP negotiation and bidirectional data.");
            }
        }
        finally {gateway.Stop();dest.Stop();}
    }
    // Simulate an RDP client that restarts negotiation after a short first
    // conversation. It must reuse its original destination without relaunching.
    static void ActiveRows(Desk control)
    {
        var w=control.Window;
        var go=(Button)w.FindName("Go");
        var target=(TextBox)w.FindName("Target");
        var list=(StackPanel)w.FindName("ActiveList");
        var one=control.AddJob("192.168.1.56",false);
        one.End.Content="断开";
        one.Show("正在转发远程桌面",true);
        var two=control.AddJob("192.168.1.68",false);
        two.Show("等待远程桌面  4 / 120 秒");
        target.Text="192.168.1.60";
        Assert(go.IsEnabled && target.IsEnabled && list.Children.Count==2 &&
            !((Button)w.FindName("Reset")).IsEnabled,"second target blocked or pairing editable");
        target.Text=one.Ip;
        go.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Assert(list.Children.Count==2 && ((TextBlock)w.FindName("Status")).Text.Contains("活动连接"),"local duplicate target");
        target.Text="192.168.1.60";
        ((TextBlock)w.FindName("Status")).Text="输入下一台电脑的 IP，点击「连接远程桌面」。";
        Preview(w,"Concurrent",false);
        one.End.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Assert(one.Cancel.IsCancellationRequested && !two.Cancel.IsCancellationRequested,"wrong row cancelled");
        control.RemoveJob(one);
        Assert(list.Children.Count==1 && go.IsEnabled && two.End.IsEnabled,"other row lost");
        two.Stop();
        control.RemoveJob(two);
        Assert(((Border)w.FindName("ActivePanel")).Visibility==Visibility.Collapsed &&
            ((Button)w.FindName("Reset")).IsEnabled,"last row did not release controller");
        w.Close();
        Console.WriteLine("PASS: multiple UI rows, editable next target, duplicate IP guard, independent disconnect and cleanup.");
    }
    sealed class TestDesktop : IDisposable
    {
        public readonly TcpListener Listener=new TcpListener(IPAddress.Loopback,0);
        public readonly string Address;
        public readonly LocalGateway Gateway;
        readonly X509Certificate2 identity;
        readonly CancellationTokenSource cancel=new CancellationTokenSource();
        readonly ManualResetEventSlim ready=new ManualResetEventSlim();
        TcpClient local,remote;
        SslStream tls;
        Task work;
        public int Port;
        public TestDesktop(string address,X509Certificate2 cert)
        {
            Address=address;
            identity=cert;
            Gateway=new LocalGateway(cert,address);
            Listener.Start();
        }
        public void Start(Pairing client,IPEndPoint ep)
        {
            var req=new AccessRequest("operator",secret,Address);
            work=Task.Factory.StartNew(()=>RdpSession.Control(client,req,ep,IPAddress.Loopback,null,cancel.Token,
                p=>{Port=p;ready.Set();},()=>{},null,()=>true,false,Gateway),CancellationToken.None,
                TaskCreationOptions.LongRunning,TaskScheduler.Default);
        }
        public void Negotiate()
        {
            if(!ready.Wait(28000))
            {
                if(work.IsCompleted)work.GetAwaiter().GetResult();
                throw new Exception("no launch for "+Address);
            }
            Assert(Listener.Pending(),"missing probe "+Address);
            using(var probe=Listener.AcceptTcpClient()){}
            local=RdpSession.Connect(new IPEndPoint(IPAddress.Loopback,Port),IPAddress.Loopback);
            tls=ClientTls(local,identity);
            WebText(tls,"RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\nHost: 127.0.0.1:"+Port+
                "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
            Assert(Header(tls).Contains("101 Switching"),"upgrade "+Address);
            OpenRdg(tls,tls,true,Gateway,"ws");
            Response(tls,true,9);
            Send(Client);
            Assert(Listener.Server.Poll(6500000,SelectMode.SelectRead),"missing target "+Address);
            remote=Listener.AcceptTcpClient();
            remote.ReceiveTimeout=6000;
            Assert(Same(Pairing.Read(remote.GetStream(),Client.Length),Client),"wrong desktop");
            remote.GetStream().Write(Server,0,Server.Length);
            Assert(Same(Response(tls,true,10).Skip(2).ToArray(),Server),"wrong negotiation response");
        }
        public void Send(byte[] data)
        {
            SendRdg(tls,true,10,BitConverter.GetBytes((ushort)data.Length).Concat(data).ToArray());
        }
        public void Exchange(int sequence)
        {
            var data=Encoding.ASCII.GetBytes(Address+"-"+sequence);
            Send(data);
            Assert(Same(Pairing.Read(remote.GetStream(),data.Length),data),"crossed upload");
            Array.Reverse(data);
            remote.GetStream().Write(data,0,data.Length);
            Assert(Same(Response(tls,true,10).Skip(2).ToArray(),data),"crossed download");
        }
        public void End(bool request)
        {
            if(request)cancel.Cancel();
            Assert(work.Wait(8500),"session still running "+Address);
            Assert(remote.Client.Poll(3500000,SelectMode.SelectRead),"desktop not released "+Address);
            try {Assert(remote.GetStream().ReadByte()==-1,"data after disconnect");}catch(IOException){}
        }
        public void Dispose()
        {
            cancel.Cancel();
            if(local!=null)local.Close();
            if(remote!=null)remote.Close();
            Listener.Stop();
            if(work!=null)try{work.Wait(4000);}catch(AggregateException){}
            cancel.Dispose();
            ready.Dispose();
        }
    }
    static void ConcurrentDesktops(string file,Pairing pair,Pairing client)
    {
        var ip=IPAddress.Loopback;
        var db=new Users(file,()=>now);
        using(var identity=GatewayIdentity.Create())
        {
            var targets=Enumerable.Range(0,RdpSession.MaxTargets+1).Select(n=>new TestDesktop(new[]{"10.75.3.","172.26.5.","192.168.42."}[n%3]+(50+n),identity)).ToArray();
            db.Save(null,"operator",secret,true,30,now.AddDays(1),string.Join("\n",targets.Select(t=>t.Address)));
            try
            {
                using(var server=new RdpSession(pair,ip,msg=>{},new IPEndPoint(ip,0),db,(address,rule)=>
                    new WakePlan(ip,(IPEndPoint)targets.Single(t=>t.Address==address).Listener.LocalEndpoint,rule)))
                {
                    var group=targets.Take(RdpSession.MaxTargets).ToArray();
                    var extra=targets.Last();
                    Action<string,Phase> rejected=(address,phase)=>{
                        try
                        {
                            using(var c=RdpSession.Connect(server.Endpoint,ip))
                            using(var stream=client.Login(c,null,CancellationToken.None,new AccessRequest("operator",secret,address)))
                                throw new Exception("unexpected concurrent authorization");
                        }
                        catch(PreparationException e){Assert(e.Result==phase,"unexpected phase "+e.Result);}
                    };
                    group[0].Start(client,server.Endpoint);
                    group[0].Negotiate();
                    rejected(group[0].Address,Phase.Busy);
                    rejected("192.168.1.95",Phase.Forbidden);
                    foreach(var t in group.Skip(1))t.Start(client,server.Endpoint);
                    foreach(var t in group.Skip(1))t.Negotiate();
                    Assert(server.ActiveCount==group.Length && group.Select(t=>t.Port).Distinct().Count()==group.Length &&
                        group.Select(t=>t.Gateway.Ticket).Distinct().Count()==group.Length,"not independent gateways");
                    rejected(extra.Address,Phase.Busy);
                    foreach(var t in group)t.Exchange(1);
                    group[0].End(true);
                    Assert(SpinWait.SpinUntil(()=>server.ActiveCount==group.Length-1,4000),"target slot not freed");
                    foreach(var t in group.Skip(1))t.Exchange(2);
                    extra.Start(client,server.Endpoint);
                    extra.Negotiate();
                    foreach(var t in targets.Skip(1))t.Exchange(3);
                    server.Dispose();
                    foreach(var t in targets.Skip(1))t.End(false);
                    Assert(SpinWait.SpinUntil(()=>server.ActiveCount==0,5000),"stop left active sessions");
                }
            }
            finally {foreach(var t in targets)t.Dispose();}
        }
        Console.WriteLine("PASS: five simultaneous RD Gateways for three private subnets through one TLS relay, independent ports, tickets and duplex data, duplicate, unauthorized and capacity checks, one cancel, replacement and full shutdown.");
    }
    static void RetryOnSamePort(Pairing serverPair,Pairing clientPair)
    {
        var ip=IPAddress.Loopback;
        var dest=new TcpListener(ip,0);
        dest.Start();
        var desktop=(IPEndPoint)dest.LocalEndpoint;
        try
        {
            using(var udp=new UdpClient(new IPEndPoint(ip,0)))
            using(var server=new RdpSession(serverPair,null,s=>{},new IPEndPoint(ip,0),users,(targetIp,registeredMac)=>
                new WakePlan(ip,desktop,(IPEndPoint)udp.Client.LocalEndPoint,3000,100,200,registeredMac)))
            using(var ready=new ManualResetEventSlim())
            using(var cancel=new CancellationTokenSource())
            using(var waiting=new AutoResetEvent(false))
            using(var closed=new ManualResetEventSlim())
            {
                int launches=0, starts=0, checks=0, port=0;
                var task=Task.Run(()=>RdpSession.Control(clientPair,Request(),server.Endpoint,ip,phase=>{
                    if(phase==Phase.Checking) Interlocked.Increment(ref checks);
                },cancel.Token,p=>{port=p;Interlocked.Increment(ref launches);ready.Set();},
                ()=>Interlocked.Increment(ref starts),()=>waiting.Set(),()=>!closed.IsSet,true));
                try
                {
                    Assert(ready.Wait(24000),"no client launch");
                    for(int attempt=0;attempt<3;attempt++)
                    {
                        if(attempt!=0)
                        {
                            Assert(waiting.WaitOne(7000),"retry listener not available");
                            if(attempt==1)
                            {
                                // Login recovery in Windows took over five seconds in the field.
                                Assert(!task.Wait(6200),"controller closed while user was entering credentials");
                                Assert(!dest.Pending() && checks==1 && udp.Available==0,"unexpected work while waiting");
                            }
                        }
                        using(var local=RdpSession.Connect(new IPEndPoint(ip,port),ip))
                        {
                            Stream outgoing=local.GetStream();
                            outgoing.Write(Client,0,Client.Length);
                            Assert(dest.Server.Poll(24000000,SelectMode.SelectRead),"no new readiness check");
                            using(var probe=dest.AcceptTcpClient()) { }
                            Assert(dest.Server.Poll(24000000,SelectMode.SelectRead),"no forwarded request");
                            using(var target=dest.AcceptTcpClient())
                            {
                                target.ReceiveTimeout=3000;
                                var remote=target.GetStream();
                                Assert(Same(Pairing.Read(remote,Client.Length),Client),"bad retry negotiation");
                                remote.Write(Server,0,Server.Length);
                                Assert(Same(Pairing.Read(outgoing,Server.Length),Server),"bad retry answer");
                                if(attempt==0)target.Close();
                                else if(attempt==1)local.Close();
                                else
                                {
                                    byte[] test=new byte[8193];
                                    new Random(16).NextBytes(test);
                                    outgoing.Write(test,0,test.Length);
                                    Assert(Same(Pairing.Read(remote,test.Length),test),"upstream lost on retry");
                                    remote.Write(test,0,test.Length);
                                    Assert(Same(Pairing.Read(outgoing,test.Length),test),"downstream lost on retry");
                                }
                            }
                        }
                    }
                    Assert(launches==1 && starts==3 && checks==3 && udp.Available==0,"invalid retry sequence");
                    Assert(waiting.WaitOne(7000),"no wait after third channel");
                    closed.Set();
                    Assert(task.Wait(3000),"port retained after MSTSC exit");
                    Assert(!dest.Pending(),"unexpected relay request after exit");
                }
                finally
                {
                    cancel.Cancel();
                    try {task.Wait(4200);}
                    catch(AggregateException ex) {ex.Handle(err=>err is OperationCanceledException || err is IOException || err is ObjectDisposedException);}
                }
                Assert(task.IsCompleted,"controller did not exit on cancel");
                Assert(!dest.Pending(),"unexpected automatic connection");
                Console.WriteLine("PASS: 6.2s credential retry, remote and local closure, three authenticated RDP channels on the original port, one launch, process exit cleanup.");
            }
        }
        finally {dest.Stop();}
    }

    static void Authentication(Pairing server,Pairing client)
    {
        var ip=IPAddress.Loopback;
        var local=new IPEndPoint(ip,0);
        var host=Pairing.Create(client.Host);
        var wrongKey=Pairing.Parse(client.Code.Replace(client.Code.Split('|')[2],host.Code.Split('|')[2]));
        using(var sink=new UdpClient(local))
        using(var relay=new RdpSession(server,ip,s=>{},local,users,(targetIp,registeredMac)=>
             new WakePlan(ip,new IPEndPoint(ip,1),(IPEndPoint)sink.Client.LocalEndPoint,700,100,120,registeredMac)))
        {
            client.CheckRelay(relay.Endpoint,ip);
            Assert(sink.Available==0,"check should not wake target");
            bool pinMismatch=false;
            try {Pairing.Parse(host.Code).CheckRelay(relay.Endpoint,ip);}
            catch(System.Security.Authentication.AuthenticationException) {pinMismatch=true;}
            catch(IOException) {pinMismatch=true;}
            Assert(pinMismatch && sink.Available==0,"incorrect relay identity accepted");
            Console.WriteLine("PASS: endpoint check verifies certificate, no login or wake.");
            foreach(var bad in new[]{wrongKey,Pairing.Parse(host.Code)})
            {
                bool failed=false;
                try
                {
                    using(var c=RdpSession.Connect(relay.Endpoint,ip))
                    using(var stream=bad.Login(c,null,CancellationToken.None,Request())) {}
                }
                catch(System.Security.Authentication.AuthenticationException){failed=true;}
                catch(IOException){failed=true;}
                catch(SocketException){failed=true;}
                Assert(failed && sink.Available==0,"unpaired access");
            }
            foreach(var item in new[]{
                new {req=new AccessRequest("office",secret,"192.168.1.68"),phase=Phase.Denied},
                new {req=new AccessRequest("operator","test-not-real","192.168.1.56"),phase=Phase.Denied},
                new {req=new AccessRequest("operator",secret,"192.168.1.57"),phase=Phase.Forbidden},

                new {req=new AccessRequest("operator",secret,"192.168.1.68"),phase=Phase.Offline}
            })
            {
                bool correct=false;
                try
                {
                    using(var c=RdpSession.Connect(relay.Endpoint,ip))
                    using(var s=client.Login(c,null,CancellationToken.None,item.req)) {}
                }
                catch(PreparationException e) {correct=e.Result==item.phase;}
                Assert(correct && sink.Available==0,"access control "+item.phase);
            }
            Console.WriteLine("PASS: disabled account, password, target IP and MAC policy, IP-only access without wake.");
            bool timeout=false;
            try
            {
                using(var c=RdpSession.Connect(relay.Endpoint,ip))
                using(var stream=client.Login(c,null,CancellationToken.None,Request())){}
            }
            catch(PreparationException e){timeout=e.Result==Phase.TimedOut;}
            Assert(timeout && sink.Available==102,"timeout");
            Console.WriteLine("PASS: wrong pairing, pin mismatch, service timeout.");
        }
    }
    static void VirtualFixtures(Device vm)
    {
        int calls=0;
        Func<uint> start=()=>{calls++;return 4096;};
        Assert(VirtualPower.EnsureHyperV(()=>2,start,()=>false,()=>{})==Phase.Powered && calls==0,"running Hyper-V guest restarted");
        Assert(VirtualPower.EnsureHyperV(()=>3,start,()=>true,()=>{})==Phase.Stopped && calls==0,"cancelled Hyper-V power");
        Assert(VirtualPower.EnsureHyperV(()=>32774,start,()=>false,()=>{})==Phase.StartFailed && calls==0,"stopping guest touched");
        int state=3;
        Assert(VirtualPower.EnsureHyperV(()=>state,start,()=>false,()=>state=state==3?32770:2)==Phase.Powered && calls==1,"Hyper-V transition");
        Assert(VirtualPower.EnsureHyperV(()=>3,()=>5,()=>false,()=>{})==Phase.StartFailed,"Hyper-V refusal");
        foreach(string scenario in new[]{"running","off","suspended","missing","duplicate","error","cancel","denied"})
        {
            int starts=0,logout=0;
            bool on=scenario=="running";
            var api=new Esxi(vm,(method,body)=>{
                var request=XElement.Parse("<test>"+body+"</test>");
                string data="";
                switch(method)
                {
                    case "RetrieveServiceContent":
                        data="<returnval><sessionManager>sm</sessionManager><searchIndex>si</searchIndex><propertyCollector>pc</propertyCollector></returnval>";
                        break;
                    case "Login":
                        Assert(request.Element("password").Value==vm.Secret && request.Element("userName").Value==vm.User,"SOAP XML encoding");
                        if(scenario=="denied")return XDocument.Parse("<Fault><detail><InvalidLoginFault/></detail></Fault>");
                        break;
                    case "FindAllByUuid":
                        Assert(request.Element("uuid").Value==vm.Id && request.Element("instanceUuid").Value=="false","wrong UUID scheme");
                        if(scenario!="missing")data="<returnval type=\"VirtualMachine\">vm-43</returnval>";
                        if(scenario=="duplicate")data+=data;
                        break;
                    case "RetrievePropertiesEx":
                        string property=request.Descendants("pathSet").Single().Value;
                        var obj=request.Descendants("obj").Single();
                        string value;
                        if(property=="info.state")
                        {
                            Assert(obj.Value=="task-10","wrong task");
                            on=scenario!="error";
                            value=on?"success":"error";
                        }
                        else
                        {
                            Assert(property=="runtime.powerState" && obj.Value=="vm-43","wrong VM property");
                            value=on?"poweredOn":scenario=="suspended"?"suspended":"poweredOff";
                        }
                        data="<returnval><objects><propSet><name>"+property+"</name><val>"+value+"</val></propSet></objects></returnval>";
                        break;
                    case "PowerOnVM_Task":
                        Assert(request.Element("_this").Value=="vm-43","wrong entity");
                        data="<returnval type=\"Task\">task-10</returnval>";
                        starts++;break;
                    case "Logout":logout++;break;
                    default:throw new Exception("unexpected SOAP method "+method);
                }
                return XDocument.Parse("<Envelope><Body><"+method+"Response xmlns=\"urn:vim25\">"+data+"</"+method+"Response></Body></Envelope>");
            });
            Phase result;
            int cancelChecks=0;
            try {result=api.Power(()=>scenario=="cancel" && ++cancelChecks>=4);}
            catch(UnauthorizedAccessException){result=Phase.HostDenied;}
            Phase expected=scenario=="missing" || scenario=="duplicate"?Phase.VmMissing:scenario=="error"?Phase.StartFailed:
                scenario=="denied"?Phase.HostDenied:scenario=="cancel"?Phase.Stopped:Phase.Powered;
            Assert(result==expected && starts==(scenario=="off" || scenario=="suspended" || scenario=="error"?1:0) &&
                logout==(scenario=="denied"?0:1),"vSphere "+scenario);
        }
        Console.WriteLine("PASS: Hyper-V state transitions and vSphere SOAP simulation, identity, login, logout, no duplicate start, cancellation and task failure.");
    }
    static Devices Registry(string path,IPAddress relay)
    {
        var devices=new Devices(path);
        const string id="12345678-abcd-1234-9876-abcdef012345";
        var hv=new Device("192.168.1.60",DeviceKind.HyperV,"",id,"","","","");
        var host=new Device("192.168.1.61",DeviceKind.EsxiHost,"","","","","02:11:22:33:44:60","");
        var vm=new Device("192.168.1.62",DeviceKind.EsxiVm,host.Ip,id,"vm-power",secret+"<&>","",new string('A',64));
        devices.Change(null,hv);devices.Change(null,host);devices.Change(null,vm);
        devices.Change(null,new Device("192.168.1.68",DeviceKind.HyperV,"",Guid.NewGuid().ToString(),"","","",""));
        devices=new Devices(path);
        Assert(devices.List().Count==4 && devices.Lookup(vm.Ip).Secret==vm.Secret &&
            !System.Text.Encoding.UTF8.GetString(File.ReadAllBytes(path)).Contains(secret),"device protection");
        bool rejected=false;
        try {new Device(vm.Ip,DeviceKind.EsxiVm,host.Ip,id,"user",secret,"","abc");}
        catch(FormatException){rejected=true;}
        Assert(rejected,"bad ESXi pin");
        var mgr=new DeviceManager(devices,users,relay);
        ((ListBox)mgr.Window.FindName("Items")).SelectedItem=devices.Lookup(vm.Ip);
        Assert(((PasswordBox)mgr.Window.FindName("Secret")).Password=="","saved secret displayed");
        ((Button)mgr.Window.FindName("Save")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Assert(devices.Lookup(vm.Ip).Secret==vm.Secret,"blank password edit");
        Preview(mgr.Window,"Devices");
        var admin=new Manager(users,devices);
        ((ListBox)admin.Window.FindName("Items")).SelectedIndex=1;
        ((ComboBox)admin.Window.FindName("DeviceList")).SelectedItem=devices.Lookup(vm.Ip);
        ((Button)admin.Window.FindName("Grant")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Assert(((TextBox)admin.Window.FindName("Rules")).Text.Contains(vm.Ip+"    设备"),"grant rule");
        Preview(admin.Window,"Users");
        VirtualFixtures(vm);
        var local=IPAddress.Loopback;
        using(var udp=new UdpClient(new IPEndPoint(local,0)))
        {
            int count=0;
            var endpoint=new IPEndPoint(IPAddress.Parse(vm.Ip),3389);
            var plan=new WakePlan(local,endpoint,(IPEndPoint)udp.Client.LocalEndPoint,400,10,100,Account.Managed,ep=>{
                Assert(ep.Port==443 && ep.Address.ToString()==host.Ip,"wrong host probe");return ++count>1;
            });
            Assert(plan.Run(host,false,p=>{},()=>false)==Phase.HostOnly && count==0,"ESXi received RDP");
            Assert(plan.Run(host,true,p=>{},()=>false)==Phase.HostReady && count==2 && udp.Available==102,"host wake");
            IPEndPoint sender=null;
            var magic=udp.Receive(ref sender);
            Assert(BitConverter.ToString(magic,6,6)==host.Mac,"host MAC");
            count=0;
            var coldVm=new Device(vm.Ip,DeviceKind.EsxiVm,host.Ip,id,vm.User,vm.Secret,host.Mac,vm.Pin);
            int attempts=0;
            Assert(VirtualPower.StartWhenReady(coldVm,()=>false,(d,c,issued)=>++attempts<3?Phase.ProviderError:Phase.Powered,()=>{})==Phase.Powered &&
                attempts==3,"cold host management service startup");
            attempts=0;
            Assert(VirtualPower.StartWhenReady(coldVm,()=>false,(d,c,issued)=>{attempts++;issued();return Phase.ProviderError;},()=>{})==Phase.ProviderError &&
                attempts==1,"retry after submission");
            attempts=0;
            Assert(VirtualPower.StartWhenReady(coldVm,()=>false,(d,c,issued)=>{attempts++;return Phase.HostDenied;},()=>{})==Phase.HostDenied &&
                attempts==1,"retry after denial");
            Assert(plan.Run(coldVm,true,p=>{},()=>false,(d,c)=>count==2?Phase.Powered:Phase.StartFailed)==Phase.Powered &&
                udp.Available==102,"host before ESXi guest");
            int probes=0,starts=0;
            var desktop=new WakePlan(local,endpoint,(IPEndPoint)udp.Client.LocalEndPoint,500,10,100,Account.Managed,ep=>{
                Assert(ep.Port==3389 && ep.Address.ToString()==vm.Ip,"wrong VM RDP probe");return ++probes>2;
            });
            Func<Device,Func<bool>,Phase> fake=(d,c)=>{starts++;return Phase.Powered;};
            Assert(desktop.Run(vm,false,p=>{},()=>false,fake)==Phase.Ready && starts==1 && probes==3,"guest RDP order");
            Assert(desktop.Run(vm,false,p=>{},()=>false,fake)==Phase.Ready && starts==1,"online VM restarted");
            Assert(desktop.Run(null,true,p=>{},()=>false,fake)==Phase.NoDevice && starts==1,"missing device");
        }
        Console.WriteLine("PASS: device editor, DPAPI, grant action, physical ESXi magic packet, host-before-guest and RDP readiness.");
        return devices;
    }
    static void WakeChannel(Pairing pair,Pairing client,Devices devices)
    {
        var ip=IPAddress.Loopback;
        using(var udp=new UdpClient(new IPEndPoint(ip,0)))
        {
            int calls=0,launched=0;
            foreach(var item in new[]{
                new {tail="68",result=Phase.NoPermission},
                new {tail="61",result=Phase.HostReady},
                new {tail="60",result=Phase.Powered},
                new {tail="62",result=Phase.Powered},
                new {tail="56",result=Phase.WakeSent}
            })
            using(var server=new RdpSession(pair,null,s=>{},new IPEndPoint(ip,0),users,(target,mac)=>
                new WakePlan(ip,new IPEndPoint(ip,3389),(IPEndPoint)udp.Client.LocalEndPoint,600,40,100,mac,ep=>ep.Port==443),
                devices,(d,c)=>{Interlocked.Increment(ref calls);return Phase.Powered;}))
            {
                Phase last=Phase.Stopped;
                var request=new AccessRequest("operator",secret,"192.168.1."+item.tail,true);
                try
                {
                    RdpSession.Control(client,request,server.Endpoint,ip,p=>last=p,CancellationToken.None,p=>launched++,()=>launched++);
                }
                catch(PreparationException ex){last=ex.Result;}
                Assert(last==item.result && launched==0,"wake only "+item.tail+" "+last);
            }
            Assert(calls==2 && udp.Available==102,"unexpected power calls");
        }
        Console.WriteLine("PASS: paired TLS wake-only, IP-only denied, ESXi host, Hyper-V/ESXi VM, classic WoL, no desktop launch.");
    }
    static void HyperVColdBoot(string file,Pairing serverPair,Pairing client)
    {
        var host="192.168.1.70";
        var vm=new Device("192.168.1.60",DeviceKind.HyperV,host,Guid.NewGuid().ToString(),"","","02-1B-22-33-44-50","");
        var devices=new Devices(file);
        devices.Change(null,vm);
        var ip=IPAddress.Loopback;
        var desk=new IPEndPoint(IPAddress.Parse(vm.Ip),3389);
        var admin=new DeviceManager(devices,users,serverPair.Host);
        Assert(((Button)admin.Window.FindName("HostTest")).IsEnabled,"host wake test unavailable");
        Preview(admin.Window,"HyperV");
        var fixture=new Users(file+".users",()=>now);
        fixture.Save(null,"tester",secret,true,0,DateTime.MaxValue,vm.Ip+" 00-15-5D-10-10-10");
        var accountWindow=new Manager(fixture,devices);
        Assert(((TextBlock)accountWindow.Window.FindName("Notice")).Text.Contains("普通电脑"),"old MAC rule was not flagged");
        ((Button)accountWindow.Window.FindName("Grant")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        string fixedRules=((TextBox)accountWindow.Window.FindName("Rules")).Text;
        Assert(fixedRules.Trim()==vm.Ip+"    设备","grant must replace legacy MAC");
        accountWindow.Window.Close();
        using(var udp=new UdpClient(new IPEndPoint(ip,0)))
        {
            var bcast=(IPEndPoint)udp.Client.LocalEndPoint;
            udp.Client.ReceiveTimeout=2000;
            int calls=0;
            Func<Device,Func<bool>,Phase> unexpected=(d,c)=>{calls++;return Phase.StartFailed;};
            Func<string,bool,WakePlan> mk=(rule,online)=>new WakePlan(ip,desk,bcast,300,10,50,rule,ep=>online,200);
            var legacy=mk("00-15-5D-10-10-10",false);
            Assert(legacy.Run(vm,false,p=>{},()=>false,unexpected)==Phase.HvWrongRule,"legacy rule misrouted Hyper-V");
            Assert(mk("",false).Run(vm,false,p=>{},()=>false,unexpected)==Phase.NoPermission,"IP rule got wake access");
            Assert(mk("",true).Run(vm,false,p=>{},()=>false,unexpected)==Phase.Ready,"IP-only RDP");
            var noMac=new Device(vm.Ip,DeviceKind.HyperV,host,vm.Id,"","","","");
            Assert(mk(Account.Managed,false).Run(noMac,true,p=>{},()=>false,unexpected)==Phase.HvNoMac,"missing MAC");
            Assert(calls==0 && udp.Available==0,"unexpected wake on invalid rule");
            var req=new AccessRequest("tester",secret,vm.Ip);
            using(var server=new RdpSession(serverPair,null,t=>{},new IPEndPoint(ip,0),fixture,
                (target,rule)=>mk(rule,false),devices,unexpected))
            {
                Phase failed=Phase.Stopped;
                try {using(var c=RdpSession.Connect(server.Endpoint,ip))
                     using(var stream=client.Login(c,null,CancellationToken.None,req)){}}
                catch(PreparationException ex){failed=ex.Result;}
                Assert(failed==Phase.HvWrongRule && calls==0 && udp.Available==0,"legacy MAC must fail before WoL over TLS");
            }
            fixture.Save(fixture.List().Single(),"tester","",true,0,DateTime.MaxValue,fixedRules);
            int rpc=0,rdp=0,inventory=0,submitted=0;
            bool up=false;
            Func<IPEndPoint,bool> probe=ep=>{
                if(ep.Port==135)
                {
                    Assert(ep.Address.ToString()==host,"RPC on wrong machine");
                    return ++rpc>=4;
                }
                Assert(ep.Equals(desk),"RDP on wrong machine");
                return up && ++rdp>=2;
            };
            Func<Device,Func<bool>,Phase> power=(d,c)=>{
                if(rpc<4 || d.Id!=vm.Id)return Phase.StartFailed;
                return VirtualPower.StartWhenReady(d,c,(item,stop,send)=>{
                    inventory++;
                    if(inventory==1)return Phase.ProviderError;
                    if(inventory<5)return Phase.VmMissing;
                    send();submitted++;up=true;
                    return Phase.Powered;
                },()=>{});
            };
            var phases=new System.Collections.Generic.List<Phase>();
            using(var server=new RdpSession(serverPair,null,t=>{},new IPEndPoint(ip,0),fixture,
                (target,rule)=>new WakePlan(ip,desk,bcast,600,20,50,rule,probe,1500),devices,power))
            using(var c=RdpSession.Connect(server.Endpoint,ip))
            using(var stream=client.Login(c,p=>phases.Add(p),CancellationToken.None,req))
            {
                Assert(up && inventory==5 && submitted==1 && rdp==2,"cold startup sequence");
                Assert(phases.Contains(Phase.HostWaiting) && phases.Contains(Phase.VmStarting) &&
                    phases.Contains(Phase.VmWaiting) && !phases.Contains(Phase.Waking),"cold startup protocol");
            }
            IPEndPoint from=null;
            var expected="FF-FF-FF-FF-FF-FF"+string.Concat(Enumerable.Repeat("-"+vm.Mac,16));
            for(int n=0;n<3;n++)Assert(BitConverter.ToString(udp.Receive(ref from))==expected,"incorrect physical MAC in magic packet");
            Assert(udp.Available==0,"unbounded retries");
            int checks=0;
            var automatic=new WakePlan(ip,desk,bcast,300,10,50,Account.Managed,ep=>ep.Port==3389 && ++checks>=2,500);
            Assert(automatic.Run(vm,false,p=>{},()=>false,unexpected)==Phase.Ready && calls==0 && udp.Available==102,"automatic guest startup with RPC blocked");
            udp.Receive(ref from);
            bool cancel=false;
            Assert(mk(Account.Managed,false).Run(vm,true,p=>cancel=p==Phase.HostWaiting,()=>cancel,unexpected)==Phase.Stopped &&
                calls==0 && udp.Available==102,"cancel during host wake");
            udp.Receive(ref from);
            Assert(mk(Account.Managed,false).Run(vm,true,p=>{},()=>false,unexpected)==Phase.HvTimeout && calls==0,"no RPC timeout");
            Console.WriteLine("PASS: TLS Hyper-V MAC rule rejected and fixed, cold host WoL x3, delayed VMMS inventory, one VM start, RDP ready, automatic start, cancellation and timeout.");
        }
    }
    static void IdentityAndDisconnect(Pairing serverPair,Pairing pair)
    {
        string path;
        using(var profile=new DesktopProfile(52143,@"GUEST-01\Administrator"))
        {
            path=profile.FileName;
            string[] lines=File.ReadAllLines(path);
            Assert(lines.Contains(@"username:s:GUEST-01\Administrator") && lines.Contains("full address:s:127.0.0.1:52143") &&
                lines.Contains("prompt for credentials:i:1") && lines.Contains("enablecredsspsupport:i:1") &&
                !lines.Any(l=>l.StartsWith("password") || l.Contains(secret)),"RDP profile identity separation");
        }
        Assert(!File.Exists(path) && DesktopProfile.Account("person@example.invalid")=="person@example.invalid","RDP profile cleanup or UPN");
        foreach(string invalid in new[]{"Administrator",@".\Administrator",@"127.0.0.1\Administrator","VM\\user\r\nfull address:s:elsewhere"})
        {
            bool blocked=false;
            try {DesktopProfile.Account(invalid);}catch(FormatException){blocked=true;}
            Assert(blocked,"ambiguous or multiline Windows account accepted");
        }
        var ip=IPAddress.Loopback;
        var dest=new TcpListener(ip,0);
        dest.Start();
        try
        {
            using(var relay=new RdpSession(serverPair,null,t=>{},new IPEndPoint(ip,0),users,(target,mac)=>
                new WakePlan(ip,(IPEndPoint)dest.LocalEndpoint,mac)))
            using(var ready=new ManualResetEventSlim())
            using(var cancel=new CancellationTokenSource())
            {
                int port=0,channels=0;
                var work=Task.Run(()=>RdpSession.Control(pair,Request(),relay.Endpoint,ip,null,cancel.Token,
                    p=>{port=p;ready.Set();},()=>Interlocked.Increment(ref channels),()=>{throw new Exception("unexpected retry");},()=>true));
                try
                {
                    Assert(ready.Wait(24000),"no RDP listener");
                    using(var probe=dest.AcceptTcpClient()){}
                    using(var local=RdpSession.Connect(new IPEndPoint(ip,port),ip))
                    {
                        local.GetStream().Write(Client,0,Client.Length);
                        Assert(dest.Server.Poll(5000000,SelectMode.SelectRead),"target not connected");
                        using(var remote=dest.AcceptTcpClient())
                        {
                            Assert(Same(Pairing.Read(remote.GetStream(),Client.Length),Client),"missing negotiation");
                            remote.GetStream().Write(Server,0,Server.Length);
                            Assert(Same(Pairing.Read(local.GetStream(),Server.Length),Server),"missing response");
                        }
                    }
                    Assert(work.Wait(6500) && channels==1 && !dest.Pending(),"default session did not close");
                }
                finally {cancel.Cancel();}
            }
        }
        finally {dest.Stop();}
        Console.WriteLine("PASS: qualified Windows identity, no secret in profile, profile cleanup, single default connection with no retry.");
    }
    static void WebText(Stream s,string text)
    {
        byte[] bytes=Encoding.ASCII.GetBytes(text);
        s.Write(bytes,0,bytes.Length);
    }
    static string Header(Stream s)
    {
        var b=new StringBuilder();
        while(b.Length<8192)
        {
            int c=s.ReadByte();
            if(c<0)throw new EndOfStreamException();
            b.Append((char)c);
            if(b.ToString().EndsWith("\r\n\r\n"))return b.ToString();
        }
        throw new InvalidDataException();
    }
    static void SendRdg(Stream client,bool ws,int kind,byte[] data)
    {
        byte[] packet=BitConverter.GetBytes(kind).Concat(BitConverter.GetBytes(data.Length+8)).Concat(data).ToArray();
        if(ws)
        {
            byte[] mask={6,8,10,4};
            client.WriteByte(130);
            if(packet.Length<126)client.WriteByte((byte)(128+packet.Length));
            else {client.WriteByte(254);client.WriteByte((byte)(packet.Length>>8));client.WriteByte((byte)packet.Length);}
            client.Write(mask,0,4);
            for(int i=0;i<packet.Length;i++)packet[i]^=mask[i%4];
            client.Write(packet,0,packet.Length);
        }
        else
        {
            WebText(client,packet.Length.ToString("X")+"\r\n");
            client.Write(packet,0,packet.Length);
            WebText(client,"\r\n");
        }
    }
    static byte[] Response(Stream s,bool ws,int expected)
    {
        int len=0;
        if(ws)
        {
            Assert(s.ReadByte()==130,"invalid WebSocket reply");
            len=s.ReadByte();
            if(len==126)len=s.ReadByte()*256+s.ReadByte();
        }
        byte[] header=Pairing.Read(s,8);
        int n=BitConverter.ToInt32(header,4);
        Assert((!ws || len==n) && BitConverter.ToUInt16(header,0)==expected && n<=65545,"RDG response");
        return Pairing.Read(s,n-8);
    }
    static byte[] SizeText(string s)
    {
        byte[] b=Encoding.Unicode.GetBytes(s+"\0");
        return BitConverter.GetBytes((ushort)b.Length).Concat(b).ToArray();
    }
    static SslStream ClientTls(TcpClient c,X509Certificate2 cert)
    {
        var stream=new SslStream(c.GetStream(),false,(a,b,d,e)=>b!=null && Same(b.GetRawCertData(),cert.RawData));
        stream.AuthenticateAsClient("127.0.0.1",null,SslProtocols.Tls12,false);
        return stream;
    }
    static void OpenRdg(Stream sender,Stream outgoing,bool ws,LocalGateway g,string scenario)
    {
        SendRdg(sender,ws,1,new byte[]{1,0,0,0,2,0});
        Response(outgoing,ws,2);
        SendRdg(sender,ws,4,new byte[]{2,0,0,0,1,0,0,0}.Concat(SizeText(scenario=="bad-ticket"?"different":g.Ticket)).ToArray());
        if(scenario!="bad-ticket")
        {
            Response(outgoing,ws,5);
            SendRdg(sender,ws,6,new byte[2].Concat(SizeText("LOCAL-TEST")).ToArray());
            Response(outgoing,ws,7);
            SendRdg(sender,ws,8,new byte[]{1,0,(byte)(scenario=="bad-port"?62:61),13,3,0}.Concat(
                SizeText(scenario=="bad-target"?"192.168.1.57":g.Target)).ToArray());
        }
    }
    static void GatewayStartup(Pairing pair,Pairing client)
    {
        var ip=IPAddress.Loopback;
        using(var identity=GatewayIdentity.Create())
        foreach(int outcome in new[]{263,2055,3335,DesktopEvents.Unknown,DesktopEvents.Connected})
        {
            var dest=new TcpListener(ip,0);
            dest.Start();
            try
            {
                using(var relay=new RdpSession(pair,null,t=>{},new IPEndPoint(ip,0),users,(target,mac)=>
                    new WakePlan(ip,(IPEndPoint)dest.LocalEndpoint,mac)))
                using(var ready=new ManualResetEventSlim())
                using(var cancel=new CancellationTokenSource(45000))
                {
                    int port=0,launches=0,channels=0,switches=0,samples=0,authorizations=0;
                    var g=new LocalGateway(identity,Request().Ip);
                    bool optIn=outcome==2055 || outcome==3335;
                    var work=Task.Run(()=>RdpSession.Control(client,Request(),relay.Endpoint,ip,
                        phase=>{if(phase==Phase.Authorized)authorizations++;},cancel.Token,
                        p=>{launches++;port=p;ready.Set();},()=>channels++,
                        ()=>{throw new Exception("unwanted retry after "+outcome);},()=>true,optIn,g,
                        ()=>++samples<3?DesktopEvents.Unknown:outcome,()=>switches++));
                    try
                    {
                        Assert(ready.Wait(22000),"startup listener");
                        int expected=outcome==263?2:1;
                        var ep=new IPEndPoint(ip,port);
                        // Queue the replacement before the delayed event can be read.
                        for(int pass=0;pass<expected;pass++)
                        using(var peer=RdpSession.Connect(ep,ip))
                        {
                            peer.ReceiveTimeout=17000;
                            using(var tls=ClientTls(peer,identity))
                            {
                                WebText(tls,"RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\nHost: 127.0.0.1:"+port+
                                    "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
                                Assert(Header(tls).Contains("101 Switching"),"gateway upgrade on original port");
                                OpenRdg(tls,tls,true,g,"ws");
                                Response(tls,true,9);
                                Assert(dest.Server.Poll(5000000,SelectMode.SelectRead),"missing readiness check");
                                using(var probe=dest.AcceptTcpClient()){}
                                SendRdg(tls,true,10,BitConverter.GetBytes((ushort)Client.Length).Concat(Client).ToArray());
                                Assert(dest.Server.Poll(5000000,SelectMode.SelectRead),"missing X.224 connection");
                                using(var remote=dest.AcceptTcpClient())
                                {
                                    remote.ReceiveTimeout=5000;
                                    var stream=remote.GetStream();
                                    Assert(Same(Pairing.Read(stream,Client.Length),Client),"bad startup X.224");
                                    stream.Write(Server,0,Server.Length);
                                    Assert(Same(Response(tls,true,10).Skip(2).ToArray(),Server),"bad startup response");
                                    if(pass==1)
                                    {
                                        var data=new byte[613];
                                        new Random(73).NextBytes(data);
                                        SendRdg(tls,true,10,BitConverter.GetBytes((ushort)data.Length).Concat(data).ToArray());
                                        Assert(Same(Pairing.Read(stream,data.Length),data),"second channel upstream");
                                        stream.Write(data,0,data.Length);
                                        Assert(Same(Response(tls,true,10).Skip(2).ToArray(),data),"second channel downstream");
                                    }
                                    SendRdg(tls,true,16,new byte[4]);
                                }
                            }
                        }
                        Assert(work.Wait(6500) && launches==1 && channels==expected && switches==expected-1 &&
                            authorizations==expected && !dest.Pending() && samples>=3,"gateway session limit for "+outcome);
                    }
                    finally {cancel.Cancel();}
                }
            }
            finally {dest.Stop();}
        }
        Console.WriteLine("PASS: queued RDG startup switch on delayed 263, same port, one launch, two authorized channels, X.224 and duplex relay. No retry after 2055/3335, missing event or established session.");
    }
    static void LanConnections(string file,Pairing pair)
    {
        Func<bool,IPAddress> noVpn=relay=>relay?IPAddress.Parse("192.168.1.49"):null;
        var direct=new Desk(false,file,noVpn);
        var win=direct.Window;
        var target=(TextBox)win.FindName("Target");
        var save=(CheckBox)win.FindName("RememberDesktop");
        var lan=(RadioButton)win.FindName("Lan");
        var vpn=(RadioButton)win.FindName("Vpn");
        var go=(Button)win.FindName("Go");
        lan.IsChecked=true;
        Assert(go.IsEnabled && ((Grid)win.FindName("RelayLogin")).Visibility==Visibility.Collapsed &&
            ((Button)win.FindName("Wake")).Visibility==Visibility.Collapsed,"direct should work unpaired");
        foreach(var bad in new[]{"","127.0.0.1","203.0.113.7","172.32.1.9","10.1.2.3:3390","10.1.2.3\r\nusername:s:injected"})
        {
            bool rejected=false;
            try {Site.LanTarget(bad);}catch(FormatException){rejected=true;}
            Assert(rejected,"non-LAN or unsafe direct address accepted");
        }
        foreach(var ip in new[]{"172.16.1.20","172.31.1.20","10.20.30.40","192.168.2.10"})
        {
            target.Text=ip;
            string path;
            using(var profile=direct.DirectProfile())
            {
                path=profile.FileName;
                var lines=File.ReadAllLines(path);
                Assert(lines.Contains("full address:s:"+ip) && lines.Contains("gatewayusagemethod:i:0") &&
                    lines.Contains("enablecredsspsupport:i:1") && lines.Contains("authentication level:i:2") &&
                    profile.Arguments.EndsWith(" /prompt") && !lines.Any(l=>l.Contains("127.0.0.1") ||
                    l.StartsWith("gatewayhostname:") || l.StartsWith("gatewayaccesstoken:") || l.StartsWith("password")),
                    "direct profile routing or security");
            }
            Assert(!File.Exists(path),"direct profile cleanup");
        }
        target.Text=Request().Ip;
        save.IsChecked=true;
        ((TextBox)win.FindName("DesktopUser")).Text=@"GUEST-01\Tester";
        using(var profile=direct.DirectProfile())
        {
            var lines=File.ReadAllLines(profile.FileName);
            Assert(lines.Contains(@"username:s:GUEST-01\Tester") && lines.Contains("prompt for credentials:i:0") &&
                !profile.Arguments.Contains("/prompt"),"direct saved Windows login");
        }
        direct.SaveSettings();
        win.Close();
        var reopened=new Desk(false,file,noVpn);
        win=reopened.Window;
        Assert(((RadioButton)win.FindName("Lan")).IsChecked==true && ((TextBox)win.FindName("Target")).Text==Request().Ip &&
            ((CheckBox)win.FindName("RememberDesktop")).IsChecked==true,"restore direct mode");
        ((RadioButton)win.FindName("Vpn")).IsChecked=true;
        Assert(!((Button)win.FindName("Go")).IsEnabled,"unpaired relay enabled");
        reopened.Import(pair.Code);
        Assert(((TextBlock)win.FindName("Here")).Text==noVpn(true).ToString() &&
            ((Button)win.FindName("Go")).IsEnabled && ((CheckBox)win.FindName("RememberDesktop")).IsChecked==false,
            "LAN-only relay lookup or direct preference crossed modes");
        ((RadioButton)win.FindName("Lan")).IsChecked=true;
        Assert(((CheckBox)win.FindName("RememberDesktop")).IsChecked==true,"lost direct opt-in");
        ((TextBox)win.FindName("Target")).Clear();
        Preview(win,"Lan");
        var both=new Desk(false,file,host=>host?noVpn(true):IPAddress.Parse("10.8.0.10"));
        ((RadioButton)both.Window.FindName("Vpn")).IsChecked=true;
        Assert(((TextBlock)both.Window.FindName("Here")).Text=="10.8.0.10" &&
            Site.IsRelaySource(noVpn(true)) && Site.IsRelaySource(IPAddress.Parse("10.8.0.10")) &&
            !Site.IsRelaySource(IPAddress.Parse("203.0.113.7")),"VPN preference and relay source restrictions");
        both.Window.Close();
        Console.WriteLine("PASS: unpaired native LAN, private IP validation, no gateway, secure RDP profile and cleanup, login preferences, restart, local relay without VPN, VPN priority.");
    }
    static void Languages(string file,Pairing pair,Func<bool,IPAddress> fixture)
    {
        string client=file+".client",server=file+".server";
        try
        {
            var control=new Desk(false,client,fixture);
            var w=control.Window;
            var pick=(ComboBox)w.FindName("UiLanguage");
            var lan=(RadioButton)w.FindName("Lan");
            var target=(TextBox)w.FindName("Target");
            var user=(TextBox)w.FindName("DesktopUser");
            Assert(pick.SelectedIndex==0 && lan.Content.ToString()=="局域网直连","default Chinese");
            control.Import(pair.Code);
            lan.IsChecked=true;
            target.Text=Request().Ip;
            user.Text=@"TEST\用户";
            var row=control.AddJob(target.Text,false);
            pick.SelectedIndex=2;
            Assert(lan.Content.ToString()=="Direct LAN" && row.End.Content.ToString()=="Cancel" &&
                user.Text==@"TEST\用户" && target.Text==Request().Ip && lan.IsChecked==true &&
                !row.Cancel.IsCancellationRequested && w.Title.Contains("Client"),"switch lost active job or input");
            control.RemoveJob(row);
            ((RadioButton)w.FindName("Internet")).IsChecked=true;
            Assert(((Button)w.FindName("Go")).Content.ToString()=="Connect","action label not localized");
            Preview(w,"English");
            var reopened=new Desk(false,client,fixture);
            Assert(((ComboBox)reopened.Window.FindName("UiLanguage")).SelectedIndex==2 &&
                WakePlan.Status(Phase.Busy).Contains("relay"),"client locale persistence");
            reopened.Window.Close();
            var relay=new Desk(true,server,fixture);
            var choice=(ComboBox)relay.Window.FindName("UiLanguage");
            Assert(choice.SelectedIndex==0,"client language leaked to relay");
            choice.SelectedIndex=2;
            var db=new Users(server+".users");
            var devices=new Devices(server+".devices");
            var admin=new Manager(db,devices);
            Assert(admin.Window.Title=="Manage relay users","user dialog language");
            Preview(admin.Window,"UsersEnglish");
            var editor=new DeviceManager(devices,db,pair.Host);
            Assert(editor.Window.Title=="Manage wake devices","device dialog language");
            Preview(editor.Window,"DevicesEnglish");
            var rule=new Account("test",true,0,DateTime.MaxValue,Request().Ip+" Device",null,null);
            Assert(rule.Rules==Request().Ip+"    设备","translated grant must persist in original format");
            choice.SelectedIndex=1;
            Assert(rule.FormatRules(Ui.T(Account.Managed))==Request().Ip+"    裝置","traditional rule");
            var roundtrip=new Account("test",true,0,DateTime.MaxValue,rule.FormatRules(Ui.T(Account.Managed)),null,null);
            Assert(roundtrip.Rules==rule.Rules && ((Button)relay.Window.FindName("Manage")).Content.ToString()=="管理使用者",
                "traditional grant round-trip");
            Preview(relay.Window,"Traditional");
            File.WriteAllText(client+".lang","bad-code");
            var fallback=new Desk(false,client,fixture);
            Assert(Ui.Index==0,"bad language fallback");
            fallback.Window.Close();
            Console.WriteLine("PASS: live EN/TW/CN switches, settings, inputs and active rows, dialogs, language-neutral permissions and fallback.");
        }
        finally
        {
            foreach(string path in new[]{client,client+".lang",server+".lang",server+".users",server+".devices"})
                if(File.Exists(path))File.Delete(path);
            Ui.Load(client+".lang");
        }
    }
    static void DesktopSaving(string file,Pairing pair,Func<bool,IPAddress> fixture)
    {
        string addr="10.90.6.1";
        const string user=@"GUEST-01\Tester";
        using(var cert=GatewayIdentity.Create())
        {
            var gateway=new LocalGateway(cert,addr);
            foreach(bool enabled in new[]{true,false})
            foreach(string hint in new[]{user,""})
            {
                string path;
                using(var profile=new DesktopProfile(52001,hint,addr,gateway,enabled))
                {
                    path=profile.FileName;
                    string[] lines=File.ReadAllLines(path);
                    Assert(lines.Contains("full address:s:"+addr) && lines.Contains("gatewayhostname:s:127.0.0.1:52001") &&
                        lines.Contains("promptcredentialonce:i:0") && lines.Contains("enablecredsspsupport:i:1") &&
                        lines.Contains("authentication level:i:2") && lines.Contains("gatewayaccesstoken:s:"+gateway.Ticket),
                        "gateway identity or security changed with Windows login preference");
                    Assert(lines.Contains("prompt for credentials:i:"+(enabled?"0":"1")) &&
                        profile.Arguments==("\""+path+"\""+(enabled?"":" /prompt")) &&
                        !lines.Any(l=>l.StartsWith("password",StringComparison.OrdinalIgnoreCase) || l.Contains(secret)) &&
                        lines.Contains("username:s:"+user)==(hint!=""),"MSTSC prompt, account hint or password handling");
                }
                Assert(!File.Exists(path),"desktop profile left behind");
                using(var compat=new DesktopProfile(52002,hint,addr,null,enabled))
                {
                    Assert(compat.Arguments.EndsWith(" /prompt") &&
                        (compat.FileName==null || File.ReadAllLines(compat.FileName).Contains("prompt for credentials:i:1")),
                        "shared loopback endpoint allowed saved credentials");
                }
            }
        }
        var first=new Desk(false,file,fixture);
        first.Import(pair.Code);
        var target=(TextBox)first.Window.FindName("Target");
        var choice=(CheckBox)first.Window.FindName("RememberDesktop");
        var gatewayBox=(CheckBox)first.Window.FindName("UseGateway");
        Assert(!choice.IsEnabled && choice.IsChecked==false,"no target must not reuse Windows login");
        target.Text=addr;
        Assert(choice.IsEnabled && choice.IsChecked==false,"saved Windows login must be opt-in");
        ((TextBox)first.Window.FindName("DesktopUser")).Text=user;
        ((PasswordBox)first.Window.FindName("Password")).Password=secret;
        choice.IsChecked=true;
        var linesSaved=File.ReadAllLines(file+".rdp-targets");
        Assert(linesSaved.SequenceEqual(new[]{pair.CertificateId,addr}) && !File.Exists(file+".login"),
            "desktop preference must contain only relay identity and target");
        target.Text="192.168.1.68";
        Assert(choice.IsChecked==false,"preference leaked across IPs");
        target.Text=addr;
        Assert(choice.IsChecked==true,"lost target preference");
        gatewayBox.IsChecked=false;
        Assert(!choice.IsEnabled && choice.IsChecked==false,"compatibility mode retained Windows login");
        gatewayBox.IsChecked=true;
        Assert(choice.IsEnabled && choice.IsChecked==true,"returning to gateway lost preference");
        first.Window.Close();
        var next=new Desk(false,file,fixture);
        ((TextBox)next.Window.FindName("Target")).Text=addr;
        var restored=(CheckBox)next.Window.FindName("RememberDesktop");
        Assert(restored.IsChecked==true,"controller restart lost login preference");
        restored.IsChecked=false;
        Assert(!File.Exists(file+".rdp-targets"),"opt-out not persisted");
        restored.IsChecked=true;
        var replacement=Pairing.Create(pair.Host);
        using(replacement.Identity)next.Import(replacement.Code);
        Assert(restored.IsChecked==false && !File.Exists(file+".rdp-targets"),"new pairing retained saved Windows login");
        restored.IsChecked=true;
        ((Button)next.Window.FindName("Reset")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Assert(!restored.IsEnabled && !File.Exists(file+".rdp-targets"),"unpair did not reset desktop option");
        next.Window.Close();
        Console.WriteLine("PASS: MSTSC native saving, login prompt fallback, no password in profiles, per-IP opt-in, restart, loopback, replacement and unpair.");
    }
    static void LocalRdg()
    {
        var ip=IPAddress.Loopback;
        const string target="192.168.1.56";
        using(var identity=GatewayIdentity.Create())
        foreach(string scenario in new[]{"ws","http","bad-ticket","bad-target","bad-port"})
        {
            var g=new LocalGateway(identity,target);
            bool ws=scenario!="http";
            var listener=new TcpListener(ip,0);
            var remote=new TcpListener(ip,0);
            listener.Start();remote.Start();
            var ep=(IPEndPoint)listener.LocalEndpoint;
            string path;
            using(var profile=new DesktopProfile(ep.Port,ws?@"GUEST-01\Tester":"",target,g))
            {
                path=profile.FileName;
                var lines=File.ReadAllLines(path);
                Assert(lines.Contains("full address:s:"+target) && lines.Contains("gatewayhostname:s:127.0.0.1:"+ep.Port)
                    && lines.Contains("gatewayusagemethod:i:1") && lines.Contains("gatewayprofileusagemethod:i:1")
                    && lines.Contains("gatewayaccesstoken:s:"+g.Ticket) && !lines.Any(v=>v.Contains(secret)),"per-connection RDG settings");
            }
            Assert(!File.Exists(path),"gateway profile cleanup");
            bool authorized=false;
            try
            {
                using(var up=RdpSession.Connect((IPEndPoint)remote.LocalEndpoint,ip))
                using(var server=remote.AcceptTcpClient())
                using(var peer=RdpSession.Connect(ep,ip))
                using(var serverLocal=listener.AcceptTcpClient())
                using(var cancel=new CancellationTokenSource(12000))
                {
                    server.ReceiveTimeout=5000;
                    var task=Task.Run(()=>{
                        try {g.Forward(listener,serverLocal,up,up.GetStream(),cancel.Token,()=>authorized=true,false);return true;}
                        catch(GatewayException){return false;}
                    });
                    using(var outgoing=ClientTls(peer,identity))
                    {
                        string id=Guid.NewGuid().ToString("B");
                        string header=" /remoteDesktopGateway/ HTTP/1.1\r\nHost: 127.0.0.1:"+ep.Port+"\r\nRDG-Connection-Id: "+id+"\r\n";
                        WebText(outgoing,"RDG_OUT_DATA"+header+(ws?"Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n":"")+"\r\n");
                        string reply=Header(outgoing);
                        Assert(reply.Contains(ws?"101 Switching":"200 OK"),"gateway transport setup");
                        using(var second=ws?null:RdpSession.Connect(ep,ip))
                        using(var incoming=ws?null:ClientTls(second,identity))
                        {
                            if(!ws)
                            {
                                Pairing.Read(outgoing,10);
                                WebText(incoming,"RDG_IN_DATA"+header+"Content-Length: 0\r\n\r\n");
                                Assert(Header(incoming).Contains("200 OK"),"HTTP input channel");
                                WebText(incoming,"RDG_IN_DATA"+header+"Transfer-Encoding: chunked\r\n\r\n");
                            }
                            var sender=incoming??outgoing;
                            OpenRdg(sender,outgoing,ws,g,scenario);
                            if(scenario.StartsWith("bad"))
                            {
                                Assert(task.Wait(5000) && !task.Result && !authorized && server.Available==0,"gateway accepted "+scenario);
                                continue;
                            }
                            Response(outgoing,ws,9);
                            var data=new byte[2014];new Random(51).NextBytes(data);
                            SendRdg(sender,ws,10,BitConverter.GetBytes((ushort)data.Length).Concat(data).ToArray());
                            Assert(authorized && Same(Pairing.Read(server.GetStream(),data.Length),data),"gateway to relay bytes");
                            server.GetStream().Write(data,0,data.Length);
                            var received=new MemoryStream();
                            while(received.Length<data.Length)
                            {
                                var payload=Response(outgoing,ws,10);
                                Assert(BitConverter.ToUInt16(payload,0)==payload.Length-2,"RDG length");
                                received.Write(payload,2,payload.Length-2);
                            }
                            Assert(Same(received.ToArray(),data),"relay to gateway bytes");
                            SendRdg(sender,ws,16,new byte[4]);
                            Assert(task.Wait(5000) && task.Result,"gateway close");
                        }
                    }
                }
            }
            finally {remote.Stop();listener.Stop();}
        }
        Console.WriteLine("PASS: isolated RD Gateway profile, pinned test TLS, WebSocket and dual HTTPS, bidirectional data, rejected wrong ticket/IP/port, cleanup.");
    }
    static void WildcardListener(Pairing pair)
    {
        // Port 0 selects a free test port. Only loopback is authorized.
        using(var server=new RdpSession(pair,IPAddress.Loopback,s=>{},null,null,0))
        {
            var endpoint=server.Endpoint;
            Assert(endpoint.Address.Equals(IPAddress.Any) && endpoint.Port>0 && Site.Port==45883,"unexpected listener");
            pair.CheckRelay(new IPEndPoint(IPAddress.Loopback,endpoint.Port),IPAddress.Loopback);
            pair.CheckRelay(new IPEndPoint(IPAddress.Parse("127.0.0.2"),endpoint.Port),IPAddress.Loopback);
            using(var refused=RdpSession.Connect(new IPEndPoint(IPAddress.Loopback,endpoint.Port),IPAddress.Parse("127.0.0.2")))
            {
                refused.ReceiveTimeout=3000;
                bool closed=false;
                try {closed=refused.GetStream().ReadByte()<0;}
                catch(IOException e)
                {
                    var cause=e.InnerException as SocketException;
                    closed=cause!=null && cause.SocketErrorCode==SocketError.ConnectionReset;
                }
                Assert(closed,"source restriction was not enforced on wildcard listener");
            }
        }
        Console.WriteLine("PASS: wildcard IPv4 listener, two local destination addresses, TLS and rejected nonmatching source.");
    }
    static void NetworkBindings(string file)
    {
        var other=new LanInterface("Hyper-V",IPAddress.Parse("172.27.32.1"),IPAddress.Parse("255.255.240.0"),false,false);
        var lan=new LanInterface("Ethernet",IPAddress.Parse("10.25.46.1"),IPAddress.Parse("255.255.254.0"),true,false);
        var vpn=new LanInterface("VPN",IPAddress.Parse("10.37.9.64"),IPAddress.Parse("255.255.255.255"),true,true);
        var extra=new LanInterface("Wi-Fi",IPAddress.Parse("192.168.35.139"),IPAddress.Parse("255.255.255.192"),false,false);
        var items=LanInterface.Rank(new[]{other,vpn,lan,extra,extra,
            new LanInterface("bad",IPAddress.Loopback,null,true,false),
            new LanInterface("auto",IPAddress.Parse("169.254.1.2"),null,true,false)});
        Assert(items.Count==4 && items[0]==lan && LanInterface.Choose(items,other.Address)==other,"adapter selection");
        Assert(other.Broadcast.ToString()=="172.27.47.255" && lan.Broadcast.ToString()=="10.25.47.255" &&
            extra.Broadcast.ToString()=="192.168.35.191" && vpn.Broadcast==null,"broadcast mask");
        foreach(string ip in new[]{"10.25.46.1","172.27.32.1","192.168.35.139"})
        {
            var address=IPAddress.Parse(ip);
            Assert(Site.IsHost(address) && Site.IsRelaySource(address),"private relay IP rejected");
        }
        foreach(string ip in new[]{"127.0.0.1","169.254.1.5","203.0.113.14","::1","0.0.0.0"})
            Assert(!Site.IsHost(IPAddress.Parse(ip)) && !Site.IsRelaySource(IPAddress.Parse(ip)),"invalid local address");
        var actual=LanInterface.Available();
        Assert(actual.All(n=>Site.IsPrivateTarget(n.Address)),"local enumeration");
        Console.WriteLine("INFO: private IPv4 choices on this Windows PC: "+actual.Count);
        Func<bool,IPAddress> lookup=relay=>relay?lan.Address:vpn.Address;
        try
        {
            var relayUi=new Desk(true,file,lookup,()=>items);
            var box=(ComboBox)relayUi.Window.FindName("Adapter");
            var refresh=(Button)relayUi.Window.FindName("RefreshAdapters");
            var here=(TextBlock)relayUi.Window.FindName("Here");
            Assert(box.IsEnabled && box.SelectedItem==lan,"default listener");
            box.SelectedItem=other;
            Assert(here.Text==other.Address.ToString(),"selection not used");
            var chosen=Pairing.Create(other.Address);
            using(chosen.Identity)
            {
                chosen.Save(file);
                Assert(Pairing.Parse(chosen.Code).Host.Equals(other.Address),"non-default pairing");
                relayUi.Window.Close();
                var restored=new Desk(true,file,lookup,()=>items);
                box=(ComboBox)restored.Window.FindName("Adapter");
                refresh=(Button)restored.Window.FindName("RefreshAdapters");
                Assert(box.SelectedItem==other,"saved listener not restored");
                items=new List<LanInterface>{lan};
                refresh.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert(box.SelectedItem==null,"silently changed listener");
                box.SelectedItem=lan;
                items=new List<LanInterface>();
                refresh.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert(box.Items.Count==0 && box.SelectedItem==null,"disconnected NIC retained");
                items=new List<LanInterface>{lan};
                refresh.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert(box.SelectedItem==lan,"reconnected NIC not restored");
                restored.Window.Close();
                var client=new Desk(false,file+".client",lookup,null,ip=>ip.Equals(other.Address)?extra.Address:null);
                client.Import(chosen.Code);
                ((RadioButton)client.Window.FindName("Vpn")).IsChecked=true;
                Assert(((TextBlock)client.Window.FindName("Here")).Text==extra.Address.ToString(),"route source not used");
                client.Window.Close();
            }
            Console.WriteLine("PASS: mixed adapters, broadcast masks /20 /23 /26 /32, pairing, restore, disconnect, refresh, routed client.");
        }
        finally {foreach(string suffix in new[]{"",".settings",".client",".client.settings"})File.Delete(file+suffix);}
    }
    static void RoutedTargets(string file,Pairing pair)
    {
        // Save without probing the target. A powered-off PC is still a valid grant.
        const string address="172.31.240.1";
        string[] good={"10.0.0.1","10.255.255.254","172.16.0.1",address,"192.168.254.254","10.50.1.0","10.50.2.255"};
        foreach(var item in good)Assert(AccessRequest.ParseIp(" "+item+" ")==item,"routed PC rejected");
        foreach(var item in new[]{"","172.15.255.254","172.32.0.1","127.0.0.1","203.0.113.7","169.254.1.2",
            "224.0.0.1","::1","::ffff:10.1.2.3","10.1","10.0.0.256","10.0.0.1:3389","192.168.1.0/24","10.2.*.*"})
        {
            bool invalid=false;
            try {new Account("routed",true,0,DateTime.MaxValue,item,null,null);}
            catch(FormatException){invalid=true;}
            Assert(invalid,"invalid relay grant accepted: "+item);
        }
        var vm=new Device(address,DeviceKind.HyperV,"10.53.6.1",Guid.NewGuid().ToString(),"","","","");
        Assert(vm.Ip==address && vm.Host=="10.53.6.1","routed VM or hypervisor rejected");
        Assert(ServiceData.ParseSource(false,address,pair.Host).ToString()==address,
            "routed private source cannot be selected");
        try
        {
            var store=new Users(file,()=>now);
            store.Save(null,"routed",secret,true,0,DateTime.MaxValue,
                address+"\n10.50.1.0 02-11-22-33-44-56\n192.168.254.254 Device\n"+pair.Host);
            store=new Users(file,()=>now);
            var saved=store.List().Single();
            Assert(saved.Allowed[address]=="" && saved.Allowed["10.50.1.0"]=="02-11-22-33-44-56" &&
                saved.Allowed["192.168.254.254"]==Account.Managed,"routed grants changed after reload");
            Account authorized;
            using(var wire=new MemoryStream())
            {
                new AccessRequest("routed",secret,address).Send(wire);
                wire.Position=0;
                var req=AccessRequest.ReadFrom(wire);
                Assert(req.Ip==address && store.Permit(req,pair.Host,out authorized)==Phase.Ready,"routed grant lost");
            }
            foreach(string denied in new[]{"172.31.240.2",pair.Host.ToString()})
                Assert(store.Permit(new AccessRequest("routed",secret,denied),pair.Host,out authorized)==Phase.Forbidden,
                    "unlisted neighbor or relay itself permitted");
            Console.WriteLine("PASS: routed account round trip, VM, wire request, exact grants, self and source restrictions.");
        }
        finally {File.Delete(file);}
    }
    static void ServiceLifecycle(string file,Pairing pair,Func<bool,IPAddress> fixture)
    {
        Assert(ServiceData.ParseSource(true,"",pair.Host)==null && ServiceData.ParseSource(false,"192.168.1.52",pair.Host)!=null,"mode parsing");
        bool blocked=false;
        try {ServiceData.ParseSource(false,"",pair.Host);}catch(FormatException){blocked=true;}
        Assert(blocked,"blank VPN source accepted");
        File.WriteAllLines(file+".settings",new[]{"vpn","","","192.168.1.52",""});
        var current=new Devices(file+".devices");
        current.Change(null,new Device("192.168.1.60",DeviceKind.HyperV,".",Guid.NewGuid().ToString(),"","","",""));
        string snapshot=file+".machine";
        try
        {
            ServiceData.Publish(file,snapshot);
            using(var config=new ServiceData(snapshot,System.Security.Cryptography.DataProtectionScope.LocalMachine))
            {
                Assert(config.Pair.Code==pair.Code && config.Pair.Identity.HasPrivateKey && config.Source.ToString()=="192.168.1.52" &&
                    config.Users.List().Count==2 && config.Devices.List().Count==1,"service snapshot lost data");
                Console.WriteLine("PASS: protected service snapshot preserves identity, source filter, accounts and devices.");
            }
            if(Environment.GetEnvironmentVariable("RDPDESK_TEST_SCM")!="1")return;
            Assert(string.Equals(ServiceSetup.Name,"RdpDeskRelayTest415",StringComparison.Ordinal) && ServiceSetup.State()==ServiceState.Absent &&
                !Directory.Exists(ServiceSetup.Folder),"test service already exists");
            try
            {
                ServiceSetup.Execute("install",file);
                Assert(ServiceSetup.State()==ServiceState.Running,"test service failed to run");
                Console.WriteLine("PASS: test service running under virtual service account.");
                var manager=new Desk(true,file,fixture);
                Assert(((Button)manager.Window.FindName("RemoveService")).IsEnabled &&
                    !((Button)manager.Window.FindName("InstallService")).IsEnabled,"service UI state");
                Preview(manager.Window,"ServiceRunning");
                Assert(ServiceSetup.State()==ServiceState.Running,"service stopped with UI");
                ServiceSetup.Execute("stop",file);
                Assert(ServiceSetup.State()==ServiceState.Stopped,"test service failed to stop");
                ServiceSetup.Execute("start",file);
                Assert(ServiceSetup.State()==ServiceState.Running,"test service failed to restart");
                ServiceSetup.Execute("remove",file);
                Assert(!Directory.Exists(ServiceSetup.Folder) && ServiceSetup.State()==ServiceState.Absent,"service cleanup");
                Console.WriteLine("PASS: Windows SCM install, close manager, stop, restart, remove and clean up.");
            }
            finally
            {
                if(ServiceSetup.State()==ServiceState.Running || ServiceSetup.State()==ServiceState.Stopped)
                    ServiceSetup.Execute("remove",file);
            }
        }
        finally
        {
            foreach(var suffix in new[]{"",".settings",".devices",".users"})File.Delete(snapshot+suffix);
            File.Delete(file+".devices");
            File.Delete(file+".settings");
        }
    }
    [STAThread]
    static int Main(string[] args)
    {
        if(args.Length>0)return ServiceSetup.CommandLine(args);
        string name=Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString("N")+".pair");
        var app=new Application{ShutdownMode=ShutdownMode.OnExplicitShutdown};
        try
        {
            NetworkBindings(name+".network");
            LocalRdg();
            var original=Pairing.Create(IPAddress.Parse("192.168.1.21"));
            original.Save(name);
            var pair=Pairing.Load(name);
            Assert(pair!=null && pair.Identity!=null && pair.Identity.HasPrivateKey,"identity persistence");
            Func<bool,IPAddress> fixture=host=>host?pair.Host:IPAddress.Parse("10.8.0.10");
            WildcardListener(pair);
            Languages(name+".ui",pair,fixture);
            LanConnections(name+".lan",pair);
            DesktopSaving(name+".desktop",pair,fixture);
            var db=name+".users";
            users=new Users(db,()=>now);
            users.Save(null,"operator",secret,true,30,now.AddDays(30),"192.168.1.56 02-11-22-33-44-56\n192.168.1.68\n192.168.1.60 设备\n192.168.1.61 设备\n192.168.1.62 设备");
            users.Save(null,"office",secret,false,0,DateTime.MaxValue,"192.168.1.68");
            users=new Users(db,()=>now);
            Assert(users.List().Count==2,"user persistence");
            RoutedTargets(name+".routed",pair);
            ServiceLifecycle(name,pair,fixture);
            var control=new Desk(false,name+".client",fixture);
            control.Import(pair.Code);
            var client=Pairing.Load(name+".client");
            Assert(client.Identity==null && client.Code==pair.Code,"client pin persisted");
            var input=(TextBox)control.Window.FindName("Wan");
            input.Text="203.0.113.10";
            Assert(Site.Public(input.Text,((TextBox)control.Window.FindName("External")).Text).Port==5000,"default port");
            Assert(Site.Public(input.Text,"51988").Port==51988,"custom port");
            Assert(control.Window.FindName("Hardware")==null,"client must not collect a wake MAC");
            var opt=(CheckBox)control.Window.FindName("Remember");
            Assert(opt.IsChecked==false && control.RememberAccepted(Request()) && !File.Exists(name+".client.login"),"opt-in required");
            opt.IsChecked=true;
            Assert(control.RememberAccepted(Request()),"login persistence");
            var reloaded=new Desk(false,name+".client",fixture);
            var id=(TextBox)reloaded.Window.FindName("Account");
            var pw=(PasswordBox)reloaded.Window.FindName("Password");
            var remember=(CheckBox)reloaded.Window.FindName("Remember");
            Assert(remember.IsChecked==true && id.Text=="operator" && pw.Password==secret,"login restore");
            id.Text="other";
            Assert(pw.Password=="","password cleared on account change");
            remember.IsChecked=false;
            Assert(!File.Exists(name+".client.login"),"forget on opt-out");
            Assert(reloaded.RememberAccepted(Request()) && !File.Exists(name+".client.login"),"not saved again");
            reloaded.Window.Close();
            Assert(control.RememberAccepted(Request()),"save before pairing reset");
            var temp=new Desk(false,name+".client",fixture);
            ((Button)temp.Window.FindName("Reset")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Assert(!File.Exists(name+".client.login") && !File.Exists(name+".client"),"unpair clears saved login");
            temp.Window.Close();
            control.Import(pair.Code);
            opt.IsChecked=false;
            ((TextBox)control.Window.FindName("Account")).Text="operator";
            Console.WriteLine("PASS: no client MAC, opt-in, DPAPI restore, account switch, opt-out and unpair.");
            var winName=(TextBox)control.Window.FindName("DesktopUser");
            var extra=(CheckBox)control.Window.FindName("AllowReconnect");
            Assert(extra.IsChecked==false && winName.Text=="","initial retry policy");
            winName.Text=@"GUEST-01\Administrator";
            extra.IsChecked=true;
            ((TextBox)control.Window.FindName("Target")).Text="192.168.1.60";
            Assert(extra.IsChecked==false && winName.Text=="","target switch retained Windows identity");
            winName.Text=@"GUEST-01\Administrator";
            Assert(((CheckBox)control.Window.FindName("UseGateway")).IsChecked==true,"gateway default");
            ((TextBox)control.Window.FindName("Target")).Clear();
            winName.Clear();
            Preview(control.Window,"Control");
            ActiveRows(new Desk(false,name+".client",fixture));
            ConcurrentDesktops(name+".multi",pair,client);
            var devices=Registry(name+".devices",pair.Host);
            var relay=new Desk(true,name,fixture);
            ((RadioButton)relay.Window.FindName("Vpn")).IsChecked=true;
            Preview(relay.Window,"Relay");
            HyperVColdBoot(name+".hyper",pair,client);
            WakeChannel(pair,client,devices);
            IdentityAndDisconnect(pair,client);
            GatewayStartup(pair,client);
            RetryOnSamePort(pair,client);
            EndToEnd(pair,client,true,0);
            EndToEnd(pair,client,false,0);
            Authentication(pair,client);
            Account account;
            Assert(users.Permit(Request(),pair.Host,out account)==Phase.Ready,"permit");
            Assert(!users.Active(account,now.AddMinutes(-31)),"duration cap");
            users.Save(account,account.Name,"",true,0,now.AddMinutes(1),account.Rules);
            Assert(!users.Active(account,now),"session revoked on edit");
            now=now.AddMinutes(2);
            Assert(users.Permit(Request(),pair.Host,out account)==Phase.Expired,"account expired");
            users.Change(account,null);
            Assert(new Users(db).List().Count==1,"user deletion");
            Console.WriteLine("PASS: expiry, session limit, edit revocation and removal.");
            return 0;
        }
        catch(Exception ex) {Console.Error.WriteLine(ex);return 1;}
        finally
        {
            foreach(var p in new[]{name,name+".lan",name+".lan.settings",name+".lan.lan-targets",name+".lan.rdp-targets",name+".multi",name+".desktop",name+".desktop.rdp-targets",name+".client",name+".settings",name+".client.settings",name+".client.login",name+".users",name+".devices",name+".hyper",name+".hyper.users"})
                if(File.Exists(p)) File.Delete(p);
            app.Shutdown();
        }
    }
}
