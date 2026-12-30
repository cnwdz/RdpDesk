using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace RdpDesk
{
    internal enum Phase : byte
    {
        Stopped=0, Ready=1, Busy=2, Checking=3, Waking=4, TimedOut=5, SendFailed=6, Waiting=7,
        Credentials=8, Denied=9, Expired=10, Forbidden=11, Offline=13, Limited=14,
        Powered=15, HostDenied=16, ProviderError=17, Certificate=18, VmMissing=19, StartFailed=20, NoDevice=21,
        HostWaiting=22, VmStarting=23, HostTimeout=24, NoPermission=25, VmWaiting=26, HostReady=27,
        WakeSent=28, HostOnly=29, VmDesktopTimeout=30, Credentials4=31, UpdateRequired=32, HostChecking=33, Authorized=34,
        HvNoMac=35, HvTimeout=36, HvWmi=37, HvWrongRule=38, HvLocal=39
    }

    internal sealed class WakePlan
    {
        private readonly string mac;
        internal readonly IPEndPoint Desktop;
        private readonly IPEndPoint broadcast;
        private readonly IPAddress local;
        private readonly int waitMs, intervalMs, probeMs;
        private readonly Func<IPEndPoint,bool> probeOverride;
        private readonly int hostWaitMs;
        private readonly Stopwatch lastWake=new Stopwatch();

        internal WakePlan(IPAddress local,IPEndPoint desktop,string mac)
            :this(local,desktop,LanInterface.WakeEndpoint(local),120000,3000,1500,mac) {}

        internal WakePlan(IPAddress local,IPEndPoint desktop,IPEndPoint broadcast,int waitMs,int intervalMs,int probeMs,string mac,Func<IPEndPoint,bool> probeOverride=null,int hostWaitMs=300000)
        {
            this.hostWaitMs=hostWaitMs;
            this.probeOverride=probeOverride;
            this.local=local;
            Desktop=desktop;
            this.mac=mac;
            this.broadcast=broadcast;
            this.waitMs=waitMs;
            this.intervalMs=intervalMs;
            this.probeMs=probeMs;
        }

        private bool IsReady(int ms,IPEndPoint endpoint=null)
        {
            if(probeOverride!=null)return probeOverride(endpoint??Desktop);
            try
            {
                using(var socket=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp))
                {
                    // Use the same OS route as the subsequent desktop connection.
                    var ar=socket.BeginConnect(endpoint??Desktop,null,null);
                    using(var done=ar.AsyncWaitHandle)
                    {
                        if(!done.WaitOne(ms)) return false;
                        socket.EndConnect(ar);
                        return true;
                    }
                }
            }
            catch(SocketException) { return false; }
        }

        private void Broadcast(string addressText)
        {
            if(broadcast==null)throw new IOException(Ui.T("所选网卡不支持 IPv4 广播。"));
            byte[] address=Array.ConvertAll(addressText.Split('-'),part=>Convert.ToByte(part,16));
            var packet=new byte[102];
            for(int i=0;i<6;++i) packet[i]=255;
            for(int i=0;i<16;++i) Buffer.BlockCopy(address,0,packet,6+6*i,6);
            using(var client=new UdpClient(new IPEndPoint(local,0)))
            {
                client.EnableBroadcast=true;
                client.Client.SendTimeout=1500;
                if(client.Send(packet,packet.Length,broadcast)!=packet.Length)
                    throw new IOException(Ui.T("唤醒包未完整发送。"));
            }
        }

        // Only the physical NIC registered on this VM may receive host WoL.
        // Keep polling the guest too: Hyper-V automatic start may work even
        // when the relay is unable to access the host's RPC endpoint.
        internal Phase WakeHyperVHost(Device d,bool allowDesktop,Action<Phase> progress,Func<bool> cancelled,out bool sentWake)
        {
            sentWake=false;
            if(d.Kind!=DeviceKind.HyperV || d.Host=="." || d.Host==local.ToString())return Phase.HvLocal;
            if(d.Mac=="")return Phase.HvNoMac;
            if(cancelled())return Phase.Stopped;
            var rpc=new IPEndPoint(IPAddress.Parse(d.Host),135);
            progress(Phase.HostChecking);
            if(IsReady(probeMs,rpc))return Phase.HostReady;
            var timer=Stopwatch.StartNew();
            int sent=0;
            for(int round=0;timer.ElapsedMilliseconds<hostWaitMs;round++)
            {
                if(cancelled())return Phase.Stopped;
                if(round<3)
                {
                    try {Broadcast(d.Mac);sent++;sentWake=true;}
                    catch(SocketException){}
                    catch(IOException){}
                    if(sent==0 && round==2)return Phase.SendFailed;
                }
                progress(sent==0?Phase.HostChecking:Phase.HostWaiting);
                long until=Math.Min(hostWaitMs,timer.ElapsedMilliseconds+intervalMs);
                while(timer.ElapsedMilliseconds<until)
                {
                    if(cancelled())return Phase.Stopped;
                    Thread.Sleep((int)Math.Max(1,Math.Min(150,until-timer.ElapsedMilliseconds)));
                }
                if(cancelled())return Phase.Stopped;
                int remaining=hostWaitMs-(int)timer.ElapsedMilliseconds;
                if(remaining<=0)break;
                if(IsReady(Math.Min(remaining,probeMs),rpc))return Phase.HostReady;
                if(cancelled())return Phase.Stopped;
                remaining=hostWaitMs-(int)timer.ElapsedMilliseconds;
                if(allowDesktop && remaining>0 && IsReady(Math.Min(remaining,probeMs)))return Phase.Ready;
            }
            return sent==0?Phase.SendFailed:Phase.HvTimeout;
        }

        // A registered host only exposes a power action. No management connection
        // or credentials are ever forwarded to the controller.
        internal Phase Run(Device device,bool wakeOnly,Action<Phase> progress,Func<bool> cancelled,
            Func<Device,Func<bool>,Phase> power=null)
        {
            if(cancelled())return Phase.Stopped;
            if(mac!=Account.Managed)
            {
                if(device!=null && device.Kind==DeviceKind.HyperV)
                {
                    if(!wakeOnly)
                    {
                        progress(Phase.Checking);
                        if(IsReady(probeMs))return Phase.Ready;
                    }
                    return mac==""?Phase.NoPermission:Phase.HvWrongRule;
                }
                if(device!=null && device.Kind==DeviceKind.EsxiHost)
                    return wakeOnly?Phase.NoPermission:Phase.HostOnly;
                if(!wakeOnly)return Prepare(progress,cancelled);
                if(mac=="")return Phase.NoPermission;
                try {Broadcast(mac);return Phase.WakeSent;}
                catch(SocketException){return Phase.SendFailed;}
                catch(IOException){return Phase.SendFailed;}
            }
            if(device==null) return Phase.NoDevice;
            bool host=device.Kind==DeviceKind.EsxiHost;
            if(host && !wakeOnly)return Phase.HostOnly;
            if(!host && !wakeOnly)
            {
                progress(Phase.Checking);
                if(IsReady(probeMs))return Phase.Ready;
            }
            if(cancelled())return Phase.Stopped;
            bool hostWoken=false;
            bool hyper=device.Kind==DeviceKind.HyperV;
            if(hyper && device.Mac!="")
            {
                Phase result=WakeHyperVHost(device,!wakeOnly,progress,cancelled,out hostWoken);
                if(result!=Phase.HostReady)return result;
                if(cancelled())return Phase.Stopped;
                if(hostWoken && !wakeOnly && IsReady(probeMs))return Phase.Ready;
            }
            else if(hyper)
            {
                IPAddress address;
                if(IPAddress.TryParse(device.Host,out address) && !address.Equals(local))
                {
                    progress(Phase.HostChecking);
                    if(!IsReady(probeMs,new IPEndPoint(address,135)))return Phase.HvNoMac;
                }
            }
            else if(device.Mac!="")
            {
                progress(Phase.HostChecking);
                var service=new IPEndPoint(IPAddress.Parse(device.Host),443);
                if(!IsReady(probeMs,service))
                {
                    if(cancelled())return Phase.Stopped;
                    try {Broadcast(device.Mac);}
                    catch(SocketException){return Phase.SendFailed;}
                    catch(IOException){return Phase.SendFailed;}
                    var result=WaitFor(service,300000,Phase.HostWaiting,Phase.HostTimeout,progress,cancelled);
                    if(result!=Phase.Ready)return result;
                    hostWoken=true;
                }
                if(host)return Phase.HostReady;
            }
            if(cancelled())return Phase.Stopped;
            progress(Phase.VmStarting);
            if(power==null)power=(d,stop)=>VirtualPower.Start(d,stop,hostWoken);
            var resultVm=StartGuest(device,power,progress,cancelled);
            if(cancelled())return Phase.Stopped;
            if(hyper && hostWoken && !wakeOnly && resultVm!=Phase.Powered && resultVm!=Phase.HostDenied && resultVm!=Phase.Stopped && IsReady(probeMs))return Phase.Ready;
            if(hyper && resultVm==Phase.ProviderError)
            {
                IPAddress address;
                if(device.Host!="." && device.Mac=="" && !IPAddress.TryParse(device.Host,out address))return Phase.HvNoMac;
                return Phase.HvWmi;
            }
            if(resultVm!=Phase.Powered || wakeOnly)return resultVm;
            if(cancelled())return Phase.Stopped;
            if(IsReady(probeMs))return Phase.Ready;
            return WaitFor(Desktop,waitMs,Phase.VmWaiting,Phase.VmDesktopTimeout,progress,cancelled);
        }

        // Keep the TLS channel responsive during blocking WMI and SOAP requests.
        private static Phase StartGuest(Device d,Func<Device,Func<bool>,Phase> power,
            Action<Phase> progress,Func<bool> cancelled)
        {
            var clock=Stopwatch.StartNew();
            int done=0;
            Func<bool> stop=()=>Volatile.Read(ref done)!=0 || clock.ElapsedMilliseconds>=120000 || cancelled();
            var work=Task.Run(()=>{
                try {return stop()?Phase.Stopped:power(d,stop);}
                catch(ObjectDisposedException){return Phase.Stopped;}
                catch(SocketException){return Phase.Stopped;}
                catch(Exception ex){Debug.WriteLine(ex.GetType().Name);return Phase.ProviderError;}
            });
            long next=4000;
            try
            {
                while(!work.Wait(200))
                {
                    if(cancelled())return Phase.Stopped;
                    if(clock.ElapsedMilliseconds>=120000)return Phase.StartFailed;
                    if(clock.ElapsedMilliseconds>=next){progress(Phase.VmStarting);next+=4000;}
                }
                return clock.ElapsedMilliseconds>=120000?Phase.StartFailed:work.Result;
            }
            finally {Interlocked.Exchange(ref done,1);}
        }

        internal Phase Prepare(Action<Phase> progress,Func<bool> cancelled)
        {
            if(cancelled()) return Phase.Stopped;
            progress(Phase.Checking);
            if(IsReady(probeMs)) return Phase.Ready;
            if(cancelled()) return Phase.Stopped;
            if(mac=="")return Phase.Offline;
            if(!lastWake.IsRunning || lastWake.ElapsedMilliseconds>=10000)
            {
                try { Broadcast(mac); }
                catch(SocketException) { return Phase.SendFailed; }
                catch(IOException) { return Phase.SendFailed; }
                lastWake.Restart();
                progress(Phase.Waking);
            }
            else progress(Phase.Waiting);

            return WaitFor(Desktop,waitMs,Phase.Waiting,Phase.TimedOut,progress,cancelled);
        }
        private Phase WaitFor(IPEndPoint service,int maximum,Phase waiting,Phase timeout,Action<Phase> progress,Func<bool> cancelled)
        {
            var timer=Stopwatch.StartNew();
            while(timer.ElapsedMilliseconds<maximum)
            {
                if(waiting!=Phase.Waiting)progress(waiting);
                long until=Math.Min(maximum,timer.ElapsedMilliseconds+intervalMs);
                while(timer.ElapsedMilliseconds<until)
                {
                    if(cancelled()) return Phase.Stopped;
                    Thread.Sleep((int)Math.Max(1,Math.Min(150,until-timer.ElapsedMilliseconds)));
                }
                if(cancelled()) return Phase.Stopped;
                int remaining=maximum-(int)timer.ElapsedMilliseconds;
                if(remaining<=0) break;
                if(IsReady(Math.Min(probeMs,remaining),service)) return Phase.Ready;
                if(waiting==Phase.Waiting)progress(waiting);
            }
            return timeout;
        }

        internal static string Status(Phase phase)
        {
            switch(phase)
            {
                case Phase.HvNoMac: return Ui.T("中继未配置宿主机物理 MAC，无法唤醒已关机的主机。请在「唤醒设备」填写宿主机 IP 和有线网卡 MAC。若已开机，请检查 WMI。");
                case Phase.HvTimeout: return Ui.T("已发唤醒包，5 分钟内宿主机 TCP 135 仍未响应。若未开机，核对物理网卡 MAC 和关机唤醒设置。已开机请检查 RPC 防火墙。");
                case Phase.HvWmi: return Ui.T("无法访问 Hyper-V 管理服务。请检查宿主机的 VMMS 服务、WMI 权限和动态 RPC 防火墙规则。");
                case Phase.HvWrongRule: return Ui.T("此 IP 已登记为 Hyper-V 虚拟机。请在「管理用户」选择该设备并点击「授权唤醒」，保存用户。");
                case Phase.HvLocal: return Ui.T("宿主机关机时，本机中继也会停止。请在同一局域网的另一台常开 Windows 电脑运行中继。");
                case Phase.Authorized: return Ui.T("中继已验证账号，正在准备目标设备…");
                case Phase.UpdateRequired: return Ui.T("仅唤醒需要 4.0 版中继，请先升级中继端。");
                case Phase.HostChecking: return Ui.T("正在检查物理主机的管理端口…");
                case Phase.HostWaiting: return Ui.T("已向物理主机发送唤醒包，正在等待管理端口响应，最长 5 分钟。");
                case Phase.HostTimeout: return Ui.T("主机管理端口未响应。请检查物理网卡、固件唤醒设置和管理服务。");
                case Phase.HostReady: return Ui.T("ESXi 主机的 HTTPS 管理端口已响应。");
                case Phase.HostOnly: return Ui.T("ESXi 主机仅支持唤醒。请点击「仅唤醒」，或填写 Windows 虚拟机的 IP。");
                case Phase.Powered: return Ui.T("宿主机已确认虚拟机正在运行。");
                case Phase.WakeSent: return Ui.T("已发送物理电脑唤醒包，未验证开机状态。");
                case Phase.HostDenied: return Ui.T("宿主机拒绝访问，请核对管理账号、密码和虚拟机启动权限。");
                case Phase.Certificate: return Ui.T("ESXi 的 TLS 验证失败。请核对证书、主机名和 SHA-256 指纹。");
                case Phase.ProviderError: return Ui.T("无法访问虚拟化管理服务。请核对宿主机地址、Hyper-V WMI 或 ESXi API 及许可。");
                case Phase.StartFailed: return Ui.T("未能确认虚拟机启动。请在宿主机上查看电源状态、任务记录和可用资源。");
                case Phase.VmMissing: return Ui.T("无法唯一定位虚拟机，请检查宿主机、虚拟机 ID 和查看权限。");
                case Phase.NoDevice: return Ui.T("未找到当前 IP 的唤醒设备，请在中继端登记。");
                case Phase.NoPermission: return Ui.T("该账号没有此设备的唤醒权限，请联系中继管理员。");
                case Phase.VmStarting: return Ui.T("正在查询虚拟机电源状态并按需启动，最长 2 分钟。");
                case Phase.VmWaiting: return Ui.T("虚拟机已运行，正在等待 Windows 远程桌面就绪，最长 120 秒。");
                case Phase.VmDesktopTimeout: return Ui.T("虚拟机已运行，但远程桌面没有响应。请核对虚拟机 IP 和 TCP 3389。");
                case Phase.Denied: return Ui.T("中继账号或密码无效，或用户已停用。");
                case Phase.Expired: return Ui.T("中继账号已到期或权限已更改。");
                case Phase.Forbidden: return Ui.T("此账号未获准连接该 IP。");
                case Phase.Offline: return Ui.T("目标未响应。该账号尚未登记此电脑的唤醒地址，请联系中继管理员。");
                case Phase.Limited: return Ui.T("尝试次数过多，请一分钟后再试。");
                case Phase.Checking: return Ui.T("正在检查目标电脑的远程桌面服务…");
                case Phase.Waking: return Ui.T("已按普通电脑规则发送唤醒包，等待远程桌面就绪，最长 120 秒。");
                case Phase.Waiting: return Ui.T("已发送唤醒包，远程桌面就绪后会自动连接。");
                case Phase.TimedOut: return Ui.T("普通电脑唤醒后 120 秒内 TCP 3389 未响应。若目标是虚拟机，请在中继端登记虚拟机 IP，再为此账号选择「授权唤醒」。");
                case Phase.SendFailed: return Ui.T("中继无法发送唤醒包，请检查中继电脑的内网连接。");
                case Phase.Busy: return Ui.T("该目标正忙或中继已达并发上限。访问多台电脑需使用 V4.9 或更高版本的中继。");
                case Phase.Ready: return Ui.T("目标已就绪，正在等待 Windows 远程桌面接入。");
                default: return Ui.T("连接准备已停止。");
            }
        }
    }
}
